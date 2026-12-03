"""Serialised single-writer queue preventing SQLITE_BUSY across async tasks."""

import asyncio
import logging
import queue
import threading
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass
from typing import Any, TypeVar

from sqlalchemy.orm import Session, sessionmaker

logger = logging.getLogger(__name__)

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class _WriteTask:
    fn: Callable[[Session], Any]
    future: Future[Any]


class DatabaseWriter:
    """Execute SQLite write transactions sequentially on one dedicated writer thread."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory
        self._queue: queue.Queue[_WriteTask | None] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._started = False
        self._lock = threading.Lock()

    def start(self) -> None:
        """Start the single-writer thread if not already running."""
        with self._lock:
            if self._started:
                return
            self._thread = threading.Thread(
                target=self._run_loop, name="sqlite-single-writer", daemon=True
            )
            self._started = True
            self._thread.start()
            logger.info("SQLite single-writer queue started.")

    def stop(self, timeout_seconds: float = 5.0) -> None:
        """Drain pending writes and shut down the writer thread cleanly."""
        with self._lock:
            if not self._started or self._thread is None:
                return
            self._queue.put(None)
            thread = self._thread
            self._started = False
        thread.join(timeout=timeout_seconds)
        logger.info("SQLite single-writer queue stopped.")

    def submit_sync(self, fn: Callable[[Session], T]) -> T:
        """Submit a write transaction synchronously and wait for its result."""
        if not self._started:
            raise RuntimeError("DatabaseWriter must be started before submitting transactions.")
        future: Future[T] = Future()
        self._queue.put(_WriteTask(fn=fn, future=future))
        return future.result()

    async def submit(self, fn: Callable[[Session], T]) -> T:
        """Submit a write transaction from async FastAPI/orchestrator contexts."""
        if not self._started:
            raise RuntimeError("DatabaseWriter must be started before submitting transactions.")
        future: Future[T] = Future()
        self._queue.put(_WriteTask(fn=fn, future=future))
        return await asyncio.wrap_future(future)

    def _run_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                break
            try:
                with self._session_factory() as session, session.begin():
                    result = item.fn(session)
                item.future.set_result(result)
            except Exception as exc:
                item.future.set_exception(exc)
            finally:
                self._queue.task_done()
