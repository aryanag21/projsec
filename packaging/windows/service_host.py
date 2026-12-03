"""Windows local service launcher and optional SCM host wrapper.

Runs the Local-First Security Auditing Platform bound strictly to 127.0.0.1
unless explicitly configured otherwise by an administrator. Supports both
direct foreground execution (scheduled task / NSSM / CLI) and Windows Service
Control Manager hosting when ``pywin32`` is installed.
"""

from __future__ import annotations

import argparse
import importlib
import os
import signal
import sys
import threading
import time
import webbrowser
from pathlib import Path

import httpx
import uvicorn


def _resolve_root_dir() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if isinstance(meipass, str) and meipass:
        return Path(meipass)
    return Path(__file__).resolve().parents[2]


def _resolve_backend_dir() -> Path:
    return _resolve_root_dir() / "backend"


def _schedule_browser_open(host: str, port: int) -> None:
    browse_host = "127.0.0.1" if host == "0.0.0.0" else host  # noqa: S104 - local display host
    url = f"http://{browse_host}:{port}/"
    health_url = f"http://{browse_host}:{port}/api/v1/health/ready"

    def _wait_and_open() -> None:
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            try:
                resp = httpx.get(health_url, timeout=1.0)
                if resp.status_code == 200:
                    webbrowser.open(url)
                    return
            except httpx.HTTPError:
                time.sleep(0.3)

    threading.Thread(target=_wait_and_open, daemon=True, name="open-browser").start()


def run_foreground(
    host: str, port: int, data_dir: Path | None, *, open_browser: bool = False
) -> int:
    """Run the FastAPI backend + bundled SPA frontend in the foreground."""
    root_dir = _resolve_root_dir()
    backend_dir = _resolve_backend_dir()
    os.environ.setdefault("SECPLATFORM_HOME", str(root_dir))
    for path in (backend_dir, root_dir):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    if data_dir is not None:
        os.environ["SECPLATFORM_DATA_DIR"] = str(data_dir.resolve())

    if open_browser:
        _schedule_browser_open(host, port)

    uvicorn.run(
        "app.main:app",
        host=host,
        port=port,
        log_level="info",
        proxy_headers=False,
    )
    return 0


def run_windows_scm_service(host: str, port: int, data_dir: Path | None) -> int:
    """Host the platform under Windows Service Control Manager if pywin32 exists."""
    try:
        servicemanager = importlib.import_module("servicemanager")
        win32event = importlib.import_module("win32event")
        win32service = importlib.import_module("win32service")
        win32serviceutil = importlib.import_module("win32serviceutil")
    except ImportError:
        sys.stderr.write(
            "pywin32 is not installed; falling back to foreground service host mode.\n"
        )
        return run_foreground(host, port, data_dir)

    if data_dir is not None:
        os.environ["SECPLATFORM_DATA_DIR"] = str(data_dir.resolve())

    service_framework: type = win32serviceutil.ServiceFramework

    class SecPlatformWinService(service_framework):  # type: ignore[misc]
        _svc_name_ = "SecPlatformLocal"
        _svc_display_name_ = "Local-First Security Auditing Platform"
        _svc_description_ = (
            "Local vulnerability assessment, correlation, and reporting service."
        )

        def __init__(self, args: list[str]) -> None:
            super().__init__(args)
            self._stop_event = win32event.CreateEvent(None, 0, 0, None)
            self._server: uvicorn.Server | None = None

        def SvcStop(self) -> None:  # noqa: N802 - pywin32 SCM hook name
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            if self._server is not None:
                self._server.should_exit = True
            win32event.SetEvent(self._stop_event)

        def SvcDoRun(self) -> None:  # noqa: N802 - pywin32 SCM hook name
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            backend_dir = _resolve_backend_dir()
            if str(backend_dir) not in sys.path:
                sys.path.insert(0, str(backend_dir))
            config = uvicorn.Config("app.main:app", host=host, port=port, log_level="info")
            self._server = uvicorn.Server(config)
            self._server.run()

    if len(sys.argv) > 1 and sys.argv[1] in {"install", "remove", "start", "stop", "restart"}:
        win32serviceutil.HandleCommandLine(SecPlatformWinService)
        return 0

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(SecPlatformWinService)
    servicemanager.StartServiceCtrlDispatcher()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SecPlatform Windows Service Host")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8443, help="HTTP bind port (default: 8443)")
    parser.add_argument("--data-dir", type=Path, default=None, help="Override SECPLATFORM_DATA_DIR")
    parser.add_argument("--scm", action="store_true", help="Invoke Windows SCM host dispatcher")
    parser.add_argument(
        "--open-browser",
        action="store_true",
        help="Automatically open the web dashboard once healthy",
    )
    args = parser.parse_args()

    signal.signal(signal.SIGINT, signal.SIG_DFL)
    if args.scm:
        return run_windows_scm_service(args.host, args.port, args.data_dir)
    return run_foreground(
        args.host, args.port, args.data_dir, open_browser=bool(args.open_browser)
    )


if __name__ == "__main__":
    raise SystemExit(main())
