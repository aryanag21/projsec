"""Authentication, user management, failed-login lockout, and audit service."""

import threading
import time
import uuid
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.auth.crypto import create_access_token, hash_password, verify_password
from app.auth.schemas import (
    BootstrapAdminRequest,
    TokenResponse,
    UserCreateRequest,
    UserResponse,
    UserUpdateRequest,
)
from app.core.audit import AuditOutcome, utcnow_iso, write_audit_entry
from app.core.errors import AuthenticationError, ConflictError, NotFoundError
from app.workers.db_models import UserRecord
from app.workers.db_writer import DatabaseWriter
from shared.schemas.enums import UserRole


@dataclass
class _AttemptWindow:
    failures: int = 0
    locked_until: float = 0.0


class LoginRateLimiter:
    """In-memory per-username brute-force throttling."""

    def __init__(self, max_attempts: int, lockout_seconds: int) -> None:
        self._max_attempts = max_attempts
        self._lockout_seconds = lockout_seconds
        self._attempts: dict[str, _AttemptWindow] = {}
        self._lock = threading.Lock()

    def is_locked(self, username: str) -> tuple[bool, int]:
        now = time.monotonic()
        key = username.lower()
        with self._lock:
            entry = self._attempts.get(key)
            if entry is None:
                return False, 0
            if entry.locked_until > now:
                return True, max(1, int(entry.locked_until - now))
            if entry.locked_until > 0.0:
                self._attempts.pop(key, None)
            return False, 0

    def record_failure(self, username: str) -> bool:
        """Increment failed attempts; return True if account just became locked."""
        now = time.monotonic()
        key = username.lower()
        with self._lock:
            entry = self._attempts.setdefault(key, _AttemptWindow())
            entry.failures += 1
            if entry.failures >= self._max_attempts:
                entry.locked_until = now + self._lockout_seconds
                return True
            return False

    def reset(self, username: str) -> None:
        with self._lock:
            self._attempts.pop(username.lower(), None)


def _to_user_response(record: UserRecord) -> UserResponse:
    return UserResponse(
        id=record.id,
        username=record.username,
        role=UserRole(record.role),
        is_active=bool(record.is_active),
        created_at=record.created_at,
        last_login_at=record.last_login_at,
    )


class AuthService:
    """Coordinates local user lifecycle, authentication, and audit records."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        writer: DatabaseWriter,
        jwt_secret: str,
        jwt_ttl_minutes: int,
        rate_limiter: LoginRateLimiter,
    ) -> None:
        self._session_factory = session_factory
        self._writer = writer
        self._jwt_secret = jwt_secret
        self._jwt_ttl_minutes = jwt_ttl_minutes
        self._rate_limiter = rate_limiter

    def is_bootstrap_required(self) -> bool:
        with self._session_factory() as session:
            count = session.scalar(select(func.count()).select_from(UserRecord)) or 0
            return count == 0

    async def bootstrap_admin(self, payload: BootstrapAdminRequest) -> UserResponse:
        """Create the very first local administrator account (fails once any user exists)."""
        password_hash = hash_password(payload.password)

        def _tx(session: Session) -> UserRecord | None:
            existing_count = session.scalar(select(func.count()).select_from(UserRecord)) or 0
            if existing_count > 0:
                write_audit_entry(
                    session,
                    user_id=None,
                    username=payload.username,
                    action="auth.bootstrap_admin",
                    resource_type="user",
                    outcome="denied",
                    details={"reason": "bootstrap_already_completed"},
                )
                return None

            user = UserRecord(
                id=str(uuid.uuid4()),
                username=payload.username,
                password_hash=password_hash,
                role=UserRole.ADMIN.value,
                is_active=1,
                created_at=utcnow_iso(),
            )
            session.add(user)
            session.flush()
            write_audit_entry(
                session,
                user_id=user.id,
                username=user.username,
                action="auth.bootstrap_admin",
                resource_type="user",
                resource_id=user.id,
                outcome="success",
                details={"role": UserRole.ADMIN.value},
            )
            return user

        record = await self._writer.submit(_tx)
        if record is None:
            raise ConflictError("Initial administrator has already been configured.")
        return _to_user_response(record)

    async def login(self, username: str, plain_password: str) -> TokenResponse:
        """Verify credentials, enforce lockout throttling, and issue signed JWT."""
        locked, retry_after = self._rate_limiter.is_locked(username)
        if locked:
            await self._record_login_audit(
                user_id=None,
                username=username,
                outcome="denied",
                details={"reason": "rate_limited", "retry_after_seconds": retry_after},
            )
            raise AuthenticationError(
                "Too many failed login attempts. Try again later.",
                details={"retry_after_seconds": retry_after},
            )

        with self._session_factory() as session:
            user = session.scalar(select(UserRecord).where(UserRecord.username == username))

        if user is None or not verify_password(plain_password, user.password_hash):
            became_locked = self._rate_limiter.record_failure(username)
            await self._record_login_audit(
                user_id=user.id if user else None,
                username=username,
                outcome="failure",
                details={"reason": "invalid_credentials", "locked": became_locked},
            )
            raise AuthenticationError("Invalid username or password.")

        if not bool(user.is_active):
            await self._record_login_audit(
                user_id=user.id,
                username=user.username,
                outcome="denied",
                details={"reason": "account_disabled"},
            )
            raise AuthenticationError("User account is disabled.")

        self._rate_limiter.reset(username)
        now_iso = utcnow_iso()

        def _update_login(session: Session) -> None:
            db_user = session.get(UserRecord, user.id)
            if db_user is not None:
                db_user.last_login_at = now_iso
            write_audit_entry(
                session,
                user_id=user.id,
                username=user.username,
                action="auth.login",
                resource_type="session",
                resource_id=user.id,
                outcome="success",
                details={"role": user.role},
            )

        await self._writer.submit(_update_login)

        token, expires_in = create_access_token(
            subject_user_id=user.id,
            username=user.username,
            role=user.role,
            secret=self._jwt_secret,
            ttl_minutes=self._jwt_ttl_minutes,
        )
        return TokenResponse(
            access_token=token,
            expires_in=expires_in,
            role=UserRole(user.role),
            username=user.username,
        )

    async def create_user(
        self, payload: UserCreateRequest, *, actor: UserRecord
    ) -> UserResponse:
        """Create a new local user (admin only)."""
        password_hash = hash_password(payload.password)

        def _tx(session: Session) -> UserRecord | None:
            existing = session.scalar(
                select(UserRecord).where(UserRecord.username == payload.username)
            )
            if existing is not None:
                write_audit_entry(
                    session,
                    user_id=actor.id,
                    username=actor.username,
                    action="auth.user_create",
                    resource_type="user",
                    outcome="failure",
                    details={"target_username": payload.username, "reason": "duplicate_username"},
                )
                return None

            user = UserRecord(
                id=str(uuid.uuid4()),
                username=payload.username,
                password_hash=password_hash,
                role=payload.role.value,
                is_active=1,
                created_at=utcnow_iso(),
            )
            session.add(user)
            session.flush()
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="auth.user_create",
                resource_type="user",
                resource_id=user.id,
                outcome="success",
                details={"target_username": user.username, "role": user.role},
            )
            return user

        try:
            record = await self._writer.submit(_tx)
        except IntegrityError as exc:
            raise ConflictError(f"Username '{payload.username}' already exists.") from exc
        if record is None:
            raise ConflictError(f"Username '{payload.username}' already exists.")
        return _to_user_response(record)

    def list_users(self) -> list[UserResponse]:
        with self._session_factory() as session:
            users = session.scalars(select(UserRecord).order_by(UserRecord.created_at)).all()
            return [_to_user_response(u) for u in users]

    async def update_user(
        self, user_id: str, payload: UserUpdateRequest, *, actor: UserRecord
    ) -> UserResponse:
        """Update role or active flag while preventing removal of the last active admin."""

        def _tx(session: Session) -> tuple[UserRecord | None, str | None]:
            target = session.get(UserRecord, user_id)
            if target is None:
                return None, "not_found"

            new_role = payload.role.value if payload.role is not None else target.role
            new_active = (
                1 if payload.is_active else 0
            ) if payload.is_active is not None else target.is_active

            is_removing_admin = target.role == UserRole.ADMIN.value and bool(target.is_active) and (
                new_role != UserRole.ADMIN.value or new_active == 0
            )
            if is_removing_admin:
                active_admins = (
                    session.scalar(
                        select(func.count())
                        .select_from(UserRecord)
                        .where(
                            UserRecord.role == UserRole.ADMIN.value,
                            UserRecord.is_active == 1,
                        )
                    )
                    or 0
                )
                if active_admins <= 1:
                    write_audit_entry(
                        session,
                        user_id=actor.id,
                        username=actor.username,
                        action="auth.user_update",
                        resource_type="user",
                        resource_id=target.id,
                        outcome="denied",
                        details={"reason": "last_active_admin"},
                    )
                    return None, "last_active_admin"

            target.role = new_role
            target.is_active = new_active
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="auth.user_update",
                resource_type="user",
                resource_id=target.id,
                outcome="success",
                details={"role": new_role, "is_active": bool(new_active)},
            )
            return target, None

        record, err_code = await self._writer.submit(_tx)
        if err_code == "not_found":
            raise NotFoundError(f"User '{user_id}' not found.")
        if err_code == "last_active_admin" or record is None:
            raise ConflictError("Cannot demote or disable the last active administrator.")
        return _to_user_response(record)

    async def _record_login_audit(
        self,
        *,
        user_id: str | None,
        username: str,
        outcome: AuditOutcome,
        details: dict[str, object],
    ) -> None:
        def _tx(session: Session) -> None:
            write_audit_entry(
                session,
                user_id=user_id,
                username=username,
                action="auth.login",
                resource_type="session",
                resource_id=user_id,
                outcome=outcome,
                details=details,
            )

        await self._writer.submit(_tx)
