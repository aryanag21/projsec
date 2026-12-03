"""Typed application settings with changeable licensing/packaging profiles."""

import platform
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from shared.schemas.enums import PackagingProfile, SASTProfile


def _default_data_dir() -> Path:
    """Return a clean local data directory appropriate for dev/OS defaults."""
    return Path.cwd() / "data"


class Settings(BaseSettings):
    """Central configuration loaded from environment variables and optional .env."""

    model_config = SettingsConfigDict(
        env_prefix="SECPLATFORM_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Local-First Security Auditing Platform"
    app_version: str = "0.1.0"
    environment: Literal["dev", "test", "prod"] = "dev"
    host: str = "127.0.0.1"
    port: int = Field(default=8443, ge=1, le=65535)

    data_dir: Path = Field(default_factory=_default_data_dir)
    db_filename: str = "secplatform.db"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_json: bool = False

    # Changeable licence/distribution and SAST rule posture (Phase 1 freeze policy)
    packaging_profile: PackagingProfile = PackagingProfile.WIZARD_DEFAULT
    sast_profile: SASTProfile = SASTProfile.SEMGREP_OPEN_RULES
    enable_syft_fallback: bool = False

    # Optional Windows -> Linux analysis worker bridge (Phase 7)
    linux_worker_url: str | None = None
    worker_token: SecretStr | None = None
    tools_dir: Path | None = None
    trivy_cache_dir: Path | None = None
    nuclei_templates_dir: Path | None = None
    sast_rules_dir: Path | None = None

    # Optional read-only local AI helper strictly disabled by default
    ai_enabled: bool = False

    # SQLite tuning
    sqlite_busy_timeout_ms: int = Field(default=5000, ge=500, le=60000)

    # Local authentication & RBAC (Phase 3.1)
    jwt_secret: SecretStr | None = None
    jwt_ttl_minutes: int = Field(default=60, ge=5, le=1440)
    auth_max_failed_attempts: int = Field(default=5, ge=2, le=20)
    auth_lockout_seconds: int = Field(default=300, ge=5, le=3600)

    @field_validator("data_dir", mode="before")
    @classmethod
    def _expand_data_dir(cls, value: str | Path) -> Path:
        return Path(value).expanduser().resolve()

    @property
    def os_family(self) -> Literal["windows", "linux", "other"]:
        """Identify the runtime operating system family."""
        system = platform.system().lower()
        if system == "windows":
            return "windows"
        if system == "linux":
            return "linux"
        return "other"

    @property
    def db_path(self) -> Path:
        """Full filesystem path to the local SQLite database."""
        return self.data_dir / self.db_filename

    @property
    def sqlite_url(self) -> str:
        """SQLAlchemy connection URL for the local SQLite database."""
        return f"sqlite:///{self.db_path.as_posix()}"

    @property
    def artefacts_dir(self) -> Path:
        """Directory storing firmware uploads, PCAPs, SBOMs, raw outputs, and PDFs."""
        return self.data_dir / "artefacts"

    @property
    def intel_dir(self) -> Path:
        """Directory storing offline vulnerability DBs, templates, and KEV feeds."""
        return self.data_dir / "intel"

    @property
    def logs_dir(self) -> Path:
        """Directory storing local rotating service logs."""
        return self.data_dir / "logs"

    @property
    def keys_dir(self) -> Path:
        """Directory storing local generated signing keys."""
        return self.data_dir / ".keys"

    def ensure_directories(self) -> None:
        """Create required local storage directories if they do not exist."""
        for directory in (
            self.data_dir,
            self.artefacts_dir,
            self.intel_dir,
            self.logs_dir,
            self.keys_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance (call cache_clear() in tests after env edits)."""
    return Settings()
