"""Phase 2 tests for configuration profiles, secret log redaction, and error envelopes."""

import json
import logging

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.errors import ScopeViolationError, register_exception_handlers
from app.core.logging import JsonLogFormatter, SecretRedactionFilter, redact_sensitive_text
from shared.schemas.enums import FindingLifecycleState, PackagingProfile, SASTProfile


def test_settings_defaults_and_profiles(test_settings: Settings) -> None:
    assert test_settings.host == "127.0.0.1"
    assert test_settings.ai_enabled is False
    assert test_settings.packaging_profile == PackagingProfile.WIZARD_DEFAULT
    assert test_settings.sast_profile == SASTProfile.SEMGREP_OPEN_RULES
    assert test_settings.artefacts_dir.exists()
    assert test_settings.intel_dir.exists()
    assert test_settings.logs_dir.exists()


def test_frozen_six_lifecycle_states() -> None:
    assert [state.value for state in FindingLifecycleState] == [
        "open",
        "under review",
        "confirmed",
        "false positive",
        "resolved",
        "accepted risk",
    ]


def test_secret_redaction_filter_masks_credentials() -> None:
    raw = "Auth failed token=supersecret12345 password=MyPass!99 user=alice"
    masked = redact_sensitive_text(raw)
    assert "supersecret12345" not in masked
    assert "MyPass!99" not in masked
    assert "user=alice" in masked

    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Connected with secret=%s",
        args=("TopSecretValue",),
        exc_info=None,
    )
    SecretRedactionFilter().filter(record)
    formatted = JsonLogFormatter().format(record)
    payload = json.loads(formatted)
    assert "TopSecretValue" not in payload["message"]


def test_error_envelope_for_domain_errors() -> None:
    mini_app = FastAPI()
    register_exception_handlers(mini_app)

    @mini_app.get("/deny")
    def deny() -> None:
        raise ScopeViolationError("Target outside authorised scope", details={"ip": "10.9.9.9"})

    with TestClient(mini_app) as client:
        resp = client.get("/deny")
    assert resp.status_code == 403
    body = resp.json()
    assert body["error"]["code"] == "scope_violation"
    assert body["error"]["details"] == {"ip": "10.9.9.9"}
