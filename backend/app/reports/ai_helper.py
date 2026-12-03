"""Optional, disabled-by-default read-only local AI explanation helper (Prompt §3.4)."""

from urllib.parse import urlparse

import httpx

from app.core.config import Settings
from app.core.errors import AuthorizationError, ValidationError
from shared.schemas.finding import UnifiedFindingResponse


class OptionalLocalAiHelper:
    """Strictly read-only local explanation helper. Never executes commands or detects vulns."""

    def __init__(self, settings: Settings, local_endpoint: str | None = None) -> None:
        self._settings = settings
        self._endpoint = local_endpoint

    def deterministic_explanation(self, finding: UnifiedFindingResponse) -> dict[str, str]:
        """Provide an always-available deterministic non-AI plain-English explanation."""
        return {
            "source": "deterministic_engine",
            "plain_summary": (
                f"A {finding.severity.value} severity {finding.category.replace('_', ' ')} "
                f"finding ({finding.confidence_tier.value}) was identified by "
                f"{finding.source_scanner}. {finding.risk_explanation.summary}"
            ),
            "remediation_steps": finding.remediation,
        }

    async def explain_finding(self, finding: UnifiedFindingResponse) -> dict[str, str]:
        """Use optional local LLM ONLY if enabled by admin and bound to loopback."""
        if not self._settings.ai_enabled:
            raise AuthorizationError(
                "Optional AI helper is disabled (SECPLATFORM_AI_ENABLED=false)."
            )
        if not self._endpoint:
            return self.deterministic_explanation(finding)

        parsed = urlparse(self._endpoint)
        if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValidationError(
                "Local AI helper must only connect to loopback endpoints (127.0.0.1 / localhost)."
            )

        # Only sanitised non-secret metadata leaves the DB layer; never send raw evidence/PCAPs.
        prompt = (
            "Summarise this security finding in plain language for a small-business engineer "
            "and list safe verification steps without suggesting automatic patches.\n"
            f"Title: {finding.title}\n"
            f"Category: {finding.category}\n"
            f"Severity: {finding.severity.value}\n"
            f"Risk: {finding.risk_explanation.summary}\n"
            f"Remediation: {finding.remediation}"
        )
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                self._endpoint,
                json={"prompt": prompt, "stream": False},
            )
            resp.raise_for_status()
            data = resp.json()
            text = str(data.get("response") or data.get("text") or "").strip()
        return {
            "source": "local_ai_optional",
            "plain_summary": text or self.deterministic_explanation(finding)["plain_summary"],
            "remediation_steps": finding.remediation,
        }
