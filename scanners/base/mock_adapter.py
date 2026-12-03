"""Deterministic mock ScannerAdapter used to verify Phase 3 pipeline end-to-end."""

import json
import sys
from pathlib import Path

from scanners.base.adapter import ScannerAdapter, SubprocessResult
from shared.contracts.scanner import (
    ParsedScannerResult,
    RawFindingRecord,
    ScanTaskRequest,
    ToolHealthStatus,
)
from shared.schemas.enums import AssetType, ConfidenceTier, ScanMode, Severity
from shared.schemas.finding import FindingLocation


class MockScannerAdapter(ScannerAdapter):
    """Executes an isolated Python child process for pipeline, crash, timeout, and masking tests."""

    name = "mock_scanner"
    supported_asset_types = frozenset(AssetType)
    supported_scan_modes = frozenset(ScanMode)
    default_timeout_seconds = 10

    def check_availability(self) -> ToolHealthStatus:
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version="test-1.0",
            execution_mode="local",
            details="Built-in deterministic pipeline test adapter.",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        mode = str(request.options.get("mock_behavior", "success"))
        out_file = workdir / "mock_output.json"

        if mode == "crash":
            return [
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('simulated crash'); sys.exit(2)",
            ]
        if mode == "timeout":
            return [sys.executable, "-c", "import time; time.sleep(30)"]
        if mode == "malformed":
            malformed_script = (
                f"from pathlib import Path; "
                f"Path({str(out_file)!r}).write_text('{{not-json', encoding='utf-8')"
            )
            return [sys.executable, "-c", malformed_script]

        payload = {
            "findings": request.options.get(
                "mock_findings",
                [
                    {
                        "title": "Exposed Test Credential in Config",
                        "category": "secret_exposure",
                        "severity": "high",
                        "confidence_tier": "confirmed",
                        "confidence_score": 0.95,
                        "vuln_identifiers": ["CWE-798"],
                        "file_path": "config/dev.env",
                        "line_start": 3,
                        "raw_secret": "AKIAIOSFODNN7EXAMPLE99",
                        "description": "Mock test detected a secret value.",
                        "remediation": "Rotate and move secret to environment store.",
                    }
                ],
            )
        }
        raw_json = json.dumps(payload)
        script = (
            "from pathlib import Path; "
            f"Path({str(out_file)!r}).write_text({raw_json!r}, encoding='utf-8')"
        )
        return [sys.executable, "-c", script]

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Mock scanner timed out.")
        if result.exit_code != 0:
            raise RuntimeError(f"Mock scanner failed (exit={result.exit_code}): {result.stderr}")

        out_file = workdir / "mock_output.json"
        if not out_file.exists():
            return ParsedScannerResult(coverage_notes=["No mock output produced."])

        raw = json.loads(out_file.read_text(encoding="utf-8"))
        findings: list[RawFindingRecord] = []
        for item in raw.get("findings", []):
            raw_secret = item.get("raw_secret")
            findings.append(
                RawFindingRecord(
                    title=str(item["title"]),
                    category=str(item.get("category", "test_issue")),
                    severity=Severity(item.get("severity", "medium")),
                    confidence_tier=ConfidenceTier(item.get("confidence_tier", "scanner_reported")),
                    confidence_score=float(item.get("confidence_score", 0.8)),
                    source_scanner=self.name,
                    vuln_identifiers=list(item.get("vuln_identifiers", [])),
                    location=FindingLocation(
                        type="secret" if raw_secret else "file_line",
                        file_path=item.get("file_path", "unknown"),
                        line_start=item.get("line_start", 1),
                    ),
                    evidence_type="masked_secret" if raw_secret else "code_snippet",
                    evidence_summary=str(item.get("evidence_summary", "Mock finding evidence")),
                    evidence_payload={"rule": "mock-rule"},
                    description=str(item.get("description", "Mock description")),
                    remediation=str(item.get("remediation", "Fix the issue.")),
                    raw_secret=raw_secret,
                )
            )
        return ParsedScannerResult(findings=findings)
