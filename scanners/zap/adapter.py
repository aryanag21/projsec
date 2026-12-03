"""Slice 4.6: OWASP ZAP Automation Framework web/API DAST adapter (Apache-2.0)."""

import os
from pathlib import Path
from typing import Any

from scanners.base.adapter import ScannerAdapter, SubprocessResult
from scanners.base.io import (
    probe_binary_version,
    read_bounded_json,
    resolve_binary,
    validate_no_option_injection,
)
from shared.contracts.scanner import (
    ParsedScannerResult,
    RawFindingRecord,
    ScanTaskRequest,
    ToolHealthStatus,
)
from shared.schemas.enums import AssetType, ConfidenceTier, ScanMode, Severity
from shared.schemas.finding import FindingLocation

_ZAP_RISK_MAP: dict[str, Severity] = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFORMATIONAL,
}


def _strip_html(text: str) -> str:
    return text.replace("<p>", "").replace("</p>", "\n").replace("<br>", "\n").strip()


class ZapAdapter(ScannerAdapter):
    """Stateful web/API crawling, OpenAPI import, and safe DAST via ZAP Automation Framework."""

    name = "zap"
    supported_asset_types = frozenset({AssetType.APPLICATION, AssetType.API_ENDPOINT})
    supported_scan_modes = frozenset({ScanMode.SAFE_ACTIVE, ScanMode.INTRUSIVE_APPROVED})
    default_timeout_seconds = 900

    def __init__(self, extra_bin_dirs: list[Path] | None = None) -> None:
        default_dirs = [Path(r"C:\Program Files\OWASP\Zed Attack Proxy")]
        self._extra_bin_dirs = extra_bin_dirs or default_dirs

    def _binary(self) -> str | None:
        candidates = ["zap.bat", "zap.sh", "zap"] if os.name == "nt" else ["zap.sh", "zap"]
        return resolve_binary(candidates, self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        java_bin = resolve_binary(["java"])
        if binary is None or java_bin is None:
            missing = "ZAP" if binary is None else "Java 17+ JRE"
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details=f"OWASP ZAP unavailable ({missing} missing).",
                licence_note="Apache 2.0 (+ Eclipse Temurin JRE 17+ GPLv2+CPE)",
            )
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=probe_binary_version(binary, ["-version"]),
            execution_mode="local",
            details=f"Resolved {binary} with Java {java_bin}",
            licence_note="Apache 2.0 (+ Eclipse Temurin JRE 17+ GPLv2+CPE)",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("OWASP ZAP executable is not installed.")

        target_url = validate_no_option_injection(request.target_value).rstrip("/")
        zap_home = workdir / "zap_home"
        zap_home.mkdir(parents=True, exist_ok=True)
        plan_path = workdir / "zap_plan.yaml"
        report_dir = workdir / "report"
        report_dir.mkdir(parents=True, exist_ok=True)

        openapi_spec = request.options.get("openapi_spec")
        openapi_job = ""
        if isinstance(openapi_spec, str) and openapi_spec.strip():
            openapi_job = (
                "  - type: openapi\n"
                "    parameters:\n"
                f"      apiFile: \"{openapi_spec.strip()}\"\n"
                f"      targetUrl: \"{target_url}\"\n"
            )

        active_strength = (
            "HIGH" if request.scan_mode == ScanMode.INTRUSIVE_APPROVED else "LOW"
        )
        plan_yaml = (
            "env:\n"
            "  contexts:\n"
            "    - name: ScopedTarget\n"
            "      urls:\n"
            f"        - \"{target_url}\"\n"
            "      includePaths:\n"
            f"        - \"{target_url}.*\"\n"
            "  parameters:\n"
            "    failOnError: true\n"
            "jobs:\n"
            f"{openapi_job}"
            "  - type: spider\n"
            "    parameters:\n"
            "      context: ScopedTarget\n"
            "      maxDuration: 2\n"
            "  - type: passiveScan-wait\n"
            "    parameters:\n"
            "      maxDuration: 2\n"
            "  - type: activeScan\n"
            "    parameters:\n"
            "      context: ScopedTarget\n"
            f"      defaultStrength: {active_strength}\n"
            "      maxRuleDurationInMins: 1\n"
            "      maxScanDurationInMins: 5\n"
            "  - type: report\n"
            "    parameters:\n"
            "      template: traditional-json\n"
            f"      reportDir: \"{report_dir.as_posix()}\"\n"
            "      reportFile: zap_report\n"
        )
        plan_path.write_text(plan_yaml, encoding="utf-8")
        return [binary, "-cmd", "-dir", str(zap_home), "-autorun", str(plan_path)]

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("OWASP ZAP scan exceeded timeout.")

        report_path = workdir / "report" / "zap_report.json"
        if result.exit_code != 0 and not report_path.exists():
            raise RuntimeError(f"OWASP ZAP failed (exit={result.exit_code}): {result.stderr[:500]}")
        if not report_path.exists():
            return ParsedScannerResult(coverage_notes=["ZAP produced no JSON report."])

        data = read_bounded_json(report_path)
        if not isinstance(data, dict):
            return ParsedScannerResult()

        findings: list[RawFindingRecord] = []
        for site in data.get("site") or []:
            if not isinstance(site, dict):
                continue
            for alert in site.get("alerts") or []:
                if not isinstance(alert, dict):
                    continue
                risk_code = str(alert.get("riskcode") or "1")
                severity = _ZAP_RISK_MAP.get(risk_code, Severity.MEDIUM)
                conf_code = str(alert.get("confidence") or "2")
                conf_tier = (
                    ConfidenceTier.CONFIRMED
                    if conf_code == "3"
                    else ConfidenceTier.SCANNER_REPORTED
                )
                cwe_id = str(alert.get("cweid") or "").strip()
                identifiers = [f"CWE-{cwe_id}"] if cwe_id and cwe_id != "-1" else []
                plugin_id = str(alert.get("pluginid") or "zap")
                if not identifiers:
                    identifiers = [f"ZAP-{plugin_id}"]

                instances: list[Any] = alert.get("instances") or [{}]
                first = instances[0] if isinstance(instances[0], dict) else {}
                uri = str(first.get("uri") or request.target_value)
                method = str(first.get("method") or "GET")
                param = str(first.get("param") or "") or None

                findings.append(
                    RawFindingRecord(
                        title=str(
                            alert.get("name") or alert.get("alert") or f"ZAP Alert {plugin_id}"
                        ),
                        category="web_api_vulnerability",
                        severity=severity,
                        confidence_tier=conf_tier,
                        confidence_score=0.9 if conf_code == "3" else 0.78,
                        source_scanner=self.name,
                        vuln_identifiers=identifiers,
                        location=FindingLocation(
                            type="url_endpoint",
                            endpoint=uri,
                            http_method=method,
                            param_name=param,
                        ),
                        evidence_type="http_trace",
                        evidence_summary=f"ZAP {plugin_id} on {method} {uri}",
                        evidence_payload={
                            "plugin_id": plugin_id,
                            "method": method,
                            "uri": uri,
                            "param": param,
                            "evidence": str(first.get("evidence") or "")[:300],
                            "instance_count": len(instances),
                        },
                        description=_strip_html(str(alert.get("desc") or "")),
                        remediation=_strip_html(
                            str(alert.get("solution") or "Apply OWASP API/Web hardening guidance.")
                        ),
                    )
                )

        return ParsedScannerResult(findings=findings, raw_output_path=str(report_path))
