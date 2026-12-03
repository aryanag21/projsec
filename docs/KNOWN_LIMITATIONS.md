# Known Limitations & Honest Technical Disclosures

This document states the exact capability boundaries of the v1.0 initial release so operators never mistake version-matched CVEs, Windows host-mode fallbacks, or unexecuted checks for verified negative results.

1. **Static Firmware Only (No Dynamic Emulation):** Firmware assessments perform bounded extraction (`Binwalk` / `EMBA` static modules), embedded credential/key checks, and package inventory. Full-system QEMU firmware emulation and hardware JTAG/UART fuzzing are outside v1.0 scope.
2. **Windows vs Linux Parity for EMBA & Zeek:**
   - Full **Zeek** protocol inspection and **EMBA** deep firmware pipelines require Linux.
   - On Windows, deep analysis requires pairing with a local **Controlled Linux Analysis Worker** (`SECPLATFORM_LINUX_WORKER_URL`). When no Linux Worker or local Linux binary is present, Windows gracefully falls back to `Binwalk` static extraction for firmware and archives uploaded `.pcap` captures while recording explicit `coverage_notes` in every scan and PDF/JSON report.
3. **CVE Matches vs Confirmed Exploitability:** Trivy/Syft/EMBA vulnerability findings reflect software version/PURL matches against the imported vulnerability database (`confidence_tier: scanner_reported` or `inferred`), **not** proven runtime exploitability unless corroborated by active validation (such as Nuclei/ZAP checks or exposed service correlation).
4. **Optional External Scanner Binaries:** Under `PACKAGING_PROFILE=wizard_default`, third-party scanners (`Nmap`, `Npcap`, `Gitleaks`, `Trivy`, `Semgrep`/`Opengrep`, `Nuclei`, `OWASP ZAP`, `Checkov`, `Binwalk`, `Zeek`, `EMBA`) are invoked as external processes only when present on `PATH` or `SECPLATFORM_TOOLS_DIR`. Unavailable tools never silently pass a target: every scan records clear `coverage_notes` disclosing which checks did not execute.
5. **SAST Rule Licensing Isolation:** Official `semgrep-rules` (Semgrep Rules License v1.0) is never bundled. Operators must configure open/custom rules in `SECPLATFORM_SAST_RULES_DIR` matching `SAST_PROFILE`.
6. **Optional Read-Only AI Helper:** Disabled by default (`SECPLATFORM_AI_ENABLED=false`). When disabled, finding explanations return deterministic factor-by-factor risk and evidence summaries strictly from local database records without any external network call.
7. **Excluded v1.0 Capabilities:** Automated remediation/patching, continuous EDR agent telemetry, ML traffic anomaly detection, external SSO/OIDC IdP integration, and multi-tenant SaaS hosting are intentionally not included in v1.0.
