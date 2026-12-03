# Scanner Integration Specification

**Document ID:** `SCANNER_INTEGRATION_SPEC.md`  
**Phase:** Phase 2 — Architecture Design  
**Date:** 2026-11-26  
**References:** [DEPENDENCY_SPECIFICATION.md](file:///c:/Users/aryan/projects/projsec/docs/DEPENDENCY_SPECIFICATION.md), [ARCHITECTURE.md](file:///c:/Users/aryan/projects/projsec/docs/ARCHITECTURE.md)

---

## 1. Abstract Scanner Contract (`scanners/base/` & `shared/contracts/`)

All external tools live under `scanners/<tool>/` and implement the shared `ScannerAdapter` contract (`scanners/base/adapter.py` and `shared/contracts/scanner.py`) so orchestration, scope enforcement, isolation, and error handling remain uniform. Integration proceeds strictly **one vertical slice at a time** in Phase 4 order: `Gitleaks` $\rightarrow$ `Nmap` $\rightarrow$ `Trivy` $\rightarrow$ `Semgrep` $\rightarrow$ `Nuclei` $\rightarrow$ `ZAP` $\rightarrow$ `Checkov` $\rightarrow$ `Zeek` $\rightarrow$ `Binwalk / EMBA`.

```python
class ScannerAdapter(ABC):
    name: str
    supported_asset_types: set[str]
    supported_scan_modes: set[str]   # {'passive', 'safe_active', 'intrusive_approved'}
    requires_linux_worker_on_windows: bool = False

    @abstractmethod
    def check_availability(self) -> ToolHealthStatus:
        """Verify binary/runtime presence, pinned version range, and offline DB readiness."""

    @abstractmethod
    def validate_request(self, target: Asset, scope_rules: list[ScopeRule], mode: str) -> None:
        """Raise ScopeViolationError if any target falls outside authorised rules."""

    @abstractmethod
    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        """Return argv list for shell=False execution. Never interpolate raw user strings into a shell."""

    @abstractmethod
    def parse_output(self, workdir: Path, exit_code: int, stderr: str) -> ParsedScannerResult:
        """Safely parse structured JSON/XML/CSV/SARIF output as untrusted data."""
```

---

## 2. Changeable Packaging & Licence Profile Toggles

To keep licences and distribution models changeable without touching adapter logic (`backend/app/core/config.py`):

| Setting Key | Allowed Values | Effect on Scanners |
|---|---|---|
| `PACKAGING_PROFILE` | `wizard_default` \| `oem_commercial` \| `open_distribution` | Controls whether `Nmap`/`Npcap` installers are expected via customer wizard or bundled silent OEM installers, and governs generated `THIRD_PARTY_NOTICES.md`. |
| `SAST_PROFILE` | `semgrep_open_rules` \| `opengrep_open_rules` \| `semgrep_user_local_rules` | Selects `semgrep` or `opengrep` binary path and points `--config` strictly to audited permissive/custom rules (or customer-supplied local path for internal-only use). Never bundles `semgrep-rules` v1.0. |
| `ENABLE_SYFT_FALLBACK` | `false` (default) \| `true` | Enables conditional `Syft` SBOM generation when `Trivy` SBOM coverage is insufficient for a project type. |
| `LINUX_WORKER_URL` | `""` \| `https://<host>:<port>` | Enables Windows-to-Linux worker dispatch for `Zeek` PCAP analysis and `EMBA` firmware scans. |

---

## 3. Tool-by-Tool Integration Specifications

| Tool | Exact Safe Invocation Pattern (`shell=False`) | Output Parsed | Redundancy / Guardrail Flags |
|---|---|---|---|
| **Nmap** | `nmap -sV -Pn --version-light -T3 -oX <workdir>/nmap.xml <targets>` *(or `-sn` for host discovery; `--script` limited to safe banner/cert discovery)* | XML (`defusedxml.ElementTree`) | No `vuln` NSE category; explicit CIDR/IP scope check before call. |
| **Nuclei** | `nuclei -l <workdir>/targets.txt -jsonl -o <workdir>/nuclei.jsonl -tags cve,ssl,tls,misconfig,exposure -exclude-tags dos,fuzz,intrusive -silent -no-interactsh` | JSONL line-by-line | `-no-interactsh` prevents unintended external OOB callbacks in local-first mode unless explicitly enabled; `dos,intrusive` excluded unless `intrusive_approved`. |
| **Zeek** | **Linux Live:** `zeek -i <iface> -C local LogAscii::use_json=T` (bounded rotation). **Offline PCAP (Linux/Worker):** `zeek -r <pcap> LogAscii::use_json=T` | `conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`, `files.log` (JSONL) | Custom Zeek policy script flags plaintext creds, unencrypted protocols (`telnet`, `ftp`, `http` auth), expired/self-signed TLS, and external IPs. |
| **Semgrep / Opengrep** | `semgrep scan --config <approved_rules_dir> --json --output <workdir>/sast.json --metrics=off <repo_copy>` | JSON (`results[]`, `errors[]`) | `--metrics=off` guarantees zero telemetry egress; secret & IaC rules disabled. |
| **Gitleaks** | `gitleaks detect --source <repo_or_dir> --report-format json --report-path <workdir>/gitleaks.json --no-git` *(or git mode for repo history)* | JSON array | Raw `Secret` field immediately masked + SHA-256 hashed in parser before leaving memory. |
| **Trivy** | **SCA/Repo:** `trivy fs --scanners vuln --offline-scan --skip-db-update --format json -o <workdir>/trivy.json <target>`<br>**Container:** `trivy image --scanners vuln,misconfig --offline-scan --format json ...`<br>**SBOM:** `trivy fs --format cyclonedx ...` | JSON (`Results[].Vulnerabilities`, `Misconfigurations`) + CycloneDX | `--scanners secret` omitted so `Gitleaks` remains single secret source; `--offline-scan` enforces air-gapped safety. |
| **Checkov** | `checkov -d <iac_dir> --framework terraform,cloudformation,kubernetes,helm,bicep -o json --output-file-path <workdir>` | JSON | Triggered *only* when orchestrator detects matching IaC extensions; `--skip-framework dockerfile` avoids duplicating Trivy. |
| **EMBA** | Isolated Linux Docker/worker invocation: `emba -l <log_dir> -f <firmware_file> -p <static_only_profile.emba>` (with Qemu/emulation disabled) | `csv_logs/*.csv`, `json_logs/*.json` | Hard 16 GB RAM pre-flight check; strictly `static-only` profile; `--network=none` container isolation. |
| **Binwalk v3** | `binwalk3 -l <workdir>/binwalk.json -E <firmware>` (triage) or `binwalk3 -e -M -C <workdir>/extracted -l <workdir>/binwalk.json <firmware>` (low-RAM fallback) | JSON (`-l`) + extracted tree handed to `Gitleaks` + `Trivy fs` | Never run alongside `EMBA` on the same firmware scan. |
| **OWASP ZAP** | `zap.sh -cmd -autorun <workdir>/zap_plan.yaml` (Automation Framework YAML generated dynamically for registered URL/OpenAPI spec with passive + safe active policy, JSON/SARIF report export) | JSON / SARIF report | Uses private `Temurin JRE 17/21`; spider & active scan restricted strictly to target URL prefix (`context.includePaths`); static CVE checks overlapping `Nuclei` disabled. |

---

## 4. Offline Intelligence & Database Sync Workflow

To satisfy local-first operation (`SRS` §2.3 & §3.1):
1. **Online Sync (Optional):** When an administrator triggers `Settings -> Update Vulnerability Databases` on an internet-connected node, the platform pulls updated `Trivy` vulnerability DB OCI bundles, `Nuclei` templates (pinned tag), and `CISA KEV` JSON into `<DATA_DIR>/intel/`.
2. **Air-Gapped Offline Import:** Administrators can export a signed `.tar.gz` intelligence bundle (`trivy-db + nuclei-templates + kev.json + manifest.sha256`) on a connected workstation and upload it in `Settings -> Offline Bundle Import`.
3. **Database Provenance:** Every finding and PDF report records the exact DB/template snapshot timestamp used during the scan (`coverage_notes`).
