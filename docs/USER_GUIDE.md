# Operator User Guide

## 1. Initial Access & Environment Selection

1. Navigate to `http://127.0.0.1:8443/`.
2. On initial startup, register the first local `admin` account (`12+` character password).
3. Use the **Environment** switcher in the top navigation bar to select your active environment. Standard analysts (`standard`) can view assets/findings, inspect attack paths, transition triage states, run allowed passive/safe-active scans, run host audits, and generate reports; administrators (`admin`) manage environments, scope allowlists, asset creation, intrusive scans, baselines, users, and offline intel bundles.

## 2. Defining Authorised Target Scope (Mandatory Pre-Flight Control)

All active scans, passive NIC monitoring, and verification rescans are blocked unless the target explicitly matches an authorised rule in **Settings & Prerequisites -> Authorised Target Scope Rules**:

- Network scopes (`cidr`, `ip`, `hostname`) — private loopback/RFC1918 targets are permitted only when explicitly listed; cloud metadata IPs (`169.254.169.254`) are unconditionally blocked against SSRF.
- Repository paths (`repo_path`) — canonicalised paths inside the registered workspace.
- URLs (`url`) — HTTP/HTTPS origins with path validation.
- NIC interfaces (`nic_interface`) and firmware digests (`firmware_hash`).

## 3. Navigation Across Assessment Screens

| Screen | Purpose |
|---|---|
| **Overview** | Executive posture metrics, prioritised asset table, cross-layer correlations, and top unresolved findings |
| **Assets & Graph** | Register hosts/repos/APIs/firmware, manage directed edges (`runs_on`, `serves`, `builds_into`), inspect 2-hop topology SVG graph and exposed attack paths |
| **Scans** | Pre-flight scope check, multi-scanner execution launcher, live task status, scan cancellation, tool health telemetry |
| **Source Code & Secrets** | SAST (`Semgrep`/`Opengrep` open rules), masked/SHA-256 secret detections (`Gitleaks`), and IaC misconfigurations (`Checkov`) |
| **Dependencies & SBOM** | Direct/transitive software inventory table and `Trivy`/`Syft` CVE listings |
| **Firmware Analysis** | Upload binary images (up to 256 MiB), extract safely, and inspect static firmware findings (`Binwalk`/`EMBA`) |
| **Network & Ports** | Scoped `Nmap` service discovery, risky port flagging, and `Nuclei` TLS/exposure checks |
| **Traffic & PCAP** | Upload bounded `.pcap` captures (up to 100 MiB), check Zeek/Linux Worker coverage, and inspect cleartext/credential leaks |
| **API & Web Security** | Safe-active `OWASP ZAP` and `Nuclei` web/API vulnerability findings |
| **Configurations & Drift** | Capture and approve host OS/firewall baselines (`admin`), run read-only local host audits, inspect drift |
| **Unified Findings** | Central filterable explorer with factor-by-factor Risk Breakdown, sanitised evidence, optional read-only explanation, and exact 6-state triage |
| **Remediation & Verify** | Prioritised action queue with automated **Verify Fix** targeted re-scans and immutable transition history |
| **Reports** | Compile offline PDF (ReportLab) or JSON reports with SHA-256 checksums and honest coverage disclosures |
| **Settings & Prerequisites** | Prerequisite Wizard status, offline intel `.tar.gz` importer, environment/scope management, RBAC users, and immutable audit logs |

## 4. Frozen Finding Lifecycle States

Every finding moves strictly across the six approved lifecycle states:

`open` -> `under review` -> `confirmed` / `false positive` / `accepted risk` -> `resolved`

If a subsequent scan redetects a previously `resolved` issue, the engine automatically re-opens it as `open` (`regression`) while preserving full remediation audit records. Verified `false positive` and `accepted risk` markings remain intact on redetection.
