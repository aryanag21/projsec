# Unified Finding Schema, Correlation & Risk Scoring Specification

**Document ID:** `FINDING_SCHEMA.md`  
**Phase:** Phase 2 — Architecture Design  
**Date:** 2026-11-26  
**References:** [SRS.md](file:///c:/Users/aryan/projects/projsec/docs/SRS.md), [DATABASE_SCHEMA.md](file:///c:/Users/aryan/projects/projsec/docs/DATABASE_SCHEMA.md)

---

## 1. Canonical Internal Finding Model

Every scanner output is mapped into the Pydantic model `UnifiedFinding` before deduplication, correlation, or storage.

```json
{
  "finding_id": "uuid-v4",
  "environment_id": "uuid-v4",
  "title": "Hardcoded AWS Access Key ID in config/settings.py",
  "category": "secret_exposure",
  "severity": "high",
  "confidence_tier": "scanner_reported",
  "confidence_score": 0.85,
  "source_scanner": "gitleaks",
  "primary_asset_id": "uuid-v4",
  "vuln_identifiers": ["CWE-798"],
  "location": {
    "type": "file_line",
    "repository": "iot-gateway-backend",
    "file_path": "config/settings.py",
    "line_start": 42,
    "line_end": 42,
    "port": null,
    "protocol": null,
    "endpoint": null,
    "http_method": null,
    "component_name": null,
    "component_version": null
  },
  "evidence": [
    {
      "source_scanner": "gitleaks",
      "evidence_type": "masked_secret",
      "summary": "Detected AKIA... pattern matching AWS Access Key",
      "payload": {
        "rule_id": "aws-access-token",
        "masked_preview": "AKIA************MPLE",
        "secret_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
      },
      "observed_at": "2026-11-26T00:50:00Z"
    }
  ],
  "description": "An AWS credential pattern was found committed in source configuration...",
  "remediation": "Revoke the credential immediately, rotate keys, and load secrets from environment or vault.",
  "status": "open",
  "risk_score": 78.5,
  "risk_explanation": { "...": "see Section 5" },
  "first_detected_at": "2026-11-26T00:50:00Z",
  "last_detected_at": "2026-11-26T00:50:00Z"
}
```

### 1.1 Controlled Vocabularies
- **Severity:** `critical`, `high`, `medium`, `low`, `informational`
- **Confidence Tiers (`NFR-20` & Master §8):**
  - `confirmed`: Directly verified by deterministic response/proof (e.g., cleartext credential observed in PCAP, confirmed SQLi/auth bypass response, verified expired TLS cert handshake).
  - `scanner_reported`: High-signal rule/CVE/signature hit from a primary scanner requiring context awareness.
  - `inferred`: Derived from correlation or version banner inference (e.g., server banner matches vulnerable range without exploit check).
  - `requires_validation`: Heuristic/low-confidence match, partial scan result, or potential false positive needing analyst review.
- **Exact Lifecycle States (Frozen):**
  `open`, `under review`, `confirmed`, `false positive`, `resolved`, `accepted risk`.
  *(Re-detection of a `false positive` or `accepted risk` finding updates `last_detected_at` without resetting its human-triaged status; re-detection of a `resolved` finding automatically transitions it back to `open` and logs a regression event in `remediation_records`.)*

---

## 2. Secret Masking & Safe Evidence Rules (`FR-10`, `NFR-30`)

Before any finding enters SQLite or logs:
1. Secret values (`Gitleaks`, `EMBA` credential findings, `Zeek` cleartext HTTP Basic/Bearer/FTP/Telnet payloads) are truncated/masked to at most first 4 + last 4 chars (or fully masked if length `<= 12`).
2. Full secret uniqueness is preserved using `SHA-256(salt_per_environment + secret_value)` so cross-layer correlation (e.g., secret in repo == secret seen in plaintext traffic or firmware) works **without storing raw secrets**.

---

## 3. Deterministic Deduplication Rules (`FR-44`)

We **never** merge findings merely because titles look similar. Two findings merge into the same `Finding` record (appending a new `FindingEvidence` entry and updating `last_detected_at`) **only** when their `dedup_fingerprint` matches:

$$\text{dedup\_fingerprint} = \text{SHA256}(\text{environment\_id} \parallel \text{primary\_asset\_id} \parallel \text{canonical\_category} \parallel \text{canonical\_key})$$

Where `canonical_key` depends on `location.type`:
- `file_line` (SAST/IaC): `norm_path(file_path) + ":" + line_bucket + ":" + (CWE_id or rule_family)`
- `secret` (Gitleaks/Firmware creds): `norm_path(file_path) + ":" + secret_sha256`
- `package` (Trivy/EMBA CVEs): `purl_or_name + "@" + version + ":" + sorted(CVE_ids)`
- `port_service` (Nmap/Nuclei network): `host_ip + ":" + port + "/" + protocol + ":" + (CVE_or_template_family)`
- `url_endpoint` (ZAP/Nuclei HTTP): `norm_url_path + ":" + http_method + ":" + param_name + ":" + CWE_or_vuln_type`
- `traffic_flow` (Zeek): `src_ip + "->" + dst_ip + ":" + dst_port + "/" + app_proto + ":" + finding_subtype`
- `config_key` (OS/Baseline drift): `config_type + ":" + setting_key`

When two tools corroborate the same `dedup_fingerprint`, `confidence_score` is boosted (capped at `0.95` unless directly `confirmed`).

---

## 4. Cross-Layer Correlation Engine (`FR-45`)

`backend/app/correlation/correlator.py` queries SQLite + the `NetworkX` asset graph after each scan to build `correlation_groups`:

1. **Code -> Dependency -> Container -> Running Host/Service:** Links a vulnerable package (`Trivy` repo scan) to a container image (`Trivy` image scan) to a running exposed service (`Nmap`/`Nuclei`) via `builds_into` / `runs_on` graph edges.
2. **Code/Firmware Secret -> Live Network / API Exposure:** Matches `secret_sha256` or credential usernames found in `Gitleaks` or `EMBA` against `Zeek` cleartext traffic observations or `ZAP`/`Nuclei` exposed endpoints on the same environment.
3. **SAST / OpenAPI Weakness -> DAST Confirmation:** Correlates static `Semgrep`/`Opengrep` injection/auth findings on a repository with `OWASP ZAP` / `Nuclei` findings on the `Application` asset served by that repo (`serves` edge) and upgrades `confidence_tier` toward `confirmed`.
4. **Firmware Vulnerable Component -> IoT Device Network Service:** Links `EMBA` outdated daemon findings (e.g., vulnerable `dropbear`/`lighttpd` inside firmware) with `Nmap`/`Nuclei` port banners on the registered device asset (`targets_device` edge).

---

## 5. Explainable Risk-Prioritisation Formula (`FR-49`, Prompt §6.5)

Every finding receives a transparent score from **0.0 to 100.0** stored with a full JSON factor breakdown so non-specialist users see *why* it ranks where it does:

$$\text{RiskScore} = \text{clamp}\Big(0,\ 100,\ (B \times C \times E \times I + K - M)\Big)$$

Where:
- **Base Severity ($B \in [10, 80]$):** `critical=80`, `high=60`, `medium=40`, `low=20`, `informational=5`.
- **Confidence Factor ($C \in [0.5, 1.0]$):** `confirmed=1.0`, `scanner_reported=0.85`, `inferred=0.70`, `requires_validation=0.55`.
- **Asset Exposure Multiplier ($E \in [0.7, 1.25]$):** `external=1.25`, `dmz=1.15`, `internal=1.00`, `isolated=0.75`.
- **Asset Criticality Multiplier ($I \in [0.8, 1.2]$):** `critical=1.20`, `high=1.10`, `medium=1.00`, `low=0.85`.
- **Exploit / Reachability Bonus ($K \in [0, 15]$):** `+15` if known exploited / public exploit / cross-layer confirmed (`CISA KEV` offline list or correlated DAST+SAST); `+5` if active exposed service detected.
- **Compensating Control Mitigation ($M \in [0, 15]$):** `-10` if host/network firewall blocks external ingress to the affected port (`HostAdapter` verified); `-5` if service is bound to `127.0.0.1` only.

Example `risk_explanation` JSON stored alongside the score:
```json
{
  "base_severity": 60,
  "confidence_factor": 1.0,
  "exposure_multiplier": 1.15,
  "criticality_multiplier": 1.10,
  "exploit_bonus": 5,
  "mitigation_deduction": 0,
  "final_score": 80.9,
  "summary": "High severity (60) confirmed (x1.0) on DMZ (x1.15) high-criticality asset (x1.10) with active exposed service (+5)."
}
```
