"""Normalisation of raw scanner records into canonical fingerprints and masked payloads."""

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from scanners.base.masking import fingerprint_secret, mask_secret_value
from shared.contracts.scanner import RawFindingRecord
from shared.schemas.enums import ConfidenceTier, Severity
from shared.schemas.finding import FindingLocation


@dataclass(frozen=True, slots=True)
class NormalisedFinding:
    environment_id: str
    primary_asset_id: str
    dedup_fingerprint: str
    title: str
    category: str
    severity: Severity
    confidence_tier: ConfidenceTier
    confidence_score: float
    source_scanner: str
    vuln_identifiers: list[str]
    location: FindingLocation
    evidence_type: str
    evidence_summary: str
    evidence_payload: dict[str, Any]
    description: str
    remediation: str


def _normalise_path(path: str | None) -> str:
    if not path:
        return ""
    return Path(path).as_posix().lstrip("./").lower()


def _canonical_location_key(
    loc: FindingLocation, vuln_identifiers: list[str], secret_sha256: str | None
) -> str:
    """Build deterministic canonical key per docs/FINDING_SCHEMA.md §3."""
    ids = ",".join(sorted({v.strip().upper() for v in vuln_identifiers if v.strip()}))

    if loc.type == "secret" or secret_sha256:
        return f"secret:{_normalise_path(loc.file_path)}:{secret_sha256 or 'unknown'}"

    if loc.type == "file_line":
        line_bucket = (loc.line_start or 0) // 5
        return f"file:{_normalise_path(loc.file_path)}:{line_bucket}:{ids or 'rule'}"

    if loc.type == "package":
        pkg = loc.purl or f"{loc.component_name or ''}@{loc.component_version or ''}"
        return f"pkg:{pkg.lower()}:{ids}"

    if loc.type == "port_service":
        host = (loc.host or "").lower()
        proto = (loc.protocol or "tcp").lower()
        return f"port:{host}:{loc.port or 0}/{proto}:{ids}"

    if loc.type == "url_endpoint":
        parsed = urlparse(loc.endpoint or "")
        path = parsed.path or (loc.endpoint or "/")
        method = (loc.http_method or "GET").upper()
        param = (loc.param_name or "").lower()
        return f"url:{path}:{method}:{param}:{ids}"

    if loc.type == "traffic_flow":
        proto = (loc.protocol or "").lower()
        return f"flow:{loc.src_ip or ''}->{loc.dst_ip or ''}:{loc.dst_port or 0}/{proto}:{ids}"

    if loc.type == "config_key":
        return f"cfg:{(loc.config_type or '').lower()}:{(loc.setting_key or '').lower()}:{ids}"

    return f"other:{loc.model_dump_json()}:{ids}"


def compute_dedup_fingerprint(
    *,
    environment_id: str,
    primary_asset_id: str,
    category: str,
    location: FindingLocation,
    vuln_identifiers: list[str],
    secret_sha256: str | None = None,
) -> str:
    """Compute SHA-256 deterministic deduplication fingerprint (never title-based)."""
    loc_key = _canonical_location_key(location, vuln_identifiers, secret_sha256)
    material = f"{environment_id}|{primary_asset_id}|{category.lower()}|{loc_key}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def normalise_raw_finding(
    raw: RawFindingRecord,
    *,
    environment_id: str,
    primary_asset_id: str,
    environment_salt: str,
) -> NormalisedFinding:
    """Convert RawFindingRecord into NormalisedFinding with immediate secret masking."""
    payload = dict(raw.evidence_payload)
    secret_hash: str | None = None

    if raw.raw_secret is not None:
        secret_hash = fingerprint_secret(raw.raw_secret, environment_salt)
        payload["masked_preview"] = mask_secret_value(raw.raw_secret)
        payload["secret_sha256"] = secret_hash
        payload.pop("raw_secret", None)
        payload.pop("secret", None)

    dedup_fp = compute_dedup_fingerprint(
        environment_id=environment_id,
        primary_asset_id=primary_asset_id,
        category=raw.category,
        location=raw.location,
        vuln_identifiers=raw.vuln_identifiers,
        secret_sha256=secret_hash,
    )

    return NormalisedFinding(
        environment_id=environment_id,
        primary_asset_id=primary_asset_id,
        dedup_fingerprint=dedup_fp,
        title=raw.title,
        category=raw.category,
        severity=raw.severity,
        confidence_tier=raw.confidence_tier,
        confidence_score=raw.confidence_score,
        source_scanner=raw.source_scanner,
        vuln_identifiers=sorted({v.strip() for v in raw.vuln_identifiers if v.strip()}),
        location=raw.location,
        evidence_type=raw.evidence_type,
        evidence_summary=raw.evidence_summary,
        evidence_payload=payload,
        description=raw.description,
        remediation=raw.remediation,
    )
