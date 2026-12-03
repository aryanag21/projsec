"""Secret masking and salted SHA-256 fingerprinting helpers (FR-10, NFR-30)."""

import hashlib


def mask_secret_value(raw_secret: str) -> str:
    """Return a masked preview of a secret without exposing usable credentials."""
    if not raw_secret:
        return "***"
    length = len(raw_secret)
    if length <= 8:
        return "*" * length
    if length <= 12:
        return raw_secret[:2] + ("*" * (length - 4)) + raw_secret[-2:]
    return raw_secret[:4] + ("*" * min(16, length - 8)) + raw_secret[-4:]


def fingerprint_secret(raw_secret: str, salt: str) -> str:
    """Compute a deterministic salted SHA-256 fingerprint for cross-layer correlation."""
    material = f"{salt}:{raw_secret}".encode("utf-8", errors="replace")
    return hashlib.sha256(material).hexdigest()
