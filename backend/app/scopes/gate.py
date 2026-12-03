"""Deterministic target scope validation and anti-SSRF/traversal enforcement."""

import ipaddress
import re
import socket
from collections.abc import Callable, Sequence
from pathlib import Path
from urllib.parse import urlparse

from app.core.errors import ScopeViolationError, ValidationError
from app.workers.db_models import ScopeRuleRecord
from shared.schemas.enums import ScanMode, ScopeTargetType, UserRole

_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_HOSTNAME_RE = re.compile(
    r"^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)
_NIC_RE = re.compile(r"^[a-zA-Z0-9._:{}-]{1,128}$")

DnsResolver = Callable[[str], list[str]]


def _default_dns_resolver(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return []
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if isinstance(addr, str) and addr not in ips:
            ips.append(addr)
    return ips


def validate_and_normalise_scope_value(target_type: ScopeTargetType, raw_value: str) -> str:
    """Validate and canonicalise a ScopeRule target value on creation."""
    value = raw_value.strip()
    if not value:
        raise ValidationError("Scope target value must not be empty.")

    if target_type == ScopeTargetType.CIDR:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValidationError(f"Invalid CIDR network: '{value}'.") from exc
        return str(net)

    if target_type == ScopeTargetType.IP:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValidationError(f"Invalid IP address: '{value}'.") from exc
        return str(addr)

    if target_type == ScopeTargetType.HOSTNAME:
        host = value.rstrip(".").lower()
        if host == "*" or not _HOSTNAME_RE.match(host):
            raise ValidationError(f"Invalid hostname pattern: '{value}'.")
        return host

    if target_type == ScopeTargetType.URL:
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValidationError(f"Invalid HTTP/HTTPS URL scope: '{value}'.")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        return f"{parsed.scheme}://{parsed.hostname.lower()}:{port}{path}"

    if target_type == ScopeTargetType.REPO_PATH:
        resolved = Path(value).expanduser().resolve()
        return str(resolved)

    if target_type == ScopeTargetType.CONTAINER_REF:
        if any(ch.isspace() for ch in value):
            raise ValidationError("Container reference must not contain whitespace.")
        return value

    if target_type == ScopeTargetType.FIRMWARE_HASH:
        if not _SHA256_RE.match(value):
            raise ValidationError("Firmware hash must be a 64-character SHA-256 hex digest.")
        return value.lower()

    if target_type == ScopeTargetType.NIC_INTERFACE:
        if not _NIC_RE.match(value):
            raise ValidationError(f"Invalid network interface name: '{value}'.")
        return value

    raise ValidationError(f"Unsupported scope target type: '{target_type}'.")


def _ip_matches_rule(ip_str: str, rule: ScopeRuleRecord) -> bool:
    try:
        target_ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if rule.target_type == ScopeTargetType.IP.value:
        return target_ip == ipaddress.ip_address(rule.target_value)
    if rule.target_type == ScopeTargetType.CIDR.value:
        return target_ip in ipaddress.ip_network(rule.target_value, strict=False)
    return False


def _hostname_matches_rule(hostname: str, rule_value: str) -> bool:
    norm_host = hostname.rstrip(".").lower()
    norm_rule = rule_value.rstrip(".").lower()
    if norm_rule.startswith("*."):
        suffix = norm_rule[1:]  # '.example.local'
        return norm_host.endswith(suffix) and len(norm_host) > len(suffix)
    return norm_host == norm_rule


def _url_matches_rule(
    target_url: str,
    rule: ScopeRuleRecord,
    *,
    resolve_dns: bool,
    dns_resolver: DnsResolver,
    all_rules: Sequence[ScopeRuleRecord],
) -> bool:
    if rule.target_type != ScopeTargetType.URL.value:
        return False
    t_parsed = urlparse(target_url)
    r_parsed = urlparse(rule.target_value)
    if t_parsed.scheme != r_parsed.scheme or not t_parsed.hostname or not r_parsed.hostname:
        return False

    t_port = t_parsed.port or (443 if t_parsed.scheme == "https" else 80)
    r_port = r_parsed.port or (443 if r_parsed.scheme == "https" else 80)
    if t_port != r_port:
        return False

    if t_parsed.hostname.lower() != r_parsed.hostname.lower():
        return False

    t_path = t_parsed.path or "/"
    r_path = r_parsed.path or "/"
    if r_path != "/":
        r_prefix = r_path.rstrip("/")
        if not (t_path == r_prefix or t_path.startswith(r_prefix + "/")):
            return False

    # Anti-DNS-rebinding / SSRF check for hostname-based URLs when active probing is requested
    if resolve_dns:
        try:
            ipaddress.ip_address(t_parsed.hostname)
        except ValueError:
            resolved_ips = dns_resolver(t_parsed.hostname)
            for resolved_ip in resolved_ips:
                addr = ipaddress.ip_address(resolved_ip)
                if addr.is_loopback or addr.is_link_local or addr.is_private:
                    # Must be explicitly authorised by an IP/CIDR rule or matching URL host
                    ip_authorised = any(
                        _ip_matches_rule(resolved_ip, candidate) for candidate in all_rules
                    )
                    if not ip_authorised:
                        return False
    return True


class ScopeGate:
    """Enforces authorised scope rules and passive/safe-active/intrusive boundaries."""

    def __init__(self, dns_resolver: DnsResolver | None = None) -> None:
        self._dns_resolver = dns_resolver or _default_dns_resolver

    def evaluate(
        self,
        rules: Sequence[ScopeRuleRecord],
        *,
        target_type: ScopeTargetType,
        target_value: str,
        scan_mode: ScanMode,
        user_role: UserRole,
        resolve_dns: bool = False,
    ) -> tuple[bool, str | None, str]:
        """Evaluate whether a target and scan mode are authorised by registered scope rules."""
        if scan_mode == ScanMode.INTRUSIVE_APPROVED and user_role != UserRole.ADMIN:
            return (
                False,
                None,
                "Intrusive scans require administrator privileges and explicit scope approval.",
            )

        value = target_value.strip()
        if not value:
            return False, None, "Empty scan target is not permitted."

        matched: list[ScopeRuleRecord] = []
        for rule in rules:
            if self._matches_target(
                target_type=target_type,
                target_value=value,
                rule=rule,
                all_rules=rules,
                resolve_dns=resolve_dns and scan_mode != ScanMode.PASSIVE,
            ):
                matched.append(rule)

        if not matched:
            return (
                False,
                None,
                f"Target '{value}' ({target_type.value}) is outside registered authorised scope.",
            )

        for rule in matched:
            if scan_mode == ScanMode.PASSIVE:
                return True, rule.id, "Authorised for passive analysis."
            if scan_mode == ScanMode.SAFE_ACTIVE and bool(rule.allow_active):
                return True, rule.id, "Authorised for safe active assessment."
            if scan_mode == ScanMode.INTRUSIVE_APPROVED and bool(rule.allow_intrusive):
                return True, rule.id, "Authorised for admin-approved intrusive assessment."

        if scan_mode == ScanMode.INTRUSIVE_APPROVED:
            return (
                False,
                matched[0].id,
                "Matched scope rule does not permit intrusive testing (allow_intrusive=false).",
            )
        return (
            False,
            matched[0].id,
            "Matched scope rule is restricted to passive analysis only (allow_active=false).",
        )

    def assert_authorised(
        self,
        rules: Sequence[ScopeRuleRecord],
        *,
        target_type: ScopeTargetType,
        target_value: str,
        scan_mode: ScanMode,
        user_role: UserRole,
        resolve_dns: bool = False,
    ) -> ScopeRuleRecord:
        """Raise ScopeViolationError if target/mode is unauthorised; return matched rule."""
        ok, rule_id, reason = self.evaluate(
            rules,
            target_type=target_type,
            target_value=target_value,
            scan_mode=scan_mode,
            user_role=user_role,
            resolve_dns=resolve_dns,
        )
        if not ok or rule_id is None:
            raise ScopeViolationError(
                reason,
                details={
                    "target_type": target_type.value,
                    "target_value": target_value,
                    "scan_mode": scan_mode.value,
                },
            )
        for rule in rules:
            if rule.id == rule_id:
                return rule
        raise ScopeViolationError("Matched scope rule could not be resolved.")

    def _matches_target(
        self,
        *,
        target_type: ScopeTargetType,
        target_value: str,
        rule: ScopeRuleRecord,
        all_rules: Sequence[ScopeRuleRecord],
        resolve_dns: bool,
    ) -> bool:
        if target_type == ScopeTargetType.IP:
            return _ip_matches_rule(target_value, rule)

        if target_type == ScopeTargetType.CIDR:
            if rule.target_type != ScopeTargetType.CIDR.value:
                return False
            try:
                t_net = ipaddress.ip_network(target_value, strict=False)
                r_net = ipaddress.ip_network(rule.target_value, strict=False)
            except ValueError:
                return False
            if t_net.version != r_net.version:
                return False
            return t_net.subnet_of(r_net)  # type: ignore[arg-type]

        if target_type == ScopeTargetType.HOSTNAME:
            if rule.target_type != ScopeTargetType.HOSTNAME.value:
                return False
            return _hostname_matches_rule(target_value, rule.target_value)

        if target_type == ScopeTargetType.URL:
            return _url_matches_rule(
                target_value,
                rule,
                resolve_dns=resolve_dns,
                dns_resolver=self._dns_resolver,
                all_rules=all_rules,
            )

        if target_type == ScopeTargetType.REPO_PATH:
            if rule.target_type != ScopeTargetType.REPO_PATH.value:
                return False
            try:
                t_path = Path(target_value).expanduser().resolve()
                r_path = Path(rule.target_value).expanduser().resolve()
            except OSError:
                return False
            return t_path.is_relative_to(r_path)

        if target_type == ScopeTargetType.CONTAINER_REF:
            return (
                rule.target_type == ScopeTargetType.CONTAINER_REF.value
                and target_value.strip() == rule.target_value
            )

        if target_type == ScopeTargetType.FIRMWARE_HASH:
            return (
                rule.target_type == ScopeTargetType.FIRMWARE_HASH.value
                and target_value.strip().lower() == rule.target_value.lower()
            )

        if target_type == ScopeTargetType.NIC_INTERFACE:
            return (
                rule.target_type == ScopeTargetType.NIC_INTERFACE.value
                and target_value.strip() == rule.target_value
            )

        return False
