"""One-shot project directory understanding and comprehensive local audit orchestrator."""

import json
import re
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.assets.schemas import AssetCreateRequest
from app.assets.service import AssetService
from app.core.audit import utcnow_iso, write_audit_entry
from app.core.config import Settings
from app.core.errors import AuthorizationError, ValidationError
from app.correlation.correlator import CorrelationEngine
from app.findings.normaliser import normalise_raw_finding
from app.findings.service import FindingService
from app.scans.orchestrator import ScanOrchestrator
from app.scans.registry import ToolRegistry
from app.scans.schemas import ScanCreateRequest, ScanResponse
from app.scopes.gate import ScopeGate
from app.scopes.schemas import EnvironmentCreateRequest, ScopeRuleCreateRequest
from app.scopes.service import EnvironmentService
from app.workers.db_models import DependencyRecord, UserRecord
from app.workers.db_writer import DatabaseWriter
from scanners.checkov.adapter import has_non_container_iac
from shared.contracts.scanner import (
    DiscoveredDependencyRecord,
    RawFindingRecord,
    ToolHealthStatus,
)
from shared.schemas.enums import (
    AssetCriticality,
    AssetExposure,
    AssetType,
    ConfidenceTier,
    ScanMode,
    ScanStatus,
    ScopeTargetType,
    Severity,
    UserRole,
)
from shared.schemas.finding import FindingLocation, UnifiedFindingResponse

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".vite",
        "dist",
        "build",
        "target",
        "data",
        "artefacts",
        "logs",
        ".keys",
    }
)

_EXT_TO_LANG: dict[str, str] = {
    ".py": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".cs": "C#",
    ".rb": "Ruby",
    ".php": "PHP",
    ".tf": "Terraform",
    ".tfvars": "Terraform",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".json": "JSON",
    ".sh": "Shell",
    ".ps1": "PowerShell",
    ".sql": "SQL",
}

_MANIFEST_NAMES = frozenset(
    {
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "go.mod",
        "cargo.toml",
        "pom.xml",
        "build.gradle",
        "gemfile",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        ".env",
    }
)

_MAX_FILES_INSPECTED = 2_500
_MAX_FILE_BYTES = 512 * 1024
_REQ_LINE_RE = re.compile(r"^([a-zA-Z0-9_.-]+)(?:[=<>!~]=?([^\s;#]+))?")


@dataclass(frozen=True, slots=True)
class _SecretRule:
    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    remediation: str


@dataclass(frozen=True, slots=True)
class _CodeRule:
    rule_id: str
    category: str
    title: str
    severity: Severity
    cwe: str
    extensions: frozenset[str]
    filenames: frozenset[str]
    pattern: re.Pattern[str]
    description: str
    remediation: str


_SECRET_RULES: tuple[_SecretRule, ...] = (
    _SecretRule(
        rule_id="private-key-header",
        title="Embedded Private Key Material in Source Tree",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        remediation="Remove private key files from source tree and load via local secret store.",
    ),
    _SecretRule(
        rule_id="aws-access-key-id",
        title="Hardcoded AWS Access Key ID",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        remediation="Revoke the exposed AWS key and inject credentials via environment variables.",
    ),
    _SecretRule(
        rule_id="github-pat",
        title="Hardcoded GitHub Personal Access Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(gh[po]_[A-Za-z0-9]{20,})\b"),
        remediation="Revoke the GitHub token and store automation credentials outside git.",
    ),
    _SecretRule(
        rule_id="stripe-live-key",
        title="Hardcoded Stripe API Secret Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(sk_live_[A-Za-z0-9]{16,})\b"),
        remediation="Rotate the Stripe live secret key immediately.",
    ),
    _SecretRule(
        rule_id="slack-token",
        title="Hardcoded Slack API Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{12,})\b"),
        remediation="Revoke the exposed Slack token in workspace settings.",
    ),
)

_ENV_SECRET_LINE_RE = re.compile(
    r"^\s*([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)"
    r"\s*=\s*['\"]?([^'\"\r\n#]+)['\"]?"
)
_PLACEHOLDER_HINTS = ("example", "changeme", "placeholder", "replace-with", "dummy", "xxx", "***")

_CODE_RULES: tuple[_CodeRule, ...] = (
    _CodeRule(
        rule_id="python-subprocess-shell",
        category="sast_weakness",
        title="Command Execution via subprocess shell=True",
        severity=Severity.HIGH,
        cwe="CWE-78",
        extensions=frozenset({".py"}),
        filenames=frozenset(),
        pattern=re.compile(r"\bsubprocess\.(?:run|Popen|call|check_output)\([^)]*shell\s*=\s*True"),
        description="Invoking subprocess with shell=True exposes shell command injection paths.",
        remediation="Pass an explicit argument list with shell=False.",
    ),
    _CodeRule(
        rule_id="python-os-system",
        category="sast_weakness",
        title="Shell Execution via os.system",
        severity=Severity.HIGH,
        cwe="CWE-78",
        extensions=frozenset({".py"}),
        filenames=frozenset(),
        pattern=re.compile(r"\bos\.system\("),
        description="os.system passes arguments through the system shell.",
        remediation="Replace os.system with subprocess.run([...], shell=False).",
    ),
    _CodeRule(
        rule_id="dynamic-eval-exec",
        category="sast_weakness",
        title="Dynamic Code Evaluation (eval / new Function)",
        severity=Severity.HIGH,
        cwe="CWE-95",
        extensions=frozenset({".py", ".js", ".jsx", ".ts", ".tsx"}),
        filenames=frozenset(),
        pattern=re.compile(r"(?<!\.)\beval\(|new\s+Function\("),
        description="Dynamic evaluation of strings can lead to arbitrary code execution.",
        remediation="Replace dynamic evaluation with structured parsing or safe dispatch maps.",
    ),
    _CodeRule(
        rule_id="python-unsafe-deserialization",
        category="sast_weakness",
        title="Unsafe Deserialisation (pickle / yaml.load without SafeLoader)",
        severity=Severity.HIGH,
        cwe="CWE-502",
        extensions=frozenset({".py"}),
        filenames=frozenset(),
        pattern=re.compile(r"\bpickle\.loads?\(|\byaml\.load\((?![^)]*SafeLoader)"),
        description="Deserialising untrusted data with pickle or yaml.load allows RCE.",
        remediation="Use json or yaml.safe_load instead of pickle/yaml.load.",
    ),
    _CodeRule(
        rule_id="sql-string-formatting",
        category="sast_weakness",
        title="Potential SQL Injection via Formatted Query String",
        severity=Severity.HIGH,
        cwe="CWE-89",
        extensions=frozenset({".py", ".js", ".ts"}),
        filenames=frozenset(),
        pattern=re.compile(
            r"(?:execute|query)\(\s*(?:f['\"`]|['\"`][^'\"`]*\{)\s*(?:SELECT|INSERT|UPDATE|DELETE)\b",
            re.IGNORECASE,
        ),
        description="Constructing SQL queries using string interpolation risks SQL injection.",
        remediation="Use parameterised prepared queries with bound parameters.",
    ),
    _CodeRule(
        rule_id="tls-verification-disabled",
        category="sast_weakness",
        title="TLS Certificate Verification Disabled",
        severity=Severity.MEDIUM,
        cwe="CWE-295",
        extensions=frozenset({".py", ".js", ".ts"}),
        filenames=frozenset(),
        pattern=re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false"),
        description="Disabling TLS certificate verification enables man-in-the-middle attacks.",
        remediation="Keep TLS certificate verification enabled and configure trusted CA bundles.",
    ),
    _CodeRule(
        rule_id="react-dangerous-html",
        category="sast_weakness",
        title="Potential DOM XSS via dangerouslySetInnerHTML",
        severity=Severity.MEDIUM,
        cwe="CWE-79",
        extensions=frozenset({".js", ".jsx", ".ts", ".tsx"}),
        filenames=frozenset(),
        pattern=re.compile(r"\bdangerouslySetInnerHTML\b"),
        description="Direct raw HTML injection can expose DOM cross-site scripting.",
        remediation="Render structured React elements or sanitise untrusted HTML with DOMPurify.",
    ),
    _CodeRule(
        rule_id="dockerfile-root-user",
        category="container_misconfig",
        title="Container Configured to Run as Root User",
        severity=Severity.HIGH,
        cwe="CWE-250",
        extensions=frozenset(),
        filenames=frozenset({"dockerfile"}),
        pattern=re.compile(r"^\s*USER\s+(?:root|0)\s*$", re.IGNORECASE),
        description="Containers running as UID 0 expand host compromise blast radius.",
        remediation="Create and switch to a dedicated non-root USER in Dockerfile.",
    ),
    _CodeRule(
        rule_id="iac-world-open-cidr",
        category="iac_misconfig",
        title="IaC Policy Allows Unrestricted 0.0.0.0/0 Network Access",
        severity=Severity.HIGH,
        cwe="CWE-284",
        extensions=frozenset({".tf", ".tfvars", ".yaml", ".yml"}),
        filenames=frozenset(),
        pattern=re.compile(r"0\.0\.0\.0/0"),
        description="Ingress/egress rules referencing 0.0.0.0/0 may expose internal services.",
        remediation="Restrict CIDR blocks strictly to authorised management or client subnets.",
    ),
)


class ProjectAuditRequest(BaseModel):
    directory_path: str = Field(min_length=1, max_length=1024)
    environment_id: str | None = None
    authorise_scope: bool = True
    include_tests: bool = True


class ProjectProfile(BaseModel):
    project_name: str
    resolved_path: str
    files_scanned: int
    skipped_files: int
    audited_files: list[str] = Field(default_factory=list)
    languages: dict[str, int]
    frameworks: list[str]
    manifests: list[str]
    dependencies_discovered: int
    has_iac: bool
    has_dockerfile: bool
    summary_text: str


class ProjectAuditResponse(BaseModel):
    environment_id: str
    asset_id: str
    profile: ProjectProfile
    scans: list[ScanResponse]
    scanners_used: list[str]
    tool_statuses: list[ToolHealthStatus] = Field(default_factory=list)
    coverage_notes: list[str]
    alert_counts: dict[str, int]
    alerts: list[UnifiedFindingResponse]


def _is_test_path(rel_path: Path) -> bool:
    parts_lower = {p.lower() for p in rel_path.parts}
    name_lower = rel_path.name.lower()
    return (
        bool(parts_lower & {"test", "tests", "__tests__"})
        or name_lower.startswith("test_")
        or ".test." in name_lower
        or ".spec." in name_lower
    )


def _parse_dependencies_from_manifest(
    root: Path, files: list[Path]
) -> list[DiscoveredDependencyRecord]:
    deps: list[DiscoveredDependencyRecord] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(name: str, version: str, ecosystem: str) -> None:
        key = (name.lower(), version, ecosystem)
        if name and key not in seen:
            seen.add(key)
            deps.append(
                DiscoveredDependencyRecord(
                    name=name,
                    version=version or "declared",
                    ecosystem=ecosystem,
                    is_direct=True,
                )
            )

    for file_path in files:
        lname = file_path.name.lower()
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if lname == "requirements.txt" or (
            lname.startswith("requirements") and lname.endswith(".txt")
        ):
            for raw_line in text.splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith(("#", "-")):
                    continue
                m = _REQ_LINE_RE.match(stripped)
                if m:
                    _add(m.group(1), m.group(2) or "declared", "pip")

        elif lname == "package.json":
            try:
                pkg = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(pkg, dict):
                for section in ("dependencies", "devDependencies"):
                    block = pkg.get(section)
                    if isinstance(block, dict):
                        for pkg_name, ver in block.items():
                            _add(str(pkg_name), str(ver), "npm")

        elif lname == "pyproject.toml":
            try:
                doc = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            proj = doc.get("project")
            if isinstance(proj, dict):
                raw_deps = proj.get("dependencies") or []
                if isinstance(raw_deps, list):
                    for item in raw_deps:
                        m = _REQ_LINE_RE.match(str(item).strip())
                        if m:
                            _add(m.group(1), m.group(2) or "declared", "pip")
    return deps


def discover_project_directory(
    root: Path, *, include_tests: bool = True
) -> tuple[ProjectProfile, list[Path], list[DiscoveredDependencyRecord]]:
    """Walk a local project directory cleanly and build a structural stack profile."""
    scanned_files: list[Path] = []
    skipped = 0
    languages: dict[str, int] = {}
    manifests: list[str] = []
    has_dockerfile = False
    has_iac = has_non_container_iac(root)

    for current, dirnames, filenames in root.walk(top_down=True):
        dirnames[:] = sorted(
            d for d in dirnames if d.lower() not in _IGNORED_DIRS and not d.startswith(".git")
        )
        for fname in sorted(filenames):
            candidate = current / fname
            rel = candidate.relative_to(root)
            if not include_tests and _is_test_path(rel):
                skipped += 1
                continue
            try:
                stat = candidate.stat()
            except OSError:
                skipped += 1
                continue
            if stat.st_size > _MAX_FILE_BYTES:
                skipped += 1
                continue
            if len(scanned_files) >= _MAX_FILES_INSPECTED:
                skipped += 1
                continue

            scanned_files.append(candidate)
            ext = candidate.suffix.lower()
            lang = _EXT_TO_LANG.get(ext)
            if lang:
                languages[lang] = languages.get(lang, 0) + 1
            lname = fname.lower()
            if lname == "dockerfile" or lname.startswith("dockerfile."):
                has_dockerfile = True
            if lname in _MANIFEST_NAMES or lname.endswith(".tf"):
                manifests.append(rel.as_posix())

    deps = _parse_dependencies_from_manifest(root, scanned_files)
    dep_names = {d.name.lower() for d in deps}

    frameworks: list[str] = []
    framework_checks: list[tuple[str, bool]] = [
        ("FastAPI", "fastapi" in dep_names),
        ("SQLAlchemy", "sqlalchemy" in dep_names),
        ("React", "react" in dep_names),
        ("Vite", "vite" in dep_names),
        ("Express", "express" in dep_names),
        ("Django", "django" in dep_names),
        ("Flask", "flask" in dep_names),
        ("Docker", has_dockerfile),
        ("Infrastructure-as-Code", has_iac),
    ]
    for label, matched in framework_checks:
        if matched:
            frameworks.append(label)

    top_langs = ", ".join(
        f"{k} ({v})" for k, v in sorted(languages.items(), key=lambda kv: (-kv[1], kv[0]))[:4]
    ) or "None detected"
    fw_summary = ", ".join(frameworks) or "General codebase"
    summary_text = (
        f"Inspected {len(scanned_files)} files in '{root.name}' ({top_langs}). "
        f"Detected stack: {fw_summary}; {len(manifests)} manifest/config files and "
        f"{len(deps)} declared dependencies."
    )

    profile = ProjectProfile(
        project_name=root.name,
        resolved_path=str(root),
        files_scanned=len(scanned_files),
        skipped_files=skipped,
        audited_files=[f.relative_to(root).as_posix() for f in scanned_files],
        languages=dict(sorted(languages.items(), key=lambda kv: (-kv[1], kv[0]))),
        frameworks=frameworks,
        manifests=manifests[:100],
        dependencies_discovered=len(deps),
        has_iac=has_iac,
        has_dockerfile=has_dockerfile,
        summary_text=summary_text,
    )
    return profile, scanned_files, deps


def run_builtin_project_checks(
    root: Path,
    files: list[Path],
    *,
    run_secrets: bool,
    run_code: bool,
    run_iac: bool,
) -> list[RawFindingRecord]:
    """Perform deterministic local static, secret, container, and IaC checks."""
    findings: list[RawFindingRecord] = []
    seen_keys: set[tuple[str, str, int]] = set()

    for file_path in files:
        rel_posix = file_path.relative_to(root).as_posix()
        lname = file_path.name.lower()
        ext = file_path.suffix.lower()

        if ext in {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".bin", ".exe", ".dll"}:
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue

        lines = content.splitlines()
        is_doc_file = ext in {".md", ".txt", ".rst"}

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            if "nosec" in stripped or "allowlist secret" in stripped:
                continue

            if run_secrets and not is_doc_file:
                for s_rule in _SECRET_RULES:
                    match = s_rule.pattern.search(line)
                    if match and (s_rule.rule_id, rel_posix, lineno) not in seen_keys:
                        seen_keys.add((s_rule.rule_id, rel_posix, lineno))
                        raw_val = match.group(1) if match.groups() else match.group(0)
                        findings.append(
                            RawFindingRecord(
                                title=f"{s_rule.title} ({file_path.name})",
                                category="secret_exposure",
                                severity=s_rule.severity,
                                confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                                confidence_score=0.88,
                                source_scanner="builtin_project_audit",
                                vuln_identifiers=["CWE-798"],
                                location=FindingLocation(
                                    type="secret",
                                    repository=str(root),
                                    file_path=rel_posix,
                                    line_start=lineno,
                                    line_end=lineno,
                                ),
                                evidence_type="masked_secret",
                                evidence_summary=f"{s_rule.rule_id} at {rel_posix}:{lineno}",
                                evidence_payload={"rule_id": s_rule.rule_id, "line": lineno},
                                description=(
                                    f"Built-in directory check matched '{s_rule.rule_id}' in "
                                    f"{rel_posix} at line {lineno}."
                                ),
                                remediation=s_rule.remediation,
                                raw_secret=raw_val,
                            )
                        )

                if lname == ".env":
                    env_m = _ENV_SECRET_LINE_RE.match(line)
                    if env_m:
                        val_lower = env_m.group(2).strip().lower()
                        if len(val_lower) >= 6 and not any(
                            h in val_lower for h in _PLACEHOLDER_HINTS
                        ):
                            findings.append(
                                RawFindingRecord(
                                    title=f"Secret Value Committed in .env ({env_m.group(1)})",
                                    category="secret_exposure",
                                    severity=Severity.HIGH,
                                    confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                                    confidence_score=0.85,
                                    source_scanner="builtin_project_audit",
                                    vuln_identifiers=["CWE-798"],
                                    location=FindingLocation(
                                        type="secret",
                                        repository=str(root),
                                        file_path=rel_posix,
                                        line_start=lineno,
                                        line_end=lineno,
                                    ),
                                    evidence_type="masked_secret",
                                    evidence_summary=f".env key {env_m.group(1)} at line {lineno}",
                                    evidence_payload={"env_key": env_m.group(1), "line": lineno},
                                    description=(
                                        f"Non-placeholder credential '{env_m.group(1)}' found in "
                                        f"{rel_posix}."
                                    ),
                                    remediation=(
                                        "Exclude .env files via .gitignore and rotate secrets."
                                    ),
                                    raw_secret=env_m.group(2).strip(),
                                )
                            )

            if is_doc_file:
                continue

            for c_rule in _CODE_RULES:
                is_iac_rule = c_rule.category in {"container_misconfig", "iac_misconfig"}
                if is_iac_rule and not run_iac:
                    continue
                if not is_iac_rule and not run_code:
                    continue
                if c_rule.extensions and ext not in c_rule.extensions:
                    continue
                if c_rule.filenames and lname not in c_rule.filenames:
                    continue
                if (c_rule.rule_id, rel_posix, lineno) in seen_keys:
                    continue
                if c_rule.pattern.search(line):
                    seen_keys.add((c_rule.rule_id, rel_posix, lineno))
                    findings.append(
                        RawFindingRecord(
                            title=f"{c_rule.title} ({file_path.name}:{lineno})",
                            category=c_rule.category,
                            severity=c_rule.severity,
                            confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                            confidence_score=0.80,
                            source_scanner="builtin_project_audit",
                            vuln_identifiers=[c_rule.cwe],
                            location=FindingLocation(
                                type="file_line",
                                repository=str(root),
                                file_path=rel_posix,
                                line_start=lineno,
                                line_end=lineno,
                            ),
                            evidence_type="code_snippet",
                            evidence_summary=f"{c_rule.rule_id} at {rel_posix}:{lineno}",
                            evidence_payload={"rule_id": c_rule.rule_id, "line": lineno},
                            description=c_rule.description,
                            remediation=c_rule.remediation,
                        )
                    )

        # Whole-Dockerfile check: missing USER instruction (only if Dockerfile has FROM)
        if run_iac and (lname == "dockerfile" or lname.startswith("dockerfile.")):
            has_from = any(ln.strip().upper().startswith("FROM ") for ln in lines)
            has_user = any(ln.strip().upper().startswith("USER ") for ln in lines)
            if has_from and not has_user:
                findings.append(
                    RawFindingRecord(
                        title=f"Dockerfile Missing Explicit Non-Root USER ({rel_posix})",
                        category="container_misconfig",
                        severity=Severity.MEDIUM,
                        confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                        confidence_score=0.82,
                        source_scanner="builtin_project_audit",
                        vuln_identifiers=["CWE-250"],
                        location=FindingLocation(
                            type="file_line",
                            repository=str(root),
                            file_path=rel_posix,
                            line_start=1,
                            line_end=1,
                        ),
                        evidence_type="config_issue",
                        evidence_summary=f"No USER instruction found in {rel_posix}",
                        evidence_payload={"file": rel_posix},
                        description=(
                            f"{rel_posix} does not set a non-root USER; processes default to root."
                        ),
                        remediation="Add 'USER <nonroot>' before ENTRYPOINT/CMD in Dockerfile.",
                    )
                )

    return findings


class ProjectAuditService:
    """High-level coordinator enabling one-step project directory security audits."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: sessionmaker[Session],
        writer: DatabaseWriter,
        environment_service: EnvironmentService,
        asset_service: AssetService,
        finding_service: FindingService,
        scope_gate: ScopeGate,
        tool_registry: ToolRegistry,
        orchestrator: ScanOrchestrator,
        correlation_engine: CorrelationEngine,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory
        self._writer = writer
        self._env_service = environment_service
        self._asset_service = asset_service
        self._finding_service = finding_service
        self._scope_gate = scope_gate
        self._registry = tool_registry
        self._orchestrator = orchestrator
        self._correlation = correlation_engine

    async def audit_directory(
        self, payload: ProjectAuditRequest, *, actor: UserRecord
    ) -> ProjectAuditResponse:
        """Understand a local directory, validate/authorise scope, and return alerts."""
        try:
            root = Path(payload.directory_path).expanduser().resolve()
        except OSError as exc:
            raise ValidationError(f"Invalid directory path: {exc}") from exc

        if not root.exists() or not root.is_dir():
            raise ValidationError(f"Directory does not exist: '{payload.directory_path}'.")
        if len(root.parts) <= 1:
            raise ValidationError(
                "Refusing to scan filesystem root directory; specify a project subdirectory."
            )

        env_id = await self._resolve_or_create_environment(
            payload.environment_id, project_name=root.name, actor=actor
        )
        await self._ensure_scope_authorised(
            env_id=env_id, root=root, authorise_scope=payload.authorise_scope, actor=actor
        )

        profile, files, deps = discover_project_directory(root, include_tests=payload.include_tests)
        asset = await self._asset_service.upsert_discovered_asset(
            env_id,
            AssetCreateRequest(
                asset_type=AssetType.REPOSITORY,
                name=root.name,
                identifier=str(root),
                exposure=AssetExposure.INTERNAL,
                criticality=AssetCriticality.HIGH,
                metadata={"project_profile": profile.model_dump()},
            ),
        )
        await self._persist_dependencies(asset.id, deps)

        # Launch available external scanners matching this project cleanly
        candidate_categories = ["secrets", "sast", "dependencies"]
        if profile.has_iac or profile.has_dockerfile:
            candidate_categories.append("iac")

        scans: list[ScanResponse] = []
        scanners_used: list[str] = ["builtin_project_audit"]
        coverage_notes: list[str] = []
        external_succeeded_cats: set[str] = set()

        for category in candidate_categories:
            selected_tools = self._registry.select_tools_for_request(
                scan_category=category,
                asset_type=AssetType.REPOSITORY,
                scan_mode=ScanMode.PASSIVE,
                target_value=str(root),
            )
            avail_tools = [
                t
                for t in selected_tools
                if (ad := self._registry.get(t)) is not None and ad.check_availability().available
            ]
            if not avail_tools:
                coverage_notes.append(
                    f"External '{category}' scanner ({', '.join(selected_tools)}) not installed; "
                    "built-in deterministic checks executed instead."
                )
                continue

            scan_res = await self._orchestrator.launch_scan(
                ScanCreateRequest(
                    environment_id=env_id,
                    asset_id=asset.id,
                    scan_category=category,
                    target_type=ScopeTargetType.REPO_PATH,
                    target_value=str(root),
                    scan_mode=ScanMode.PASSIVE,
                    tools=avail_tools,
                    options={"include_misconfig": profile.has_dockerfile}
                    if category == "dependencies"
                    else {},
                    wait_for_completion=True,
                ),
                actor=actor,
            )
            scans.append(scan_res)
            coverage_notes.extend(scan_res.coverage_notes)
            if scan_res.status in {ScanStatus.COMPLETED, ScanStatus.COMPLETED_WITH_WARNINGS}:
                external_succeeded_cats.add(category)
                scanners_used.extend(avail_tools)

        # Fill gaps with deterministic built-in analyser when external CLIs are absent
        builtin_raw = run_builtin_project_checks(
            root,
            files,
            run_secrets=("secrets" not in external_succeeded_cats),
            run_code=("sast" not in external_succeeded_cats),
            run_iac=("iac" not in external_succeeded_cats),
        )
        normalised = [
            normalise_raw_finding(
                rf,
                environment_id=env_id,
                primary_asset_id=asset.id,
                environment_salt=env_id,
            )
            for rf in builtin_raw
        ]
        await self._finding_service.ingest_findings(
            normalised, scan_task_id=None, actor_user_id=actor.id
        )
        await self._correlation.correlate_environment(env_id)

        def _audit_tx(session: Session) -> None:
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="project.directory_audit",
                resource_type="asset",
                resource_id=asset.id,
                outcome="success",
                details={
                    "environment_id": env_id,
                    "directory": str(root),
                    "files_scanned": profile.files_scanned,
                    "scanners_used": sorted(set(scanners_used)),
                },
            )

        await self._writer.submit(_audit_tx)

        alerts = self._finding_service.list_findings(
            environment_id=env_id, asset_id=asset.id, sort="risk_score_desc", limit=250
        )
        counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
            "total": len(alerts),
        }
        for alert in alerts:
            counts[alert.severity.value] = counts.get(alert.severity.value, 0) + 1

        tool_statuses = [
            adapter.check_availability()
            for name in ("gitleaks", "semgrep", "trivy", "checkov")
            if (adapter := self._registry.get(name)) is not None
        ]

        return ProjectAuditResponse(
            environment_id=env_id,
            asset_id=asset.id,
            profile=profile,
            scans=scans,
            scanners_used=sorted(set(scanners_used)),
            tool_statuses=tool_statuses,
            coverage_notes=coverage_notes,
            alert_counts=counts,
            alerts=alerts,
        )

    async def _resolve_or_create_environment(
        self, env_id: str | None, *, project_name: str, actor: UserRecord
    ) -> str:
        if env_id:
            self._env_service.get_environment(env_id)
            return env_id

        existing = self._env_service.list_environments()
        if existing:
            return existing[0].id

        if UserRole(actor.role) != UserRole.ADMIN:
            raise AuthorizationError(
                "No assessment environment exists yet; an administrator must create one."
            )
        created = await self._env_service.create_environment(
            EnvironmentCreateRequest(
                name=f"{project_name} Workspace",
                description="Auto-created during project directory audit.",
                os_platform="windows" if self._settings.os_family == "windows" else "linux",
            ),
            actor=actor,
        )
        return created.id

    async def _ensure_scope_authorised(
        self, *, env_id: str, root: Path, authorise_scope: bool, actor: UserRecord
    ) -> None:
        rules = self._env_service.get_scope_rule_records(env_id)
        ok, _rule_id, _reason = self._scope_gate.evaluate(
            rules,
            target_type=ScopeTargetType.REPO_PATH,
            target_value=str(root),
            scan_mode=ScanMode.PASSIVE,
            user_role=UserRole(actor.role),
        )
        if not ok and authorise_scope and UserRole(actor.role) == UserRole.ADMIN:
            await self._env_service.add_scope_rule(
                env_id,
                ScopeRuleCreateRequest(
                    target_type=ScopeTargetType.REPO_PATH,
                    target_value=str(root),
                    allow_active=True,
                    allow_intrusive=False,
                    notes="Authorised via Project Directory Audit workflow.",
                ),
                actor=actor,
            )
            rules = self._env_service.get_scope_rule_records(env_id)

        self._scope_gate.assert_authorised(
            rules,
            target_type=ScopeTargetType.REPO_PATH,
            target_value=str(root),
            scan_mode=ScanMode.PASSIVE,
            user_role=UserRole(actor.role),
        )

    async def _persist_dependencies(
        self, asset_id: str, deps: list[DiscoveredDependencyRecord]
    ) -> None:
        if not deps:
            return
        now = utcnow_iso()

        def _tx(session: Session) -> None:
            existing = {
                (d.name, d.version, d.ecosystem)
                for d in session.scalars(
                    select(DependencyRecord).where(DependencyRecord.asset_id == asset_id)
                ).all()
            }
            for dep in deps:
                key = (dep.name, dep.version, dep.ecosystem)
                if key not in existing:
                    existing.add(key)
                    session.add(
                        DependencyRecord(
                            id=str(uuid.uuid4()),
                            asset_id=asset_id,
                            purl=dep.purl,
                            name=dep.name,
                            version=dep.version,
                            ecosystem=dep.ecosystem,
                            is_direct=1 if dep.is_direct else 0,
                            license=dep.license,
                            last_scanned_at=now,
                        )
                    )

        await self._writer.submit(_tx)
