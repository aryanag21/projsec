"""Cross-layer correlation, semantic corroboration, and asset priority intelligence."""

import json
import uuid

from pydantic import BaseModel
from sqlalchemy import delete, desc, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.audit import utcnow_iso
from app.core.errors import NotFoundError
from app.correlation.graph import AssetGraphService
from app.risk.scorer import calculate_explainable_risk
from app.workers.db_models import (
    AssetRecord,
    AssetRelationshipRecord,
    CorrelationGroupRecord,
    CorrelationMemberRecord,
    EnvironmentRecord,
    FindingEvidenceRecord,
    FindingRecord,
)
from app.workers.db_writer import DatabaseWriter
from shared.schemas.enums import (
    AssetCriticality,
    AssetExposure,
    ConfidenceTier,
    FindingLifecycleState,
    Severity,
)


class CorrelationGroupResponse(BaseModel):
    id: str
    environment_id: str
    correlation_type: str
    title: str
    rationale: str
    composite_risk: float
    finding_ids: list[str]
    created_at: str
    updated_at: str


class AssetPriorityResponse(BaseModel):
    asset_id: str
    asset_name: str
    asset_type: str
    exposure: str
    criticality: str
    open_findings_count: int
    highest_finding_risk: float
    correlation_bonus: float
    priority_score: float
    rationale: str


def _parse_json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []


def _extract_secret_hashes(
    session: Session, finding_ids: list[str]
) -> dict[str, set[str]]:
    if not finding_ids:
        return {}
    ev_rows = session.scalars(
        select(FindingEvidenceRecord).where(FindingEvidenceRecord.finding_id.in_(finding_ids))
    ).all()
    hashes: dict[str, set[str]] = {}
    for ev in ev_rows:
        try:
            payload = json.loads(ev.payload_json or "{}")
        except json.JSONDecodeError:
            continue
        sec_hash = payload.get("secret_sha256")
        if isinstance(sec_hash, str) and sec_hash:
            hashes.setdefault(ev.finding_id, set()).add(sec_hash)
    return hashes


class CorrelationEngine:
    """Connects related findings across code, dependencies, firmware, APIs, hosts, and traffic."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        writer: DatabaseWriter,
        graph_service: AssetGraphService,
    ) -> None:
        self._session_factory = session_factory
        self._writer = writer
        self._graph = graph_service

    async def correlate_environment(self, env_id: str) -> list[CorrelationGroupResponse]:
        """Recompute cross-layer correlations and escalate corroborated findings."""
        now = utcnow_iso()

        def _tx(session: Session) -> list[CorrelationGroupResponse] | None:
            if session.get(EnvironmentRecord, env_id) is None:
                return None

            assets = {
                a.id: a
                for a in session.scalars(
                    select(AssetRecord).where(AssetRecord.environment_id == env_id)
                ).all()
            }
            rels = list(
                session.scalars(
                    select(AssetRelationshipRecord).where(
                        AssetRelationshipRecord.environment_id == env_id
                    )
                ).all()
            )
            active_findings = list(
                session.scalars(
                    select(FindingRecord).where(
                        FindingRecord.environment_id == env_id,
                        FindingRecord.status.notin_(
                            [
                                FindingLifecycleState.FALSE_POSITIVE.value,
                                FindingLifecycleState.RESOLVED.value,
                            ]
                        ),
                    )
                ).all()
            )

            # Clear previous auto-generated correlation groups for idempotent refresh
            existing_groups = list(
                session.scalars(
                    select(CorrelationGroupRecord).where(
                        CorrelationGroupRecord.environment_id == env_id
                    )
                ).all()
            )
            if existing_groups:
                g_ids = [g.id for g in existing_groups]
                session.execute(
                    delete(CorrelationMemberRecord).where(
                        CorrelationMemberRecord.group_id.in_(g_ids)
                    )
                )
                session.execute(
                    delete(CorrelationGroupRecord).where(CorrelationGroupRecord.id.in_(g_ids))
                )

            if not active_findings:
                return []

            findings_by_asset: dict[str, list[FindingRecord]] = {}
            for f in active_findings:
                findings_by_asset.setdefault(f.primary_asset_id, []).append(f)

            secret_hashes = _extract_secret_hashes(session, [f.id for f in active_findings])

            # Build adjacency helpers across directed relationships
            forward_adj: dict[str, list[tuple[str, str]]] = {}
            for r in rels:
                forward_adj.setdefault(r.source_asset_id, []).append(
                    (r.target_asset_id, r.relation_type)
                )

            groups_to_create: list[tuple[str, str, str, list[FindingRecord]]] = []

            # Rule 1: Secret exposed in repo/firmware ALSO seen in live network/traffic
            by_secret: dict[str, list[FindingRecord]] = {}
            for f in active_findings:
                for sh in secret_hashes.get(f.id, set()):
                    by_secret.setdefault(sh, []).append(f)
            for _sh, matches in by_secret.items():
                scanners = {m.source_scanner for m in matches}
                categories = {m.category for m in matches}
                if len(matches) >= 2 and (len(scanners) >= 2 or len(categories) >= 2):
                    groups_to_create.append(
                        (
                            "secret_to_live_exposure",
                            "Correlated Credential Exposure Across Layers",
                            (
                                f"Identical credential fingerprint observed across "
                                f"{', '.join(sorted(scanners))} ({len(matches)} findings), "
                                "indicating an actively reused or transmitted secret."
                            ),
                            matches,
                        )
                    )

            # Rule 2: Repo SAST -> DAST API/App corroboration via 'serves'
            for src_id, targets in forward_adj.items():
                for dst_id, rel_type in targets:
                    if rel_type != "serves":
                        continue
                    src_findings = [
                        f
                        for f in findings_by_asset.get(src_id, [])
                        if f.source_scanner == "semgrep" or "sast" in f.category
                    ]
                    dst_findings = [
                        f
                        for f in findings_by_asset.get(dst_id, [])
                        if f.category in {"web_api_vulnerability", "network_vulnerability"}
                        or f.source_scanner in {"zap", "nuclei"}
                    ]
                    for sf in src_findings:
                        sf_ids = {i.upper() for i in _parse_json_list(sf.vuln_identifiers)}
                        for df in dst_findings:
                            df_ids = {i.upper() for i in _parse_json_list(df.vuln_identifiers)}
                            if sf_ids & df_ids:
                                # Upgrade confidence when SAST + DAST agree on CWE
                                if df.confidence_tier != ConfidenceTier.CONFIRMED.value:
                                    df.confidence_tier = ConfidenceTier.CONFIRMED.value
                                    df.confidence_score = max(df.confidence_score, 0.95)
                                    self._rescore_finding(df, assets.get(df.primary_asset_id), True)
                                self._rescore_finding(sf, assets.get(sf.primary_asset_id), True)
                                common = ", ".join(sorted(sf_ids & df_ids))
                                groups_to_create.append(
                                    (
                                        "sast_to_dast_corroboration",
                                        f"SAST + DAST Corroborated Weakness ({common})",
                                        (
                                            f"Static code finding '{sf.title}' maps to reachable "
                                            f"endpoint finding '{df.title}' via 'serves' edge "
                                            f"(shared {common})."
                                        ),
                                        [sf, df],
                                    )
                                )

            # Rule 3: Supply chain (repo/container CVE) -> exposed service/host reachability
            supply_chain_edges = {"builds_into", "runs_on", "exposes", "serves", "depends_on"}
            for src_id, targets in forward_adj.items():
                for dst_id, rel_type in targets:
                    if rel_type not in supply_chain_edges:
                        continue
                    src_cves = [
                        f
                        for f in findings_by_asset.get(src_id, [])
                        if f.category in {"dependency_vulnerability", "container_misconfig"}
                    ]
                    dst_exposed = [
                        f
                        for f in findings_by_asset.get(dst_id, [])
                        if f.category
                        in {"exposed_risky_service", "open_service", "web_api_vulnerability"}
                    ]
                    if src_cves and dst_exposed:
                        combined = [*src_cves[:5], *dst_exposed[:5]]
                        src_name = assets[src_id].name if src_id in assets else src_id
                        dst_name = assets[dst_id].name if dst_id in assets else dst_id
                        groups_to_create.append(
                            (
                                "dependency_to_exposed_service",
                                f"Supply-Chain Risk Reaches Service ({src_name} -> {dst_name})",
                                (
                                    f"{len(src_cves)} supply-chain/container issue(s) on "
                                    f"'{src_name}' connect via '{rel_type}' to active exposed "
                                    f"service(s) on '{dst_name}'."
                                ),
                                combined,
                            )
                        )

            # Rule 4: Firmware vulnerability -> IoT device network service ('targets_device')
            for src_id, targets in forward_adj.items():
                for dst_id, rel_type in targets:
                    if rel_type != "targets_device":
                        continue
                    fw_findings = findings_by_asset.get(src_id, [])
                    dev_findings = [
                        f
                        for f in findings_by_asset.get(dst_id, [])
                        if f.category in {"exposed_risky_service", "open_service", "tls_weakness"}
                    ]
                    if fw_findings and dev_findings:
                        combined = [*fw_findings[:5], *dev_findings[:5]]
                        groups_to_create.append(
                            (
                                "firmware_to_device_service",
                                "Firmware Weakness Linked to Live Device Exposure",
                                (
                                    f"Firmware findings ({len(fw_findings)}) correlate with "
                                    f"network-reachable services ({len(dev_findings)}) on the "
                                    "target hardware device."
                                ),
                                combined,
                            )
                        )

            created_responses: list[CorrelationGroupResponse] = []
            for c_type, title, rationale, members in groups_to_create:
                unique_members: dict[str, FindingRecord] = {m.id: m for m in members}
                max_risk = max(m.risk_score for m in unique_members.values())
                escalation = min(15.0, 5.0 * (len(unique_members) - 1))
                composite = round(min(100.0, max_risk + escalation), 2)
                g_id = str(uuid.uuid4())
                group_rec = CorrelationGroupRecord(
                    id=g_id,
                    environment_id=env_id,
                    correlation_type=c_type,
                    title=title,
                    rationale=rationale,
                    composite_risk=composite,
                    created_at=now,
                    updated_at=now,
                )
                session.add(group_rec)
                session.flush()
                for m_id in unique_members:
                    session.add(CorrelationMemberRecord(group_id=g_id, finding_id=m_id))

                created_responses.append(
                    CorrelationGroupResponse(
                        id=g_id,
                        environment_id=env_id,
                        correlation_type=c_type,
                        title=title,
                        rationale=rationale,
                        composite_risk=composite,
                        finding_ids=list(unique_members.keys()),
                        created_at=now,
                        updated_at=now,
                    )
                )

            return created_responses

        result = await self._writer.submit(_tx)
        if result is None:
            raise NotFoundError(f"Environment '{env_id}' not found.")
        return result

    def list_correlations(self, env_id: str) -> list[CorrelationGroupResponse]:
        with self._session_factory() as session:
            if session.get(EnvironmentRecord, env_id) is None:
                raise NotFoundError(f"Environment '{env_id}' not found.")
            groups = list(
                session.scalars(
                    select(CorrelationGroupRecord)
                    .where(CorrelationGroupRecord.environment_id == env_id)
                    .order_by(desc(CorrelationGroupRecord.composite_risk))
                ).all()
            )
            return self._hydrate_groups(session, groups)

    def get_related_correlations(self, finding_id: str) -> list[CorrelationGroupResponse]:
        with self._session_factory() as session:
            if session.get(FindingRecord, finding_id) is None:
                raise NotFoundError(f"Finding '{finding_id}' not found.")
            group_ids = list(
                session.scalars(
                    select(CorrelationMemberRecord.group_id).where(
                        CorrelationMemberRecord.finding_id == finding_id
                    )
                ).all()
            )
            if not group_ids:
                return []
            groups = list(
                session.scalars(
                    select(CorrelationGroupRecord)
                    .where(CorrelationGroupRecord.id.in_(group_ids))
                    .order_by(desc(CorrelationGroupRecord.composite_risk))
                ).all()
            )
            return self._hydrate_groups(session, groups)

    def list_asset_priorities(self, env_id: str) -> list[AssetPriorityResponse]:
        """Rank assets by highest finding risk, active correlation escalations, and attack paths."""
        with self._session_factory() as session:
            if session.get(EnvironmentRecord, env_id) is None:
                raise NotFoundError(f"Environment '{env_id}' not found.")
            assets = list(
                session.scalars(
                    select(AssetRecord).where(AssetRecord.environment_id == env_id)
                ).all()
            )
            open_findings = list(
                session.scalars(
                    select(FindingRecord).where(
                        FindingRecord.environment_id == env_id,
                        FindingRecord.status.in_(
                            [
                                FindingLifecycleState.OPEN.value,
                                FindingLifecycleState.UNDER_REVIEW.value,
                                FindingLifecycleState.CONFIRMED.value,
                            ]
                        ),
                    )
                ).all()
            )
            groups = self._hydrate_groups(
                session,
                list(
                    session.scalars(
                        select(CorrelationGroupRecord).where(
                            CorrelationGroupRecord.environment_id == env_id
                        )
                    ).all()
                ),
            )

        findings_by_asset: dict[str, list[FindingRecord]] = {}
        finding_to_asset: dict[str, str] = {}
        for f in open_findings:
            findings_by_asset.setdefault(f.primary_asset_id, []).append(f)
            finding_to_asset[f.id] = f.primary_asset_id

        corr_bonus_by_asset: dict[str, float] = {}
        for g in groups:
            for fid in g.finding_ids:
                aid = finding_to_asset.get(fid)
                if aid:
                    corr_bonus_by_asset[aid] = max(
                        corr_bonus_by_asset.get(aid, 0.0),
                        min(15.0, max(0.0, g.composite_risk - 60.0) * 0.4 + 5.0),
                    )

        attack_paths = self._graph.find_exposed_paths(env_id)
        reachable_targets = {p.target_asset_id for p in attack_paths}

        rankings: list[AssetPriorityResponse] = []
        for asset in assets:
            a_findings = findings_by_asset.get(asset.id, [])
            if not a_findings:
                continue
            highest = max(f.risk_score for f in a_findings)
            corr_bonus = round(corr_bonus_by_asset.get(asset.id, 0.0), 2)
            path_bonus = 5.0 if asset.id in reachable_targets else 0.0
            priority_score = round(min(100.0, highest + corr_bonus + path_bonus), 2)

            reasons = [f"{len(a_findings)} unresolved finding(s) (peak {highest:.1f}/100)"]
            if corr_bonus > 0:
                reasons.append(f"+{corr_bonus:.1f} cross-layer correlation escalation")
            if path_bonus > 0:
                reasons.append("+5.0 reachable from external/DMZ attack path")

            rankings.append(
                AssetPriorityResponse(
                    asset_id=asset.id,
                    asset_name=asset.name,
                    asset_type=asset.asset_type,
                    exposure=asset.exposure,
                    criticality=asset.criticality,
                    open_findings_count=len(a_findings),
                    highest_finding_risk=highest,
                    correlation_bonus=corr_bonus,
                    priority_score=priority_score,
                    rationale="; ".join(reasons) + ".",
                )
            )

        rankings.sort(key=lambda item: (-item.priority_score, -item.open_findings_count))
        return rankings

    @staticmethod
    def _rescore_finding(
        finding: FindingRecord, asset: AssetRecord | None, corroborated: bool
    ) -> None:
        exp = calculate_explainable_risk(
            severity=Severity(finding.severity),
            confidence_tier=ConfidenceTier(finding.confidence_tier),
            exposure=AssetExposure(asset.exposure) if asset else AssetExposure.INTERNAL,
            criticality=AssetCriticality(asset.criticality) if asset else AssetCriticality.MEDIUM,
            known_exploited=corroborated,
        )
        finding.risk_score = exp.final_score
        finding.risk_explanation = exp.model_dump_json()

    @staticmethod
    def _hydrate_groups(
        session: Session, groups: list[CorrelationGroupRecord]
    ) -> list[CorrelationGroupResponse]:
        if not groups:
            return []
        g_ids = [g.id for g in groups]
        members = session.scalars(
            select(CorrelationMemberRecord).where(CorrelationMemberRecord.group_id.in_(g_ids))
        ).all()
        by_group: dict[str, list[str]] = {}
        for m in members:
            by_group.setdefault(m.group_id, []).append(m.finding_id)
        return [
            CorrelationGroupResponse(
                id=g.id,
                environment_id=g.environment_id,
                correlation_type=g.correlation_type,
                title=g.title,
                rationale=g.rationale,
                composite_risk=g.composite_risk,
                finding_ids=by_group.get(g.id, []),
                created_at=g.created_at,
                updated_at=g.updated_at,
            )
            for g in groups
        ]
