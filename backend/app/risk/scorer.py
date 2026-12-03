"""Explainable multi-factor risk scoring engine (docs/FINDING_SCHEMA.md §5)."""

from shared.schemas.enums import AssetCriticality, AssetExposure, ConfidenceTier, Severity
from shared.schemas.finding import RiskExplanation

_SEVERITY_BASE: dict[Severity, float] = {
    Severity.CRITICAL: 80.0,
    Severity.HIGH: 60.0,
    Severity.MEDIUM: 40.0,
    Severity.LOW: 20.0,
    Severity.INFORMATIONAL: 5.0,
}

_CONFIDENCE_FACTOR: dict[ConfidenceTier, float] = {
    ConfidenceTier.CONFIRMED: 1.00,
    ConfidenceTier.SCANNER_REPORTED: 0.85,
    ConfidenceTier.INFERRED: 0.70,
    ConfidenceTier.REQUIRES_VALIDATION: 0.55,
}

_EXPOSURE_MULTIPLIER: dict[AssetExposure, float] = {
    AssetExposure.EXTERNAL: 1.25,
    AssetExposure.DMZ: 1.15,
    AssetExposure.INTERNAL: 1.00,
    AssetExposure.ISOLATED: 0.75,
}

_CRITICALITY_MULTIPLIER: dict[AssetCriticality, float] = {
    AssetCriticality.CRITICAL: 1.20,
    AssetCriticality.HIGH: 1.10,
    AssetCriticality.MEDIUM: 1.00,
    AssetCriticality.LOW: 0.85,
}


def calculate_explainable_risk(
    *,
    severity: Severity,
    confidence_tier: ConfidenceTier,
    exposure: AssetExposure,
    criticality: AssetCriticality,
    known_exploited: bool = False,
    active_exposed_service: bool = False,
    firewall_blocks_ingress: bool = False,
    loopback_only: bool = False,
) -> RiskExplanation:
    """Compute transparent 0-100 risk score and human-readable factor explanation."""
    base = _SEVERITY_BASE[severity]
    conf = _CONFIDENCE_FACTOR[confidence_tier]
    exp_mult = _EXPOSURE_MULTIPLIER[exposure]
    crit_mult = _CRITICALITY_MULTIPLIER[criticality]

    exploit_bonus = 0.0
    if known_exploited:
        exploit_bonus += 15.0
    elif active_exposed_service:
        exploit_bonus += 5.0

    mitigation_deduction = 0.0
    if firewall_blocks_ingress:
        mitigation_deduction += 10.0
    if loopback_only:
        mitigation_deduction += 5.0
    mitigation_deduction = min(15.0, mitigation_deduction)

    raw_score = (base * conf * exp_mult * crit_mult) + exploit_bonus - mitigation_deduction
    final_score = round(max(0.0, min(100.0, raw_score)), 2)

    parts = [
        f"{severity.value.title()} base ({base:.0f})",
        f"{confidence_tier.value} (x{conf:.2f})",
        f"{exposure.value} exposure (x{exp_mult:.2f})",
        f"{criticality.value} criticality (x{crit_mult:.2f})",
    ]
    if exploit_bonus > 0:
        parts.append(f"+{exploit_bonus:.0f} reachability/exploit bonus")
    if mitigation_deduction > 0:
        parts.append(f"-{mitigation_deduction:.0f} compensating control deduction")

    return RiskExplanation(
        base_severity=base,
        confidence_factor=conf,
        exposure_multiplier=exp_mult,
        criticality_multiplier=crit_mult,
        exploit_bonus=exploit_bonus,
        mitigation_deduction=mitigation_deduction,
        final_score=final_score,
        summary="; ".join(parts) + f" => {final_score:.2f}/100.",
    )
