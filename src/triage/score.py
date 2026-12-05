"""Phase 7: Config-driven risk scoring, hard override floors, and auto-suppress gating."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from triage.allowlist import AllowlistDecision
from triage.dedup import Incident
from triage.enrich import EnrichmentResult

Bucket = Literal["escalate", "review", "low_priority", "auto_suppressed"]

_BUCKET_RANK: dict[Bucket, int] = {
    "auto_suppressed": 0,
    "low_priority": 1,
    "review": 2,
    "escalate": 3,
}


class ScoreBreakdown(BaseModel):
    """Point contribution from each scoring factor."""

    rule_level: float = 0.0
    ioc_reputation: float = 0.0
    asset_criticality: float = 0.0
    mitre_tactic: float = 0.0
    repetition: float = 0.0
    total: float = 0.0


class ScoringResult(BaseModel):
    """Deterministic scoring output before optional LLM borderline review."""

    incident_id: str
    breakdown: ScoreBreakdown
    base_bucket: Bucket
    effective_bucket: Bucket
    floor_bucket: Bucket | None = None
    overrides_triggered: list[str] = Field(default_factory=list)
    is_borderline: bool = False
    auto_suppress_eligible: bool = False
    has_sensitive_tactic: bool = False


class ScoringConfig(BaseModel):
    """Validated representation of config/scoring.yaml."""

    weights: dict
    thresholds: dict
    overrides: dict
    auto_suppress: dict


def load_scoring_config(path: Path) -> ScoringConfig:
    """Load scoring configuration from YAML."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return ScoringConfig.model_validate(data)


def max_bucket(a: Bucket, b: Bucket) -> Bucket:
    """Return the higher-severity bucket (floors can never be lowered)."""
    return a if _BUCKET_RANK[a] >= _BUCKET_RANK[b] else b


def _score_ioc(enrichment: EnrichmentResult, ioc_cfg: dict) -> float:
    vt = enrichment.max_vt_malicious
    ab = enrichment.max_abuse_score
    if vt >= ioc_cfg["high_vt_engines"] or ab >= ioc_cfg["high_abuse_score"]:
        return float(ioc_cfg["high_points"])
    if vt >= ioc_cfg["medium_vt_engines"] or ab >= ioc_cfg["medium_abuse_score"]:
        return float(ioc_cfg["medium_points"])
    return 0.0


def _score_repetition(count: int, tiers: list[dict]) -> float:
    for tier in sorted(tiers, key=lambda t: t["min_count"], reverse=True):
        if count >= int(tier["min_count"]):
            return float(tier["points"])
    return 0.0


def _has_malicious_ioc(enrichment: EnrichmentResult, mal_cfg: dict) -> bool:
    return (
        enrichment.max_vt_malicious >= int(mal_cfg["min_vt_engines"])
        or enrichment.max_abuse_score >= int(mal_cfg["min_abuse_score"])
    )


def score_incident(
    incident: Incident,
    enrichment: EnrichmentResult,
    allowlist: AllowlistDecision,
    config: ScoringConfig,
    *,
    success_after_failure: bool = False,
) -> ScoringResult:
    """Compute risk score breakdown, hard override floors, and routing bucket."""
    w = config.weights
    t = config.thresholds
    ov = config.overrides
    sup = config.auto_suppress

    # 1. Factor points
    rl_pts = round(
        (incident.highest_rule_level / float(w["rule_level_max_scale"]))
        * float(w["rule_level_max_points"]),
        2,
    )
    ioc_pts = _score_ioc(enrichment, w["ioc_reputation"])
    asset_pts = float(w["asset_criticality"].get(enrichment.asset_criticality, 0))

    sensitive_set = {s.lower() for s in w["mitre_tactic"]["sensitive_tactics"]}
    tactics_lower = {tac.lower() for tac in incident.mitre_tactics}
    has_sensitive = bool(tactics_lower & sensitive_set)
    if has_sensitive:
        mitre_pts = float(w["mitre_tactic"]["sensitive_points"])
    elif incident.mitre_tactics:
        mitre_pts = float(w["mitre_tactic"]["other_points"])
    else:
        mitre_pts = 0.0

    rep_pts = _score_repetition(incident.count, w["repetition"])
    total = round(rl_pts + ioc_pts + asset_pts + mitre_pts + rep_pts, 2)

    breakdown = ScoreBreakdown(
        rule_level=rl_pts,
        ioc_reputation=ioc_pts,
        asset_criticality=asset_pts,
        mitre_tactic=mitre_pts,
        repetition=rep_pts,
        total=total,
    )

    # 2. Threshold bucket (before overrides / auto-suppress gates)
    if total >= float(t["escalate_min"]):
        base_bucket: Bucket = "escalate"
    elif total >= float(t["borderline_min"]):
        base_bucket = "review"
    elif total >= float(t["low_priority_min"]):
        base_bucket = "low_priority"
    else:
        base_bucket = "auto_suppressed"

    # 3. Hard overrides (floors)
    overrides: list[str] = []
    floor: Bucket | None = None

    malicious_ioc = _has_malicious_ioc(enrichment, ov["malicious_ioc_review"])

    if incident.highest_rule_level >= int(ov["rule_level_escalate"]):
        overrides.append("rule_level_escalate")
        floor = max_bucket(floor or "auto_suppressed", "escalate")

    crit_cfg = ov["critical_asset_tactic_escalate"]
    if (
        crit_cfg.get("enabled", True)
        and enrichment.asset_criticality == "critical"
        and has_sensitive
        and incident.highest_rule_level >= int(crit_cfg["min_rule_level"])
    ):
        corroborated = (
            incident.highest_rule_level >= int(crit_cfg["min_corroboration_rule_level"])
            or incident.count >= int(crit_cfg["min_count"])
            or success_after_failure
            or malicious_ioc
        )
        if corroborated:
            overrides.append("critical_asset_and_sensitive_tactic")
            floor = max_bucket(floor or "auto_suppressed", "escalate")

    tac_rev_cfg = ov["sensitive_tactic_review"]
    if has_sensitive and (
        incident.count >= int(tac_rev_cfg["min_count"])
        or success_after_failure
        or malicious_ioc
    ):
        overrides.append("sensitive_tactic_corroborated")
        floor = max_bucket(floor or "auto_suppressed", "review")

    if incident.highest_rule_level >= int(ov["rule_level_review"]):
        overrides.append("rule_level_review")
        floor = max_bucket(floor or "auto_suppressed", "review")

    if malicious_ioc:
        overrides.append("malicious_ioc")
        floor = max_bucket(floor or "auto_suppressed", "review")

    if (
        enrichment.status == "unavailable"
        and incident.highest_rule_level >= int(ov["unavailable_enrichment_min_rule_level"])
    ):
        overrides.append("enrichment_unavailable_non_trivial")
        floor = max_bucket(floor or "auto_suppressed", "review")

    # 4. Auto-suppress safety gate (ALL conditions must hold)
    auto_suppress_ok = (
        total < float(sup["max_score_exclusive"])
        and incident.highest_rule_level <= int(sup["max_rule_level"])
        and not has_sensitive
        and not overrides
        and (allowlist.matched or total <= float(sup["very_low_score_max"]))
    )

    effective = base_bucket
    if effective == "auto_suppressed" and not auto_suppress_ok:
        effective = "low_priority"
    if floor is not None:
        effective = max_bucket(effective, floor)

    is_borderline = (
        float(t["borderline_min"]) <= total < float(t["escalate_min"])
        and effective != "escalate"
    )

    return ScoringResult(
        incident_id=incident.incident_id,
        breakdown=breakdown,
        base_bucket=base_bucket,
        effective_bucket=effective,
        floor_bucket=floor,
        overrides_triggered=overrides,
        is_borderline=is_borderline,
        auto_suppress_eligible=auto_suppress_ok,
        has_sensitive_tactic=has_sensitive,
    )
