"""Tests for Phase 7 risk scoring, hard override floors, and auto-suppress gating."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from triage.allowlist import AllowlistDecision
from triage.dedup import Incident
from triage.enrich import Criticality, EnrichStatus, EnrichmentResult
from triage.score import load_scoring_config, score_incident


def _inc(
    *,
    rule_id: str = "5710",
    rule_level: int = 5,
    count: int = 1,
    mitre_tactics: list[str] | None = None,
) -> Incident:
    now = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)
    return Incident(
        incident_id="inc-score-test",
        dedup_key=(rule_id, "victim-ubuntu", "192.168.56.30"),
        rule_id=rule_id,
        agent_name="victim-ubuntu",
        src_ip="192.168.56.30",
        alert_ids=["a-1"],
        count=count,
        first_seen=now,
        last_seen=now,
        highest_rule_level=rule_level,
        mitre_tactics=mitre_tactics if mitre_tactics is not None else [],
    )


def _enr(
    *,
    status: EnrichStatus = "no_public_iocs",
    criticality: Criticality = "medium",
    vt: int = 0,
    abuse: int = 0,
) -> EnrichmentResult:
    return EnrichmentResult(
        status=status,
        asset_criticality=criticality,
        max_vt_malicious=vt,
        max_abuse_score=abuse,
    )


def test_tactic_alone_does_not_trigger_override() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    # Credential Access tactic, low count (3), no success, no malicious IOC
    # Score = 5/15*30 (10) + 0 (low asset) + 20 (sensitive tactic) + 0 (count=3) = 30
    res = score_incident(
        _inc(rule_level=5, count=3, mitre_tactics=["Credential Access"]),
        _enr(criticality="low"),
        AllowlistDecision(),
        cfg,
        success_after_failure=False,
    )
    assert "sensitive_tactic_corroborated" not in res.overrides_triggered
    assert "critical_asset_and_sensitive_tactic" not in res.overrides_triggered
    assert res.floor_bucket is None
    assert res.breakdown.total == 30.0
    assert res.effective_bucket == "review"  # from normal threshold (30-54), not override


def test_tactic_alone_low_score_falls_through_to_low_priority() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    # Level 3 + low asset + Credential Access + count 2 -> 6 + 0 + 20 + 0 = 26 -> low_priority
    res = score_incident(
        _inc(rule_level=3, count=2, mitre_tactics=["Credential Access"]),
        _enr(criticality="low"),
        AllowlistDecision(),
        cfg,
    )
    assert res.overrides_triggered == []
    assert res.breakdown.total == 26.0
    assert res.effective_bucket == "low_priority"


def test_tactic_plus_high_count_triggers_override() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    res = score_incident(
        _inc(rule_level=5, count=12, mitre_tactics=["Credential Access"]),
        _enr(criticality="medium"),
        AllowlistDecision(),
        cfg,
    )
    assert "sensitive_tactic_corroborated" in res.overrides_triggered
    assert res.floor_bucket in ("review", "escalate")


def test_tactic_plus_success_after_failure_triggers_override() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    res = score_incident(
        _inc(rule_level=5, count=2, mitre_tactics=["Credential Access"]),
        _enr(criticality="medium"),
        AllowlistDecision(),
        cfg,
        success_after_failure=True,
    )
    assert "sensitive_tactic_corroborated" in res.overrides_triggered
    assert res.floor_bucket == "review"


def test_override_rule_level_12_escalates() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    res = score_incident(
        _inc(rule_level=12, count=1),
        _enr(criticality="low"),
        AllowlistDecision(matched=True, matched_rule_ids=["r1"], reasons=["test"]),
        cfg,
    )
    assert "rule_level_escalate" in res.overrides_triggered
    assert res.effective_bucket == "escalate"


def test_override_critical_asset_plus_corroborated_tactic_escalates() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    # Routine level-3 PAM/SSH on critical victim-ubuntu should NOT escalate
    routine = score_incident(
        _inc(rule_id="5501", rule_level=3, count=1, mitre_tactics=["Privilege Escalation"]),
        _enr(criticality="critical"),
        AllowlistDecision(),
        cfg,
    )
    assert "critical_asset_and_sensitive_tactic" not in routine.overrides_triggered
    assert routine.effective_bucket != "escalate"

    # Corroborated (e.g. rule_level >= 7 or count >= 10 with rule_level >= 5) on critical asset DOES escalate
    corroborated = score_incident(
        _inc(rule_id="5712", rule_level=10, count=1, mitre_tactics=["Credential Access"]),
        _enr(criticality="critical"),
        AllowlistDecision(),
        cfg,
    )
    assert "critical_asset_and_sensitive_tactic" in corroborated.overrides_triggered
    assert corroborated.effective_bucket == "escalate"


def test_level3_routine_noise_on_critical_asset_never_escalates_even_at_high_count() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    for rule_id, count in [("5402", 28), ("5501", 34)]:
        res = score_incident(
            _inc(rule_id=rule_id, rule_level=3, count=count, mitre_tactics=["Privilege Escalation"]),
            _enr(criticality="critical"),
            AllowlistDecision(),
            cfg,
        )
        assert "critical_asset_and_sensitive_tactic" not in res.overrides_triggered
        assert res.effective_bucket == "review"
        assert res.effective_bucket != "escalate"


def test_override_rule_level_10_forces_at_least_review() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    res = score_incident(
        _inc(rule_level=10, count=1, mitre_tactics=[]),
        _enr(criticality="low"),
        AllowlistDecision(),
        cfg,
    )
    assert "rule_level_review" in res.overrides_triggered
    assert res.effective_bucket == "review"


def test_override_malicious_ioc_forces_at_least_review() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    res = score_incident(
        _inc(rule_level=3, count=1),
        _enr(status="ok", criticality="low", vt=2, abuse=0),
        AllowlistDecision(),
        cfg,
    )
    assert "malicious_ioc" in res.overrides_triggered
    assert res.effective_bucket == "review"


def test_override_unavailable_enrichment_non_trivial_forces_review() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))
    res = score_incident(
        _inc(rule_level=5, count=1),
        _enr(status="unavailable", criticality="low"),
        AllowlistDecision(),
        cfg,
    )
    assert "enrichment_unavailable_non_trivial" in res.overrides_triggered
    assert res.effective_bucket == "review"


def test_auto_suppress_all_conditions_and_guards() -> None:
    cfg = load_scoring_config(Path("config/scoring.yaml"))

    # All conditions met -> auto_suppressed (level 3 -> 6 pts, low asset -> 0 pts = 6 pts)
    ok = score_incident(
        _inc(rule_id="2902", rule_level=3, count=1, mitre_tactics=[]),
        _enr(criticality="low"),
        AllowlistDecision(matched=True, matched_rule_ids=["victim-apt-maintenance"], reasons=["apt"]),
        cfg,
    )
    assert ok.auto_suppress_eligible is True
    assert ok.effective_bucket == "auto_suppressed"

    # Score 11 (< 15, > 10) without allowlist match -> blocked from auto_suppress -> low_priority
    # level 3 (6) + medium asset (5) = 11
    no_allowlist = score_incident(
        _inc(rule_id="2902", rule_level=3, count=1, mitre_tactics=[]),
        _enr(criticality="medium"),
        AllowlistDecision(matched=False),
        cfg,
    )
    assert no_allowlist.breakdown.total == 11.0
    assert no_allowlist.auto_suppress_eligible is False
    assert no_allowlist.effective_bucket == "low_priority"

    # Rule level 6 (> 5) even with score 12 -> blocked from auto_suppress
    lvl6 = score_incident(
        _inc(rule_id="9999", rule_level=6, count=1, mitre_tactics=[]),
        _enr(criticality="low"),
        AllowlistDecision(matched=True, matched_rule_ids=["r1"], reasons=["test"]),
        cfg,
    )
    assert lvl6.breakdown.total == 12.0
    assert lvl6.auto_suppress_eligible is False
    assert lvl6.effective_bucket == "low_priority"
