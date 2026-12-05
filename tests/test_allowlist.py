"""Tests for Phase 5 allowlist loading, validation, and matching."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from triage.allowlist import evaluate_allowlist, load_allowlist
from triage.dedup import Incident


def _make_incident(
    rule_id: str = "5710",
    agent_name: str = "victim-ubuntu",
    src_ip: str | None = "192.168.56.50",
    users: list[str] | None = None,
) -> Incident:
    now = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)
    return Incident(
        incident_id="inc-test",
        dedup_key=(rule_id, agent_name, src_ip),
        rule_id=rule_id,
        agent_name=agent_name,
        src_ip=src_ip,
        alert_ids=["a-1"],
        count=1,
        first_seen=now,
        last_seen=now,
        highest_rule_level=5,
        users=users or [],
    )


def test_load_repo_allowlist_config() -> None:
    rules = load_allowlist(Path("config/allowlist.yaml"))
    assert len(rules) >= 2
    ids = {r.id for r in rules}
    assert "wazuh-lifecycle" in ids
    assert "victim-apt-maintenance" in ids


def test_no_reason_or_owner_rejected(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "allowlist.yaml"
    bad_yaml.write_text(
        """
rules:
  - id: missing-reason
    match: {src_ip: "192.168.56.50", rule_ids: [5710]}
    reason: "   "
    owner: secops
    review_date: "2026-12-31"
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_allowlist(bad_yaml)


def test_empty_match_criteria_rejected(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "allowlist.yaml"
    bad_yaml.write_text(
        """
rules:
  - id: empty-match
    match: {}
    reason: "Too broad"
    owner: secops
    review_date: "2026-12-31"
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_allowlist(bad_yaml)


def test_evaluate_allowlist_matches_and_does_not_suppress() -> None:
    rules = load_allowlist(Path("config/allowlist.yaml"))

    dpkg_inc = _make_incident(rule_id="2902", agent_name="victim-ubuntu", src_ip=None)
    decision = evaluate_allowlist(dpkg_inc, rules)
    assert decision.matched is True
    assert "victim-apt-maintenance" in decision.matched_rule_ids
    assert decision.reasons

    kali_inc = _make_incident(rule_id="5710", agent_name="victim-ubuntu", src_ip="192.168.56.30")
    kali_decision = evaluate_allowlist(kali_inc, rules)
    assert kali_decision.matched is False
    assert kali_decision.matched_rule_ids == []
