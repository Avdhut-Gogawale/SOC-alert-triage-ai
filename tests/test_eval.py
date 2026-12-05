"""Tests for Phase 10 evaluation metrics and recall gate."""

from __future__ import annotations

from datetime import datetime, timezone

from eval.run_eval import _score_metrics
from triage.dedup import Incident


def test_eval_metrics_computes_attack_run_and_incident_recall() -> None:
    now = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)
    incs = [
        Incident(
            incident_id="inc-tp-1",
            dedup_key=("5715", "victim-ubuntu", "192.168.56.30"),
            rule_id="5715",
            agent_name="victim-ubuntu",
            src_ip="192.168.56.30",
            alert_ids=["a1"],
            count=1,
            first_seen=now,
            last_seen=now,
            highest_rule_level=3,
        ),
        Incident(
            incident_id="inc-tp-2",
            dedup_key=("5501", "victim-ubuntu", None),
            rule_id="5501",
            agent_name="victim-ubuntu",
            src_ip=None,
            alert_ids=["a2"],
            count=1,
            first_seen=now,
            last_seen=now,
            highest_rule_level=3,
        ),
        Incident(
            incident_id="inc-ben",
            dedup_key=("2902", "victim-ubuntu", None),
            rule_id="2902",
            agent_name="victim-ubuntu",
            src_ip=None,
            alert_ids=["a3"],
            count=1,
            first_seen=now,
            last_seen=now,
            highest_rule_level=3,
        ),
    ]
    alert_map = {
        "a1": ("true_positive", "ATK002", "brute_success"),
        "a2": ("true_positive", "ATK002", "brute_success"),
        "a3": ("benign", "AUTO002", "B4"),
    }
    tp_runs = [("ATK002", "brute_success", "dev"), ("ATK005", "web_scan", "dev")]

    m = _score_metrics(
        "test",
        raw_alerts=10,
        incidents=incs,
        buckets=["escalate", "low_priority", "low_priority"],
        alert_map=alert_map,
        tp_runs=tp_runs,
        assumed_minutes_per_alert=5.0,
    )

    assert m.alerted_runs_caught == 1
    assert m.alerted_runs_total == 1
    assert m.alerted_run_recall == 1.0
    assert m.all_runs_caught == 1
    assert m.all_runs_total == 2
    assert m.overall_run_recall == 0.5
    assert m.tp_caught_incidents == 1
    assert m.tp_incidents == 2
    assert m.incident_recall == 0.5
    assert m.escalate_precision == 1.0
