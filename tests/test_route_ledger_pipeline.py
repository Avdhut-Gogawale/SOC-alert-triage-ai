"""Tests for Phase 9 routing, ledger, 10% sampling, reports, and pipeline."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from triage.dedup import Incident
from triage.enrich import EnrichmentResult
from triage.ledger import sample_auto_suppressed
from triage.pipeline import run_pipeline
from triage.route import LLMVerdictInput, error_routing_decision, route_incident
from triage.score import ScoreBreakdown, ScoringResult


def _sample_incident(incident_id: str = "inc-1") -> Incident:
    now = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)
    return Incident(
        incident_id=incident_id,
        dedup_key=("5710", "victim-ubuntu", "192.168.56.30"),
        rule_id="5710",
        agent_name="victim-ubuntu",
        src_ip="192.168.56.30",
        alert_ids=["a-1"],
        count=1,
        first_seen=now,
        last_seen=now,
        highest_rule_level=5,
        mitre_ids=["T1110"],
        mitre_tactics=["Credential Access"],
        users=["fakeuser"],
        sample_full_log="Failed password for invalid user fakeuser",
    )


def test_route_llm_cannot_lower_floor_or_auto_suppress() -> None:
    inc = _sample_incident()
    scoring = ScoringResult(
        incident_id=inc.incident_id,
        breakdown=ScoreBreakdown(total=48.0),
        base_bucket="review",
        effective_bucket="review",
        floor_bucket="review",
        overrides_triggered=["sensitive_tactic_corroborated"],
        is_borderline=True,
    )
    # LLM says likely_benign with high confidence -> floor still holds at review
    verdict = LLMVerdictInput(verdict="likely_benign", confidence=0.95)
    dec = route_incident(inc, scoring, llm_verdict=verdict)
    assert dec.bucket == "review"
    assert dec.bucket_label == "Analyst review"

    # Without a floor, likely_benign maps to low_priority, NEVER auto_suppressed
    no_floor = scoring.model_copy(update={"floor_bucket": None, "overrides_triggered": []})
    dec2 = route_incident(inc, no_floor, llm_verdict=verdict)
    assert dec2.bucket == "low_priority"

    # Adversarial: even if deterministic scoring was auto_suppressed-eligible,
    # passing any LLM verdict structurally prevents reaching auto_suppressed.
    sup_eligible = ScoringResult(
        incident_id=inc.incident_id,
        breakdown=ScoreBreakdown(total=6.0),
        base_bucket="auto_suppressed",
        effective_bucket="auto_suppressed",
        auto_suppress_eligible=True,
        is_borderline=False,
    )
    dec3 = route_incident(
        inc, sup_eligible, llm_verdict=LLMVerdictInput(verdict="likely_benign", confidence=0.99)
    )
    assert dec3.bucket == "low_priority"
    assert dec3.bucket != "auto_suppressed"


def test_route_low_confidence_llm_goes_to_review() -> None:
    inc = _sample_incident()
    scoring = ScoringResult(
        incident_id=inc.incident_id,
        breakdown=ScoreBreakdown(total=35.0),
        base_bucket="review",
        effective_bucket="review",
        is_borderline=True,
    )
    verdict = LLMVerdictInput(verdict="likely_benign", confidence=0.45)
    dec = route_incident(inc, scoring, llm_verdict=verdict)
    assert dec.bucket == "review"


def test_error_routing_decision_goes_to_review() -> None:
    dec = error_routing_decision(_sample_incident(), "boom")
    assert dec.bucket == "review"
    assert dec.bucket_label == "Analyst review"
    assert dec.error == "boom"


def test_pipeline_end_to_end_with_error_fallback_and_reports(tmp_path: Path) -> None:
    alerts_file = tmp_path / "alerts.json"
    lines = [
        # Severe level 12 -> escalate + markdown report
        json.dumps(
            {
                "timestamp": "2026-12-03T09:00:00+0000",
                "id": "a-esc",
                "rule": {
                    "id": "5712",
                    "level": 12,
                    "description": "High severity brute force",
                    "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]},
                },
                "agent": {"name": "victim-ubuntu"},
                "data": {"srcip": "192.168.56.30", "srcuser": "root"},
                "full_log": "Brute force detected",
            }
        ),
        # Borderline -> triggers analyzer (which will raise to test error fallback)
        json.dumps(
            {
                "timestamp": "2026-12-03T09:05:00+0000",
                "id": "a-err",
                "rule": {
                    "id": "5715",
                    "level": 3,
                    "description": "sshd auth success",
                    "mitre": {"id": ["T1078"], "tactic": ["Initial Access", "Lateral Movement"]},
                },
                "agent": {"name": "victim-ubuntu"},
                "data": {"srcip": "192.168.56.30", "dstuser": "labuser2"},
                "full_log": "Accepted password",
            }
        ),
    ]
    alerts_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def failing_analyzer(
        _inc: Incident, _enr: EnrichmentResult, _sc: ScoringResult
    ) -> tuple[LLMVerdictInput, dict]:
        raise RuntimeError("simulated LLM outage")

    ledger_path = tmp_path / "ledger.jsonl"
    reports_dir = tmp_path / "reports"
    res = run_pipeline(
        [alerts_file],
        config_dir=Path("config"),
        ledger_path=ledger_path,
        reports_dir=reports_dir,
        analyzer=failing_analyzer,
    )

    assert res.incident_count == 2
    assert res.error_count == 1
    assert res.bucket_counts == {"escalate": 1, "review": 1}
    assert len(res.report_paths) == 1
    assert res.report_paths[0].exists()
    report_text = res.report_paths[0].read_text(encoding="utf-8")
    assert "## What Happened" in report_text
    assert "## MITRE Mapping" in report_text

    ledger_lines = ledger_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(ledger_lines) == 2
    entries = [json.loads(line) for line in ledger_lines]
    assert any(e["final_bucket"] == "escalate" for e in entries)
    err_entry = next(e for e in entries if e["final_bucket"] == "review")
    assert "simulated LLM outage" in err_entry["reason"]


def test_sample_auto_suppressed_exports_10_percent(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger.jsonl"
    rows = [
        {"incident_id": f"inc-{i}", "final_bucket": "auto_suppressed"}
        for i in range(20)
    ] + [{"incident_id": "inc-other", "final_bucket": "low_priority"}]
    ledger.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    out = tmp_path / "sample.jsonl"
    sampled = sample_auto_suppressed(ledger, output_path=out, fraction=0.10, seed=42)
    assert len(sampled) == 2
    assert all(item["final_bucket"] == "auto_suppressed" for item in sampled)
    assert len(out.read_text(encoding="utf-8").strip().splitlines()) == 2


def test_per_incident_error_isolation_5_incidents(tmp_path: Path) -> None:
    alerts_file = tmp_path / "five_alerts.json"
    lines = []
    for idx in range(1, 6):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-12-03T09:0{idx}:00+0000",
                    "id": f"a-{idx}",
                    "rule": {
                        "id": f"571{idx}",
                        "level": 3,
                        "description": f"Borderline event {idx}",
                        "mitre": {"id": ["T1078"], "tactic": ["Initial Access"]},
                    },
                    "agent": {"name": "victim-ubuntu"},
                    "data": {"srcip": f"192.168.56.{10 + idx}"},
                    "full_log": f"event {idx}",
                }
            )
        )
    alerts_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    call_count = 0

    def fail_on_third(
        _inc: Incident, _enr: EnrichmentResult, _sc: ScoringResult
    ) -> tuple[LLMVerdictInput, dict]:
        nonlocal call_count
        call_count += 1
        if call_count == 3:
            raise ValueError("incident #3 boom")
        return LLMVerdictInput(verdict="likely_benign", confidence=0.85), {"mock": True}

    ledger_path = tmp_path / "ledger.jsonl"
    res = run_pipeline(
        [alerts_file],
        config_dir=Path("config"),
        ledger_path=ledger_path,
        analyzer=fail_on_third,
    )

    assert res.incident_count == 5
    assert res.error_count == 1
    assert [d.bucket for d in res.decisions] == [
        "low_priority",
        "low_priority",
        "review",
        "low_priority",
        "low_priority",
    ]
    assert res.decisions[2].error == "incident #3 boom"
    assert len(ledger_path.read_text(encoding="utf-8").strip().splitlines()) == 5
