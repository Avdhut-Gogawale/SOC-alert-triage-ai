"""Tests for Phase 4 alert deduplication and incident grouping."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from triage.dedup import deduplicate_alerts
from triage.ingest import Alert


def _make_alert(
    alert_id: str,
    ts: datetime,
    rule_id: str = "5710",
    rule_level: int = 5,
    agent_name: str = "victim-ubuntu",
    src_ip: str | None = "192.168.56.30",
    mitre_tactics: list[str] | None = None,
    full_log: str = "Failed password for invalid user fakeuser",
) -> Alert:
    return Alert(
        alert_id=alert_id,
        timestamp=ts,
        rule_id=rule_id,
        rule_level=rule_level,
        description="SSH failed login",
        mitre_ids=["T1110"] if mitre_tactics else [],
        mitre_tactics=mitre_tactics or [],
        agent_name=agent_name,
        src_ip=src_ip,
        full_log=full_log,
    )


def test_200_identical_failures_become_one_incident() -> None:
    base = datetime(2026, 12, 3, 9, 39, 0, tzinfo=timezone.utc)
    alerts = [
        _make_alert(f"a-{i}", base + timedelta(seconds=i))
        for i in range(200)
    ]

    incidents = deduplicate_alerts(alerts, window_seconds=600)

    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.count == 200
    assert len(inc.alert_ids) == 200
    assert inc.first_seen == base
    assert inc.last_seen == base + timedelta(seconds=199)
    assert inc.dedup_key == ("5710", "victim-ubuntu", "192.168.56.30")
    assert inc.iocs == ["192.168.56.30"]
    assert inc.sample_full_log == "Failed password for invalid user fakeuser"


def test_gap_larger_than_window_creates_two_incidents() -> None:
    base = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)
    alerts = [
        _make_alert("a-1", base, rule_level=5),
        _make_alert("a-2", base + timedelta(minutes=5), rule_level=7),
        # 10m01s after a-2 -> exceeds 600s window
        _make_alert("a-3", base + timedelta(minutes=15, seconds=1), rule_level=5),
    ]

    incidents = deduplicate_alerts(alerts, window_seconds=600)

    assert len(incidents) == 2
    assert incidents[0].count == 2
    assert incidents[0].highest_rule_level == 7
    assert incidents[1].count == 1
    assert incidents[1].alert_ids == ["a-3"]
    assert incidents[0].incident_id != incidents[1].incident_id


def test_different_keys_remain_separate_and_aggregate_metadata() -> None:
    base = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)
    alerts = [
        _make_alert(
            "a-1",
            base + timedelta(seconds=10),
            src_ip=None,
            mitre_tactics=["Credential Access"],
        ),
        _make_alert(
            "a-2",
            base,
            src_ip=None,
            rule_level=10,
            mitre_tactics=["Initial Access"],
        ),
        _make_alert("a-3", base, rule_id="5715", src_ip="192.168.56.30"),
    ]

    incidents = deduplicate_alerts(alerts, window_seconds=600)

    assert len(incidents) == 2
    no_ip_inc = next(i for i in incidents if i.src_ip is None)
    assert no_ip_inc.count == 2
    assert no_ip_inc.highest_rule_level == 10
    assert no_ip_inc.mitre_tactics == ["Initial Access", "Credential Access"]
    assert no_ip_inc.iocs == []


def test_empty_input_returns_empty_list() -> None:
    assert deduplicate_alerts([]) == []


def test_trailing_session_alerts_attach_to_matching_network_session() -> None:
    base = datetime(2026, 12, 3, 8, 23, 45, tzinfo=timezone.utc)
    alerts = [
        Alert(
            alert_id="a-1",
            timestamp=base,
            rule_id="5715",
            rule_level=3,
            description="sshd: authentication success.",
            agent_name="victim-ubuntu",
            src_ip="192.168.56.30",
            user="labuser2",
        ),
        Alert(
            alert_id="a-2",
            timestamp=base + timedelta(seconds=13),
            rule_id="40704",
            rule_level=5,
            description="Systemd: Service exited due to a failure.",
            agent_name="victim-ubuntu",
            src_ip=None,
            user=None,
        ),
        Alert(
            alert_id="a-3",
            timestamp=base + timedelta(seconds=14),
            rule_id="5502",
            rule_level=3,
            description="PAM: Login session closed.",
            agent_name="victim-ubuntu",
            src_ip=None,
            user="labuser2",
        ),
        # Different user should NOT attach
        Alert(
            alert_id="a-4",
            timestamp=base + timedelta(seconds=15),
            rule_id="5502",
            rule_level=3,
            description="PAM: Login session closed.",
            agent_name="victim-ubuntu",
            src_ip=None,
            user="otheruser",
        ),
    ]

    incidents = deduplicate_alerts(alerts)
    assert len(incidents) == 2
    session_inc = next(i for i in incidents if i.rule_id == "5715")
    assert session_inc.count == 3
    assert session_inc.alert_ids == ["a-1", "a-2", "a-3"]
    assert session_inc.highest_rule_level == 5

    other_inc = next(i for i in incidents if i.rule_id == "5502")
    assert other_inc.alert_ids == ["a-4"]
