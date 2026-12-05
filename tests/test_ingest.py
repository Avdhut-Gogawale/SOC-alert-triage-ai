"""Tests for Phase 3 alert ingestion and normalization."""

from __future__ import annotations

import json
from datetime import timezone
from pathlib import Path

from triage.ingest import ingest_files, ingest_lines


def test_ingest_five_sample_lines_with_edge_cases() -> None:
    lines = [
        # 1. Malformed JSON line
        "{not valid json",
        # 2. Line with no src_ip, +0000 offset, minimal fields
        json.dumps(
            {
                "timestamp": "2026-12-02T06:13:50.100+0000",
                "id": "1001.1",
                "rule": {"id": "5402", "level": 3, "description": "Sudo executed"},
                "agent": {"name": "victim-ubuntu", "ip": "192.168.56.20"},
                "data": {"srcuser": "admin"},
                "full_log": "sudo: admin : USER=root",
            }
        ),
        # 3. Line with several MITRE IDs and tactics, +0530 offset
        json.dumps(
            {
                "timestamp": "2026-12-03T13:53:45.500+0530",
                "id": "1002.2",
                "rule": {
                    "id": "5715",
                    "level": 5,
                    "description": "sshd: authentication success.",
                    "mitre": {
                        "id": ["T1078", "T1021"],
                        "tactic": ["Initial Access", "Lateral Movement"],
                    },
                },
                "agent": {"name": "victim-ubuntu"},
                "data": {"srcip": "192.168.56.30", "dstuser": "labuser2"},
                "full_log": "Accepted password for labuser2 from 192.168.56.30",
            }
        ),
        # 4. Line with missing optional sections (safe defaults)
        json.dumps(
            {
                "timestamp": "2026-12-03T08:25:00Z",
                "id": "1003.3",
            }
        ),
        # 5. Line with invalid timestamp (counted as malformed)
        json.dumps({"timestamp": "not-a-date", "id": "1004.4"}),
    ]

    result = ingest_lines(lines)

    assert result.total_lines == 5
    assert result.malformed_count == 2
    assert len(result.alerts) == 3

    a1, a2, a3 = result.alerts

    assert a1.alert_id == "1001.1"
    assert a1.src_ip is None
    assert a1.user == "admin"
    assert a1.timestamp.tzinfo == timezone.utc
    assert a1.timestamp.hour == 6

    # +0530 -> UTC (13:53:45 IST == 08:23:45 UTC)
    assert a2.alert_id == "1002.2"
    assert a2.mitre_ids == ["T1078", "T1021"]
    assert a2.mitre_tactics == ["Initial Access", "Lateral Movement"]
    assert a2.src_ip == "192.168.56.30"
    assert a2.user == "labuser2"
    assert a2.agent_ip == ""
    assert a2.timestamp.tzinfo == timezone.utc
    assert (a2.timestamp.hour, a2.timestamp.minute) == (8, 23)

    # Safe defaults
    assert a3.alert_id == "1003.3"
    assert a3.rule_id == ""
    assert a3.rule_level == 0
    assert a3.mitre_ids == []
    assert a3.src_ip is None


def test_ingest_files_reads_jsonl(tmp_path: Path) -> None:
    p = tmp_path / "alerts.json"
    p.write_text(
        json.dumps({"timestamp": "2026-12-03T08:00:00+0000", "id": "1"}) + "\n\n",
        encoding="utf-8",
    )
    res = ingest_files([p])
    assert res.total_lines == 1
    assert res.malformed_count == 0
    assert len(res.alerts) == 1
    assert res.alerts[0].alert_id == "1"
