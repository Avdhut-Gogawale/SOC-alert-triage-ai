"""Phase 3: Ingest and normalize raw Wazuh JSONL alerts."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from pydantic import BaseModel, Field

_OFFSET_RE = re.compile(r"([+-])(\d{2})(\d{2})$")


class Alert(BaseModel):
    """Normalized Wazuh alert model."""

    alert_id: str = ""
    timestamp: datetime
    rule_id: str = ""
    rule_level: int = 0
    description: str = ""
    mitre_ids: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    agent_name: str = ""
    agent_ip: str = ""
    src_ip: str | None = None
    user: str | None = None
    full_log: str = ""
    raw: dict[str, Any] = Field(default_factory=dict)


@dataclass(frozen=True)
class IngestResult:
    """Result of ingesting one or more Wazuh alert JSONL files."""

    alerts: list[Alert]
    total_lines: int
    malformed_count: int


def parse_timestamp_utc(ts_str: str) -> datetime:
    """Parse a Wazuh timestamp string with any offset (+0000, +0530, Z) to UTC."""
    s = ts_str.strip()
    if not s:
        raise ValueError("Empty timestamp")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    else:
        s = _OFFSET_RE.sub(r"\1\2:\3", s)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [str(v) for v in value if v is not None and str(v) != ""]
    return [str(value)]


def normalize_alert(raw: dict[str, Any]) -> Alert:
    """Convert a parsed Wazuh alert dictionary into a normalized Alert."""
    ts_raw = raw.get("timestamp")
    if not isinstance(ts_raw, str):
        raise ValueError("Missing or non-string timestamp")
    timestamp = parse_timestamp_utc(ts_raw)

    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}

    src_ip_val = data.get("srcip")
    src_ip = str(src_ip_val) if src_ip_val not in (None, "") else None

    user_val = data.get("srcuser") or data.get("dstuser")
    user = str(user_val) if user_val not in (None, "") else None

    try:
        rule_level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        rule_level = 0

    return Alert(
        alert_id=str(raw.get("id", "")),
        timestamp=timestamp,
        rule_id=str(rule.get("id", "")),
        rule_level=rule_level,
        description=str(rule.get("description", "")),
        mitre_ids=_as_str_list(mitre.get("id")),
        mitre_tactics=_as_str_list(mitre.get("tactic")),
        agent_name=str(agent.get("name", "")),
        agent_ip=str(agent.get("ip", "")),
        src_ip=src_ip,
        user=user,
        full_log=str(raw.get("full_log", "")),
        raw=raw,
    )


def ingest_lines(lines: Iterable[str]) -> IngestResult:
    """Parse and normalize Wazuh JSONL lines, skipping and counting malformed lines."""
    alerts: list[Alert] = []
    total_lines = 0
    malformed_count = 0

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        total_lines += 1
        try:
            parsed = json.loads(stripped)
            if not isinstance(parsed, dict):
                raise ValueError("Alert JSON must be an object")
            alerts.append(normalize_alert(parsed))
        except (json.JSONDecodeError, ValueError, TypeError):
            malformed_count += 1

    return IngestResult(
        alerts=alerts,
        total_lines=total_lines,
        malformed_count=malformed_count,
    )


def ingest_files(paths: Iterable[Path]) -> IngestResult:
    """Ingest alerts from one or more Wazuh JSONL files."""
    all_alerts: list[Alert] = []
    total_lines = 0
    malformed_count = 0

    for path in paths:
        with Path(path).open("r", encoding="utf-8") as f:
            res = ingest_lines(f)
        all_alerts.extend(res.alerts)
        total_lines += res.total_lines
        malformed_count += res.malformed_count

    return IngestResult(
        alerts=all_alerts,
        total_lines=total_lines,
        malformed_count=malformed_count,
    )
