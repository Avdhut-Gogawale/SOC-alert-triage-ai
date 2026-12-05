"""Phase 4: Deduplicate and group normalized Wazuh alerts into incidents."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Iterable

from pydantic import BaseModel, Field

from triage.ingest import Alert

DEFAULT_DEDUP_WINDOW_SECONDS = 600
DEFAULT_SESSION_ATTACH_SECONDS = 30
TRAILING_SESSION_RULES: frozenset[str] = frozenset({"5502", "40704"})


class Incident(BaseModel):
    """Deduplicated incident aggregating one or more related Alert objects."""

    incident_id: str
    dedup_key: tuple[str, str, str | None]
    rule_id: str
    agent_name: str
    src_ip: str | None = None
    alert_ids: list[str] = Field(default_factory=list)
    count: int = 0
    first_seen: datetime
    last_seen: datetime
    highest_rule_level: int = 0
    description: str = ""
    mitre_ids: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    sample_full_log: str = ""


def _unique_extend(target: list[str], items: Iterable[str]) -> None:
    seen = set(target)
    for item in items:
        if item and item not in seen:
            seen.add(item)
            target.append(item)


def _make_incident_id(
    key: tuple[str, str, str | None], first_seen: datetime, seq: int
) -> str:
    payload = f"{key[0]}|{key[1]}|{key[2] or ''}|{first_seen.isoformat()}|{seq}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:10]
    return f"inc-{digest}"


def _build_incident(
    key: tuple[str, str, str | None], alerts: list[Alert], seq: int
) -> Incident:
    first = alerts[0]
    mitre_ids: list[str] = []
    mitre_tactics: list[str] = []
    iocs: list[str] = []
    users: list[str] = []
    alert_ids: list[str] = []
    highest_level = 0
    sample_log = ""
    description = ""

    for alert in alerts:
        if alert.alert_id:
            alert_ids.append(alert.alert_id)
        if alert.rule_level > highest_level:
            highest_level = alert.rule_level
        if not description and alert.description:
            description = alert.description
        if not sample_log and alert.full_log:
            sample_log = alert.full_log
        _unique_extend(mitre_ids, alert.mitre_ids)
        _unique_extend(mitre_tactics, alert.mitre_tactics)
        if alert.src_ip:
            _unique_extend(iocs, [alert.src_ip])
        if alert.user:
            _unique_extend(users, [alert.user])

    return Incident(
        incident_id=_make_incident_id(key, first.timestamp, seq),
        dedup_key=key,
        rule_id=key[0],
        agent_name=key[1],
        src_ip=key[2],
        alert_ids=alert_ids,
        count=len(alerts),
        first_seen=first.timestamp,
        last_seen=alerts[-1].timestamp,
        highest_rule_level=highest_level,
        description=description,
        mitre_ids=mitre_ids,
        mitre_tactics=mitre_tactics,
        iocs=iocs,
        users=users,
        sample_full_log=sample_log,
    )


def _find_session_parent(
    alert: Alert,
    groups: list[tuple[tuple[str, str, str | None], list[Alert]]],
    trailing_rules: frozenset[str],
    attach_window_seconds: int,
) -> list[Alert] | None:
    """Find a preceding network-session group for a trailing teardown alert."""
    if alert.rule_id not in trailing_rules or alert.src_ip is not None:
        return None
    candidates: list[list[Alert]] = []
    for key, grp_alerts in groups:
        if key[1] != alert.agent_name or key[0] in trailing_rules:
            continue
        if key[2] is None:
            continue
        gap = (alert.timestamp - grp_alerts[-1].timestamp).total_seconds()
        if not (0 <= gap <= attach_window_seconds):
            continue
        if alert.user is not None:
            grp_users = {a.user for a in grp_alerts if a.user}
            if grp_users and alert.user not in grp_users:
                continue
        candidates.append(grp_alerts)
    return candidates[-1] if candidates else None


def deduplicate_alerts(
    alerts: Iterable[Alert],
    window_seconds: int = DEFAULT_DEDUP_WINDOW_SECONDS,
    session_attach_seconds: int = DEFAULT_SESSION_ATTACH_SECONDS,
    trailing_session_rules: frozenset[str] = TRAILING_SESSION_RULES,
) -> list[Incident]:
    """Group alerts by (rule_id, agent_name, src_ip) within a sliding gap window.

    Trailing session-teardown alerts (5502, 40704) with no src_ip are attached
    to the most recent matching network-session incident on the same agent within
    `session_attach_seconds` (and matching user when present).
    """
    if window_seconds < 0 or session_attach_seconds < 0:
        raise ValueError("Window durations must be non-negative")

    sorted_alerts = sorted(alerts, key=lambda a: a.timestamp)
    if not sorted_alerts:
        return []

    groups: list[tuple[tuple[str, str, str | None], list[Alert]]] = []
    active_by_key: dict[tuple[str, str, str | None], list[Alert]] = {}
    seq_by_key: dict[tuple[str, str, str | None], int] = {}

    for alert in sorted_alerts:
        parent = _find_session_parent(
            alert, groups, trailing_session_rules, session_attach_seconds
        )
        if parent is not None:
            parent.append(alert)
            continue

        key = (alert.rule_id, alert.agent_name, alert.src_ip)
        current = active_by_key.get(key)
        if (
            current is not None
            and (alert.timestamp - current[-1].timestamp).total_seconds() <= window_seconds
        ):
            current.append(alert)
        else:
            new_group = [alert]
            groups.append((key, new_group))
            active_by_key[key] = new_group

    incidents: list[Incident] = []
    for key, grp_alerts in groups:
        seq = seq_by_key.get(key, 0) + 1
        seq_by_key[key] = seq
        incidents.append(_build_incident(key, grp_alerts, seq))

    incidents.sort(key=lambda inc: (inc.first_seen, inc.incident_id))
    return incidents
