"""Label raw Wazuh alerts against eval/activity_log.csv windows.

Handles mixed timezone offsets (e.g. +0000 and +0530) by normalizing every
alert timestamp to UTC before matching against UTC activity windows.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

OFFSET_RE = re.compile(r"([+-])(\d{2})(\d{2})$")

# Source -> allowed (agent_name, src_ip) predicates.
# Note: PAM/sudo/systemd alerts spawned by an SSH session often omit data.srcip.
SOURCE_IP_MAP: dict[str, str] = {
    "windows-host": "192.168.56.1",
    "kali": "192.168.56.30",
}


@dataclass(frozen=True)
class ActivityWindow:
    activity_id: str
    start_utc: datetime
    end_utc: datetime
    source: str
    target: str
    label: str
    include_in_dataset: bool
    activity_type: str
    run: str
    split: str


def parse_wazuh_timestamp(ts_str: str) -> datetime:
    """Parse a Wazuh ISO-like timestamp with +HHMM/-HHMM/Z offset into UTC."""
    s = ts_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    else:
        s = OFFSET_RE.sub(r"\1\2:\3", s)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load_activities(csv_path: Path) -> list[ActivityWindow]:
    """Load activity windows from eval/activity_log.csv (all UTC)."""
    windows: list[ActivityWindow] = []
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            start = datetime.fromisoformat(row["start_utc"].strip()).replace(
                tzinfo=timezone.utc
            )
            end = datetime.fromisoformat(row["end_utc"].strip()).replace(
                tzinfo=timezone.utc
            )
            windows.append(
                ActivityWindow(
                    activity_id=row["activity_id"].strip(),
                    start_utc=start,
                    end_utc=end,
                    source=row["source"].strip(),
                    target=row["target"].strip(),
                    label=row["label"].strip(),
                    include_in_dataset=row["include_in_dataset"].strip().lower()
                    == "yes",
                    activity_type=row["activity_type"].strip(),
                    run=row["run"].strip(),
                    split=row["split"].strip(),
                )
            )
    return windows


def _source_matches(alert: dict, window: ActivityWindow) -> bool:
    """Check whether an alert's agent and srcip are compatible with window.source."""
    agent_name = (alert.get("agent") or {}).get("name", "")
    src_ip = (alert.get("data") or {}).get("srcip")

    if window.target and agent_name != window.target:
        return False

    if window.source == "setup":
        return False
    if window.source == window.target:
        return src_ip is None
    expected_ip = SOURCE_IP_MAP.get(window.source)
    if expected_ip is not None:
        return src_ip == expected_ip or src_ip is None
    return True


def _window_bounds(window: ActivityWindow) -> tuple[datetime, datetime]:
    """Return buffered (start, end) UTC bounds accounting for VM clock skew.

    Kali's clock was ~60s ahead of the Wazuh server/victim during Phase 2,
    so Kali-sourced windows use [-75s, +30s]. Victim/host windows use [-5s, +30s].
    """
    pre_sec = 75 if window.source == "kali" else 5
    post_sec = 30
    return (
        window.start_utc - timedelta(seconds=pre_sec),
        window.end_utc + timedelta(seconds=post_sec),
    )


def match_alert(
    alert: dict, alert_utc: datetime, windows: list[ActivityWindow]
) -> tuple[ActivityWindow | None, str]:
    """Match an alert to the best ActivityWindow, returning (window, match_type)."""
    exact_hits: list[ActivityWindow] = []
    buffered_hits: list[tuple[float, ActivityWindow]] = []

    for w in windows:
        if not w.include_in_dataset:
            continue
        if not _source_matches(alert, w):
            continue
        if w.start_utc <= alert_utc <= w.end_utc:
            exact_hits.append(w)
            continue
        b_start, b_end = _window_bounds(w)
        if b_start <= alert_utc <= b_end:
            mid = w.start_utc + (w.end_utc - w.start_utc) / 2
            dist = abs((alert_utc - mid).total_seconds())
            buffered_hits.append((dist, w))

    if exact_hits:
        # Prefer explicit srcip match if multiple exact windows overlap
        src_ip = (alert.get("data") or {}).get("srcip")
        for w in exact_hits:
            if src_ip and SOURCE_IP_MAP.get(w.source) == src_ip:
                return w, "exact"
        return exact_hits[0], "exact"

    if buffered_hits:
        buffered_hits.sort(key=lambda item: item[0])
        return buffered_hits[0][1], "buffered"

    return None, "unmatched"


def label_files(
    alert_paths: list[Path], activity_csv: Path, output_csv: Path
) -> dict[str, int]:
    """Label alerts from one or more JSONL files and write eval/alert_labels.csv."""
    windows = load_activities(activity_csv)
    seen_ids: set[str] = set()
    stats = {"total_lines": 0, "malformed": 0, "matched": 0, "unmatched": 0}

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "alert_id",
        "timestamp_utc",
        "source_file",
        "agent_name",
        "src_ip",
        "rule_id",
        "rule_level",
        "rule_description",
        "activity_id",
        "label",
        "activity_type",
        "split",
        "match_type",
    ]

    with output_csv.open("w", encoding="utf-8", newline="") as out_f:
        writer = csv.DictWriter(out_f, fieldnames=fieldnames)
        writer.writeheader()

        for path in alert_paths:
            if not path.exists():
                continue
            with path.open("r", encoding="utf-8") as in_f:
                for line in in_f:
                    raw = line.strip()
                    if not raw:
                        continue
                    stats["total_lines"] += 1
                    try:
                        alert = json.loads(raw)
                    except json.JSONDecodeError:
                        stats["malformed"] += 1
                        continue

                    alert_id = str(alert.get("id", ""))
                    if alert_id and alert_id in seen_ids:
                        continue
                    if alert_id:
                        seen_ids.add(alert_id)

                    ts_raw = alert.get("timestamp", "")
                    try:
                        alert_utc = parse_wazuh_timestamp(ts_raw)
                    except ValueError:
                        stats["malformed"] += 1
                        continue

                    win, match_type = match_alert(alert, alert_utc, windows)
                    if win is not None:
                        stats["matched"] += 1
                    else:
                        stats["unmatched"] += 1

                    rule = alert.get("rule") or {}
                    agent = alert.get("agent") or {}
                    data = alert.get("data") or {}

                    writer.writerow(
                        {
                            "alert_id": alert_id,
                            "timestamp_utc": alert_utc.isoformat(),
                            "source_file": path.name,
                            "agent_name": agent.get("name", ""),
                            "src_ip": data.get("srcip", ""),
                            "rule_id": str(rule.get("id", "")),
                            "rule_level": rule.get("level", ""),
                            "rule_description": rule.get("description", ""),
                            "activity_id": win.activity_id if win else "",
                            "label": win.label if win else "unmatched",
                            "activity_type": win.activity_type if win else "",
                            "split": win.split if win else "",
                            "match_type": match_type,
                        }
                    )
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Label Wazuh alerts using activity_log.csv")
    parser.add_argument(
        "--alerts",
        nargs="+",
        type=Path,
        default=[
            Path("data/raw/ossec-alerts-02.json"),
            Path("data/raw/alerts.json"),
        ],
    )
    parser.add_argument("--activities", type=Path, default=Path("eval/activity_log.csv"))
    parser.add_argument("--output", type=Path, default=Path("eval/alert_labels.csv"))
    args = parser.parse_args()

    stats = label_files(args.alerts, args.activities, args.output)
    print(
        f"Labeled {stats['total_lines']} lines "
        f"(malformed={stats['malformed']}, matched={stats['matched']}, "
        f"unmatched={stats['unmatched']}) -> {args.output}"
    )


if __name__ == "__main__":
    main()
