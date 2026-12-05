"""Phase 9: Decision ledger (JSONL) and 10% Auto-suppressed human-review sampling."""

from __future__ import annotations

import json
import math
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from pydantic import BaseModel, Field

from triage.allowlist import AllowlistDecision
from triage.dedup import Incident
from triage.enrich import EnrichmentResult
from triage.route import RoutingDecision
from triage.score import ScoreBreakdown, ScoringResult


class LedgerEntry(BaseModel):
    """Audit record written as one JSON line per processed incident."""

    incident_id: str
    processed_at: datetime
    alert_ids: list[str] = Field(default_factory=list)
    dedup_key: list[str | None]
    count: int
    allowlist_match: dict[str, Any]
    enrichment: dict[str, Any]
    score_breakdown: dict[str, Any]
    overrides_triggered: list[str] = Field(default_factory=list)
    llm_details: dict[str, Any] | None = None
    final_bucket: str
    final_bucket_label: str
    reason: str
    pipeline_version: str
    config_hash: str


def build_ledger_entry(
    *,
    incident: Incident,
    decision: RoutingDecision,
    pipeline_version: str,
    config_hash: str,
    allowlist: AllowlistDecision | None = None,
    enrichment: EnrichmentResult | None = None,
    scoring: ScoringResult | None = None,
    llm_details: dict[str, Any] | None = None,
    processed_at: datetime | None = None,
) -> LedgerEntry:
    """Construct a LedgerEntry for a normal or error-fallback incident."""
    ts = processed_at or datetime.now(timezone.utc)
    al_dict = (
        allowlist.model_dump()
        if allowlist is not None
        else {"matched": False, "matched_rule_ids": [], "reasons": []}
    )
    enr_dict = (
        enrichment.model_dump()
        if enrichment is not None
        else {"status": "unavailable"}
    )
    sb_dict = (
        scoring.breakdown.model_dump()
        if scoring is not None
        else ScoreBreakdown().model_dump()
    )
    overrides = scoring.overrides_triggered if scoring is not None else []

    return LedgerEntry(
        incident_id=incident.incident_id,
        processed_at=ts,
        alert_ids=incident.alert_ids,
        dedup_key=[incident.dedup_key[0], incident.dedup_key[1], incident.dedup_key[2]],
        count=incident.count,
        allowlist_match=al_dict,
        enrichment=enr_dict,
        score_breakdown=sb_dict,
        overrides_triggered=overrides,
        llm_details=llm_details,
        final_bucket=decision.bucket,
        final_bucket_label=decision.bucket_label,
        reason=decision.reason,
        pipeline_version=pipeline_version,
        config_hash=config_hash,
    )


def write_ledger(entries: Iterable[LedgerEntry], ledger_path: Path) -> int:
    """Write LedgerEntry records as JSONL, returning the number of lines written."""
    path = Path(ledger_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as f:
        for entry in entries:
            f.write(entry.model_dump_json() + "\n")
            count += 1
    return count


def sample_auto_suppressed(
    ledger_path: Path,
    output_path: Path | None = None,
    fraction: float = 0.10,
    seed: int | None = None,
) -> list[dict[str, Any]]:
    """Export a random sample (default 10%) of Auto-suppressed incidents for review."""
    if not (0.0 < fraction <= 1.0):
        raise ValueError("fraction must be in (0.0, 1.0]")

    suppressed: list[dict[str, Any]] = []
    with Path(ledger_path).open("r", encoding="utf-8") as f:
        for line in f:
            raw = line.strip()
            if not raw:
                continue
            row = json.loads(raw)
            if row.get("final_bucket") == "auto_suppressed":
                suppressed.append(row)

    if not suppressed:
        if output_path is not None:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(output_path).write_text("", encoding="utf-8")
        return []

    sample_size = min(len(suppressed), max(1, math.ceil(len(suppressed) * fraction)))
    rng = random.Random(seed)  # nosec B311 - non-cryptographic 10% sampling for human review
    sampled = rng.sample(suppressed, sample_size)

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8") as f:
            for item in sampled:
                f.write(json.dumps(item) + "\n")

    return sampled
