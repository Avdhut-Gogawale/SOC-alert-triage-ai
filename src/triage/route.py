"""Phase 9: Incident routing, safety-floor enforcement, and escalation report generation."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from triage.dedup import Incident
from triage.enrich import EnrichmentResult
from triage.score import Bucket, ScoringResult, max_bucket

BUCKET_LABELS: dict[Bucket, str] = {
    "escalate": "Escalate now",
    "review": "Analyst review",
    "low_priority": "Low priority",
    "auto_suppressed": "Auto-suppressed",
}


class LLMVerdictInput(BaseModel):
    """Minimal validated LLM verdict shape accepted by the router (Phase 8)."""

    verdict: Literal["escalate", "review", "likely_benign"]
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_techniques: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    unconfirmed: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)


class RoutingDecision(BaseModel):
    """Final routing decision for a single incident."""

    incident_id: str
    bucket: Bucket
    bucket_label: str
    reason: str
    error: str | None = None


def route_incident(
    incident: Incident,
    scoring: ScoringResult,
    llm_verdict: LLMVerdictInput | None = None,
    llm_confidence_min: float = 0.6,
) -> RoutingDecision:
    """Route an incident to one of four buckets while enforcing all safety floors."""
    bucket: Bucket = scoring.effective_bucket
    reasons: list[str] = [f"score={scoring.breakdown.total}"]

    if scoring.overrides_triggered:
        reasons.append("overrides=" + ",".join(scoring.overrides_triggered))

    if llm_verdict is not None:
        if llm_verdict.confidence < llm_confidence_min:
            proposed: Bucket = "review"
            reasons.append(f"llm_low_confidence={llm_verdict.confidence:.2f}")
        elif llm_verdict.verdict == "escalate":
            proposed = "escalate"
            reasons.append("llm_verdict=escalate")
        elif llm_verdict.verdict == "likely_benign":
            # LLM can NEVER move an incident to auto_suppressed.
            proposed = "low_priority"
            reasons.append("llm_verdict=likely_benign")
        else:
            proposed = "review"
            reasons.append("llm_verdict=review")

        if scoring.floor_bucket is not None:
            bucket = max_bucket(proposed, scoring.floor_bucket)
        else:
            bucket = proposed
    elif bucket == "auto_suppressed" and not scoring.auto_suppress_eligible:
        bucket = "low_priority"
        reasons.append("auto_suppress_blocked")

    return RoutingDecision(
        incident_id=incident.incident_id,
        bucket=bucket,
        bucket_label=BUCKET_LABELS[bucket],
        reason="; ".join(reasons),
    )


def error_routing_decision(incident: Incident, error_message: str) -> RoutingDecision:
    """Safety fallback: any pipeline error routes the incident to Analyst review."""
    return RoutingDecision(
        incident_id=incident.incident_id,
        bucket="review",
        bucket_label=BUCKET_LABELS["review"],
        reason=f"pipeline_error: {error_message}",
        error=error_message,
    )


def render_escalate_report(
    incident: Incident,
    enrichment: EnrichmentResult,
    scoring: ScoringResult,
    decision: RoutingDecision,
    llm_verdict: LLMVerdictInput | None = None,
) -> str:
    """Generate a concise markdown incident report for an Escalate now incident."""
    mitre_str = ", ".join(incident.mitre_ids) if incident.mitre_ids else "None mapped"
    tactics_str = ", ".join(incident.mitre_tactics) if incident.mitre_tactics else "None"
    users_str = ", ".join(incident.users) if incident.users else "Unknown"
    overrides_str = (
        ", ".join(scoring.overrides_triggered) if scoring.overrides_triggered else "None"
    )
    next_steps = (
        llm_verdict.recommended_actions
        if llm_verdict and llm_verdict.recommended_actions
        else [
            f"Verify activity on host `{incident.agent_name}` around `{incident.first_seen.isoformat()}`.",
            f"Check source IP `{incident.src_ip or 'N/A'}` and user(s) `{users_str}` for unauthorized access.",
            "Contain compromised account/host if malicious activity is confirmed.",
        ]
    )
    steps_md = "\n".join(f"- {step}" for step in next_steps)

    return (
        f"# Escalation Report: {incident.incident_id}\n\n"
        f"## What Happened\n"
        f"- **Rule:** `{incident.rule_id}` (max level `{incident.highest_rule_level}`) — {incident.description or 'N/A'}\n"
        f"- **Host:** `{incident.agent_name}` (criticality: `{enrichment.asset_criticality}`)\n"
        f"- **Source IP:** `{incident.src_ip or 'N/A'}` | **User(s):** `{users_str}`\n"
        f"- **Window:** `{incident.first_seen.isoformat()}` to `{incident.last_seen.isoformat()}` (`{incident.count}` alerts)\n\n"
        f"## Evidence\n"
        f"- **Score:** `{scoring.breakdown.total}` (`{decision.reason}`)\n"
        f"- **Overrides triggered:** `{overrides_str}`\n"
        f"- **Enrichment status:** `{enrichment.status}` (max VT malicious: `{enrichment.max_vt_malicious}`, max AbuseIPDB: `{enrichment.max_abuse_score}`)\n"
        f"- **Sample log:** `{incident.sample_full_log[:240]}`\n\n"
        f"## MITRE Mapping\n"
        f"- **IDs:** {mitre_str}\n"
        f"- **Tactics:** {tactics_str}\n\n"
        f"## Recommended Next Steps\n"
        f"{steps_md}\n"
    )


def write_escalate_report(
    reports_dir: Path,
    incident: Incident,
    enrichment: EnrichmentResult,
    scoring: ScoringResult,
    decision: RoutingDecision,
    llm_verdict: LLMVerdictInput | None = None,
) -> Path:
    """Write an escalation markdown report and return its file path."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    report_path = reports_dir / f"{incident.incident_id}.md"
    report_path.write_text(
        render_escalate_report(incident, enrichment, scoring, decision, llm_verdict),
        encoding="utf-8",
    )
    return report_path
