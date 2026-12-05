"""Phase 5: Config-driven allowlist matching (tags likely noise, never suppresses alone)."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Iterable

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from triage.dedup import Incident


class AllowlistMatch(BaseModel):
    """Criteria that must all match for an allowlist rule to trigger."""

    src_ip: str | None = None
    agent_name: str | None = None
    rule_ids: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)

    @field_validator("rule_ids", mode="before")
    @classmethod
    def _coerce_rule_ids(cls, value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, (list, tuple)):
            return [str(v) for v in value if v is not None and str(v) != ""]
        return [str(value)]

    @model_validator(mode="after")
    def _require_at_least_one_criterion(self) -> AllowlistMatch:
        if not (self.src_ip or self.agent_name or self.rule_ids or self.users):
            raise ValueError("Allowlist match must specify at least one criterion")
        return self


class AllowlistRule(BaseModel):
    """Validated allowlist rule requiring both reason and owner."""

    id: str
    match: AllowlistMatch
    reason: str
    owner: str
    review_date: date

    @field_validator("id", "reason", "owner")
    @classmethod
    def _require_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field must be non-empty")
        return cleaned


class AllowlistDecision(BaseModel):
    """Result of evaluating an incident against allowlist rules."""

    matched: bool = False
    matched_rule_ids: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)


def load_allowlist(path: Path) -> list[AllowlistRule]:
    """Load and validate allowlist rules from a YAML file."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not data:
        return []
    raw_rules = data.get("rules", data) if isinstance(data, dict) else data
    if not isinstance(raw_rules, list):
        raise ValueError("Allowlist YAML must contain a list of rules")
    return [AllowlistRule.model_validate(item) for item in raw_rules]


def _rule_matches_incident(rule: AllowlistRule, incident: Incident) -> bool:
    m = rule.match
    if m.src_ip is not None and incident.src_ip != m.src_ip:
        return False
    if m.agent_name is not None and incident.agent_name != m.agent_name:
        return False
    if m.rule_ids and incident.rule_id not in m.rule_ids:
        return False
    if m.users and not any(u in m.users for u in incident.users):
        return False
    return True


def evaluate_allowlist(
    incident: Incident, rules: Iterable[AllowlistRule]
) -> AllowlistDecision:
    """Evaluate an incident against allowlist rules without suppressing it."""
    matched_ids: list[str] = []
    reasons: list[str] = []
    for rule in rules:
        if _rule_matches_incident(rule, incident):
            matched_ids.append(rule.id)
            reasons.append(rule.reason)
    return AllowlistDecision(
        matched=bool(matched_ids),
        matched_rule_ids=matched_ids,
        reasons=reasons,
    )
