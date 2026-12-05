"""Phase 9: End-to-end SOC alert triage pipeline orchestration and CLI."""

from __future__ import annotations

import argparse
import hashlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from triage.allowlist import evaluate_allowlist, load_allowlist
from triage.dedup import DEFAULT_DEDUP_WINDOW_SECONDS, Incident, deduplicate_alerts
from triage.enrich import EnrichmentCache, EnrichmentResult, enrich_incident, load_assets
from triage.ingest import ingest_files
from triage.ledger import build_ledger_entry, sample_auto_suppressed, write_ledger
from triage.route import (
    LLMVerdictInput,
    RoutingDecision,
    error_routing_decision,
    route_incident,
    write_escalate_report,
)
from triage.score import ScoringResult, load_scoring_config, score_incident

PIPELINE_VERSION = "0.9.0"

AnalyzerFn = Callable[
    [Incident, EnrichmentResult, ScoringResult],
    tuple[LLMVerdictInput, dict[str, Any]],
]


@dataclass
class PipelineResult:
    """Summary and outputs of a pipeline run."""

    total_lines: int
    malformed_lines: int
    incident_count: int
    bucket_counts: dict[str, int] = field(default_factory=dict)
    decisions: list[RoutingDecision] = field(default_factory=list)
    report_paths: list[Path] = field(default_factory=list)
    error_count: int = 0


def compute_config_hash(config_paths: Iterable[Path]) -> str:
    """Compute a deterministic SHA-256 hash over configuration files."""
    hasher = hashlib.sha256()
    for path in sorted(Path(p) for p in config_paths):
        hasher.update(path.name.encode("utf-8"))
        hasher.update(path.read_bytes())
    return hasher.hexdigest()[:16]


def run_pipeline(
    alert_paths: Iterable[Path],
    *,
    config_dir: Path = Path("config"),
    ledger_path: Path = Path("ledger.jsonl"),
    reports_dir: Path | None = None,
    cache_db_path: Path | None = None,
    analyzer: AnalyzerFn | None = None,
    window_seconds: int = DEFAULT_DEDUP_WINDOW_SECONDS,
) -> PipelineResult:
    """Execute ingest -> dedup -> allowlist -> enrich -> score -> route -> ledger."""
    allowlist_path = config_dir / "allowlist.yaml"
    assets_path = config_dir / "assets.yaml"
    scoring_path = config_dir / "scoring.yaml"

    allow_rules = load_allowlist(allowlist_path)
    asset_cfg = load_assets(assets_path)
    score_cfg = load_scoring_config(scoring_path)
    cfg_hash = compute_config_hash([allowlist_path, assets_path, scoring_path])
    cache = EnrichmentCache(cache_db_path) if cache_db_path is not None else None

    ingest_res = ingest_files(alert_paths)
    incidents = deduplicate_alerts(ingest_res.alerts, window_seconds=window_seconds)

    entries = []
    decisions: list[RoutingDecision] = []
    report_paths: list[Path] = []
    bucket_counts: Counter[str] = Counter()
    error_count = 0

    for inc in incidents:
        allow_dec = None
        enr_res = None
        score_res = None
        llm_verdict = None
        llm_details = None

        try:
            allow_dec = evaluate_allowlist(inc, allow_rules)
            enr_res = enrich_incident(inc, asset_cfg, cache=cache)
            score_res = score_incident(inc, enr_res, allow_dec, score_cfg)

            if score_res.is_borderline and analyzer is not None:
                llm_verdict, llm_details = analyzer(inc, enr_res, score_res)

            decision = route_incident(inc, score_res, llm_verdict=llm_verdict)
            if decision.bucket == "escalate" and reports_dir is not None:
                report_paths.append(
                    write_escalate_report(
                        reports_dir, inc, enr_res, score_res, decision, llm_verdict
                    )
                )
        except Exception as exc:
            error_count += 1
            decision = error_routing_decision(inc, str(exc))

        decisions.append(decision)
        bucket_counts[decision.bucket] += 1
        entries.append(
            build_ledger_entry(
                incident=inc,
                decision=decision,
                pipeline_version=PIPELINE_VERSION,
                config_hash=cfg_hash,
                allowlist=allow_dec,
                enrichment=enr_res,
                scoring=score_res,
                llm_details=llm_details,
            )
        )

    write_ledger(entries, ledger_path)
    return PipelineResult(
        total_lines=ingest_res.total_lines,
        malformed_lines=ingest_res.malformed_count,
        incident_count=len(incidents),
        bucket_counts=dict(bucket_counts),
        decisions=decisions,
        report_paths=report_paths,
        error_count=error_count,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SOC alert triage pipeline")
    parser.add_argument("--alerts", nargs="+", type=Path, help="Wazuh JSONL alert files")
    parser.add_argument("--config-dir", type=Path, default=Path("config"))
    parser.add_argument("--ledger", type=Path, default=Path("ledger.jsonl"))
    parser.add_argument("--reports-dir", type=Path, default=None)
    parser.add_argument("--cache-db", type=Path, default=Path(".cache/enrichment.sqlite"))
    parser.add_argument(
        "--sample-suppressed",
        type=Path,
        default=None,
        help="Export a 10%% random sample of Auto-suppressed entries from --ledger",
    )
    args = parser.parse_args()

    if args.sample_suppressed is not None:
        sampled = sample_auto_suppressed(args.ledger, output_path=args.sample_suppressed)
        print(f"Exported {len(sampled)} sampled auto_suppressed entries -> {args.sample_suppressed}")
        return

    if not args.alerts:
        parser.error("--alerts is required unless --sample-suppressed is set")

    result = run_pipeline(
        args.alerts,
        config_dir=args.config_dir,
        ledger_path=args.ledger,
        reports_dir=args.reports_dir,
        cache_db_path=args.cache_db,
    )
    print(
        f"Processed {result.total_lines} lines (malformed={result.malformed_lines}) "
        f"-> {result.incident_count} incidents | buckets={result.bucket_counts} | "
        f"errors={result.error_count}"
    )


if __name__ == "__main__":
    main()
