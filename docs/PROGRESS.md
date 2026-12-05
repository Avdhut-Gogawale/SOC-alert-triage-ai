## Before the final push (do not skip)
- [ ] git status is clean and tests pass (pytest -q)
- [ ] git ls-files .env prints nothing
- [ ] gitleaks scan of the whole history finds no keys
- [ ] data/raw/ and ledger.jsonl are not tracked
- [ ] .env.example is committed, .env is not
- [ ] README results table, LIMITATIONS.md and Related work are written
- [ ] Any key ever exposed has been revoked and regenerated
- [ ] Repo visibility switched to Public, About text and topics added

# Progress log

## Current status
- Phase: 11 completed (Docker + GitHub Actions CI ready; ready for Phase 12: README, LIMITATIONS, demo)
- Last tool used: Python 3.11.9, pytest, Docker/CI config
- Last commit: "Update progress log"

## Done
- [X] Phase 0: repo, venv, .env, .gitignore, pre-commit, README intro
- [X] Phase 1: lab (or dataset track)
- [X] Phase 2: data generated and labeled (`eval/label_alerts.py`, `eval/alert_labels.csv`)
- [X] Phase 3: ingest (`src/triage/ingest.py`, `tests/test_ingest.py`)
- [X] Phase 4: dedup (`src/triage/dedup.py`, `tests/test_dedup.py` — includes trailing session-teardown attachment)
- [X] Phase 5: allowlist (`src/triage/allowlist.py`, `config/allowlist.yaml`, `tests/test_allowlist.py`)
- [X] Phase 6: enrichment (`src/triage/enrich.py`, `config/assets.yaml`, `tests/test_enrich.py`)
- [X] Phase 7: scoring (`src/triage/score.py`, `config/scoring.yaml`, `tests/test_score.py`)
- [X] Phase 8: LLM layer (`src/triage/llm.py`, `tests/test_llm.py` — Groq `openai/gpt-oss-120b`, Ollama stub, record/replay)
- [X] Phase 9: routing and ledger (`src/triage/route.py`, `src/triage/ledger.py`, `src/triage/pipeline.py`, `tests/test_route_ledger_pipeline.py`)
- [X] Phase 10: evaluation (`eval/run_eval.py`, `eval/results.md`, `eval/replays/`, `tests/test_eval.py` — includes `Rules + LLM (replayed)` comparison)
- [X] Phase 11: Docker and CI (`Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`)
- [ ] Phase 12: README, LIMITATIONS.md, demo

## Next task
Proceed to Phase 12: complete `README.md` (architecture diagram, quick start, results table, AI usage & verification, related work), finalize `LIMITATIONS.md`, and prepare demo/LinkedIn notes.

## Decisions made
- (2026-12-03) `eval/label_alerts.py` normalizes mixed `+0000`/`+0530` Wazuh timestamps to UTC and uses a `[-75s, +30s]` clock-skew buffer for Kali-sourced windows (`[-5s, +30s]` for victim/host) to account for ~60s Kali clock lead.
- (2026-12-03) `web_scan` (`ATK005`, `ATK010`, `ATK015`) produced 0 Wazuh alerts despite `nikto` running (narrow `-Tuning 1,2,3` scan not hitting default Apache signatures) — documented as a known detection gap.
- (2026-12-03) LLM provider/SDK explicitly deferred until Phase 8.

## Open questions / problems
- (anything blocked, with the exact error)

## Hand-verified by me
- (what I checked manually, for example one scoring calculation)

## Notes for the next tool
- (anything the next session should know)