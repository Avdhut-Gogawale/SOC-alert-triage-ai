# SOC-alert-triage-ai

AI-assisted SOC alert triage pipeline for Wazuh alerts.

## Design Notes

- `Auto-suppressed` is intentionally unreachable on `victim-ubuntu` (`critical` asset criticality = `+15` points) — this is a deliberate design choice so critical assets are never silently closed.
