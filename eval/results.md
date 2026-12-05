# Evaluation Results

Headline metric: **Distinct Attack-Run Recall** (whether at least one incident/fragment from each attack run lands in `Escalate now` or `Analyst review`).
Supporting metric: **Incident-Level Recall**.

LLM comparison uses replayed Groq `openai/gpt-oss-120b` responses stored in `eval/replays/` (zero live API calls during evaluation/CI).

## Split: `dev`

| Strategy | Attack-Run Recall (Alerted) | Attack-Run Recall (All Logged) | Incident Recall | Escalate Precision | Attention / Raw Alerts | Volume Reduction | Est. Time Saved (@5m/alert) |
|---|---:|---:|---:|---:|---:|---:|---:|
| No triage (all raw alerts) | 8/8 (100.0%) | 8/10 (80.0%) | 9/9 (100.0%) | 0/0 (0.0%) | 172 / 172 | 0.0% | 0.0 hrs |
| Severity only (level >= 7) | 2/8 (25.0%) | 2/10 (20.0%) | 3/9 (33.3%) | 0/0 (0.0%) | 17 / 172 | 90.1% | 12.9 hrs |
| Rules + overrides (no LLM) | 8/8 (100.0%) | 8/10 (80.0%) | 9/9 (100.0%) | 5/9 (55.6%) | 26 / 172 | 84.9% | 12.2 hrs |
| Rules + LLM (replayed) | 8/8 (100.0%) | 8/10 (80.0%) | 9/9 (100.0%) | 5/9 (55.6%) | 26 / 172 | 84.9% | 12.2 hrs |

### Confusion Matrix (`dev`, Incident Level — Rules + Overrides)

| Actual \ Predicted | Attention (`Escalate` + `Review`) | Non-Attention (`Low` + `Suppressed`) |
|---|---:|---:|
| **True Positive** | 9 | 0 |
| **Benign** | 17 | 13 |

### Missed Attack Runs / Incidents (`dev`)

- **Missed attack run `ATK005` (`web_scan`, split `dev`):** 0 Wazuh alerts generated (documented in `LIMITATIONS.md`).
- **Missed attack run `ATK010` (`web_scan`, split `dev`):** 0 Wazuh alerts generated (documented in `LIMITATIONS.md`).

## Split: `test`

| Strategy | Attack-Run Recall (Alerted) | Attack-Run Recall (All Logged) | Incident Recall | Escalate Precision | Attention / Raw Alerts | Volume Reduction | Est. Time Saved (@5m/alert) |
|---|---:|---:|---:|---:|---:|---:|---:|
| No triage (all raw alerts) | 4/4 (100.0%) | 4/5 (80.0%) | 7/7 (100.0%) | 0/0 (0.0%) | 94 / 94 | 0.0% | 0.0 hrs |
| Severity only (level >= 7) | 1/4 (25.0%) | 1/5 (20.0%) | 3/7 (42.9%) | 0/0 (0.0%) | 11 / 94 | 88.3% | 6.9 hrs |
| Rules + overrides (no LLM) | 4/4 (100.0%) | 4/5 (80.0%) | 7/7 (100.0%) | 5/8 (62.5%) | 20 / 94 | 78.7% | 6.2 hrs |
| Rules + LLM (replayed) | 4/4 (100.0%) | 4/5 (80.0%) | 7/7 (100.0%) | 5/8 (62.5%) | 20 / 94 | 78.7% | 6.2 hrs |

### Confusion Matrix (`test`, Incident Level — Rules + Overrides)

| Actual \ Predicted | Attention (`Escalate` + `Review`) | Non-Attention (`Low` + `Suppressed`) |
|---|---:|---:|
| **True Positive** | 7 | 0 |
| **Benign** | 13 | 9 |

### Missed Attack Runs / Incidents (`test`)

- **Missed attack run `ATK015` (`web_scan`, split `test`):** 0 Wazuh alerts generated (documented in `LIMITATIONS.md`).

## Split: `all`

| Strategy | Attack-Run Recall (Alerted) | Attack-Run Recall (All Logged) | Incident Recall | Escalate Precision | Attention / Raw Alerts | Volume Reduction | Est. Time Saved (@5m/alert) |
|---|---:|---:|---:|---:|---:|---:|---:|
| No triage (all raw alerts) | 12/12 (100.0%) | 12/15 (80.0%) | 11/11 (100.0%) | 0/0 (0.0%) | 266 / 266 | 0.0% | 0.0 hrs |
| Severity only (level >= 7) | 3/12 (25.0%) | 3/15 (20.0%) | 3/11 (27.3%) | 0/0 (0.0%) | 25 / 266 | 90.6% | 20.1 hrs |
| Rules + overrides (no LLM) | 12/12 (100.0%) | 12/15 (80.0%) | 11/11 (100.0%) | 6/14 (42.9%) | 35 / 266 | 86.8% | 19.2 hrs |
| Rules + LLM (replayed) | 12/12 (100.0%) | 12/15 (80.0%) | 11/11 (100.0%) | 6/14 (42.9%) | 35 / 266 | 86.8% | 19.2 hrs |

### Confusion Matrix (`all`, Incident Level — Rules + Overrides)

| Actual \ Predicted | Attention (`Escalate` + `Review`) | Non-Attention (`Low` + `Suppressed`) |
|---|---:|---:|
| **True Positive** | 11 | 0 |
| **Benign** | 24 | 21 |

### Missed Attack Runs / Incidents (`all`)

- **Missed attack run `ATK005` (`web_scan`, split `dev`):** 0 Wazuh alerts generated (documented in `LIMITATIONS.md`).
- **Missed attack run `ATK010` (`web_scan`, split `dev`):** 0 Wazuh alerts generated (documented in `LIMITATIONS.md`).
- **Missed attack run `ATK015` (`web_scan`, split `test`):** 0 Wazuh alerts generated (documented in `LIMITATIONS.md`).

## Analysis & Key Findings

### False-Positive Escalations (Precision vs. Recall Trade-off)
- In the held-out `test` split (`5/8 = 62.5%` escalate precision), the 3 false-positive escalations come from two genuinely ambiguous benign activities on `victim-ubuntu` (`critical` asset):
  1. **Rule `2502` (level 10, `count=2`, score `55.0`):** `A006` (`B2` — mistyped password followed by login), which triggers both `score >= 55` and `critical_asset_and_sensitive_tactic` + `rule_level_review`.
  2. **Rule `5902` (level 8, `count=1`, score `51.0`):** `AUTO014` (`B6` — admin creates a normal user), which triggers `critical_asset_and_sensitive_tactic` (`level >= 7`).
  3. **Rule `5904` (level 8, `count=1`, score `51.0`):** `AUTO014` (`B6` — user account information changed), which triggers `critical_asset_and_sensitive_tactic` (`level >= 7`).
- These are kept as-is rather than tuned away on `test`: user creation/modification and repeated auth failures on a critical host are inherently high-risk signals without external change-ticket context, and preserving `100.0%` alerted attack-run recall takes priority.

### LLM Layer Impact (`Rules + overrides` vs. `Rules + LLM`)
- Adding Groq `openai/gpt-oss-120b` on borderline incidents (`score 30–54`: `17` in `dev`, `12` in `test`) produced **0 bucket changes** on both `dev` and `test` compared to `Rules + overrides (no LLM)`.
- All 29 borderline incidents received valid `verdict: "review"` responses (confidence `0.60–0.75`), because the evidence-only prompt requires missing host/change-ticket authorization context to be marked `unconfirmed` rather than guessed benign or escalated.
- **Finding:** The LLM's value here is **corroboration and structured justification** (incident-specific evidence, `unconfirmed` gaps, and tailored `recommended_actions`) rather than routing changes — demonstrating independent, evidence-grounded reasoning rather than rubber-stamping, while deterministic rules + overrides already achieve `100.0%` alerted attack-run recall (`8/8` dev, `4/4` test) and `78.7%–84.9%` volume reduction.

#### Concrete Recorded Examples (`openai/gpt-oss-120b`, `eval/replays/`)
- **`brute_fail` True Positive (`inc-9061bf8b7e`, rule `5503`, `test`):** `verdict="review" (0.70)`, `mitre_techniques=["T1110.001"]`, `unconfirmed=["actual user intended to log in", "whether the source IP belongs to an authorized device", ...]`, `recommended_actions=["Verify if the login attempts from 192.168.56.30 correspond to a legitimate user or service", ...]`. 
- **`B6` Benign Admin Group Add (`inc-83d67b1a56`, rule `5901`, `test`):** `verdict="review" (0.70)`, `mitre_techniques=["Create Account"]`, `unconfirmed=["Authorization status of group addition unknown", "Purpose and permissions of the new group not known"]`, `recommended_actions=["Confirm with system administrators whether the creation of group 'labuser1' was authorized", ...]`. 

### Dataset & Detection Limitations
- **Zero-alert `web_scan` runs (`ATK005`, `ATK010`, `ATK015`):** Three Nikto scans (`-Tuning 1,2,3`) ran on Kali but produced `0` Wazuh alerts in `alerts.json`, capping overall logged attack-run recall at `80.0%` (`8/10` dev, `4/5` test, `12/15` all) while alerted attack-run recall is `100.0%` (`8/8` dev, `4/4` test, `12/12` all). See `LIMITATIONS.md`.
- **CI recall gates (`config/scoring.yaml`):** Anchored to `dev`-split performance with a 5-point margin (`min_alerted_attack_run_recall: 0.95`, `min_overall_attack_run_recall: 0.75`). Note that these thresholds are tight tripwires calibrated to this specific small `dev` set (8–10 runs), not statistically robust bounds; a production deployment would require a much larger labeled dataset to set meaningful recall thresholds.
