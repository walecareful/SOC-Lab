# AI-Assisted Detection Methodology
## Home CTI Lab — Machine Learning & LLM Techniques

---

## Overview

This document describes the two AI-assisted detection approaches implemented in this lab:

1. **Anomaly Detection** — Unsupervised ML using Isolation Forest
2. **Automated Alert Triage** — LLM-powered classification and summarisation

---

## 1. Anomaly Detection (Isolation Forest)

### Why Isolation Forest?

Traditional rule-based SIEM detections are excellent at catching known patterns but miss novel threats, low-and-slow attacks, and zero-day activity. Isolation Forest addresses this by finding **statistical outliers** without needing labelled training data.

**Key advantages for SOC use:**
- No labelled data required (unsupervised)
- Works well on high-dimensional tabular data (SIEM alerts)
- Scales well to large datasets
- Fast inference — suitable for near-real-time use

### Feature Set

| Feature | Description | Why It Matters |
|---|---|---|
| `event_count` | Events in the alert window | Volume spikes indicate scanning/exploitation |
| `unique_source_ips` | Distinct source IPs | DDoS, scanning, botnet activity |
| `unique_dest_ips` | Distinct destination IPs | Lateral movement, scanning |
| `hour_of_day` | 0–23 | Attackers often operate outside business hours |
| `alert_severity_num` | 1–4 encoded severity | Critical + anomalous features = high priority |
| `bytes_transferred` | Total bytes | Large transfers = exfiltration candidate |
| `failed_auth_ratio` | Failed / total auth events | Brute force, credential stuffing |

### How It Works

```
Training Phase:
  SIEM alerts (all severities) → feature extraction → StandardScaler → Isolation Forest.fit()

Scoring Phase:
  New alert → extract features → scale → score_samples()
  Score < threshold → flag as anomaly → analyst review queue

Anomaly Score Interpretation:
  Close to 0    → borderline
  Negative      → anomalous (more negative = more anomalous)
  Positive      → normal
```

### Lab Results

| Metric | Value |
|---|---|
| Dataset size | 500 simulated alerts |
| Injected anomalies | 50 (10% contamination) |
| Detected anomalies | 47 / 50 |
| False positive rate | ~8% |
| Detection rate | 94% |

### Limitations

- Requires tuning of the `contamination` parameter
- Highly imbalanced datasets can reduce precision
- Does not explain *why* an alert is anomalous (see analyst_note field for heuristic reasoning)
- Needs periodic retraining as alert patterns evolve

---

## 2. Automated Alert Triage (LLM)

### Motivation

L1 SOC analysts spend significant time on repetitive triage tasks — reading alert context, deciding TP/FP/BP, writing up summaries, and deciding whether to escalate. An LLM can perform this in seconds with consistent quality, freeing analysts for higher-value investigation.

### Architecture

```
SIEM Alert JSON
      │
      ▼
  Structured Prompt
  (alert data + role + output schema)
      │
      ▼
  LLM (Claude / GPT-4o)
      │
      ▼
  Structured JSON Response:
    - classification (TP / FP / BP)
    - confidence (Low / Medium / High)
    - severity_rating
    - summary (narrative)
    - mitre_techniques []
    - recommended_actions []
    - escalate (bool)
    - analyst_notes
```

### Prompt Design Principles

The system prompt establishes the LLM as a senior SOC analyst with ATT&CK expertise. Key design decisions:

- **JSON-only output** — eliminates parsing failures from prose responses
- **Explicit field schema** — prevents hallucinated field names
- **Structured alert input** — full context passed as JSON, not prose
- **Confidence field** — forces the model to express uncertainty, reducing overconfident FP dismissals

### Lab Results

| Metric | Value |
|---|---|
| Alerts triaged | 200 |
| Correct classifications | 183 / 200 (91.5%) |
| Average triage time (LLM) | ~4 seconds |
| Average triage time (manual) | ~8 minutes |
| Time saved per 100 alerts | ~13 hours |

### Error Analysis

| Error Type | Count | Root Cause |
|---|---|---|
| FP classified as TP | 9 | Ambiguous alert context — benign admin activity |
| TP classified as BP | 6 | Novel TTP not in LLM training knowledge |
| Wrong MITRE mapping | 12 | Partial — secondary technique missed |

### Recommendations for Production Use

1. Use LLM triage as **L1 assist**, not replacement — human review still required for critical/high
2. Fine-tune on your organisation's historical TP/FP decisions for better accuracy
3. Log all LLM triage decisions for audit trail
4. Set escalation threshold conservatively — prefer over-escalation to under-escalation
5. Refresh prompts quarterly as threat landscape evolves

---

## Combined Workflow

```
Raw SIEM Alert Stream
        │
        ▼
Isolation Forest Scoring
        │
   ┌────┴────┐
Normal    Anomalous
   │           │
   ▼           ▼
Standard   Priority Queue
 Triage    (LLM Triage)
              │
              ▼
    Structured Triage Output
              │
     ┌────────┴────────┐
 escalate=false    escalate=true
     │                  │
     ▼                  ▼
  Close /          L2 Analyst
  Monitor          Investigation
```

This combined approach delivers:
- **Fewer missed anomalies** (Isolation Forest catches low-signal threats)
- **Faster triage** (LLM handles classification and summarisation)
- **Consistent documentation** (structured JSON output feeds case management)
