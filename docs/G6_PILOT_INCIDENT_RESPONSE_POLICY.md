# CyberSentinel Edge — G6.3 Pilot Incident Response Policy

## 1. Mandatory Epistemic Tier Discipline
Analysts must **never** treat ML outputs as confirmed compromise:
- **`CONFIRMED_RULE_MATCH`** — Deterministic signature/rule match; still verify host context before action.
- **`ML_SUSPICIOUS_CLASSIFICATION`** — Probabilistic indicator requiring analyst corroboration.
- **`ANOMALY_REQUIRES_INVESTIGATION`** — Statistical deviation only; high false-positive potential.
- **`PROBABILISTIC_FORECAST`** — Advisory escalation estimate (unavailable without validated training data).
- **`OUT_OF_DISTRIBUTION`** — Input differs from training distribution; do not rely on model score.

## 2. Human-in-the-Loop Workflow
`DETECT → TRIAGE → EVIDENCE REVIEW → INCIDENT → RECOMMENDATION → EXPLICIT HUMAN APPROVAL → MANUAL ACTION → AUDIT`
- Every response action requires explicit approval inside `Incidents & Decisions` (recorded in append-only `audit_logs`).
- CyberSentinel Edge performs **zero** autonomous destructive responses.

## 3. Escalation Ladder
1. **Low / Informational:** Record analyst note and monitor during routine review.
2. **Medium:** Open/assign incident, inspect flow evidence and threat-intel context, notify Named Admin within 1 business day.
3. **High / Suspected Active Compromise:** Escalate immediately to Named Admin and Pilot Sponsor; execute organisation's own incident-response playbook manually.
