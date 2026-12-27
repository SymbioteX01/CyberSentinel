# CyberSentinel Edge — D4 Predictive Threat Intelligence Feasibility Assessment

**Document Status:** Technical Feasibility & Data Readiness Gate (No Predictive Model Implemented)  
**Baseline Audited:** `origin/main` @ `26420ca` (`Merge pull request #13 from SymbioteX01/feat/d3-episode-correlation`; D1/PR #10, D1.1/PR #11, D2/PR #12, D3/PR #13 merged)  
**Explicit Decision:** **`NOT READY — MORE TEMPORAL DATA REQUIRED.`**

---

## Executive Summary

CyberSentinel Edge already possesses the operational pipeline (`UPLOAD → QUARANTINE → PG16 QUEUE → WORKER → SANDBOX → ZEEK/SURICATA → CNES → PARQUET → DUCKDB → D1/D2/D3 → INCIDENTS`) and reserve schema tables (`entity_window_states`, `escalation_scores`) required to host short-horizon (`15m` / `30m` / `60m`) probabilistic forecasting. However, a strict audit of local data, public benchmark datasets, schema constraints, and pipeline outputs shows that **no trustworthy temporal dataset or ground-truth escalation label corpus currently exists**:

1. **Zero operational episode/incident history:** No local SQLite/PostgreSQL database or historical Parquet telemetry exists on disk (`data/` and `ml/models/` contain only `.gitkeep`), and zero longitudinal `Episode → Incident` transitions have accumulated yet.
2. **Public benchmarks lack true adversary escalation & incident outcomes:** `TON_IoT`, `UNSW-NB15`, and cleaned `CICIDS2017` represent researcher-scheduled testbed runs or IXIA-synthesized traffic bursts — not multi-stage adversary progressions with independent human incident confirmations or severity escalation labels.
3. **`EntityWindowState` pipeline unpopulated:** While `entity_window_states` (`60`, `300`, `900`, `3600` seconds) exists in PostgreSQL schema `0001_initial_schema`, no production code path in `backend/app/` currently computes or writes causal window state snapshots.

Training or shipping an escalation forecaster before collecting genuine temporal telemetry would require fabricating transition targets or overfitting scheduled lab timestamps. D4.1 model training is therefore **gated on longitudinal telemetry collection**.

---

## 1. Temporal Data Inventory

Inspection of `C:/Users/Admin/Desktop/CyberSentinel` (`backend/app/ml/dataset_prep.py`, `backend/app/models/entities.py`, `docs/DATASET_RESEARCH.md`, and workspace storage):

| Data Source | Local Availability | Temporal Ordering Preserved | Host / Pair Identity (`src_ip`, `dst_ip`) | Outcome / Incident Labels | D4 Usability |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`TON_IoT` (`ton_iot`)** | Not provisioned locally | Partial (`ts` epoch if present; no guaranteed cross-capture chronology) | Stripped by `dataset_prep.py` before Parquet write (`_adapt_row_to_cnes`); `group_id` captures at most one ID | Static per-flow category (`type`); **no** `Incident` / severity progression labels | **Ineligible** for real escalation forecasting |
| **`UNSW-NB15` (`unsw_nb15`)** | Not provisioned locally | Two isolated synthetic captures (`16h`, `15h` via `stime`/`ltime`) | Stripped (`srcip`/`dstip`/`sport`/`dsport`) | IXIA synthetic tool profile (`attack_cat`); **no** causal escalation outcomes | **Ineligible** |
| **Cleaned `CICIDS2017` (`cicids2017_clean`)** | Not provisioned locally | Scripted fixed daily schedules (`Timestamp` strings fail `_parse_timestamp_epoch` strict ISO parser unless preprocessed) | Stripped (`src_ip`/`dst_ip`); attacker/victim IPs static per day | Day-scheduled attack labels (e.g., Tue Brute Force, Fri PM PortScan/DDoS); **no** organic host escalation | **Ineligible** (schedule memorization risk) |
| **Authorised Zeek / Suricata Telemetry (`IngestionJob` → `FlaggedEvent`)** | Pipeline ready; **0 captured datasets stored** | Yes (`ts_start_utc` preserved on `FlaggedEvent` & Parquet) | Preserved (`src_ip`, `dst_ip`, `dst_port`, `protocol`) | None natively unless linked chronologically with `Episode` & `Incident` outcomes | **Primary D4.1 target once longitudinal captures accumulate** |
| **Existing D3 `episodes` & `incidents` History** | Schema migrated (`0008`); **0 operational rows** | `window_start_utc`, `window_end_utc`, `timeline_json`, `Incident.created_at` | `entity_ip`, `dst_ip`, `dst_port`, `protocol`, `owner_id` | Human-confirmed `Incident` (`status`, `severity`, `incident_evidence_links`) | **Authoritative ground truth once populated across multi-week telemetry** |
| **`entity_window_states`** | Table defined (`0001`); **unpopulated** | Planned `[60, 300, 900, 3600]` windows | `entity_ip` | Aggregate counts (`flow_count`, `unique_dst_ips`, `unique_dst_ports`, `bytes_out`, `anomaly_count`) | Must be populated causally in worker before D4.1 feature extraction |

Additional pipeline observation in [`dataset_prep.py`](file:///C:/Users/Admin/Desktop/CyberSentinel/backend/app/ml/dataset_prep.py): `prepare_dataset(..., deduplicate=True)` drops exact `_feature_fingerprint` matches across time to avoid D1 flow leakage, which would erase real burst frequency/cadence needed by D4 temporal window counts unless a separate non-deduplicated temporal sequence stream is retained.

---

## 2. Prediction Problem & Label Feasibility Assessment

### 2.1 Candidate Target Formulations (`h ∈ {15m, 30m, 60m}` after cutoff `t₀`)

Given an active or open correlated `Episode` at observation cutoff $t_0$ (`status IN ('open', 'active')`, strictly excluding future information $> t_0$):

1. **T1 — Episode Progression to Independently Confirmed Incident:** Whether `ep.incident_id` is linked (or human-confirmed `Incident` created referencing `ep`) within $(t_0, t_0 + h]$.
   - *Epistemic Quality:* **High** — grounded in human analyst verification rather than auto-thresholding, provided labels reflect *independent* investigation outcomes rather than circular auto-promotion rules.
   - *Current Feasibility:* **Blocked** — `0` operational episodes/incidents exist; risk of circularity if analysts only promote episodes with high `max_confidence` unless validated by post-investigation confirmation (`status IN ('investigating', 'contained', 'resolved')`).
2. **T2 — Independent Severity Upgrade:** Increase in ordinal human-assessed severity rank (`Incident.severity` or adjudicated episode severity) over baseline at $t_0$ within $(t_0, t_0 + h]$.
   - *Current Feasibility:* **Blocked** — D3 `Episode.severity` is a deterministic monotonic function of `evidence_tier`, `max_confidence`, and `flow_count`; predicting deterministic D3 severity increases would merely forecast arrival of additional matching flows under D3's own formula rather than *independently assessed* risk escalation.
3. **T3 — Additional Correlated Malicious Activity Within Episode:** At least $k \ge 1$ new distinct `FlaggedEvent` detections (`is_duplicate_event=False`, `processing_status='completed'`) arriving in $(t_0, t_0 + h]$.
   - *Epistemic Quality:* **Moderate / Observed Continuation** — verifiable directly from future longitudinal `FlaggedEvent` timestamps without synthetic label assumptions, though continuation reflects persistent noisy scanners/DoS bursts just as often as genuine escalation. Useful strictly as a secondary activity-persistence signal, **not** an "attack escalation" proof.
   - *Current Feasibility:* **Requires longitudinal multi-hour host telemetry** (`0` captures currently on disk).
4. **T4 — Stage Progression (`RECONNAISSANCE` → `EXPLOIT_WEB` / `BRUTE_FORCE` / `BACKDOOR_MALWARE` / `EXFILTRATION` / `CONFIRMED_RULE_MATCH`) on Same Target or Host Pair:** New higher-consequence category observed in $(t_0, t_0 + h]$ on shared `(owner_id, dst_ip)` or `(owner_id, src_ip)`.
   - *Current Feasibility:* **Blocked on public benchmarks** (`CICIDS2017` day schedules & `UNSW-NB15` IXIA scripts fabricate artificial stage co-occurrences) and **blocked locally** until authorised multi-stage lab/red-team PCAP exercises or production longitudinal logs are recorded.

### 2.2 Observed vs. Inferred Escalation Boundary
- **Observed escalation:** Ground-truthed by recorded future timestamps from independent outcomes (e.g., red-team exercise chronology, confirmed `Incident` adjudication, or downstream Suricata rule hit after initial ML recon detection).
- **Inferred/fabricated escalation (Prohibited):** Heuristically relabeling static flows (`PortScan` followed by scheduled `DDoS` in `CICIDS2017`) or forecasting D3's deterministic `severity` formula as "threat escalation."

---

## 3. Data Leakage Analysis

Even after longitudinal telemetry is collected, D4 introduces seven acute temporal leakage hazards beyond D1's single-flow checks:

1. **Future Information Leakage (`[t - W, t]` Boundary Violation):** Computing `EntityWindowState`, episode `flow_count`, `reopen_count`, or `window_end_utc` after episode closure leaks $(t_0, t_{\text{end}}]$ statistics back into features at cutoff $t_0$. **Mitigation:** Feature extraction MUST evaluate strictly at explicit observation snapshot timestamp `t_0` using only rows with `ts_start_utc <= t_0` and `EpisodeDetection.linked_at <= t_0`.
2. **Episode-Level Train/Validation/Calibration/Test Contamination:** Splitting multiple time snapshots $(t_1, t_2, \dots)$ from the *same* `Episode` across train and test leaks episode outcome trajectory (identical hosts, ports, and baseline intensity). **Mitigation:** Group-by `(owner_id, episode_id)` AND `(owner_id, entity_ip)` / campaign cluster inside chronological block splits (`splitting.py`).
3. **Host & NAT Infrastructure Overlap:** Recurrent legitimate internal scanners/NAT gateways appearing in both train and future test windows bias priors for destination-heavy hosts. **Mitigation:** Disclose recurring-entity overlap metrics cleanly and evaluate strictly with **chronological host/capture embargo** (`>= horizon_minutes` + `embargo_minutes`, e.g., `>= 60m + 30m = 90m` blackout between splits so labels whose horizon $(t_0, t_0 + h]$ overlaps a split boundary cannot bridge train → test).
4. **Label Construction Horizon Leak (Right-Censoring):** An episode first seen 10 minutes before telemetry capture ends has an *unobserved* 60-minute outcome (`right-censored`), NOT a negative `y=0` label! Treating truncated windows as negative labels depresses calibration and biases late captures. **Mitigation:** Exclude observations where `t_0 + h > capture_end_utc`, or explicitly model right-censoring via discrete-time survival/hazard likelihoods.
5. **Decision/Queue-Delay Label Leakage:** Using `Incident.created_at` when an analyst only reviews queues on business mornings introduces human shift-timing artifacts into $(t_0, t_0 + h]$. **Mitigation:** Target observable telemetry progression or normalize evaluation windows accounting for SOC triage latency.
6. **Repeated Flow & Multi-Model Duplicate Inflation:** D1 can emit multiple `Detection` rows per `FlaggedEvent` (e.g., classifier + Isolation Forest). Feeding raw `detection_count` without separating `flow_count` vs `duplicate_event_count` leaks model-count deployment state into hazard predictions.
7. **Cross-Dataset Distribution & Schedule Artifacts:** Training on `CICIDS2017`/`TON_IoT` timestamps learns lab scheduler cadence rather than attacker pacing.

---

## 4. Candidate Modelling Approaches (CPU-First, Lean Architecture)

No deep sequence networks (LSTM/Transformer/GNN) are warranted given limited labelled episode sequences, 8 GB RAM / dual-core CPU constraints, and explainability requirements. Comparison of lightweight candidates for future D4.1:

| Candidate Approach | Mechanism & Inputs | Interpretability | Calibration & Imbalance Fit | Limitations | Recommendation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Naive Persistence / Base-Rate Baseline** | Constant historical hazard rate per `(current_stage, evidence_tier)` | Trivial baseline reference | Exact empirical base-rate benchmark | Ignores dynamics within episode (`flow_rate`, diversity, dwell) | **Mandatory benchmark floor** (all models must beat Brier & PR-AUC over this) |
| **Discrete-Time Logistic Hazard Model** | Per-bin hazard probability $\lambda(k \mid x_{t_0})$ across bins (e.g. `0-15m`, `15-30m`, `30-60m`) yielding $P(T \le h) = 1 - \prod_{k \le h}(1 - \lambda_k)$ | Direct log-odds coefficients + native handling of **right-censoring** | Strong proper-scoring calibration (`log-loss`, `Brier`), monotonic across horizons $15 \le 30 \le 60$ natively! | Linear in manual interaction terms | **Recommended Primary Baseline** once telemetry exists |
| **Markov Transition Matrix (+ Laplace/Dirichlet Smoothing)** | Empirical transition probabilities between canonical stages (`RECON`, `ANOMALY`, `SUSPICIOUS`, `RULE_MATCH`, `INCIDENT`) conditioned on `horizon_minutes` | Transparent transition table with exact support counts | Calibrated Bayesian credible intervals (`Beta` posterior bounds `[uncertainty_lower, uncertainty_upper]`) natively | Ignores continuous rate/diversity covariates; sparse transitions need shrinkage | **Recommended Companion Baseline** (explicitly aligned with `docs/ML_EVALUATION_STRATEGY.md` & `EscalationScore.uncertainty_lower/upper`) |
| **Logistic Regression (Direct Binary per Horizon)** | Separate L2-regularized classifiers for $15\text{m}, 30\text{m}, 60\text{m}$ with held-out `calib` Platt/Isotonic scaling | Direct SHAP `LinearExplainer` parity with D2 | Good under `class_weight='balanced'` + post-hoc recalibration | Can violate cross-horizon monotonicity ($P_{30} < P_{15}$) without isotonic constraint | Viable fixed-horizon baseline; inferior to discrete-time hazard on censored captures |
| **Random Forest Classifier** | Depth-bounded (`max_depth <= 10`, `n_jobs <= 2`) tree ensemble on snapshot features + `calib` sigmoid scaling | Exact TreeSHAP compatible with D2 | Captures non-linear rate/port interactions; prone to overconfidence without separate `calib` split | Higher variance & overfitting risk on small episode counts (`< 1,000` episodes) | Defer to D4.2 once `>= 1,000+` independent labelled episodes exist |

### False-Positive & Calibration Discipline
In a small-team edge SOC, uncalibrated high-probability forecasts create alert fatigue directly on top of D3 deduplication. Every candidate must minimize **Brier Score** and **ECE**, enforce `uncertainty_lower <= probability <= uncertainty_upper` (e.g., Wilson/Beta interval widened when stage support is sparse), and report **FPR at fixed recall (80%/90%)** plus **net analyst workload delta** over D3 episodes.

---

## 5. Proposed Evaluation Methodology (Zero Synthetic Accuracy Claims)

1. **Causal Snapshot Construction:** At historical evaluation cutoffs $t_0 \in \{5\text{m}, 15\text{m}, 30\text{m}, \dots\}$ after episode onset, construct feature vector $X(\le t_0)$ strictly from events with `ts_start_utc <= t_0` and verify no future episode counters or `Incident` mutations leak backward.
2. **Temporal + Group + Horizon Embargo Split:** Split distinct campaigns/episodes chronologically (`train` / `val` / `calib` / `test`) with `split_gap >= max_horizon + 30m` (`>= 90m` for `60m` forecasts). Exclude right-censored windows whose outcome period crosses into test or capture end unless evaluated via discrete-time hazard censoring loss.
3. **Mandatory Metrics (Extended `ModelEvaluation`):**
   - **Calibration & Proper Scoring:** Brier Score, Brier Skill Score relative to empirical base rate, Expected Calibration Error (ECE, 10 bins), reliability diagram residuals, and empirical interval coverage (`y in [uncertainty_lower, uncertainty_upper]`).
   - **Discrimination under Imbalance:** PR-AUC (primary), ROC-AUC (supplementary), Recall/Precision/F1 at validation-selected operating threshold, FPR, and cross-horizon monotonicity violation rate ($P_{15} \le P_{30} \le P_{60}$).
   - **Efficiency:** Single-episode forecast latency p50/p95 (`ms`) and peak heap RAM (`tracemalloc` + RSS) on 2C/4T CPU.
4. **Strict Anti-Fabrication Gate:** Any model evaluated on synthetic test fixtures remains permanently `approval_status='experimental'` (blocked from inference via D1.1 governance gates).

---

## 6. Versioned `escalation_v1` Contract, API & Data Architecture Proposal

### 6.1 Mapping Existing `EscalationScore` vs. Required `escalation_v1` Contract

Existing [`EscalationScore`](file:///C:/Users/Admin/Desktop/CyberSentinel/backend/app/models/entities.py#L496-L525) (`0001_initial_schema`) already includes:
`id`, `entity_ip`, `model_id` (FK `ml_models.id`), `evidence_tier` (`CHECK = 'PROBABILISTIC_FORECAST'`), `generated_at_utc`, `horizon_minutes` (`CHECK IN (15, 30, 60)`), `current_stage`, `next_stage_candidate`, `probability`, `uncertainty_lower`, `uncertainty_upper`, `supporting_episode_ids`, and `known_limitations`.

To satisfy full provenance, RBAC ownership, calibration traceability, and OOD abstention without increasing the **22-table** invariant, a future D4 Alembic migration (`0009_escalation_forecasting_d4`) should extend `escalation_scores` with:

- `episode_id` (`UUID`, FK `episodes.id ON DELETE CASCADE`, nullable-indexed) — direct link to the D3 episode being forecast
- `owner_id` (`UUID`, FK `users.id ON DELETE RESTRICT`, nullable-indexed) — tenant ownership parity with `episodes.owner_id`
- `forecast_schema_version` (`String(32)`, `'escalation_v1'`)
- `snapshot_cutoff_utc` (`DateTime(timezone=True)`) — exact causal feature cutoff $t_0 \le \text{generated\_at\_utc}$
- `target_definition` (`String(64)`) — e.g. `additional_malicious_activity`, `stage_progression`, `incident_confirmation`
- `model_version` (`String(32)`), `model_artifact_sha256` (`String(64)`)
- `calibration_metadata_json` (`JSONBCompat`: method, `calib_n`, `ece`, `brier_score`, empirical base rate)
- `evidence_provenance_json` (`JSONBCompat`: causal `entity_window_state_ids`, `feature_schema_version`, feature snapshot, right-censoring notes)
- `is_ood` (`Boolean`), `ood_reason` (`String(128) | None`), `processing_status` (`completed | ood_abstained | insufficient_history`)

Every serialized forecast MUST carry explicit `is_confirmed_incident = False`, `evidence_tier = "PROBABILISTIC_FORECAST"`, non-collapsed interval `[uncertainty_lower, uncertainty_upper]`, and explicit `known_limitations`.

### 6.2 Proposed Authenticated API Surface (`/api/v1/forecasts`, Deferred Until Data Readiness Met)
- `POST /api/v1/forecasts/run/{episode_id}` (`admin`, `analyst` owner-scoped): Validate `approved` + `active` `task_type='escalation'` model (`cs_ml_json_v1`, SHA-256 verified), construct strictly causal snapshot at `t_0`, evaluate bounded horizons `(15, 30, 60)`, enforce OOD gate, persist transactionally, and audit (`forecast_generated`).
- `GET /api/v1/forecasts` (`admin`, `analyst`, `auditor`): Paginated listing filtered by `episode_id`, `horizon_minutes`, `target_definition`, `is_ood`, scoped to `owner_id == user.id` for `analyst`.
- `GET /api/v1/forecasts/{forecast_id}` (`admin`, `analyst`, `auditor`): Object-ownership checked detail payload including calibration metadata, uncertainty interval, provenance, and `known_limitations`.

---

## 7. Resource & Infrastructure Assessment

- **Development Target Hardware:** Intel Core i3-5005U (2C/4T), `7.91 GB` RAM, zero GPU/CUDA, `n_jobs <= 2`.
- **Feasibility on Target Hardware:** **Highly favorable once data exists.** Discrete-time logistic hazard models and smoothed Markov transition tables operate purely in NumPy (`< 100 KB` JSON artifacts, sub-millisecond inference per episode, zero deep-learning or GPU libraries, zero Redis/Kafka required).
- **Primary Bottleneck:** Avoiding full-history scans when computing `entity_window_states`. `worker` / correlation batching must maintain bounded rolling causal aggregates incrementally into PostgreSQL `entity_window_states` (matching existing `CHECK (window_seconds IN (60, 300, 900, 3600))`) using DuckDB/SQL window queries bounded per `ingestion_job`.

---

## 8. Security & Governance Requirements

1. **Epistemic Non-Confirmation Rule:** `PROBABILISTIC_FORECAST` outputs (`escalation_scores`) must NEVER automatically create `Incident` records, bypass human approval gates (`response_recommendations`), or upgrade D3 `Episode.evidence_tier` to `CONFIRMED_RULE_MATCH`.
2. **Model Registry & Artifact Parity:** Reuse D1/D1.1 `MLModel` governance (`task_type = 'escalation'`, `cs_ml_json_v1` JSON serialization, zero `pickle`/`joblib`, explicit admin approval only from `validated`, SHA-256 + active-state `FOR UPDATE` re-verification before commit). Models trained on synthetic test fixtures remain permanently `experimental`.
3. **RBAC & Object-Level Tenant Isolation:** Mirror D2/D3 rules: `analyst` scoped strictly to owned episodes/entities (`owner_id`), `auditor` strictly read-only, fail-closed `403` + `audit_logs` denial recording, IP/telemetry excluded from audit detail payloads.
4. **PostgreSQL 16 Verification:** Any future `0009` migration and concurrent `/api/v1/forecasts` endpoint must pass native GitHub Actions PostgreSQL 16 upgrade/downgrade parity, check-constraint, and race tests before review.

---

## 9. Explicit Recommendation & Pre-D4.1 Unblock Checklist

### Final Recommendation: **`NOT READY — MORE TEMPORAL DATA REQUIRED.`**

#### Concrete Prerequisites to Reach `READY FOR D4.1 IMPLEMENTATION`
1. **Provision Real Longitudinal Multi-Stage Telemetry:** Capture or ingest authorised multi-hour/multi-day Zeek + Suricata telemetry (or controlled multi-stage red-team lab exercises with documented ground-truth attack timelines and victim host transitions) preserving real timestamps and host pair identities outside Git.
2. **Populate Causal `entity_window_states`:** Implement incremental causal window aggregation (`60s`, `300s`, `900s`, `3600s`) inside the processing/correlation pipeline so historical state trajectories exist cleanly with snapshot timestamps `t_0`.
3. **Accumulate Ground-Truth Escalation Outcomes:** Retain sufficient non-censored D3 `episodes` (covering both escalated/confirmed `incidents` and non-escalating benign/quiescent episodes) split cleanly with `horizon + 30m` chronological embargoes before evaluating candidate discrete-time hazard or Markov baselines.
