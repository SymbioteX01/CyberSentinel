# CyberSentinel Edge — Dataset Research & Acquisition Plan (v2.0)

**Document Version:** v2.0 (Lean, Secure, Edge-First Architecture)  
**Last Updated:** 2026-12-22

---

## 1. Storage, Versioning & Verified Hardware Constraints

- **No DVC in MVP:** Raw datasets remain strictly outside Git (`ml/datasets/raw/` is `.gitignore`d). Provenance uses lightweight deterministic **SHA-256 `manifest.json`** files registered in PostgreSQL `datasets`.
- **Verified Local Host (2026-12-22):** Windows 10 Pro, `7.91 GB` RAM, Intel i3-5005U (2C/4T), no NVIDIA GPU/CUDA, **`43.94 GB` free SSD**.
- **Target Workstation (Unverified):** Windows 11, `16 GB` RAM, `512 GB` SSD, optional GPU.
- **Chunking Rule:** Never load full raw CSVs naively into pandas. Stream in `100k`-row chunks into `float32`/`int32` **Apache Parquet** partitions (`data/parquet/`), keeping local dev cache `<= 2 GB`.

---

## 2. MVP Dataset Stack (Approved v2.0)

| Priority | Dataset | Source / License | Extractor Tool | Local Footprint | Known Flaws & Required Mitigation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1 (Primary)** | **`TON_IoT` (Network CSV / Zeek)** | UNSW Canberra (2020), **CC BY 4.0** | Zeek + Argus (44 cols) | ~30 MB core CSV (`~211k` rows) | Rare classes (`MITM`, `ransomware`) tied to static lab ports; **no `iat_std`, `pkt_len_std`, or per-flag counts**. Restrict to `cnes_v1_minimal` / `cnes_v1_unidir`. |
| **2 (Primary)** | **`UNSW-NB15` (Full 4 CSV Partitions)** | UNSW Canberra (2015), Academic/research use | Argus + Bro (Zeek) (49 cols) | ~700 MB CSV → <150 MB Parquet (`~2.54M` rows) | Official train/test split shifts distributions; `sttl`/`dttl` & `ct_*` leak VM/OS testbed identity; **no `iat_std`/`max` or per-flag counts**. Exclude TTL shortcuts; restrict to `cnes_v1_minimal`. |
| **3 (Primary)** | **Cleaned `CICIDS2017`** | UNB CIC (2017) + **DistriNet label/flow fixes**, Academic/research use | CICFlowMeter (`~78–83` cols) | Multi-GB → chunked Parquet subset | Raw CSVs have >300k duplicates, `Inf`/`NaN`, broken TCP teardown, and closed-port mislabels (Engelen et al.). Use cleaned labels ONLY; supports `cnes_v1_rich_pcap` intra-dataset AND `cnes_v1_minimal` cross-dataset evaluation. |

*Deferred post-MVP (audited, excluded from initial training scope):* `CSE-CIC-IDS2018` (16M–40M rows, too large for current host), `BoT-IoT` (69 GB raw / extreme imbalance), `CTU-13` (2011-era traffic, severe IP overfitting).

---

## 3. Verified Feature Compatibility Matrix (`cnes_v1_*`)

Before finalizing `cybersentinel_core` code, **every feature must be verified against the actual downloaded CSV/Zeek headers.** Expected compatibility:

| Feature / Group | `TON_IoT` | `UNSW-NB15` | `CICIDS2017` | Zeek `conn.log` | Assigned Profile |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `duration_ms`, `fwd_pkts`, `bwd_pkts`, `fwd_bytes`, `bwd_bytes` | Yes | Yes | Yes | Yes | `cnes_v1_minimal` |
| `pkt_rate`, `byte_rate`, `fwd_mean_pkt_len`, `bwd_mean_pkt_len` | Derived | Derived | Derived/Yes | Derived | `cnes_v1_minimal` |
| `fwd_bwd_pkt_ratio`, `fwd_bwd_byte_ratio`, `protocol`, `conn_state_group`, `is_unidirectional` | Yes | Yes | Derived/Yes | Yes | `cnes_v1_minimal` |
| Forward-only subset (`bwd_*` omitted, `is_unidirectional=1`) | Yes | Yes | Yes | Yes | `cnes_v1_unidir` |
| `iat_mean_ms`, `iat_std_ms`, `iat_max_ms` | **No** | Mean only (**No std/max**) | Yes | **No** | `cnes_v1_rich_pcap` |
| `fwd_pkt_len_std`, `bwd_pkt_len_std` | **No** | **No** | Yes | **No** | `cnes_v1_rich_pcap` |
| `syn`/`ack`/`rst`/`fin`/`psh_flag_ratio` | **No** (`conn_state`) | **No** (`state`) | Yes | **No** (`history`) | `cnes_v1_rich_pcap` |

### Strict Zero-Fill Prohibition & Extractor Drift Rule
- **Never silently zero-fill unavailable features.** If a dataset lacks `iat_std_ms` or TCP flag ratios, it is **ineligible** for `cnes_v1_rich_pcap` evaluation without explicit schema gating and missingness reporting.
- **Extractor Tool Drift:** CICFlowMeter, Argus, and Zeek use different TCP teardown and idle timeouts. Cross-dataset benchmarks must always disclose source `extractor_tool` pairs (e.g., `CICFlowMeter → Zeek`) and must **not** make unsupported real-world generalization claims.

---

## 4. Mandatory Preprocessing Hygiene

1. **Strip Leakage Identifiers:** Exclude `src_ip`, `dst_ip`, `Flow ID`, raw timestamps, ephemeral `src_port`, and testbed OS TTL/static-port shortcuts (`sttl`/`dttl`, `dst_port` raw IDs) from baseline cross-dataset ML features.
2. **Duplicate Audit:** Count and remove exact duplicates inside training splits; log counts in `manifest.json`.
3. **Epsilon-Safe Rates:** Resolve `duration == 0` / `Inf` / `NaN` consistently across all adapters with explicit zero-duration handling.
4. **Unified Taxonomy Mapping:** Retain original label alongside normalized taxonomy (`BENIGN`, `RECONNAISSANCE`, `DOS_DDOS`, `BRUTE_FORCE`, `EXPLOIT_WEB`, `BOTNET_C2`, `EXFILTRATION`, `BACKDOOR_MALWARE`, `OTHER_ATTACK`).
5. **Output:** Atomic Parquet + `manifest.json` (`row_count`, `class_counts`, `extractor_tool`, `feature_profile`, `missing_fields`, `sha256`).


---

## Issue D1 Dataset Preparation Pipeline (Implemented)

- **Implementation (`backend/app/ml/dataset_prep.py`):** Offline preparation supports `ton_iot`, `unsw_nb15`, `cicids2017_clean`, and `cnes_parquet` CSV/Parquet files mapped deterministically onto the versioned CNES v1 contracts (`cnes_v1_minimal`, `cnes_v1_unidir`, `cnes_v1_rich_pcap`).
- **Data Integrity & Limitations:** Missing required values or non-finite numbers are rejected explicitly (never silently zero-filled); exact duplicate flow fingerprints (`row_fingerprint`) are removed and reported alongside source file SHA-256 hashes and rejected/transformed counts in versioned preparation manifests.
- **Public Dataset Availability Note:** Public benchmark datasets are not bundled in Git or downloaded automatically. All dataset ingestion, leakage-check, training, calibration, and serialization behaviors in D1 CI are verified against deterministic offline test fixtures rather than fabricated public benchmark metrics. Full cross-dataset benchmark runs require provisioning licensed local copies under `.gitignore`d paths.


---

## Public Benchmark Readiness & Verification Protocol (Audit Section 5)

Public benchmark CSV/Parquet files remain excluded from Git and are not automatically downloaded. Operators provisioning offline benchmark evaluation on an isolated host must follow this protocol:

1. **Canonical Sources & Licences:**
   - **TON_IoT Network CSV (`ton_iot`):** Published by UNSW Canberra Cyber (2020), licence **CC BY 4.0** (UNSW Canberra TON_IoT repository / IEEE DataPort). Target profile: `cnes_v1_minimal` or `cnes_v1_unidir`.
   - **UNSW-NB15 Full CSV Partitions (`unsw_nb15`):** Published by UNSW Canberra Cyber (2015), Academic / Research use (UNSW Canberra Research). Use the 4 full CSV partitions (`UNSW-NB15_1..4.csv`) rather than the pre-split training/testing CSVs to avoid official split distribution shift. Target profile: `cnes_v1_minimal`.
   - **Cleaned CICIDS2017 (`cicids2017_clean`):** Originated by UNB Canadian Institute for Cybersecurity (2017) with **DistriNet (KU Leuven) cleaned labels/flows** (Engelen et al., 2021), Academic / Research use. Do **not** use uncleaned raw CICIDS2017 CSVs without DistriNet fixes due to broken TCP teardowns, >300k duplicates, `Inf`/`NaN` cells, and port/label defects. Target profile: `cnes_v1_rich_pcap` (or `cnes_v1_minimal` for cross-dataset transfer).
2. **Download & Integrity Verification:**
   - Download archives manually onto `ml/datasets/raw/<dataset>/` (`.gitignored`).
   - Record raw SHA-256 checksums (`sha256sum`) and run chunked preparation (`python -m app.ml.dataset_prep` or `python -m app.ml.trainer --dataset-key <key> --source <files>`) which automatically writes raw file hashes, accepted/rejected row counts, duplicate counts, and Parquet SHA-256 into `*.manifest.json`.
3. **Leakage Mitigation & Splitting Strategy:**
   - Exact feature vectors are deduplicated via `row_fingerprint`; shortcut attributes (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `sttl`/`dttl`, raw timestamps) are excluded before training.
   - Always prefer `--split-strategy temporal_group --embargo-minutes 15` (with fallback `group` when datasets omit reliable timestamps across capture partitions) so zero duplicate flows, capture groups, or embargo-window flows cross `train` / `val` / `calib` / `test`.
4. **Reproducible Benchmark Command & Governance Gate:**
   ```bash
   python -m app.ml.trainer \
     --dataset-key ton_iot \
     --source ml/datasets/raw/ton_iot/Train_Test_Network.csv \
     --split-strategy temporal_group \
     --embargo-minutes 15 \
     --seed 42 \
     --n-jobs 2
   ```
   Synthetic fixtures verify code plumbing only and must keep `approval_status='experimental'`; only models evaluated against verified benchmark splits and registered with `ModelEvaluation` records may be marked `validated` and explicitly approved by an administrator.
