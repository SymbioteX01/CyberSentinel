"""Standalone reproducible ML training & governance registration pipeline.

Design invariants:
- Strictly decoupled from FastAPI API startup (`app.main` never imports or runs training).
- Operates strictly on local prepared Parquet/manifest inputs (never downloads remote data).
- Newly trained models are registered as `experimental` (`is_active=False`) and NEVER
  auto-promoted to production inference without explicit approval & SHA-256 verification.
"""

from __future__ import annotations

import argparse
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd
from cybersentinel_core import (
    FEATURE_SCHEMA_VERSION,
    PROFILE_FEATURES,
    FeatureProfile,
    ModelApprovalStatus,
    get_profile_feature_contract,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ml.dataset_prep import prepare_dataset
from app.ml.evaluation import (
    evaluate_runtime,
    select_validation_threshold,
    write_evaluation_reports,
)
from app.ml.models_runtime import (
    FittedPreprocessor,
    PureNumpyModelRuntime,
    train_isolation_forest_artifact,
    train_logistic_regression_artifact,
    train_random_forest_artifact,
)
from app.ml.serialization import resolve_safe_artifact_path, save_model_artifact, sha256_file
from app.ml.splitting import SplitConfig, SplitStrategy, split_dataset_leakage_safe
from app.models.entities import Dataset, MLModel, ModelEvaluation
from app.services.audit import write_audit_event


@dataclass(frozen=True)
class TrainedModelOutput:
    name: str
    version: str
    task_type: str
    algorithm: str
    feature_profile: FeatureProfile
    artifact_uri: str
    artifact_sha256: str
    model_card_path: str
    evaluation: dict[str, Any]
    artifact_payload: dict[str, Any]
    model_card: dict[str, Any]


@dataclass(frozen=True)
class TrainingRunResult:
    run_id: str
    run_dir: Path
    manifest: dict[str, Any]
    evaluation_json_path: Path
    evaluation_md_path: Path
    models: list[TrainedModelOutput]


def run_training_pipeline(
    *,
    prepared_parquet_path: Path,
    prepared_manifest_path: Path,
    models_root: Path,
    runs_root: Path,
    version: str = "1.0.0",
    split_strategy: SplitStrategy = "temporal_group",
    embargo_minutes: int = 15,
    random_seed: int = 42,
    n_jobs: int = 2,
    contamination: float = 0.02,
    run_id: str | None = None,
) -> TrainingRunResult:
    """Execute reproducible offline training: split -> preprocess -> train LR/RF/IF -> evaluate."""
    pq_path = prepared_parquet_path.resolve()
    man_path = prepared_manifest_path.resolve()
    if not pq_path.is_file() or not man_path.is_file():
        raise FileNotFoundError("Prepared Parquet file and manifest.json are required")

    prep_manifest = json.loads(man_path.read_text(encoding="utf-8"))
    if sha256_file(pq_path) != prep_manifest.get("parquet_sha256"):
        raise ValueError("Prepared Parquet failed SHA-256 verification against its manifest")

    profile = FeatureProfile(prep_manifest["feature_profile"])
    contract = get_profile_feature_contract(profile)
    feature_cols = PROFILE_FEATURES[profile]

    df = pd.read_parquet(pq_path)
    split_cfg = SplitConfig(
        strategy=split_strategy,
        embargo_minutes=embargo_minutes,
        min_classes_per_split=2,
    )
    split_res = split_dataset_leakage_safe(
        df,
        split_cfg,
        feature_columns=feature_cols,
        label_column="normalized_label",
    )

    # Fit preprocessor STRICTLY on training data only
    preprocessor = FittedPreprocessor.fit(split_res.train, contract)

    rid = run_id or f"run_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"
    run_dir = (runs_root / rid).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    trained_at = datetime.now(UTC).isoformat()

    common_provenance = {
        "run_id": rid,
        "dataset_key": prep_manifest["dataset_key"],
        "dataset_parquet_sha256": prep_manifest["parquet_sha256"],
        "dataset_source_files": prep_manifest["source_files"],
        "extractor_tool": prep_manifest["extractor_tool"],
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_profile": profile.value,
        "feature_names": list(contract.feature_names),
        "preprocessing_config": contract.preprocessing_config,
        "categorical_encoding": {k: list(v) for k, v in contract.categorical_encoding.items()},
        "split_strategy": split_res.strategy,
        "embargo_minutes": split_res.embargo_minutes,
        "embargo_dropped_count": split_res.embargo_dropped_count,
        "cross_split_duplicates_dropped": split_res.cross_split_duplicates_dropped,
        "split_hashes": split_res.split_hashes,
        "split_audit_checks": split_res.audit_checks,
        "random_seed": random_seed,
        "trained_at_utc": trained_at,
        "known_limitations": (
            f"{prep_manifest.get('limitations_md', '')} Evaluated under {split_res.strategy} split "
            f"(embargo={split_res.embargo_minutes}m). Cross-dataset & live deployment drift not yet verified."
        ).strip(),
    }

    trained_outputs: list[TrainedModelOutput] = []

    # 1. Supervised Logistic Regression baseline
    lr_artifact = train_logistic_regression_artifact(
        split_res.train,
        split_res.calib,
        preprocessor,
        version=version,
        random_state=random_seed,
    )
    lr_rt = PureNumpyModelRuntime(lr_artifact)
    lr_artifact["suspicious_threshold"] = select_validation_threshold(lr_rt, split_res.val)
    lr_rt = PureNumpyModelRuntime(lr_artifact)
    lr_eval = evaluate_runtime(
        lr_rt,
        split_res.test,
        dataset_key=prep_manifest["dataset_key"],
        dataset_sha256=prep_manifest["parquet_sha256"],
    )

    # 2. Supervised Random Forest baseline
    rf_artifact = train_random_forest_artifact(
        split_res.train,
        split_res.calib,
        preprocessor,
        version=version,
        n_jobs=n_jobs,
        random_state=random_seed,
    )
    rf_rt = PureNumpyModelRuntime(rf_artifact)
    rf_artifact["suspicious_threshold"] = select_validation_threshold(rf_rt, split_res.val)
    rf_rt = PureNumpyModelRuntime(rf_artifact)
    rf_eval = evaluate_runtime(
        rf_rt,
        split_res.test,
        dataset_key=prep_manifest["dataset_key"],
        dataset_sha256=prep_manifest["parquet_sha256"],
    )

    # 3. Unsupervised Isolation Forest (BENIGN baseline only)
    if_artifact = train_isolation_forest_artifact(
        split_res.train,
        split_res.calib,
        preprocessor,
        version=version,
        contamination=contamination,
        n_jobs=n_jobs,
        random_state=random_seed,
    )
    if_rt = PureNumpyModelRuntime(if_artifact)
    if_eval = evaluate_runtime(
        if_rt,
        split_res.test,
        dataset_key=prep_manifest["dataset_key"],
        dataset_sha256=prep_manifest["parquet_sha256"],
    )

    for artifact, ev in (
        (lr_artifact, lr_eval),
        (rf_artifact, rf_eval),
        (if_artifact, if_eval),
    ):
        card = {
            **common_provenance,
            "model_name": artifact["name"],
            "model_version": artifact["version"],
            "task_type": artifact["task_type"],
            "algorithm": artifact["algorithm"],
            "approval_status": ModelApprovalStatus.EXPERIMENTAL.value,
            "is_active": False,
            "calibration_method": artifact.get("calibration_method"),
            "ood_threshold": artifact.get("ood_threshold"),
            "hyperparameters": artifact.get("hyperparameters", {}),
            "evaluation_summary": {
                "precision": ev["precision"],
                "recall": ev["recall"],
                "macro_f1": ev["macro_f1"],
                "pr_auc": ev["pr_auc"],
                "roc_auc": ev["roc_auc"],
                "fpr": ev["fpr"],
                "ece": ev["ece"],
                "latency_p95_ms": ev["latency_p95_ms"],
                "throughput_eps": ev["throughput_eps"],
            },
        }
        art_uri, art_sha, card_path = save_model_artifact(
            models_root=models_root,
            artifact=artifact,
            model_card=card,
        )
        trained_outputs.append(
            TrainedModelOutput(
                name=artifact["name"],
                version=artifact["version"],
                task_type=artifact["task_type"],
                algorithm=artifact["algorithm"],
                feature_profile=profile,
                artifact_uri=art_uri,
                artifact_sha256=art_sha,
                model_card_path=str(card_path),
                evaluation=ev,
                artifact_payload=artifact,
                model_card=card,
            )
        )

    manifest_file = run_dir / "training_manifest.json"
    manifest_file.write_bytes(json.dumps(common_provenance, indent=2, sort_keys=True).encode("utf-8"))
    eval_json, eval_md = write_evaluation_reports(
        output_dir=run_dir,
        run_id=rid,
        manifest=common_provenance,
        evaluations=[m.evaluation for m in trained_outputs],
    )

    return TrainingRunResult(
        run_id=rid,
        run_dir=run_dir,
        manifest=common_provenance,
        evaluation_json_path=eval_json,
        evaluation_md_path=eval_md,
        models=trained_outputs,
    )


def register_training_run_in_db(
    db: Session,
    *,
    run_result: TrainingRunResult,
    prep_manifest: dict[str, Any],
    mark_validated: bool = True,
) -> list[MLModel]:
    """Persist Dataset, experimental/validated MLModels, and ModelEvaluations into PostgreSQL."""
    ds_name = f"{prep_manifest['dataset_key']}_{prep_manifest['parquet_sha256'][:12]}"
    dataset = db.execute(select(Dataset).where(Dataset.name == ds_name)).scalar_one_or_none()
    if dataset is None:
        dataset = Dataset(
            name=ds_name,
            source_name=str(prep_manifest.get("source_name", prep_manifest["dataset_key"])),
            license_type=str(prep_manifest.get("license_type", "Academic")),
            extractor_tool=str(prep_manifest["extractor_tool"]),
            manifest_sha256=str(prep_manifest["parquet_sha256"]),
            row_count=int(prep_manifest["accepted_rows"]),
            feature_profile=str(prep_manifest["feature_profile"]),
            split_policy=str(run_result.manifest["split_strategy"]),
            embargo_minutes=int(run_result.manifest["embargo_minutes"]),
            limitations_md=str(run_result.manifest["known_limitations"]),
        )
        db.add(dataset)
        db.flush()

    initial_status = (
        ModelApprovalStatus.VALIDATED.value
        if mark_validated
        else ModelApprovalStatus.EXPERIMENTAL.value
    )
    created_models: list[MLModel] = []
    for item in run_result.models:
        ev = item.evaluation
        model = MLModel(
            name=item.name,
            task_type=item.task_type,
            algorithm=item.algorithm,
            version=item.version,
            feature_profile=item.feature_profile.value,
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            feature_names_json=item.model_card["feature_names"],
            preprocessing_config_json=item.model_card["preprocessing_config"],
            artifact_uri=item.artifact_uri,
            artifact_sha256=item.artifact_sha256,
            calibration_method=item.model_card.get("calibration_method"),
            ood_threshold=item.model_card.get("ood_threshold"),
            approval_status=initial_status,
            is_active=False,
            training_dataset_id=dataset.id,
            known_limitations=item.model_card["known_limitations"],
        )
        db.add(model)
        db.flush()

        eval_row = ModelEvaluation(
            model_id=model.id,
            eval_dataset_id=dataset.id,
            split_type=str(run_result.manifest["split_strategy"]),
            embargo_minutes=int(run_result.manifest["embargo_minutes"]),
            precision=ev["precision"],
            recall=ev["recall"],
            macro_f1=ev["macro_f1"],
            fpr=ev["fpr"],
            roc_auc=ev["roc_auc"],
            pr_auc=ev["pr_auc"],
            ece=ev["ece"],
            brier_score=ev["brier_score"],
            confusion_matrix=ev["confusion_matrix"],
            latency_p95_ms=ev["latency_p95_ms"],
            throughput_eps=ev["throughput_eps"],
            run_manifest_uri=f"runs/{run_result.run_id}/evaluation_report.json",
        )
        db.add(eval_row)
        created_models.append(model)

    db.commit()
    for m in created_models:
        db.refresh(m)
    return created_models


def approve_model(
    db: Session,
    *,
    model_id: uuid.UUID,
    models_root: str | Path,
    approver_user_id: uuid.UUID,
    activate: bool = True,
) -> MLModel:
    """Promote a validated model to `approved` after verifying evaluation + SHA-256."""
    stmt = select(MLModel).where(MLModel.id == model_id)
    if db.get_bind().dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    model = db.execute(stmt).scalar_one_or_none()
    if model is None:
        raise ValueError("Model not found")
    if model.approval_status != ModelApprovalStatus.VALIDATED.value:
        raise ValueError(
            f"Only 'validated' models can be promoted to 'approved' (current status: '{model.approval_status}')"
        )

    eval_exists = db.execute(
        select(ModelEvaluation.id).where(ModelEvaluation.model_id == model.id).limit(1)
    ).scalar_one_or_none()
    if eval_exists is None:
        raise ValueError("Model must have at least one recorded evaluation before approval")

    artifact_path = resolve_safe_artifact_path(models_root, model.artifact_uri)
    if not artifact_path.is_file() or sha256_file(artifact_path) != model.artifact_sha256:
        raise ValueError("Artifact SHA-256 verification failed; refusing approval")

    if activate:
        active_stmt = select(MLModel).where(
            MLModel.is_active.is_(True),
            MLModel.task_type == model.task_type,
            MLModel.feature_profile == model.feature_profile,
            MLModel.id != model.id,
        )
        if db.get_bind().dialect.name == "postgresql":
            active_stmt = active_stmt.with_for_update()
        existing_active = db.execute(active_stmt).scalars().all()
        for prev in existing_active:
            prev.is_active = False

    model.approval_status = ModelApprovalStatus.APPROVED.value
    model.approved_by = approver_user_id
    model.approved_at = datetime.now(UTC)
    model.is_active = activate
    db.commit()
    db.refresh(model)

    write_audit_event(
        db,
        actor_user_id=approver_user_id,
        action="ml_model_approved",
        resource_type="ml_model",
        resource_id=str(model.id),
        outcome="success",
        details_json={
            "name": model.name,
            "version": model.version,
            "artifact_sha256": model.artifact_sha256,
            "activated": activate,
        },
    )
    return model


def rollback_model(
    db: Session,
    *,
    model_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    reason: str = "operator rollback",
) -> MLModel:
    """Explicitly reactivate an earlier approved model (without auto-replacing unapproved ones)."""
    target_stmt = select(MLModel).where(MLModel.id == model_id)
    if db.get_bind().dialect.name == "postgresql":
        target_stmt = target_stmt.with_for_update()
    target = db.execute(target_stmt).scalar_one_or_none()
    if target is None:
        raise ValueError("Target model not found")
    if target.approval_status != ModelApprovalStatus.APPROVED.value:
        raise ValueError("Rollback target must already have approval_status='approved'")

    active_stmt = select(MLModel).where(
        MLModel.is_active.is_(True),
        MLModel.task_type == target.task_type,
        MLModel.feature_profile == target.feature_profile,
        MLModel.id != target.id,
    )
    if db.get_bind().dialect.name == "postgresql":
        active_stmt = active_stmt.with_for_update()
    current_active = db.execute(active_stmt).scalars().all()
    for m in current_active:
        m.is_active = False

    target.is_active = True
    db.commit()
    db.refresh(target)

    write_audit_event(
        db,
        actor_user_id=actor_user_id,
        action="ml_model_rollback",
        resource_type="ml_model",
        resource_id=str(target.id),
        outcome="success",
        details_json={
            "name": target.name,
            "version": target.version,
            "reason": reason[:500],
        },
    )
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberSentinel Edge D1 Offline ML Trainer")
    parser.add_argument("--dataset-key", required=True, choices=["ton_iot", "unsw_nb15", "cicids2017_clean", "cnes_parquet"])
    parser.add_argument("--source", required=True, nargs="+", help="Local CSV or Parquet files")
    parser.add_argument("--prepared-dir", default="ml/datasets/prepared")
    parser.add_argument("--models-root", default="ml/models")
    parser.add_argument("--runs-root", default="ml/experiments/runs")
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--split-strategy", default="temporal_group", choices=["temporal", "group", "temporal_group"])
    parser.add_argument("--embargo-minutes", type=int, default=15)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--n-jobs", type=int, default=2)
    args = parser.parse_args()

    prep = prepare_dataset(
        dataset_key=args.dataset_key,
        source_paths=[Path(p) for p in args.source],
        output_dir=Path(args.prepared_dir),
    )
    res = run_training_pipeline(
        prepared_parquet_path=Path(prep.parquet_path),
        prepared_manifest_path=Path(prep.manifest_path),
        models_root=Path(args.models_root),
        runs_root=Path(args.runs_root),
        version=args.version,
        split_strategy=args.split_strategy,
        embargo_minutes=args.embargo_minutes,
        random_seed=args.seed,
        n_jobs=args.n_jobs,
    )
    print(f"Training complete: run_id={res.run_id} report={res.evaluation_json_path}")


if __name__ == "__main__":
    main()
