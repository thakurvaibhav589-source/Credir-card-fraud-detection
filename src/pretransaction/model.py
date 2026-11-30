"""Train, calibrate, evaluate, and save the separate pre-transaction model.

Run only after reviewing the prepared audit:
    python -m src.pretransaction.model --prepared data/prepared/pretransaction

The PCA-era model and reports are never read or overwritten here.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from src.pretransaction.pipeline import (
    CATEGORICAL_FEATURES,
    MODEL_FEATURES,
    NUMERIC_FEATURES,
    SOURCE_DATASET_VERSION,
    SOURCE_DATASET,
    TARGET,
    TIMESTAMP,
    PreparationError,
)


MIN_HISTORY_FOR_ANOMALY = 5
ANOMALY_WEIGHTS = {
    "amount_deviation": 0.40,
    "transaction_velocity": 0.25,
    "new_merchant": 0.20,
    "new_category": 0.15,
}


def build_preprocessor() -> ColumnTransformer:
    numeric = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median", add_indicator=True)),
            ("scaler", StandardScaler()),
        ]
    )
    categorical = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="most_frequent")),
            (
                "one_hot",
                OneHotEncoder(handle_unknown="ignore", min_frequency=100, sparse_output=True),
            ),
        ]
    )
    return ColumnTransformer(
        [("numeric", numeric, NUMERIC_FEATURES), ("categorical", categorical, CATEGORICAL_FEATURES)],
        remainder="drop",
        sparse_threshold=0.3,
    )


def build_candidates(random_state: int = 42) -> dict[str, Pipeline]:
    """Build class-weighted baselines with all preprocessing fitted on train only."""
    return {
        "logistic_regression": Pipeline(
            [
                ("preprocess", build_preprocessor()),
                (
                    "classifier",
                    LogisticRegression(
                        class_weight="balanced",
                        max_iter=500,
                        C=1.0,
                        solver="lbfgs",
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "random_forest": Pipeline(
            [
                ("preprocess", build_preprocessor()),
                (
                    "classifier",
                    RandomForestClassifier(
                        n_estimators=100,
                        max_depth=16,
                        min_samples_leaf=10,
                        max_features="sqrt",
                        max_samples=0.5,
                        class_weight="balanced_subsample",
                        n_jobs=2,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
    }


def compute_behavioral_anomaly(frame: pd.DataFrame) -> pd.DataFrame:
    """Return an independent 0–100 profile anomaly heuristic and reason flags.

    This is not a fraud probability and is not fit from target labels. Scores
    are unavailable until five prior transactions exist for the source user.
    """
    history = frame["prior_transaction_count"].to_numpy(dtype=np.int64)
    amount_z = np.abs(frame["amount_z_score"].to_numpy(dtype=np.float64, na_value=np.nan))
    amount_component = np.clip(np.nan_to_num(amount_z / 5.0 * 100, nan=0.0), 0, 100)
    count_1h = frame["prior_transactions_1h"].to_numpy(dtype=np.float64)
    count_24h = frame["prior_transactions_24h"].to_numpy(dtype=np.float64)
    velocity_component = np.clip(
        np.maximum(0, count_1h - 2) * 25 + np.maximum(0, count_24h - 10) * 5,
        0,
        100,
    )
    merchant_component = frame["merchant_is_new"].to_numpy(dtype=np.float64) * 100
    category_component = (
        frame["prior_category_count"].to_numpy(dtype=np.float64) == 0
    ).astype(np.float64) * 100
    score = (
        ANOMALY_WEIGHTS["amount_deviation"] * amount_component
        + ANOMALY_WEIGHTS["transaction_velocity"] * velocity_component
        + ANOMALY_WEIGHTS["new_merchant"] * merchant_component
        + ANOMALY_WEIGHTS["new_category"] * category_component
    )
    score = score.astype(np.float64)
    score[history < MIN_HISTORY_FOR_ANOMALY] = np.nan
    return pd.DataFrame(
        {
            "behavioral_anomaly_score": np.round(score, 2),
            "history_status": np.select(
                [history == 0, history < MIN_HISTORY_FOR_ANOMALY],
                ["cold_start", "limited_history"],
                default="available",
            ),
            "reason_unusual_amount": np.isfinite(amount_z) & (amount_z >= 3),
            "reason_high_velocity": (count_1h >= 4) | (count_24h >= 15),
            "reason_new_merchant": frame["merchant_is_new"].to_numpy(dtype=bool),
            "reason_new_category": category_component.astype(bool),
        },
        index=frame.index,
    )


def _load_partition(path: Path) -> pd.DataFrame:
    if not path.is_file():
        raise PreparationError(f"Prepared split missing: {path}")
    header = list(pd.read_csv(path, nrows=0).columns)
    required = set(MODEL_FEATURES + [TARGET, TIMESTAMP])
    missing = sorted(required - set(header))
    forbidden = {"cc_num", "_source_cc_num", "trans_num", "first", "last", "street", "dob"}
    found_forbidden = sorted(forbidden.intersection(header))
    if missing or found_forbidden:
        raise PreparationError(
            f"Unsafe prepared schema in {path.name}; missing={missing}, forbidden={found_forbidden}."
        )
    feature_dtypes = {name: "float32" for name in NUMERIC_FEATURES}
    feature_dtypes.update({name: "category" for name in CATEGORICAL_FEATURES})
    feature_dtypes[TARGET] = "int8"
    frame = pd.read_csv(
        path,
        usecols=MODEL_FEATURES + [TARGET, TIMESTAMP],
        dtype=feature_dtypes,
        parse_dates=[TIMESTAMP],
    )
    if frame.empty or frame[TARGET].nunique() != 2:
        raise PreparationError(f"Prepared split {path.name} is empty or lacks one of the target classes.")
    return frame


def _fit_sigmoid_calibrator(probabilities: np.ndarray, labels: np.ndarray) -> LogisticRegression:
    clipped = np.clip(probabilities, 1e-6, 1 - 1e-6)
    logits = np.log(clipped / (1 - clipped)).reshape(-1, 1)
    calibrator = LogisticRegression(max_iter=1000, class_weight=None, random_state=42)
    calibrator.fit(logits, labels)
    return calibrator


def _calibrate(calibrator: LogisticRegression, probabilities: np.ndarray) -> np.ndarray:
    clipped = np.clip(probabilities, 1e-6, 1 - 1e-6)
    logits = np.log(clipped / (1 - clipped)).reshape(-1, 1)
    return calibrator.predict_proba(logits)[:, list(calibrator.classes_).index(1)]


def _best_f1_threshold(labels: np.ndarray, probabilities: np.ndarray) -> float:
    precision, recall, thresholds = precision_recall_curve(labels, probabilities)
    if len(thresholds) == 0:
        return 0.5
    denominator = precision[:-1] + recall[:-1]
    f1_values = np.divide(
        2 * precision[:-1] * recall[:-1],
        denominator,
        out=np.zeros_like(denominator),
        where=denominator > 0,
    )
    return float(thresholds[int(np.argmax(f1_values))])


def _classification_metrics(labels: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict[str, Any]:
    predictions = probabilities >= threshold
    matrix = confusion_matrix(labels, predictions, labels=[0, 1])
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1_score": float(f1_score(labels, predictions, zero_division=0)),
        "roc_auc": float(roc_auc_score(labels, probabilities)),
        "pr_auc": float(average_precision_score(labels, probabilities)),
        "confusion_matrix_order": ["legitimate (0)", "fraud (1)"],
        "confusion_matrix": matrix.tolist(),
        "classification_report": classification_report(
            labels,
            predictions,
            labels=[0, 1],
            target_names=["legitimate", "fraud"],
            output_dict=True,
            zero_division=0,
        ),
    }


def _anomaly_metrics(
    labels: np.ndarray, scores: np.ndarray, threshold: float | None = None
) -> dict[str, Any]:
    valid = np.isfinite(scores)
    if valid.sum() == 0 or np.unique(labels[valid]).size != 2:
        return {"scored_rows": int(valid.sum()), "coverage": float(valid.mean()), "metrics": None}
    valid_labels = labels[valid]
    valid_scores = scores[valid] / 100.0
    tuned_threshold = _best_f1_threshold(valid_labels, valid_scores) if threshold is None else threshold
    return {
        "scored_rows": int(valid.sum()),
        "coverage": float(valid.mean()),
        "minimum_history": MIN_HISTORY_FOR_ANOMALY,
        "score_is_probability": False,
        "metrics": _classification_metrics(valid_labels, valid_scores, tuned_threshold),
    }


def train_and_evaluate(
    prepared_dir: str | Path = "data/prepared/pretransaction",
    model_dir: str | Path = "models",
    report_dir: str | Path = "reports/pretransaction",
    random_state: int = 42,
) -> dict[str, Any]:
    """Fit on chronological train, calibrate/select on validation, test once."""
    prepared_path = Path(prepared_dir)
    audit_path = prepared_path / "audit.json"
    if not audit_path.is_file():
        raise PreparationError("Prepared audit.json is missing. Run and review the dataset preparation step first.")
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    if audit.get("dataset") != "kartik2112/fraud-detection" or audit.get("dataset_version") != SOURCE_DATASET_VERSION:
        raise PreparationError("Prepared data does not match the approved Kaggle Sparkov dataset version 1.")
    if not audit.get("prepared_data_quality", {}).get("source_identifiers_and_personal_fields_persisted") is False:
        raise PreparationError("Prepared audit is missing a passing identifier-removal verification.")

    train = _load_partition(prepared_path / "train.csv")
    validation = _load_partition(prepared_path / "validation.csv")
    test = _load_partition(prepared_path / "test.csv")
    if not train[TIMESTAMP].max() < validation[TIMESTAMP].min() or not validation[TIMESTAMP].max() < test[TIMESTAMP].min():
        raise PreparationError("Prepared splits are not strictly chronological; refusing to train.")

    y_train = train[TARGET].to_numpy(dtype=np.int8)
    y_validation = validation[TARGET].to_numpy(dtype=np.int8)
    y_test = test[TARGET].to_numpy(dtype=np.int8)
    x_train, x_validation, x_test = train[MODEL_FEATURES], validation[MODEL_FEATURES], test[MODEL_FEATURES]
    anomaly_validation = compute_behavioral_anomaly(validation)
    anomaly_test = compute_behavioral_anomaly(test)

    candidate_results: dict[str, Any] = {}
    best_name: str | None = None
    best_estimator: Pipeline | None = None
    best_calibrator: LogisticRegression | None = None
    best_threshold: float | None = None
    best_validation_metrics: dict[str, Any] | None = None
    best_validation_probability: np.ndarray | None = None
    for name, estimator in build_candidates(random_state).items():
        estimator.fit(x_train, y_train)
        raw_validation = estimator.predict_proba(x_validation)[:, list(estimator.classes_).index(1)]
        calibrator = _fit_sigmoid_calibrator(raw_validation, y_validation)
        calibrated_validation = _calibrate(calibrator, raw_validation)
        threshold = _best_f1_threshold(y_validation, calibrated_validation)
        validation_metrics = _classification_metrics(y_validation, calibrated_validation, threshold)
        candidate_results[name] = {"validation": validation_metrics}
        if best_validation_metrics is None or validation_metrics["pr_auc"] > best_validation_metrics["pr_auc"]:
            best_name = name
            best_estimator = estimator
            best_calibrator = calibrator
            best_threshold = threshold
            best_validation_metrics = validation_metrics
            best_validation_probability = calibrated_validation
        else:
            del estimator

    # Select only on validation PR-AUC. The final test partition is never used
    # for model selection or threshold tuning.
    assert best_name is not None and best_estimator is not None and best_calibrator is not None
    assert best_threshold is not None and best_validation_metrics is not None
    assert best_validation_probability is not None
    best_raw_test = best_estimator.predict_proba(x_test)[:, list(best_estimator.classes_).index(1)]
    best_test_probability = _calibrate(best_calibrator, best_raw_test)
    selected_test_metrics = _classification_metrics(y_test, best_test_probability, best_threshold)
    anomaly_validation_scores = anomaly_validation["behavioral_anomaly_score"].to_numpy()
    anomaly_test_scores = anomaly_test["behavioral_anomaly_score"].to_numpy()
    anomaly_validation_metrics = _anomaly_metrics(y_validation, anomaly_validation_scores)
    anomaly_threshold = anomaly_validation_metrics.get("metrics", {}).get("threshold")
    if anomaly_threshold is None:
        anomaly_test_metrics = {
            "scored_rows": int(np.isfinite(anomaly_test_scores).sum()),
            "coverage": float(np.isfinite(anomaly_test_scores).mean()),
            "metrics": None,
            "reason": "Validation partition could not set an anomaly threshold; test labels were not used to tune one.",
        }
    else:
        anomaly_test_metrics = _anomaly_metrics(y_test, anomaly_test_scores, anomaly_threshold)
    candidate_results[best_name]["test"] = selected_test_metrics

    report = {
        "dataset": audit["dataset"],
        "dataset_version": audit["dataset_version"],
        "synthetic_data_notice": "Evaluation is on Sparkov-generated synthetic data; it is not real-world payment validation.",
        "model_selection_metric": "validation PR-AUC",
        "selected_model": best_name,
        "selected_threshold_from_validation": best_threshold,
        "candidate_models": candidate_results,
        "selected_model_test": selected_test_metrics,
        "separate_behavioral_anomaly_output": {
            "definition": "0-100 heuristic from past-only amount deviation, short-window transaction velocity, new merchant, and new category; not a probability",
            "weights": ANOMALY_WEIGHTS,
            "cold_start_score": None,
            "minimum_history": MIN_HISTORY_FOR_ANOMALY,
            "validation": anomaly_validation_metrics,
            "test": anomaly_test_metrics,
        },
        "location_note": audit["location_semantics"],
        "unmodeled_context": ["payment_mode", "device_status"],
        "class_weighting": {"logistic_regression": "balanced", "random_forest": "balanced_subsample"},
        "split": audit["split"],
    }

    output_models = Path(model_dir)
    output_reports = Path(report_dir)
    output_models.mkdir(parents=True, exist_ok=True)
    output_reports.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model_version": "pretransaction_risk_v1",
        "dataset": SOURCE_DATASET,
        "dataset_version": SOURCE_DATASET_VERSION,
        "selected_model": best_name,
        "estimator": best_estimator,
        "calibrator": best_calibrator,
        "threshold": best_threshold,
        "feature_names": MODEL_FEATURES,
        "anomaly_weights": ANOMALY_WEIGHTS,
        "minimum_history_for_anomaly": MIN_HISTORY_FOR_ANOMALY,
    }
    joblib.dump(artifact, output_models / "pretransaction_risk_v1.joblib")
    (output_reports / "evaluation_v1.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    for split_name, dataset, anomaly in (
        ("validation", validation, anomaly_validation),
        ("test", test, anomaly_test),
    ):
        prediction_path = output_reports / f"{split_name}_predictions.csv"
        calibrated_prob = best_validation_probability if split_name == "validation" else best_test_probability
        pd.DataFrame(
            {
                TIMESTAMP: dataset[TIMESTAMP],
                "actual_is_fraud": dataset[TARGET],
                "ml_fraud_probability": calibrated_prob,
                "behavioral_anomaly_score": anomaly["behavioral_anomaly_score"],
                "history_status": anomaly["history_status"],
                "predicted_is_fraud": calibrated_prob >= best_threshold,
            }
        ).to_csv(prediction_path, index=False)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", default="data/prepared/pretransaction")
    parser.add_argument("--models", default="models")
    parser.add_argument("--reports", default="reports/pretransaction")
    parser.add_argument("--random-state", type=int, default=42)
    args = parser.parse_args()
    try:
        report = train_and_evaluate(args.prepared, args.models, args.reports, args.random_state)
    except (PreparationError, OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
