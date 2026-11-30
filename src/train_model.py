"""Train and compare baseline Logistic Regression and Random Forest models.

Run from the project root:
    python -m src.train_model --data data/creditcard.csv
"""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    accuracy_score,
    confusion_matrix,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src.data_loader import EXPECTED_FEATURES, TARGET, load_dataset


def build_preprocessor() -> ColumnTransformer:
    """Fit imputation and scaling only on training data through each Pipeline."""
    scaled = ["Time", "Amount"]
    passthrough = [column for column in EXPECTED_FEATURES if column not in scaled]
    numeric_pipeline = Pipeline(
        [("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler())]
    )
    passthrough_pipeline = Pipeline(
        [("imputer", SimpleImputer(strategy="median"))]
    )
    return ColumnTransformer(
        [("scaled", numeric_pipeline, scaled), ("other", passthrough_pipeline, passthrough)],
        remainder="drop",
    )


def build_models(random_state: int = 42) -> dict[str, Pipeline]:
    """Create imbalance-aware models with preprocessing inside each estimator."""
    return {
        "logistic_regression": Pipeline(
            [
                ("preprocess", build_preprocessor()),
                (
                    "classifier",
                    LogisticRegression(
                        class_weight="balanced", max_iter=2000, random_state=random_state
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
                        n_estimators=200,
                        class_weight="balanced_subsample",
                        n_jobs=-1,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
    }


def evaluate_model(model: Pipeline, x_test: pd.DataFrame, y_test: pd.Series) -> tuple[dict, np.ndarray]:
    """Return binary fraud metrics and a [[TN, FP], [FN, TP]] confusion matrix."""
    predictions = model.predict(x_test)
    probabilities = model.predict_proba(x_test)[:, 1]
    scores = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1_score": float(f1_score(y_test, predictions, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_test, probabilities)),
        "pr_auc": float(average_precision_score(y_test, probabilities)),
    }
    return scores, confusion_matrix(y_test, predictions, labels=[0, 1])


def train_and_evaluate(
    frame: pd.DataFrame,
    model_dir: str | Path = "models",
    report_dir: str | Path = "reports",
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict:
    """Stratify once, train both candidates, save artifacts and evaluation report."""
    if not 0 < test_size < 1:
        raise ValueError("test_size must be between 0 and 1.")
    # Identical rows can otherwise be split across train and test, inflating
    # evaluation scores. Deduplicate only in memory; the source CSV is read-only.
    duplicate_rows = int(frame.duplicated(subset=EXPECTED_FEATURES + [TARGET]).sum())
    clean_frame = frame.drop_duplicates(subset=EXPECTED_FEATURES + [TARGET]).copy()
    x = clean_frame[EXPECTED_FEATURES]
    y = clean_frame[TARGET].astype(int)
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=test_size, random_state=random_state, stratify=y
    )

    model_path = Path(model_dir)
    report_path = Path(report_dir)
    model_path.mkdir(parents=True, exist_ok=True)
    report_path.mkdir(parents=True, exist_ok=True)

    report = {
        "dataset_rows": int(len(frame)),
        "duplicate_rows_removed_from_training": duplicate_rows,
        "rows_after_deduplication": int(len(clean_frame)),
        "missing_cells": int(frame.isna().sum().sum()),
        "train_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
        "fraud_rows": int(y.sum()),
        "fraud_rate": float(y.mean()),
        "class_counts_after_deduplication": {
            "legitimate_0": int((y == 0).sum()),
            "fraud_1": int((y == 1).sum()),
        },
        "legitimate_to_fraud_ratio": float((y == 0).sum() / (y == 1).sum()),
        "random_state": random_state,
        "test_size": test_size,
        "confusion_matrix_order": ["legitimate (0)", "fraud (1)"],
        "models": {},
        "selection_metric": "pr_auc",
    }
    candidates = build_models(random_state)
    best_name = None
    best_score = -1.0
    for name, model in candidates.items():
        model.fit(x_train, y_train)
        metrics, matrix = evaluate_model(model, x_test, y_test)
        report["models"][name] = {
            **metrics,
            "confusion_matrix": matrix.tolist(),
            "classification_report": classification_report(
                y_test,
                model.predict(x_test),
                labels=[0, 1],
                target_names=["legitimate", "fraud"],
                output_dict=True,
                zero_division=0,
            ),
        }
        pd.DataFrame(
            matrix,
            index=["actual_legitimate", "actual_fraud"],
            columns=["predicted_legitimate", "predicted_fraud"],
        ).to_csv(report_path / f"{name}_confusion_matrix.csv")
        joblib.dump(model, model_path / f"{name}.joblib")
        if metrics["pr_auc"] > best_score:
            best_name, best_score = name, metrics["pr_auc"]

    report["selected_model"] = best_name
    joblib.dump(candidates[best_name], model_path / "best_model.joblib")
    (report_path / "evaluation.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", default="data/creditcard.csv", help="Dataset CSV path")
    parser.add_argument("--models", default="models", help="Output directory for model files")
    parser.add_argument("--reports", default="reports", help="Output directory for reports")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--random-state", type=int, default=42)
    args = parser.parse_args()
    try:
        data = load_dataset(args.data)
        report = train_and_evaluate(
            data, args.models, args.reports, args.test_size, args.random_state
        )
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
