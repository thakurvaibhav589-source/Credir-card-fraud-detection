"""Load and validate the public credit-card fraud CSV dataset."""

from pathlib import Path

import pandas as pd


EXPECTED_FEATURES = ["Time", "Amount"] + [f"V{i}" for i in range(1, 29)]
TARGET = "Class"
EXPECTED_COLUMNS = EXPECTED_FEATURES + [TARGET]


class DatasetError(ValueError):
    """Raised when a dataset is missing or does not match the expected schema."""


def load_dataset(path: str | Path) -> pd.DataFrame:
    """Read the Kaggle-style CSV and perform basic schema/value validation."""
    csv_path = Path(path)
    if not csv_path.is_file():
        raise DatasetError(
            f"Dataset not found: {csv_path}. Download creditcard.csv and place it at this path."
        )

    try:
        frame = pd.read_csv(csv_path)
    except (OSError, pd.errors.ParserError, UnicodeDecodeError) as exc:
        raise DatasetError(f"Could not read dataset '{csv_path}': {exc}") from exc

    missing = [column for column in EXPECTED_COLUMNS if column not in frame.columns]
    if missing:
        raise DatasetError(f"Dataset is missing required columns: {', '.join(missing)}")
    frame = frame[EXPECTED_COLUMNS].copy()
    if frame.empty:
        raise DatasetError("Dataset contains no transaction rows.")
    if frame.isna().any().any():
        bad = frame.columns[frame.isna().any()].tolist()
        raise DatasetError(f"Dataset has missing values in: {', '.join(bad)}")

    for column in EXPECTED_COLUMNS:
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    if frame.isna().any().any():
        bad = frame.columns[frame.isna().any()].tolist()
        raise DatasetError(f"Dataset has non-numeric values in: {', '.join(bad)}")
    if not frame[TARGET].isin([0, 1]).all():
        raise DatasetError("'Class' must contain only 0 (legitimate) or 1 (fraud).")
    if frame[TARGET].nunique() != 2:
        raise DatasetError("Dataset must contain both legitimate and fraudulent rows.")
    if frame[TARGET].value_counts().min() < 2:
        raise DatasetError("Each class needs at least two rows for stratified train/test splitting.")
    return frame
