"""Leakage-aware preparation for the Sparkov human-readable transaction data.

The raw Kaggle files are intentionally kept outside the legacy PCA workflow.
This module never writes source card identifiers or the raw source rows to the
prepared outputs. The source card number is used in memory only to group past
events while behavioral features are calculated.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd


SOURCE_COLUMNS = [
    "Unnamed: 0",
    "trans_date_trans_time",
    "cc_num",
    "merchant",
    "category",
    "amt",
    "first",
    "last",
    "gender",
    "street",
    "city",
    "state",
    "zip",
    "lat",
    "long",
    "city_pop",
    "job",
    "dob",
    "trans_num",
    "unix_time",
    "merch_lat",
    "merch_long",
    "is_fraud",
]

REQUIRED_SOURCE_COLUMNS = [column for column in SOURCE_COLUMNS if column != "Unnamed: 0"]
TARGET = "is_fraud"
TIMESTAMP = "transaction_time"
SOURCE_DATASET = "kartik2112/fraud-detection"
SOURCE_DATASET_VERSION = 1

# These are the model inputs after causal feature construction. Source/profile
# identifiers, target, raw date, payment mode, and device status are excluded.
NUMERIC_FEATURES = [
    "amount",
    "hour_sin",
    "hour_cos",
    "weekday_sin",
    "weekday_cos",
    "is_weekend",
    "prior_transaction_count",
    "prior_transactions_1h",
    "prior_transactions_24h",
    "prior_transactions_7d",
    "hours_since_previous",
    "prior_mean_amount",
    "amount_to_prior_mean_ratio",
    "amount_z_score",
    "prior_transactions_per_day",
    "prior_merchant_count",
    "prior_category_count",
    "merchant_is_new",
    "home_to_merchant_km",
]
CATEGORICAL_FEATURES = ["merchant", "category"]
MODEL_FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES


class PreparationError(ValueError):
    """Raised when source data cannot safely be prepared for training."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _read_source(path: str | Path) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load only modeling/grouping columns while auditing the full CSV header."""
    csv_path = Path(path)
    if not csv_path.is_file():
        raise PreparationError(
            f"Sparkov source file not found: {csv_path}. Expected fraudTrain.csv and fraudTest.csv."
        )

    try:
        header = list(pd.read_csv(csv_path, nrows=0).columns)
        missing = sorted(set(REQUIRED_SOURCE_COLUMNS) - set(header))
        unexpected = sorted(set(header) - set(SOURCE_COLUMNS))
        if missing:
            raise PreparationError(f"{csv_path.name} is missing columns: {', '.join(missing)}")
        if unexpected:
            raise PreparationError(f"{csv_path.name} has unexpected columns: {', '.join(unexpected)}")
        schema_sample = pd.read_csv(csv_path, nrows=1000, low_memory=False)

        # Keep the identifier as text during ingestion (never parse it as a
        # number); categorical dtypes reduce memory on the large CSV files.
        use_columns = [column for column in REQUIRED_SOURCE_COLUMNS if column in header]
        frame = pd.read_csv(
            csv_path,
            usecols=use_columns,
            dtype={
                "cc_num": "string",
                "merchant": "string",
                "category": "string",
                "trans_num": "string",
                "amt": "float32",
                "lat": "float32",
                "long": "float32",
                "merch_lat": "float32",
                "merch_long": "float32",
                "is_fraud": "int8",
            },
        )
    except PreparationError:
        raise
    except (OSError, UnicodeDecodeError, pd.errors.ParserError, ValueError) as exc:
        raise PreparationError(f"Could not parse '{csv_path}': {exc}") from exc

    if frame.empty:
        raise PreparationError(f"{csv_path.name} contains no data rows.")
    if frame[TARGET].isna().any() or not frame[TARGET].isin([0, 1]).all():
        raise PreparationError(f"{csv_path.name} must have a non-missing binary '{TARGET}' target.")
    if frame["trans_num"].isna().any() or frame["trans_num"].duplicated().any():
        raise PreparationError(f"{csv_path.name} has missing or duplicate transaction IDs.")

    source_missing = int(frame.isna().sum().sum())
    timestamp = pd.to_datetime(frame["trans_date_trans_time"], errors="coerce", utc=True)
    if timestamp.isna().any():
        raise PreparationError(f"{csv_path.name} contains invalid transaction timestamps.")
    for column in ["amt", "lat", "long", "merch_lat", "merch_long"]:
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    if frame[["amt", "cc_num", "merchant", "category", "trans_num"]].isna().any().any():
        raise PreparationError(f"{csv_path.name} has missing required model/grouping values.")
    if not np.isfinite(frame["amt"].to_numpy(dtype=np.float64)).all() or (frame["amt"] < 0).any():
        raise PreparationError(f"{csv_path.name} has invalid or negative transaction amounts.")

    prefix_mask = frame["merchant"].str.match(r"(?i)^fraud_", na=False)
    audit = {
        "file": csv_path.name,
        "size_bytes": csv_path.stat().st_size,
        "sha256": _sha256(csv_path),
        "source_columns": header,
        "pandas_inferred_dtypes_first_1000_rows": schema_sample.dtypes.astype(str).to_dict(),
        "rows": int(len(frame)),
        "missing_cells_in_loaded_columns": source_missing,
        "duplicate_transaction_ids": int(frame["trans_num"].duplicated().sum()),
        "class_counts": {str(int(k)): int(v) for k, v in frame[TARGET].value_counts().sort_index().items()},
        "fraud_merchant_prefix_rows": int(prefix_mask.sum()),
        "timestamp_min_utc": timestamp.min().isoformat(),
        "timestamp_max_utc": timestamp.max().isoformat(),
        "configured_ingest_dtypes": {
            "cc_num": "string (ephemeral grouping only)",
            "trans_date_trans_time": "parsed UTC datetime",
            "merchant": "string",
            "category": "string",
            "amt": "float32",
            "lat/long/merch_lat/merch_long": "float32",
            "is_fraud": "int8 target",
        },
    }

    result = pd.DataFrame(
        {
            "transaction_time": timestamp,
            "_source_cc_num": frame["cc_num"],
            "merchant": frame["merchant"].astype("string"),
            "category": frame["category"].astype("string"),
            "amount": frame["amt"].astype("float32"),
            "home_lat": frame["lat"].astype("float32"),
            "home_lon": frame["long"].astype("float32"),
            "merchant_lat": frame["merch_lat"].astype("float32"),
            "merchant_lon": frame["merch_long"].astype("float32"),
            TARGET: frame[TARGET].astype("int8"),
            "_trans_num": frame["trans_num"],
        }
    )
    # Sparkov generated names may carry a fraud marker. Strip that token so a
    # merchant string cannot reveal the target directly.
    result["merchant"] = result["merchant"].str.replace(
        r"(?i)^fraud_", "", regex=True
    ).str.strip()
    result["_source_file"] = csv_path.name
    return result, audit


def _prior_counts_by_group(
    times_ns: np.ndarray, group_codes: np.ndarray, window_ns: int | None = None
) -> np.ndarray:
    """Count strictly earlier group events, excluding same-timestamp peers."""
    if window_ns is None:
        # Merchant/category pair groups can be very high cardinality. Aggregate
        # events by (group, timestamp), then cumulative-sum prior timestamp
        # counts in vectorized pandas operations instead of looping per pair.
        grouped = pd.DataFrame(
            {"group_code": group_codes, "time_ns": times_ns, "row_pos": np.arange(len(times_ns))}
        )
        at_time = (
            grouped.groupby(["group_code", "time_ns"], sort=False)
            .size()
            .rename("count_at_time")
            .reset_index()
            .sort_values(["group_code", "time_ns"], kind="mergesort")
        )
        at_time["prior_count"] = (
            at_time.groupby("group_code", sort=False)["count_at_time"].cumsum()
            - at_time["count_at_time"]
        )
        grouped = grouped.merge(
            at_time[["group_code", "time_ns", "prior_count"]],
            on=["group_code", "time_ns"],
            how="left",
            sort=False,
            validate="many_to_one",
        )
        output = np.zeros(len(times_ns), dtype=np.int32)
        output[grouped["row_pos"].to_numpy()] = grouped["prior_count"].to_numpy(dtype=np.int32)
        return output

    output = np.zeros(len(times_ns), dtype=np.int32)
    group_frame = pd.DataFrame({"group_code": group_codes})
    for positions in group_frame.groupby("group_code", sort=False).indices.values():
        positions = np.asarray(positions, dtype=np.int64)
        times = times_ns[positions]
        prior_end = np.searchsorted(times, times, side="left")
        lower = np.searchsorted(times, times - window_ns, side="left")
        output[positions] = prior_end - lower
    return output


def _haversine_km(lat1: np.ndarray, lon1: np.ndarray, lat2: np.ndarray, lon2: np.ndarray) -> np.ndarray:
    """Distance from cardholder home/reference coordinates to merchant coordinates."""
    radians = np.pi / 180.0
    lat1, lon1, lat2, lon2 = [np.asarray(value, dtype=np.float64) * radians for value in (lat1, lon1, lat2, lon2)]
    dlat, dlon = lat2 - lat1, lon2 - lon1
    hav = np.sin(dlat / 2) ** 2 + np.cos(lat1) * np.cos(lat2) * np.sin(dlon / 2) ** 2
    return 6371.0088 * (2 * np.arcsin(np.sqrt(np.clip(hav, 0, 1))))


def build_causal_features(frame: pd.DataFrame) -> pd.DataFrame:
    """Build model features from current inputs and strictly prior events only."""
    required = {
        "transaction_time", "_source_cc_num", "merchant", "category", "amount",
        "home_lat", "home_lon", "merchant_lat", "merchant_lon", TARGET,
    }
    missing = sorted(required - set(frame.columns))
    if missing:
        raise PreparationError(f"Feature builder is missing columns: {', '.join(missing)}")

    ordered = frame.sort_values(["transaction_time"], kind="mergesort").reset_index(drop=True).copy()
    timestamps = pd.to_datetime(ordered["transaction_time"], utc=True)
    times_ns = timestamps.astype("int64").to_numpy()
    user_codes, _ = pd.factorize(ordered["_source_cc_num"], sort=False)
    merchant_codes, _ = pd.factorize(ordered["merchant"], sort=False)
    category_codes, _ = pd.factorize(ordered["category"], sort=False)
    user_merchant_codes, _ = pd.MultiIndex.from_arrays([user_codes, merchant_codes]).factorize(sort=False)
    user_category_codes, _ = pd.MultiIndex.from_arrays([user_codes, category_codes]).factorize(sort=False)

    prior_count = _prior_counts_by_group(times_ns, user_codes)
    counts_1h = _prior_counts_by_group(times_ns, user_codes, 60 * 60 * 1_000_000_000)
    counts_24h = _prior_counts_by_group(times_ns, user_codes, 24 * 60 * 60 * 1_000_000_000)
    counts_7d = _prior_counts_by_group(times_ns, user_codes, 7 * 24 * 60 * 60 * 1_000_000_000)
    merchant_count = _prior_counts_by_group(times_ns, user_merchant_codes)
    category_count = _prior_counts_by_group(times_ns, user_category_codes)

    prior_mean = np.full(len(ordered), np.nan, dtype=np.float64)
    prior_std = np.full(len(ordered), np.nan, dtype=np.float64)
    previous_time = np.full(len(ordered), np.nan, dtype=np.float64)
    frequency_per_day = np.full(len(ordered), np.nan, dtype=np.float64)
    user_frame = pd.DataFrame({"user_code": user_codes})
    amounts = ordered["amount"].to_numpy(dtype=np.float64)
    for positions in user_frame.groupby("user_code", sort=False).indices.values():
        positions = np.asarray(positions, dtype=np.int64)
        group_times = times_ns[positions]
        prior_end = np.searchsorted(group_times, group_times, side="left")
        prefix_sum = np.concatenate(([0.0], np.cumsum(amounts[positions], dtype=np.float64)))
        prefix_squares = np.concatenate(([0.0], np.cumsum(amounts[positions] ** 2, dtype=np.float64)))
        sums = prefix_sum[prior_end]
        square_sums = prefix_squares[prior_end]
        valid = prior_end > 0
        prior_mean[positions[valid]] = sums[valid] / prior_end[valid]
        enough = prior_end > 1
        variance = np.zeros(len(positions), dtype=np.float64)
        variance[enough] = (
            square_sums[enough] - (sums[enough] ** 2 / prior_end[enough])
        ) / (prior_end[enough] - 1)
        prior_std[positions[enough]] = np.sqrt(np.maximum(variance[enough], 0.0))
        previous_positions = prior_end - 1
        previous_time[positions[valid]] = group_times[previous_positions[valid]] / 1e9
        elapsed_days = (group_times / 1e9 - group_times[0] / 1e9) / 86400.0
        frequency_per_day[positions[valid]] = prior_end[valid] / np.maximum(elapsed_days[valid], 1.0 / 24.0)

    dt = timestamps.dt
    hour = dt.hour.to_numpy() + dt.minute.to_numpy() / 60.0
    weekday = dt.dayofweek.to_numpy()
    delta_seconds = times_ns / 1e9 - previous_time
    amount_array = amounts
    ratio = np.divide(amount_array, prior_mean, out=np.full(len(ordered), np.nan), where=prior_mean > 0)
    z_score = np.divide(
        amount_array - prior_mean,
        prior_std,
        out=np.full(len(ordered), np.nan),
        where=prior_std > 0,
    )
    home_to_merchant = _haversine_km(
        ordered["home_lat"].to_numpy(),
        ordered["home_lon"].to_numpy(),
        ordered["merchant_lat"].to_numpy(),
        ordered["merchant_lon"].to_numpy(),
    )
    location_valid = ordered[["home_lat", "home_lon", "merchant_lat", "merchant_lon"]].notna().all(axis=1).to_numpy()
    home_to_merchant[~location_valid] = np.nan

    output = pd.DataFrame(
        {
            TIMESTAMP: timestamps,
            "amount": ordered["amount"].to_numpy(),
            "merchant": ordered["merchant"].astype("string").to_numpy(),
            "category": ordered["category"].astype("string").to_numpy(),
            "hour_sin": np.sin(2 * np.pi * hour / 24),
            "hour_cos": np.cos(2 * np.pi * hour / 24),
            "weekday_sin": np.sin(2 * np.pi * weekday / 7),
            "weekday_cos": np.cos(2 * np.pi * weekday / 7),
            "is_weekend": (weekday >= 5).astype("int8"),
            "prior_transaction_count": prior_count,
            "prior_transactions_1h": counts_1h,
            "prior_transactions_24h": counts_24h,
            "prior_transactions_7d": counts_7d,
            "hours_since_previous": delta_seconds / 3600.0,
            "prior_mean_amount": prior_mean,
            "amount_to_prior_mean_ratio": ratio,
            "amount_z_score": z_score,
            "prior_transactions_per_day": frequency_per_day,
            "prior_merchant_count": merchant_count,
            "prior_category_count": category_count,
            "merchant_is_new": (merchant_count == 0).astype("int8"),
            # This is reference-home-to-merchant distance from the synthetic
            # source, NOT live GPS or a user's current transaction location.
            "home_to_merchant_km": home_to_merchant,
            TARGET: ordered[TARGET].to_numpy(dtype="int8"),
            "_source_file": ordered.get("_source_file", pd.Series("fixture", index=ordered.index)).to_numpy(),
        }
    )
    return output


def _chronological_split(prepared: pd.DataFrame, train_fraction: float, validation_fraction: float) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    if train_fraction <= 0 or validation_fraction <= 0 or train_fraction + validation_fraction >= 1:
        raise PreparationError("Train and validation fractions must be positive and sum to less than one.")
    unique_times = np.sort(prepared[TIMESTAMP].drop_duplicates().to_numpy())
    if len(unique_times) < 3:
        raise PreparationError("At least three distinct transaction timestamps are required for chronological splitting.")
    train_cut = min(int(np.floor(len(unique_times) * train_fraction)), len(unique_times) - 2)
    validation_cut = min(int(np.floor(len(unique_times) * (train_fraction + validation_fraction))), len(unique_times) - 1)
    if train_cut < 1 or validation_cut <= train_cut:
        raise PreparationError("Could not create non-empty chronological partitions from timestamps.")
    train_boundary = unique_times[train_cut]
    validation_boundary = unique_times[validation_cut]
    train = prepared.loc[prepared[TIMESTAMP] < train_boundary].copy()
    validation = prepared.loc[(prepared[TIMESTAMP] >= train_boundary) & (prepared[TIMESTAMP] < validation_boundary)].copy()
    test = prepared.loc[prepared[TIMESTAMP] >= validation_boundary].copy()
    if min(len(train), len(validation), len(test)) == 0:
        raise PreparationError("Chronological split produced an empty partition.")

    splits = {"train": train, "validation": validation, "test": test}
    summary: dict[str, Any] = {
        "method": "chronological by unique transaction timestamp; equal timestamps kept together",
        "train_fraction_target": train_fraction,
        "validation_fraction_target": validation_fraction,
        "test_fraction_target": 1 - train_fraction - validation_fraction,
        "train_boundary_utc": pd.Timestamp(train_boundary).isoformat(),
        "validation_boundary_utc": pd.Timestamp(validation_boundary).isoformat(),
        "partitions": {},
    }
    last_max = None
    for name, part in splits.items():
        start, end = part[TIMESTAMP].min(), part[TIMESTAMP].max()
        if last_max is not None and start <= last_max:
            raise PreparationError("Chronological split boundaries overlap or are out of order.")
        last_max = end
        counts = part[TARGET].value_counts().sort_index()
        summary["partitions"][name] = {
            "rows": int(len(part)),
            "class_counts": {str(int(k)): int(v) for k, v in counts.items()},
            "fraud_rate": float(part[TARGET].mean()),
            "start_utc": start.isoformat(),
            "end_utc": end.isoformat(),
        }
        if part[TARGET].nunique() != 2:
            raise PreparationError(f"The {name} partition does not contain both classes; inspect split boundaries before training.")
    return train, validation, test, summary


def _verify_prepared_frame(prepared: pd.DataFrame) -> dict[str, Any]:
    """Fail closed on identifiers, unsupported fields, missing core inputs, or infinities."""
    required = set(MODEL_FEATURES + [TARGET, TIMESTAMP, "_source_file"])
    missing_columns = sorted(required - set(prepared.columns))
    forbidden = {
        "cc_num", "_source_cc_num", "trans_num", "first", "last", "street",
        "dob", "zip", "device_status", "payment_mode",
    }
    found_forbidden = sorted(forbidden.intersection(prepared.columns))
    if missing_columns or found_forbidden:
        raise PreparationError(
            f"Prepared schema check failed; missing={missing_columns}, forbidden={found_forbidden}."
        )
    missing_counts = {key: int(value) for key, value in prepared[MODEL_FEATURES].isna().sum().items()}
    numeric = prepared[NUMERIC_FEATURES].to_numpy(dtype=np.float64, na_value=np.nan)
    infinite_values = int(np.isinf(numeric).sum())
    if infinite_values:
        raise PreparationError(f"Prepared numeric features contain {infinite_values} infinite values.")
    core_missing = ["amount", "merchant", "category", TARGET, TIMESTAMP]
    if prepared[core_missing].isna().any().any():
        raise PreparationError("Prepared data has missing required transaction inputs or target values.")
    if (prepared["merchant"].str.match(r"(?i)^fraud_", na=False)).any():
        raise PreparationError("Merchant fraud-prefix tokens remain after cleaning.")
    return {
        "rows": int(len(prepared)),
        "model_features": MODEL_FEATURES,
        "feature_missing_counts": missing_counts,
        "numeric_infinite_values": infinite_values,
        "merchant_prefix_tokens_remaining": 0,
        "source_identifiers_and_personal_fields_persisted": False,
        "payment_mode_or_device_model_features": False,
        "home_to_merchant_distance_semantics": "home/reference to merchant coordinates; not current transaction GPS",
    }


def prepare_dataset(
    train_path: str | Path = "data/raw/fraudTrain.csv",
    test_path: str | Path = "data/raw/fraudTest.csv",
    output_dir: str | Path = "data/prepared/pretransaction",
    train_fraction: float = 0.70,
    validation_fraction: float = 0.15,
) -> dict[str, Any]:
    """Audit, clean, causally engineer, split, and write prepared CSV partitions."""
    train_source, train_audit = _read_source(train_path)
    test_source, test_audit = _read_source(test_path)
    for frame, audit in ((train_source, train_audit), (test_source, test_audit)):
        if frame[TARGET].nunique() != 2:
            raise PreparationError(f"{audit['file']} must contain both fraud classes for evaluation.")

    combined = pd.concat([train_source, test_source], ignore_index=True)
    duplicate_ids = int(combined["_trans_num"].duplicated().sum())
    if duplicate_ids:
        raise PreparationError(f"Found {duplicate_ids} transaction IDs shared/duplicated across source files; resolve before splitting.")
    combined = combined.sort_values([TIMESTAMP], kind="mergesort").reset_index(drop=True)
    prepared = build_causal_features(combined)
    quality_report = _verify_prepared_frame(prepared)
    train, validation, test, split_audit = _chronological_split(
        prepared, train_fraction, validation_fraction
    )

    audit = {
        "dataset": SOURCE_DATASET,
        "dataset_version": SOURCE_DATASET_VERSION,
        "dataset_last_updated_utc": "2020-08-05T15:20:55.217Z",
        "source_files": [train_audit, test_audit],
        "source_rows_total": int(len(combined)),
        "duplicate_transaction_ids_across_files": duplicate_ids,
        "raw_cc_num_persisted": False,
        "raw_personal_fields_persisted": False,
        "payment_mode_available_in_source": False,
        "device_status_available_in_source": False,
        "location_semantics": "lat/long are cardholder home/reference coordinates; merch_lat/merch_long are merchant coordinates; no live GPS location is present",
        "merchant_fraud_prefix_rows_stripped": int(sum(item["fraud_merchant_prefix_rows"] for item in (train_audit, test_audit))),
        "model_features": MODEL_FEATURES,
        "prepared_data_quality": quality_report,
        "target": TARGET,
        "split": split_audit,
        "training_gate": "prepared partitions require review before model training",
    }

    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    train.to_csv(destination / "train.csv", index=False)
    validation.to_csv(destination / "validation.csv", index=False)
    test.to_csv(destination / "test.csv", index=False)
    (destination / "audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    return audit


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", default="data/raw/fraudTrain.csv")
    parser.add_argument("--test", default="data/raw/fraudTest.csv")
    parser.add_argument("--output", default="data/prepared/pretransaction")
    parser.add_argument("--train-fraction", type=float, default=0.70)
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    args = parser.parse_args()
    try:
        audit = prepare_dataset(
            args.train,
            args.test,
            args.output,
            args.train_fraction,
            args.validation_fraction,
        )
    except (PreparationError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(audit, indent=2))


if __name__ == "__main__":
    main()
