"""Inference adapter from human-entered transactions to the v1 model schema."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any

import numpy as np
import pandas as pd

from src.pretransaction.model import compute_behavioral_anomaly
from src.pretransaction.pipeline import MODEL_FEATURES


REQUIRED_INPUT_FIELDS = {
    "profile_id", "amount", "merchant", "category", "transaction_location",
    "transaction_time", "payment_mode", "device_status",
}
OPTIONAL_INPUT_FIELDS = {
    "transaction_context", "device_type", "gps_latitude", "gps_longitude",
    "gps_accuracy_m", "gps_permission_status",
}
# Keep INPUT_FIELDS as the original required public schema for compatibility.
# New device/location context is optional and must not break existing callers.
INPUT_FIELDS = REQUIRED_INPUT_FIELDS
ALLOWED_INPUT_FIELDS = REQUIRED_INPUT_FIELDS | OPTIONAL_INPUT_FIELDS


def validate_assessment(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    missing = sorted(REQUIRED_INPUT_FIELDS - set(payload))
    unexpected = sorted(set(payload) - ALLOWED_INPUT_FIELDS)
    if missing or unexpected:
        parts = []
        if missing:
            parts.append(f"missing fields: {', '.join(missing)}")
        if unexpected:
            parts.append(f"unexpected fields: {', '.join(unexpected)}")
        raise ValueError("Invalid assessment fields (" + "; ".join(parts) + ").")

    profile_id = payload["profile_id"]
    if not isinstance(profile_id, str) or not profile_id.strip() or len(profile_id) > 80:
        raise ValueError("profile_id must be a non-empty profile identifier.")
    amount = payload["amount"]
    if isinstance(amount, bool) or not isinstance(amount, (int, float)):
        raise ValueError("amount must be a number.")
    amount = float(amount)
    if not math.isfinite(amount) or amount < 0 or amount > 1_000_000_000:
        raise ValueError("amount must be finite and between 0 and 1,000,000,000.")

    clean: dict[str, Any] = {"profile_id": profile_id.strip(), "amount": amount}
    for name, maximum in (("merchant", 160), ("category", 80)):
        value = payload[name]
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > maximum:
            raise ValueError(f"{name} must be a non-empty string of at most {maximum} characters.")
        clean[name] = value.strip()
    for name, maximum in (("transaction_location", 160), ("payment_mode", 60), ("device_status", 80)):
        value = payload[name]
        if value is None:
            value = ""
        if not isinstance(value, str) or len(value.strip()) > maximum:
            raise ValueError(f"{name} must be text of at most {maximum} characters.")
        clean[name] = value.strip()

    for name, maximum in (("transaction_context", 400), ("device_type", 60)):
        value = payload.get(name, "")
        if value is None:
            value = ""
        if not isinstance(value, str) or len(value.strip()) > maximum:
            raise ValueError(f"{name} must be text of at most {maximum} characters.")
        clean[name] = value.strip()

    permission = payload.get("gps_permission_status", "not_requested")
    if not isinstance(permission, str) or permission not in {"not_requested", "granted", "denied", "unavailable", "unsupported", "timeout", "manual"}:
        raise ValueError("gps_permission_status is not a supported location status.")
    clean["gps_permission_status"] = permission
    latitude, longitude = payload.get("gps_latitude"), payload.get("gps_longitude")
    if (latitude is None) != (longitude is None):
        raise ValueError("Provide both device GPS coordinates or neither.")
    if latitude is not None:
        for name, value, lower, upper in (
            ("gps_latitude", latitude, -90, 90), ("gps_longitude", longitude, -180, 180),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a number.")
            if not math.isfinite(float(value)) or not lower <= float(value) <= upper:
                raise ValueError(f"{name} is outside the valid coordinate range.")
            clean[name] = float(value)
        if permission not in {"granted", "manual"}:
            raise ValueError("Device coordinates require an explicit granted or manual location status.")
    else:
        clean["gps_latitude"] = clean["gps_longitude"] = None
    accuracy = payload.get("gps_accuracy_m")
    if accuracy is not None:
        if isinstance(accuracy, bool) or not isinstance(accuracy, (int, float)) or not math.isfinite(float(accuracy)) or not 0 <= float(accuracy) <= 100_000:
            raise ValueError("gps_accuracy_m must be a finite value between 0 and 100,000.")
        clean["gps_accuracy_m"] = float(accuracy)
    else:
        clean["gps_accuracy_m"] = None

    raw_time = payload["transaction_time"]
    if not isinstance(raw_time, str):
        raise ValueError("transaction_time must be an ISO-8601 timestamp with a timezone.")
    try:
        parsed_time = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("transaction_time must be a valid ISO-8601 timestamp.") from exc
    if parsed_time.tzinfo is None:
        raise ValueError("transaction_time must include a timezone offset.")
    clean["transaction_time"] = parsed_time.astimezone(timezone.utc).isoformat(timespec="seconds")
    return clean


def build_live_features(
    current: dict[str, Any], history: list[dict[str, Any]]
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Reproduce prepared causal features from this profile's earlier analyses."""
    at = datetime.fromisoformat(current["transaction_time"])
    prior = [
        row for row in history
        if datetime.fromisoformat(row["transaction_time"]) < at
    ]
    prior.sort(key=lambda row: row["transaction_time"])
    amounts = np.asarray([float(row["amount"]) for row in prior], dtype=np.float64)
    model_amount = float(current.get("model_amount_usd", current["amount"]))
    times = [datetime.fromisoformat(row["transaction_time"]) for row in prior]
    merchant = current["merchant"].removeprefix("fraud_").strip()
    category = current["category"].strip()
    one_hour_ago = at.timestamp() - 3600
    one_day_ago = at.timestamp() - 86400
    one_week_ago = at.timestamp() - 7 * 86400
    prior_timestamps = np.asarray([item.timestamp() for item in times], dtype=np.float64)
    count = len(prior)
    same_merchant = sum(row["merchant"] == merchant for row in prior)
    same_category = sum(row["category"] == category for row in prior)
    if count:
        mean = float(amounts.mean())
        elapsed_days = max((at - times[0]).total_seconds() / 86400, 1 / 24)
        per_day = count / elapsed_days
        hours_since = (at - times[-1]).total_seconds() / 3600
    else:
        mean = float("nan")
        per_day = float("nan")
        hours_since = float("nan")
    std = float(amounts.std(ddof=1)) if count > 1 else float("nan")
    ratio = model_amount / mean if count and mean > 0 else float("nan")
    z_score = (model_amount - mean) / std if count > 1 and std > 0 else float("nan")
    hour = at.hour + at.minute / 60
    weekday = at.weekday()
    # The source location fields are not current GPS inputs. Leave this trained
    # distance feature missing for the model's train-fitted median imputer.
    values = {
        "amount": model_amount,
        "hour_sin": math.sin(2 * math.pi * hour / 24),
        "hour_cos": math.cos(2 * math.pi * hour / 24),
        "weekday_sin": math.sin(2 * math.pi * weekday / 7),
        "weekday_cos": math.cos(2 * math.pi * weekday / 7),
        "is_weekend": int(weekday >= 5),
        "prior_transaction_count": count,
        "prior_transactions_1h": int(np.sum(prior_timestamps >= one_hour_ago)),
        "prior_transactions_24h": int(np.sum(prior_timestamps >= one_day_ago)),
        "prior_transactions_7d": int(np.sum(prior_timestamps >= one_week_ago)),
        "hours_since_previous": hours_since,
        "prior_mean_amount": mean,
        "amount_to_prior_mean_ratio": ratio,
        "amount_z_score": z_score,
        "prior_transactions_per_day": per_day,
        "prior_merchant_count": same_merchant,
        "prior_category_count": same_category,
        "merchant_is_new": int(same_merchant == 0),
        "home_to_merchant_km": float("nan"),
        "merchant": merchant,
        "category": category,
    }
    frame = pd.DataFrame([{name: values[name] for name in MODEL_FEATURES}], columns=MODEL_FEATURES)
    summary = {
        "prior_transaction_count": count,
        "average_spending": round(mean, 2) if count else None,
        "average_spending_currency": "USD",
        "transactions_per_day": round(per_day, 2) if count else None,
        "prior_merchant_count": same_merchant,
        "prior_category_count": same_category,
        "prior_transactions_1h": values["prior_transactions_1h"],
        "prior_transactions_24h": values["prior_transactions_24h"],
        "amount_z_score": z_score if math.isfinite(z_score) else None,
    }
    return frame, summary


def get_risk_result(
    current: dict[str, Any],
    history: list[dict[str, Any]],
    artifact: dict[str, Any],
) -> dict[str, Any]:
    model_frame, profile_summary = build_live_features(current, history)
    estimator = artifact["estimator"]
    classes = list(estimator.classes_)
    raw_probability = float(estimator.predict_proba(model_frame)[0, classes.index(1)])
    clipped = np.clip(raw_probability, 1e-6, 1 - 1e-6)
    logits = np.log(clipped / (1 - clipped)).reshape(-1, 1)
    calibrator = artifact["calibrator"]
    fraud_probability = float(
        calibrator.predict_proba(logits)[0, list(calibrator.classes_).index(1)]
    )
    prediction = "Fraud" if fraud_probability >= float(artifact["threshold"]) else "Legitimate"
    anomaly = compute_behavioral_anomaly(
        pd.DataFrame(
            [{
                "prior_transaction_count": profile_summary["prior_transaction_count"],
                "amount_z_score": profile_summary["amount_z_score"],
                "prior_transactions_1h": profile_summary["prior_transactions_1h"],
                "prior_transactions_24h": profile_summary["prior_transactions_24h"],
                "merchant_is_new": int(profile_summary["prior_merchant_count"] == 0),
                "prior_category_count": profile_summary["prior_category_count"],
            }]
        )
    ).iloc[0]
    anomaly_score = None if pd.isna(anomaly["behavioral_anomaly_score"]) else float(anomaly["behavioral_anomaly_score"])
    timing = assess_transaction_timing(current, history)
    indicators = []
    if bool(anomaly["reason_unusual_amount"]):
        indicators.append("Amount is unusually high compared with this profile's history.")
    if bool(anomaly["reason_high_velocity"]):
        indicators.append("Transaction activity is unusually frequent in a short time window.")
    if bool(anomaly["reason_new_merchant"]):
        indicators.append("This merchant has not appeared in this profile's earlier history.")
    if bool(anomaly["reason_new_category"]):
        indicators.append("This category has not appeared in this profile's earlier history.")
    if profile_summary["prior_transaction_count"] < 5:
        indicators.append("Limited history: the behavioral anomaly score is unavailable or less reliable.")

    # These demonstration bands are recommendations, not bank authorization
    # decisions. The separate model label still follows its validation threshold.
    if fraud_probability >= 0.25 or (anomaly_score is not None and anomaly_score >= 70):
        recommendation = "High Risk"
    elif fraud_probability >= 0.05 or (anomaly_score is not None and anomaly_score >= 40):
        recommendation = "Medium Risk"
    else:
        recommendation = "Low Risk"
    return {
        "ml_fraud_probability": fraud_probability,
        "model_prediction": prediction,
        "behavioral_anomaly_score": anomaly_score,
        **timing,
        "history_status": str(anomaly["history_status"]),
        "suspicious_indicators": indicators,
        "recommendation": recommendation,
        "profile_summary": profile_summary,
        "model_version": artifact["model_version"],
    }


def assess_transaction_timing(
    current: dict[str, Any], history: list[dict[str, Any]], minimum_history: int = 5
) -> dict[str, Any]:
    """Compare UTC transaction hour with strictly earlier records for this user."""
    at = datetime.fromisoformat(current["transaction_time"]).astimezone(timezone.utc)
    prior_hours = []
    for row in history:
        try:
            timestamp = datetime.fromisoformat(row["transaction_time"])
        except (KeyError, TypeError, ValueError):
            continue
        if timestamp.astimezone(timezone.utc) < at:
            prior_hours.append(timestamp.astimezone(timezone.utc).hour + timestamp.astimezone(timezone.utc).minute / 60)
    hour = at.hour + at.minute / 60
    if len(prior_hours) < minimum_history:
        return {
            "timing_anomaly_score": None,
            "timing_anomaly_status": "insufficient_history",
            "timing_suspicious_indicators": [],
            "timing_explanation": f"Timing comparison needs {minimum_history} earlier transactions; {len(prior_hours)} are available.",
        }
    distances = [min(abs(hour - previous), 24 - abs(hour - previous)) for previous in prior_hours]
    close_share = sum(distance <= 2 for distance in distances) / len(distances)
    nearest = min(distances)
    unusual = nearest >= 4 and close_share <= 0.10
    if unusual:
        score = min(95.0, 65.0 + (nearest - 4) * 5 + (1 - close_share) * 10)
        explanation = f"This UTC time is {nearest:.1f} hours from the nearest of {len(prior_hours)} earlier transaction times; at most 10% fell within two hours."
        indicators = ["Transaction time is unusual compared with this profile's earlier transaction times (UTC comparison)."]
        status = "unusual"
    else:
        score = max(0.0, min(35.0, 35.0 * (1 - close_share)))
        explanation = f"Transaction time is within two hours of {close_share:.0%} of this profile's {len(prior_hours)} earlier transaction times (UTC comparison)."
        indicators = []
        status = "consistent"
    return {
        "timing_anomaly_score": round(score, 1),
        "timing_anomaly_status": status,
        "timing_suspicious_indicators": indicators,
        "timing_explanation": explanation,
    }
