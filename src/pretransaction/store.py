"""SQLite persistence for isolated pre-transaction profile histories.

These tables share the application's SQLite file with the legacy PCA demo,
but do not change its schema or records. Profile IDs are random opaque tokens;
they are app-level demo separation, not an authentication system.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


@contextmanager
def _connect(path: str | Path) -> Iterator[sqlite3.Connection]:
    database_path = Path(path)
    database_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database_path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_pretransaction_store(path: str | Path) -> None:
    with _connect(path) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS pretransaction_profiles (
                profile_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pretransaction_analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile_id TEXT NOT NULL REFERENCES pretransaction_profiles(profile_id),
                transaction_time TEXT NOT NULL,
                created_at TEXT NOT NULL,
                amount REAL NOT NULL CHECK (amount >= 0),
                amount_currency TEXT NOT NULL DEFAULT 'USD',
                model_amount_usd REAL CHECK (model_amount_usd >= 0),
                exchange_rate_to_usd REAL CHECK (exchange_rate_to_usd > 0),
                exchange_rate_timestamp TEXT,
                merchant TEXT NOT NULL,
                category TEXT NOT NULL,
                transaction_location TEXT NOT NULL DEFAULT '',
                payment_mode TEXT NOT NULL DEFAULT '',
                device_status TEXT NOT NULL DEFAULT '',
                transaction_context TEXT NOT NULL DEFAULT '',
                device_type TEXT NOT NULL DEFAULT '',
                device_info TEXT NOT NULL DEFAULT '',
                gps_latitude REAL,
                gps_longitude REAL,
                gps_accuracy_m REAL,
                gps_permission_status TEXT NOT NULL DEFAULT 'not_requested',
                location_anomaly_score REAL CHECK (location_anomaly_score BETWEEN 0 AND 100),
                location_anomaly_status TEXT NOT NULL DEFAULT 'unavailable',
                location_distance_km REAL,
                location_elapsed_minutes REAL,
                location_speed_kmh REAL,
                location_reasons_json TEXT NOT NULL DEFAULT '[]',
                ml_fraud_probability REAL NOT NULL CHECK (ml_fraud_probability BETWEEN 0 AND 1),
                model_prediction TEXT NOT NULL CHECK (model_prediction IN ('Fraud', 'Legitimate')),
                behavioral_anomaly_score REAL CHECK (behavioral_anomaly_score BETWEEN 0 AND 100),
                history_status TEXT NOT NULL,
                timing_anomaly_score REAL CHECK (timing_anomaly_score BETWEEN 0 AND 100),
                timing_anomaly_status TEXT NOT NULL DEFAULT 'insufficient_history',
                timing_reasons_json TEXT NOT NULL DEFAULT '[]',
                timing_explanation TEXT NOT NULL DEFAULT '',
                recommendation TEXT NOT NULL CHECK (recommendation IN ('Low Risk', 'Medium Risk', 'High Risk')),
                reasons_json TEXT NOT NULL,
                model_version TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pretransaction_profile_time
                ON pretransaction_analyses(profile_id, transaction_time, id);
            CREATE INDEX IF NOT EXISTS idx_pretransaction_profile_created
                ON pretransaction_analyses(profile_id, created_at DESC, id DESC);
            """
        )
        # Additive migrations preserve existing assessments and legacy records.
        existing = {row[1] for row in connection.execute("PRAGMA table_info(pretransaction_analyses)")}
        additions = {
            "transaction_context": "TEXT NOT NULL DEFAULT ''",
            "amount_currency": "TEXT NOT NULL DEFAULT 'USD'",
            "model_amount_usd": "REAL",
            "exchange_rate_to_usd": "REAL",
            "exchange_rate_timestamp": "TEXT",
            "device_type": "TEXT NOT NULL DEFAULT ''",
            "device_info": "TEXT NOT NULL DEFAULT ''",
            "gps_latitude": "REAL",
            "gps_longitude": "REAL",
            "gps_accuracy_m": "REAL",
            "gps_permission_status": "TEXT NOT NULL DEFAULT 'not_requested'",
            "location_anomaly_score": "REAL",
            "location_anomaly_status": "TEXT NOT NULL DEFAULT 'unavailable'",
            "location_distance_km": "REAL",
            "location_elapsed_minutes": "REAL",
            "location_speed_kmh": "REAL",
            "location_reasons_json": "TEXT NOT NULL DEFAULT '[]'",
            "timing_anomaly_score": "REAL",
            "timing_anomaly_status": "TEXT NOT NULL DEFAULT 'insufficient_history'",
            "timing_reasons_json": "TEXT NOT NULL DEFAULT '[]'",
            "timing_explanation": "TEXT NOT NULL DEFAULT ''",
        }
        for column, declaration in additions.items():
            if column not in existing:
                connection.execute(f"ALTER TABLE pretransaction_analyses ADD COLUMN {column} {declaration}")
        connection.execute("UPDATE pretransaction_analyses SET model_amount_usd = amount WHERE model_amount_usd IS NULL")


def create_profile(path: str | Path, profile_id: str, display_name: str) -> dict[str, str]:
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connect(path) as connection:
        connection.execute(
            "INSERT INTO pretransaction_profiles(profile_id, display_name, created_at) VALUES (?, ?, ?)",
            (profile_id, display_name, created_at),
        )
    return {"profile_id": profile_id, "display_name": display_name, "created_at": created_at}


def list_profiles(path: str | Path) -> list[dict[str, str]]:
    with _connect(path) as connection:
        rows = connection.execute(
            """SELECT p.profile_id, p.display_name, p.created_at,
                      COUNT(a.id) AS transaction_count
               FROM pretransaction_profiles p
               LEFT JOIN pretransaction_analyses a ON a.profile_id = p.profile_id
               WHERE p.user_id IS NULL
               GROUP BY p.profile_id ORDER BY p.created_at, p.profile_id"""
        ).fetchall()
    return [dict(row) for row in rows]


def profile_exists(path: str | Path, profile_id: str) -> bool:
    with _connect(path) as connection:
        row = connection.execute(
            "SELECT 1 FROM pretransaction_profiles WHERE profile_id = ? AND user_id IS NULL", (profile_id,)
        ).fetchone()
    return row is not None


def user_owns_profile(path: str | Path, profile_id: str, user_id: str) -> bool:
    with _connect(path) as connection:
        row = connection.execute(
            "SELECT 1 FROM pretransaction_profiles WHERE profile_id = ? AND user_id = ?",
            (profile_id, user_id),
        ).fetchone()
    return row is not None


def prior_transactions(
    path: str | Path, profile_id: str, transaction_time: str
) -> list[dict[str, Any]]:
    """Return only events strictly earlier than the transaction being assessed."""
    with _connect(path) as connection:
        rows = connection.execute(
            """SELECT transaction_time, COALESCE(model_amount_usd, amount) AS amount,
                      amount_currency, merchant, category, gps_latitude, gps_longitude
               FROM pretransaction_analyses
               WHERE profile_id = ? AND transaction_time < ?
               ORDER BY transaction_time, id""",
            (profile_id, transaction_time),
        ).fetchall()
    return [dict(row) for row in rows]


def save_analysis(path: str | Path, values: dict[str, Any]) -> dict[str, Any]:
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connect(path) as connection:
        cursor = connection.execute(
            """INSERT INTO pretransaction_analyses
               (profile_id, transaction_time, created_at, amount, amount_currency,
                model_amount_usd, exchange_rate_to_usd, exchange_rate_timestamp, merchant, category,
                transaction_location, payment_mode, device_status, transaction_context,
                device_type, device_info, gps_latitude, gps_longitude, gps_accuracy_m,
                gps_permission_status, location_anomaly_score, location_anomaly_status,
                location_distance_km, location_elapsed_minutes, location_speed_kmh,
                location_reasons_json, ml_fraud_probability,
                model_prediction, behavioral_anomaly_score, history_status,
                timing_anomaly_score, timing_anomaly_status, timing_reasons_json, timing_explanation, recommendation,
                reasons_json, model_version)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                values["profile_id"], values["transaction_time"], created_at,
                values["amount"], values.get("amount_currency", "USD"), values.get("model_amount_usd", values["amount"]),
                values.get("exchange_rate_to_usd", 1.0), values.get("exchange_rate_timestamp"),
                values["merchant"], values["category"],
                values["transaction_location"], values["payment_mode"], values["device_status"],
                values.get("transaction_context", ""), values.get("device_type", ""),
                values.get("device_info", ""), values.get("gps_latitude"),
                values.get("gps_longitude"), values.get("gps_accuracy_m"),
                values.get("gps_permission_status", "not_requested"),
                values.get("location_anomaly_score"), values.get("location_anomaly_status", "unavailable"),
                values.get("location_distance_km"), values.get("location_elapsed_minutes"),
                values.get("location_speed_kmh"), json.dumps(values.get("location_suspicious_indicators", [])),
                values["ml_fraud_probability"], values["model_prediction"],
                values["behavioral_anomaly_score"], values["history_status"],
                values.get("timing_anomaly_score"), values.get("timing_anomaly_status", "insufficient_history"),
                json.dumps(values.get("timing_suspicious_indicators", [])), values.get("timing_explanation", ""),
                values["recommendation"], json.dumps(values["suspicious_indicators"]),
                values["model_version"],
            ),
        )
        analysis_id = cursor.lastrowid
    return {"analysis_id": analysis_id, "created_at": created_at}


def get_analyses(
    path: str | Path, profile_id: str, limit: int = 20, offset: int = 0
) -> tuple[list[dict[str, Any]], int]:
    with _connect(path) as connection:
        total = int(connection.execute(
            "SELECT COUNT(*) FROM pretransaction_analyses WHERE profile_id = ?", (profile_id,)
        ).fetchone()[0])
        rows = connection.execute(
            """SELECT id, transaction_time, created_at, amount, amount_currency,
                      exchange_rate_to_usd, exchange_rate_timestamp, merchant, category,
                      transaction_location, payment_mode, device_status,
                      transaction_context, device_type, device_info,
                      gps_latitude, gps_longitude, gps_accuracy_m, gps_permission_status,
                      location_anomaly_score, location_anomaly_status, location_distance_km,
                      location_elapsed_minutes, location_speed_kmh, location_reasons_json,
                      ml_fraud_probability, model_prediction, behavioral_anomaly_score,
                      history_status, timing_anomaly_score, timing_anomaly_status,
                      timing_reasons_json, timing_explanation, recommendation, reasons_json, model_version
               FROM pretransaction_analyses WHERE profile_id = ?
               ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?""",
            (profile_id, limit, offset),
        ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item["analysis_id"] = item.pop("id")
        item["ml_fraud_probability_percent"] = round(item["ml_fraud_probability"] * 100, 2)
        item["suspicious_indicators"] = json.loads(item.pop("reasons_json"))
        item["location_suspicious_indicators"] = json.loads(item.pop("location_reasons_json"))
        item["timing_suspicious_indicators"] = json.loads(item.pop("timing_reasons_json"))
        items.append(item)
    return items, total


def get_profile_statistics(path: str | Path, profile_id: str) -> dict[str, Any]:
    """Return dashboard aggregates derived only from the selected profile rows."""
    with _connect(path) as connection:
        summary = connection.execute(
            """SELECT COUNT(*) AS total,
                      SUM(CASE WHEN recommendation = 'High Risk' THEN 1 ELSE 0 END) AS high_risk,
                      SUM(CASE WHEN recommendation = 'Medium Risk' THEN 1 ELSE 0 END) AS medium_risk,
                      SUM(CASE WHEN recommendation = 'Low Risk' THEN 1 ELSE 0 END) AS low_risk,
                      SUM(CASE WHEN model_prediction = 'Fraud' THEN 1 ELSE 0 END) AS fraud_predictions,
                      SUM(CASE WHEN model_prediction = 'Legitimate' THEN 1 ELSE 0 END) AS legitimate_predictions,
                      COALESCE(SUM(amount), 0) AS total_amount,
                      AVG(amount) AS average_amount,
                      AVG(ml_fraud_probability) AS average_ml_probability,
                      AVG(behavioral_anomaly_score) AS average_anomaly_score,
                      SUM(CASE WHEN behavioral_anomaly_score >= 70 THEN 1 ELSE 0 END) AS elevated_anomalies
               FROM pretransaction_analyses WHERE profile_id = ?""",
            (profile_id,),
        ).fetchone()
        currency_totals = connection.execute(
            """SELECT amount_currency, COUNT(*) AS count, COALESCE(SUM(amount),0) AS amount
               FROM pretransaction_analyses WHERE profile_id = ? GROUP BY amount_currency""",
            (profile_id,),
        ).fetchall()
        daily = connection.execute(
            """SELECT substr(created_at, 1, 10) AS date, COUNT(*) AS total,
                      SUM(CASE WHEN recommendation = 'High Risk' THEN 1 ELSE 0 END) AS high_risk,
                      SUM(CASE WHEN recommendation = 'Medium Risk' THEN 1 ELSE 0 END) AS medium_risk,
                      SUM(CASE WHEN recommendation = 'Low Risk' THEN 1 ELSE 0 END) AS low_risk,
                      SUM(CASE WHEN model_prediction = 'Fraud' THEN 1 ELSE 0 END) AS fraud_predictions,
                      SUM(CASE WHEN model_prediction = 'Legitimate' THEN 1 ELSE 0 END) AS legitimate_predictions,
                      COALESCE(SUM(amount), 0) AS total_amount,
                      AVG(ml_fraud_probability) AS average_ml_probability
               FROM pretransaction_analyses WHERE profile_id = ?
               GROUP BY substr(created_at, 1, 10) ORDER BY date DESC LIMIT 365""",
            (profile_id,),
        ).fetchall()
        daily_amounts = connection.execute(
            """SELECT substr(created_at,1,10) AS date, amount_currency, SUM(amount) AS amount
               FROM pretransaction_analyses WHERE profile_id=? GROUP BY date,amount_currency""",
            (profile_id,),
        ).fetchall()
        categories = connection.execute(
            """SELECT category, COUNT(*) AS count, COALESCE(SUM(amount), 0) AS total_amount
               FROM pretransaction_analyses WHERE profile_id = ?
               GROUP BY category ORDER BY count DESC, total_amount DESC LIMIT 8""",
            (profile_id,),
        ).fetchall()
        category_amounts = connection.execute(
            """SELECT category,amount_currency,SUM(amount) AS amount
               FROM pretransaction_analyses WHERE profile_id=? GROUP BY category,amount_currency""",
            (profile_id,),
        ).fetchall()
        merchants = connection.execute(
            """SELECT merchant, COUNT(*) AS count, COALESCE(SUM(amount), 0) AS total_amount
               FROM pretransaction_analyses WHERE profile_id = ?
               GROUP BY merchant ORDER BY count DESC, total_amount DESC LIMIT 5""",
            (profile_id,),
        ).fetchall()
        merchant_amounts = connection.execute(
            """SELECT merchant,amount_currency,SUM(amount) AS amount
               FROM pretransaction_analyses WHERE profile_id=? GROUP BY merchant,amount_currency""",
            (profile_id,),
        ).fetchall()
        merchant_count = connection.execute(
            "SELECT COUNT(DISTINCT merchant) FROM pretransaction_analyses WHERE profile_id = ?",
            (profile_id,),
        ).fetchone()[0]
        security_rows = connection.execute(
            """SELECT id, created_at, merchant, category, amount, amount_currency, recommendation,
                      model_prediction, ml_fraud_probability, behavioral_anomaly_score, reasons_json,
                      location_anomaly_score, location_anomaly_status, location_distance_km,
                      location_elapsed_minutes, location_speed_kmh, location_reasons_json
               FROM pretransaction_analyses WHERE profile_id = ?
                 AND (recommendation = 'High Risk' OR behavioral_anomaly_score >= 70)
               ORDER BY created_at DESC, id DESC LIMIT 8""",
            (profile_id,),
        ).fetchall()
        location_anomaly_count = int(connection.execute(
            """SELECT COUNT(*) FROM pretransaction_analyses
               WHERE profile_id = ? AND location_anomaly_status = 'potential_rapid_travel'""",
            (profile_id,),
        ).fetchone()[0])
        latest_location = connection.execute(
            """SELECT gps_latitude, gps_longitude, transaction_time, created_at
               FROM pretransaction_analyses WHERE profile_id = ?
                 AND gps_latitude IS NOT NULL AND gps_longitude IS NOT NULL
               ORDER BY created_at DESC, id DESC LIMIT 1""",
            (profile_id,),
        ).fetchone()
        latest_location_assessment = connection.execute(
            """SELECT gps_permission_status, transaction_time, created_at
               FROM pretransaction_analyses WHERE profile_id = ?
                 AND (gps_permission_status != 'not_requested' OR gps_latitude IS NOT NULL)
               ORDER BY created_at DESC, id DESC LIMIT 1""",
            (profile_id,),
        ).fetchone()
    total = int(summary["total"] or 0)
    daily_amount_map = {
        row["date"]: {
            amount["amount_currency"]: round(float(amount["amount"]), 2)
            for amount in daily_amounts if amount["date"] == row["date"]
        }
        for row in daily
    }
    category_amount_map = {
        row["category"]: {
            amount["amount_currency"]: round(float(amount["amount"]), 2)
            for amount in category_amounts if amount["category"] == row["category"]
        }
        for row in categories
    }
    merchant_amount_map = {
        row["merchant"]: {
            amount["amount_currency"]: round(float(amount["amount"]), 2)
            for amount in merchant_amounts if amount["merchant"] == row["merchant"]
        }
        for row in merchants
    }
    return {
        "profile_id": profile_id,
        "total_analyses": total,
        "high_risk": int(summary["high_risk"] or 0),
        "medium_risk": int(summary["medium_risk"] or 0),
        "low_risk": int(summary["low_risk"] or 0),
        "fraud_predictions": int(summary["fraud_predictions"] or 0),
        "legitimate_predictions": int(summary["legitimate_predictions"] or 0),
        "total_amount": round(float(summary["total_amount"] or 0), 2) if len(currency_totals) <= 1 else None,
        "average_amount": round(float(summary["average_amount"] or 0), 2) if len(currency_totals) <= 1 else None,
        "amounts_by_currency": [
            {"currency": row["amount_currency"], "count": int(row["count"]), "amount": round(float(row["amount"]), 2)}
            for row in currency_totals
        ],
        "unique_merchant_count": int(merchant_count or 0),
        "elevated_anomalies": int(summary["elevated_anomalies"] or 0),
        "average_ml_fraud_probability_percent": round(float(summary["average_ml_probability"] or 0) * 100, 2),
        "average_behavioral_anomaly_score": (
            round(float(summary["average_anomaly_score"]), 2)
            if summary["average_anomaly_score"] is not None else None
        ),
        "daily_analyses": [
            {
                "date": row["date"], "total": int(row["total"]),
                "high_risk": int(row["high_risk"] or 0),
                "medium_risk": int(row["medium_risk"] or 0),
                "low_risk": int(row["low_risk"] or 0),
                "fraud_predictions": int(row["fraud_predictions"] or 0),
                "legitimate_predictions": int(row["legitimate_predictions"] or 0),
                "total_amount": (
                    next(iter(daily_amount_map[row["date"]].values()))
                    if len(daily_amount_map[row["date"]]) == 1 else None
                ),
                "average_ml_probability_percent": round(float(row["average_ml_probability"] or 0) * 100, 2),
                "amounts_by_currency": daily_amount_map[row["date"]],
            }
            for row in reversed(daily)
        ],
        "category_breakdown": [
            {"category": row["category"], "count": int(row["count"]),
             "total_amount": next(iter(category_amount_map[row["category"]].values())) if len(category_amount_map[row["category"]]) == 1 else None,
             "amounts_by_currency": category_amount_map[row["category"]]}
            for row in categories
        ],
        "merchant_breakdown": [
            {"merchant": row["merchant"], "count": int(row["count"]),
             "total_amount": next(iter(merchant_amount_map[row["merchant"]].values())) if len(merchant_amount_map[row["merchant"]]) == 1 else None,
             "amounts_by_currency": merchant_amount_map[row["merchant"]]}
            for row in merchants
        ],
        "security_activity": [
            {
                "analysis_id": int(row["id"]),
                "created_at": row["created_at"],
                "merchant": row["merchant"],
                "category": row["category"],
                "amount": round(float(row["amount"]), 2),
                "amount_currency": row["amount_currency"],
                "recommendation": row["recommendation"],
                "model_prediction": row["model_prediction"],
                "ml_fraud_probability_percent": round(float(row["ml_fraud_probability"]) * 100, 2),
                "behavioral_anomaly_score": row["behavioral_anomaly_score"],
                "suspicious_indicators": json.loads(row["reasons_json"]),
                "location_anomaly_score": row["location_anomaly_score"],
                "location_anomaly_status": row["location_anomaly_status"],
                "location_distance_km": row["location_distance_km"],
                "location_elapsed_minutes": row["location_elapsed_minutes"],
                "location_speed_kmh": row["location_speed_kmh"],
                "location_suspicious_indicators": json.loads(row["location_reasons_json"]),
            }
            for row in security_rows
        ],
        "location_summary": {
            "recent_detected_location": (
                {
                    "latitude": float(latest_location["gps_latitude"]),
                    "longitude": float(latest_location["gps_longitude"]),
                    "transaction_time": latest_location["transaction_time"],
                    "assessed_at": latest_location["created_at"],
                }
                if latest_location else None
            ),
            "location_anomaly_count": location_anomaly_count,
            "gps_permission_status": (
                latest_location_assessment["gps_permission_status"]
                if latest_location_assessment else "not_requested"
            ),
            "last_location_assessment": (
                latest_location_assessment["created_at"] if latest_location_assessment else None
            ),
        },
    }
