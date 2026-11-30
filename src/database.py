"""Small SQLite data-access layer for saved transaction predictions."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


@contextmanager
def connect(database_path: str | Path) -> Iterator[sqlite3.Connection]:
    """Yield and reliably close a SQLite connection with named query columns."""
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database(database_path: str | Path) -> None:
    """Create the transaction history table if it does not already exist."""
    with connect(database_path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                prediction TEXT NOT NULL CHECK (prediction IN ('Fraud', 'Legitimate')),
                predicted_class INTEGER NOT NULL CHECK (predicted_class IN (0, 1)),
                fraud_probability REAL NOT NULL CHECK (fraud_probability >= 0 AND fraud_probability <= 1),
                transaction_data TEXT NOT NULL
            )
            """
        )


def save_prediction(
    database_path: str | Path,
    features: dict[str, float],
    predicted_class: int,
    fraud_probability: float,
) -> dict[str, Any]:
    """Persist a prediction and return its generated ID and UTC timestamp."""
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    prediction = "Fraud" if predicted_class == 1 else "Legitimate"
    with connect(database_path) as connection:
        cursor = connection.execute(
            """
            INSERT INTO transactions
                (timestamp, prediction, predicted_class, fraud_probability, transaction_data)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                prediction,
                predicted_class,
                fraud_probability,
                json.dumps(features, separators=(",", ":")),
            ),
        )
        transaction_id = cursor.lastrowid
    return {
        "transaction_id": transaction_id,
        "timestamp": timestamp,
        "prediction": prediction,
        "predicted_class": predicted_class,
        "fraud_probability": fraud_probability,
        "transaction": features,
    }


def get_history(
    database_path: str | Path, limit: int = 50, offset: int = 0
) -> list[dict[str, Any]]:
    """Return newest saved predictions first, including the submitted features."""
    with connect(database_path) as connection:
        rows = connection.execute(
            """
            SELECT id, timestamp, prediction, predicted_class,
                   fraud_probability, transaction_data
            FROM transactions
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()
    return [
        {
            "transaction_id": row["id"],
            "timestamp": row["timestamp"],
            "prediction": row["prediction"],
            "predicted_class": row["predicted_class"],
            "fraud_probability": row["fraud_probability"],
            "fraud_probability_percent": round(row["fraud_probability"] * 100, 2),
            "transaction": json.loads(row["transaction_data"]),
        }
        for row in rows
    ]


def get_statistics(database_path: str | Path) -> dict[str, Any]:
    """Aggregate only persisted predictions for truthful dashboard cards/charts."""
    with connect(database_path) as connection:
        totals = connection.execute(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN predicted_class = 1 THEN 1 ELSE 0 END), 0) AS fraud,
                   COALESCE(SUM(CASE WHEN predicted_class = 0 THEN 1 ELSE 0 END), 0) AS legitimate,
                   COALESCE(AVG(fraud_probability), 0) AS average_fraud_probability
            FROM transactions
            """
        ).fetchone()
        daily_rows = connection.execute(
            """
            SELECT substr(timestamp, 1, 10) AS date,
                   COUNT(*) AS total,
                   SUM(CASE WHEN predicted_class = 1 THEN 1 ELSE 0 END) AS fraud,
                   SUM(CASE WHEN predicted_class = 0 THEN 1 ELSE 0 END) AS legitimate
            FROM transactions
            GROUP BY substr(timestamp, 1, 10)
            ORDER BY date DESC
            LIMIT 14
            """
        ).fetchall()
    total = int(totals["total"])
    fraud = int(totals["fraud"])
    return {
        "total_transactions": total,
        "fraudulent_transactions": fraud,
        "legitimate_transactions": int(totals["legitimate"]),
        "fraud_rate_percent": round((fraud / total * 100) if total else 0, 2),
        "average_fraud_probability_percent": round(
            float(totals["average_fraud_probability"]) * 100, 2
        ),
        "daily_transactions": [
            {
                "date": row["date"],
                "total": int(row["total"]),
                "fraud": int(row["fraud"]),
                "legitimate": int(row["legitimate"]),
            }
            for row in reversed(daily_rows)
        ],
    }


def get_transaction_count(database_path: str | Path) -> int:
    """Return the full saved prediction count for history pagination."""
    with connect(database_path) as connection:
        row = connection.execute("SELECT COUNT(*) AS total FROM transactions").fetchone()
    return int(row["total"])
