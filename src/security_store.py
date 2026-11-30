"""Per-account Sentinel Guardian alert persistence."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.authentication import connect


def create_guardian_alert(
    path: str | Path, user_id: str, analysis_id: int, alert_type: str,
    severity: str, title: str, summary: str,
) -> dict[str, Any] | None:
    if severity not in {"info", "warning", "high"}:
        raise ValueError("Invalid alert severity.")
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    dedupe_key = f"assessment:{analysis_id}:{alert_type}"
    with connect(path) as conn:
        cursor = conn.execute(
            """INSERT OR IGNORE INTO sentinel_security_alerts
               (user_id, analysis_id, alert_type, severity, title, summary, source, created_at, dedupe_key)
               VALUES (?, ?, ?, ?, ?, ?, 'assessment', ?, ?)""",
            (user_id, analysis_id, alert_type, severity, title[:120], summary[:500], created_at, dedupe_key),
        )
        if cursor.rowcount != 1:
            return None
        alert_id = cursor.lastrowid
        return {
            "alert_id": alert_id, "user_id": user_id, "analysis_id": analysis_id,
            "alert_type": alert_type, "severity": severity, "title": title[:120],
            "summary": summary[:500], "source": "assessment", "created_at": created_at,
            "read_at": None, "email_sent_at": None,
        }


def get_guardian_alerts(path: str | Path, user_id: str, limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int, int]:
    with connect(path) as conn:
        total = int(conn.execute(
            "SELECT COUNT(*) FROM sentinel_security_alerts WHERE user_id=?", (user_id,),
        ).fetchone()[0])
        unread = int(conn.execute(
            "SELECT COUNT(*) FROM sentinel_security_alerts WHERE user_id=? AND read_at IS NULL", (user_id,),
        ).fetchone()[0])
        rows = conn.execute(
            """SELECT alert_id, analysis_id, alert_type, severity, title, summary, source,
                      created_at, read_at, email_sent_at
               FROM sentinel_security_alerts WHERE user_id=?
               ORDER BY created_at DESC, alert_id DESC LIMIT ? OFFSET ?""",
            (user_id, limit, offset),
        ).fetchall()
    return [dict(row) for row in rows], total, unread


def mark_alert_email_sent(path: str | Path, user_id: str, alert_id: int) -> None:
    with connect(path) as conn:
        conn.execute(
            "UPDATE sentinel_security_alerts SET email_sent_at=? WHERE alert_id=? AND user_id=?",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), alert_id, user_id),
        )
