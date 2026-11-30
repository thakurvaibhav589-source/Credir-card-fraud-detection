"""Authentication and account storage for Sentinel's authenticated UI."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


@contextmanager
def connect(path: str | Path) -> Iterator[sqlite3.Connection]:
    db = Path(path)
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def initialize_auth_database(path: str | Path) -> None:
    with connect(path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                phone TEXT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                monthly_spending_range TEXT NOT NULL,
                primary_city TEXT NOT NULL,
                avatar_filename TEXT,
                security_email_notifications INTEGER NOT NULL DEFAULT 0 CHECK (security_email_notifications IN (0, 1)),
                currency_code TEXT NOT NULL DEFAULT 'USD',
                session_version INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS user_preferred_categories (
                user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                category TEXT NOT NULL,
                PRIMARY KEY(user_id, category)
            );
            CREATE TABLE IF NOT EXISTS auth_sessions (
                session_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                session_version INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                user_agent TEXT NOT NULL DEFAULT '',
                ip_prefix TEXT NOT NULL DEFAULT '',
                last_seen_at TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
            CREATE TABLE IF NOT EXISTS auth_login_history (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT REFERENCES users(user_id) ON DELETE CASCADE,
                event_type TEXT NOT NULL CHECK (event_type IN ('login_success', 'login_failed')),
                created_at TEXT NOT NULL,
                user_agent TEXT NOT NULL DEFAULT '',
                ip_prefix TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_auth_login_user_time ON auth_login_history(user_id, created_at DESC, event_id DESC);
            CREATE TABLE IF NOT EXISTS sentinel_security_alerts (
                alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                analysis_id INTEGER REFERENCES pretransaction_analyses(id) ON DELETE CASCADE,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'high')),
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at TEXT NOT NULL,
                read_at TEXT,
                email_sent_at TEXT,
                dedupe_key TEXT NOT NULL,
                UNIQUE(user_id, dedupe_key)
            );
            CREATE INDEX IF NOT EXISTS idx_guardian_alert_user_time ON sentinel_security_alerts(user_id, created_at DESC, alert_id DESC);
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL,
                used_at TEXT,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_password_reset_user ON password_reset_tokens(user_id);
            CREATE TABLE IF NOT EXISTS auth_rate_limits (
                action TEXT NOT NULL,
                key_hash TEXT NOT NULL,
                attempts INTEGER NOT NULL,
                window_started INTEGER NOT NULL,
                blocked_until INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(action, key_hash)
            );
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );
            """
        )
        user_columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        if "security_email_notifications" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN security_email_notifications INTEGER NOT NULL DEFAULT 0")
        if "currency_code" not in user_columns:
            # Existing Sentinel amounts were entered with a USD prefix; preserve that meaning.
            conn.execute("ALTER TABLE users ADD COLUMN currency_code TEXT NOT NULL DEFAULT 'USD'")
        session_columns = {row[1] for row in conn.execute("PRAGMA table_info(auth_sessions)")}
        for column in ("user_agent", "ip_prefix", "last_seen_at"):
            if column not in session_columns:
                conn.execute(f"ALTER TABLE auth_sessions ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(pretransaction_profiles)")}
        if "user_id" not in columns:
            conn.execute(
                "ALTER TABLE pretransaction_profiles ADD COLUMN user_id TEXT REFERENCES users(user_id)"
            )
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_pre_profiles_user ON pretransaction_profiles(user_id) WHERE user_id IS NOT NULL"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_pre_profiles_unowned ON pretransaction_profiles(user_id, profile_id)"
        )
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, ?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"),),
        )


def _public_user(conn: sqlite3.Connection, user_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        """SELECT user_id, full_name, email, phone, username, monthly_spending_range,
                  primary_city, avatar_filename, security_email_notifications, currency_code, created_at, updated_at
           FROM users WHERE user_id = ?""",
        (user_id,),
    ).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["preferred_categories"] = [
        item[0] for item in conn.execute(
            "SELECT category FROM user_preferred_categories WHERE user_id = ? ORDER BY category",
            (user_id,),
        )
    ]
    return result


def create_account(path: str | Path, values: dict[str, Any]) -> dict[str, Any]:
    from secrets import token_urlsafe

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    user_id, profile_id = token_urlsafe(24), token_urlsafe(24)
    with connect(path) as conn:
        conn.execute(
            """INSERT INTO users
               (user_id, full_name, email, phone, username, password_hash,
                monthly_spending_range, primary_city, avatar_filename, currency_code, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                user_id, values["full_name"], values["email"], values["phone"],
                values["username"], values["password_hash"], values["monthly_spending_range"],
                values["primary_city"], values.get("avatar_filename"), values.get("currency_code", "INR"), now, now,
            ),
        )
        conn.executemany(
            "INSERT INTO user_preferred_categories(user_id, category) VALUES (?, ?)",
            [(user_id, category) for category in values["preferred_categories"]],
        )
        conn.execute(
            "INSERT INTO pretransaction_profiles(profile_id, display_name, created_at, user_id) VALUES (?, ?, ?, ?)",
            (profile_id, values["full_name"], now, user_id),
        )
        user = _public_user(conn, user_id)
    return {"user": user, "profile_id": profile_id}


def get_user_by_identifier(path: str | Path, identifier: str) -> dict[str, Any] | None:
    with connect(path) as conn:
        row = conn.execute(
            "SELECT user_id, username, password_hash, session_version FROM users WHERE email = ? COLLATE NOCASE OR username = ? COLLATE NOCASE",
            (identifier, identifier),
        ).fetchone()
        return dict(row) if row else None


def registration_value_available(path: str | Path, field: str, value: str) -> bool:
    """Check the normalized email or username without returning account data."""
    if field not in {"email", "username"}:
        raise ValueError("Unsupported registration field.")
    with connect(path) as conn:
        row = conn.execute(
            f"SELECT 1 FROM users WHERE {field} = ? COLLATE NOCASE LIMIT 1",
            (value,),
        ).fetchone()
    return row is None


def get_user(path: str | Path, user_id: str) -> dict[str, Any] | None:
    with connect(path) as conn:
        return _public_user(conn, user_id)


def get_session_version(path: str | Path, user_id: str) -> int | None:
    with connect(path) as conn:
        row = conn.execute("SELECT session_version FROM users WHERE user_id=?", (user_id,)).fetchone()
    return int(row[0]) if row else None


def profile_for_user(path: str | Path, user_id: str) -> str | None:
    with connect(path) as conn:
        row = conn.execute(
            "SELECT profile_id FROM pretransaction_profiles WHERE user_id = ?", (user_id,)
        ).fetchone()
    return str(row[0]) if row else None


def create_session(
    path: str | Path, user_id: str, session_version: int, session_id: str, expires_at: int,
    user_agent: str = "", ip_prefix: str = "",
) -> None:
    token_hash = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with connect(path) as conn:
        conn.execute(
            """INSERT INTO auth_sessions
               (session_hash, user_id, session_version, expires_at, created_at, user_agent, ip_prefix, last_seen_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (token_hash, user_id, session_version, expires_at, now, user_agent[:256], ip_prefix[:80], now),
        )


def touch_session(path: str | Path, session_id: str, now: str | None = None) -> None:
    token_hash = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
    with connect(path) as conn:
        conn.execute(
            "UPDATE auth_sessions SET last_seen_at=? WHERE session_hash=?",
            (now or datetime.now(timezone.utc).isoformat(timespec="seconds"), token_hash),
        )


def record_login_event(
    path: str | Path, user_id: str | None, event_type: str, user_agent: str, ip_prefix: str,
) -> None:
    if event_type not in {"login_success", "login_failed"}:
        raise ValueError("Unsupported login event.")
    with connect(path) as conn:
        conn.execute(
            """INSERT INTO auth_login_history(user_id, event_type, created_at, user_agent, ip_prefix)
               VALUES (?, ?, ?, ?, ?)""",
            (user_id, event_type, datetime.now(timezone.utc).isoformat(timespec="seconds"), user_agent[:256], ip_prefix[:80]),
        )


def get_login_history(path: str | Path, user_id: str, limit: int = 20) -> list[dict[str, Any]]:
    with connect(path) as conn:
        rows = conn.execute(
            """SELECT event_id, event_type, created_at, user_agent, ip_prefix
               FROM auth_login_history WHERE user_id=?
               ORDER BY created_at DESC, event_id DESC LIMIT ?""",
            (user_id, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def get_active_sessions(path: str | Path, user_id: str, now: int, current_hash: str) -> list[dict[str, Any]]:
    with connect(path) as conn:
        rows = conn.execute(
            """SELECT session_hash, created_at, last_seen_at, expires_at, user_agent, ip_prefix
               FROM auth_sessions WHERE user_id=? AND expires_at>? ORDER BY last_seen_at DESC""",
            (user_id, now),
        ).fetchall()
    return [{**dict(row), "is_current": row["session_hash"] == current_hash} for row in rows]


def revoke_session(path: str | Path, user_id: str, session_hash: str) -> bool:
    with connect(path) as conn:
        cursor = conn.execute(
            "DELETE FROM auth_sessions WHERE session_hash=? AND user_id=?",
            (session_hash, user_id),
        )
    return cursor.rowcount == 1


def set_security_email_notifications(path: str | Path, user_id: str, enabled: bool) -> None:
    with connect(path) as conn:
        conn.execute(
            "UPDATE users SET security_email_notifications=?, updated_at=? WHERE user_id=?",
            (int(bool(enabled)), datetime.now(timezone.utc).isoformat(timespec="seconds"), user_id),
        )


def mark_security_alert_read(path: str | Path, user_id: str, alert_id: int, read: bool = True) -> bool:
    with connect(path) as conn:
        cursor = conn.execute(
            "UPDATE sentinel_security_alerts SET read_at=? WHERE alert_id=? AND user_id=?",
            (datetime.now(timezone.utc).isoformat(timespec="seconds") if read else None, alert_id, user_id),
        )
    return cursor.rowcount == 1


def get_session_user(path: str | Path, session_id: str, user_id: str, now: int) -> dict[str, Any] | None:
    token_hash = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
    with connect(path) as conn:
        row = conn.execute(
            """SELECT u.user_id, u.session_version, s.session_version AS saved_version
               FROM auth_sessions s JOIN users u ON u.user_id = s.user_id
               WHERE s.session_hash = ? AND s.user_id = ? AND s.expires_at > ?""",
            (token_hash, user_id, now),
        ).fetchone()
        if row is None or row["session_version"] != row["saved_version"]:
            return None
        return _public_user(conn, user_id)


def delete_session(path: str | Path, session_id: str) -> None:
    token_hash = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
    with connect(path) as conn:
        conn.execute("DELETE FROM auth_sessions WHERE session_hash = ?", (token_hash,))


def update_account(path: str | Path, user_id: str, values: dict[str, Any]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with connect(path) as conn:
        conn.execute(
            """UPDATE users SET full_name=?, email=?, phone=?, monthly_spending_range=?, currency_code=?,
                      primary_city=?, avatar_filename=COALESCE(?, avatar_filename), updated_at=?
               WHERE user_id=?""",
            (values["full_name"], values["email"], values["phone"], values["monthly_spending_range"], values["currency_code"],
             values["primary_city"], values.get("avatar_filename"), now, user_id),
        )
        conn.execute("DELETE FROM user_preferred_categories WHERE user_id = ?", (user_id,))
        conn.executemany(
            "INSERT INTO user_preferred_categories(user_id, category) VALUES (?, ?)",
            [(user_id, category) for category in values["preferred_categories"]],
        )
        conn.execute(
            "UPDATE pretransaction_profiles SET display_name = ? WHERE user_id = ?",
            (values["full_name"], user_id),
        )
        user = _public_user(conn, user_id)
    return user or {}


def update_password(path: str | Path, user_id: str, password_hash: str) -> int:
    with connect(path) as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, session_version = session_version + 1, updated_at = ? WHERE user_id = ?",
            (password_hash, datetime.now(timezone.utc).isoformat(timespec="seconds"), user_id),
        )
        version = int(conn.execute("SELECT session_version FROM users WHERE user_id = ?", (user_id,)).fetchone()[0])
        conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM password_reset_tokens WHERE user_id = ?", (user_id,))
    return version


def save_reset_token(path: str | Path, user_id: str, token_hash: str, expires_at: int) -> None:
    with connect(path) as conn:
        conn.execute("DELETE FROM password_reset_tokens WHERE user_id = ?", (user_id,))
        conn.execute(
            "INSERT INTO password_reset_tokens(token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
            (token_hash, user_id, expires_at, datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )


def consume_reset_token(path: str | Path, token_hash: str, password_hash: str, now: int) -> bool:
    with connect(path) as conn:
        row = conn.execute(
            "SELECT user_id FROM password_reset_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
            (token_hash, now),
        ).fetchone()
        if row is None:
            return False
        user_id = row["user_id"]
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        conn.execute("UPDATE password_reset_tokens SET used_at = ? WHERE token_hash = ?", (timestamp, token_hash))
        conn.execute(
            "UPDATE users SET password_hash = ?, session_version = session_version + 1, updated_at = ? WHERE user_id = ?",
            (password_hash, timestamp, user_id),
        )
        conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM password_reset_tokens WHERE user_id = ? AND token_hash <> ?", (user_id, token_hash))
        return True


def rate_limited(path: str | Path, action: str, key: str, now: int, limit: int, window: int) -> bool:
    key_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()
    with connect(path) as conn:
        row = conn.execute(
            "SELECT attempts, window_started, blocked_until FROM auth_rate_limits WHERE action=? AND key_hash=?",
            (action, key_hash),
        ).fetchone()
        if row is None:
            return False
        if row["blocked_until"] > now:
            return True
        if now - row["window_started"] >= window:
            conn.execute("DELETE FROM auth_rate_limits WHERE action=? AND key_hash=?", (action, key_hash))
            return False
        return row["attempts"] >= limit


def rate_limit_retry_after(path: str | Path, action: str, key: str, now: int, window: int) -> int:
    key_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()
    with connect(path) as conn:
        row = conn.execute(
            "SELECT blocked_until, window_started FROM auth_rate_limits WHERE action=? AND key_hash=?",
            (action, key_hash),
        ).fetchone()
    if row is None:
        return window
    retry_at = max(int(row["blocked_until"]), int(row["window_started"]) + window)
    return max(1, retry_at - now)


def record_rate_attempt(path: str | Path, action: str, key: str, now: int, limit: int, window: int, block_seconds: int) -> None:
    key_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()
    with connect(path) as conn:
        row = conn.execute(
            "SELECT attempts, window_started FROM auth_rate_limits WHERE action=? AND key_hash=?",
            (action, key_hash),
        ).fetchone()
        if row is None or now - row["window_started"] >= window:
            attempts, started = 1, now
        else:
            attempts, started = int(row["attempts"]) + 1, int(row["window_started"])
        blocked_until = now + block_seconds if attempts >= limit else 0
        conn.execute(
            """INSERT INTO auth_rate_limits(action, key_hash, attempts, window_started, blocked_until)
               VALUES (?, ?, ?, ?, ?) ON CONFLICT(action, key_hash) DO UPDATE SET
               attempts=excluded.attempts, window_started=excluded.window_started,
               blocked_until=excluded.blocked_until""",
            (action, key_hash, attempts, started, blocked_until),
        )


def clear_rate_attempts(path: str | Path, action: str, key: str) -> None:
    key_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()
    with connect(path) as conn:
        conn.execute("DELETE FROM auth_rate_limits WHERE action=? AND key_hash=?", (action, key_hash))
