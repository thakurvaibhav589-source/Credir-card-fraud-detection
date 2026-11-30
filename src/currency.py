"""Cached indicative exchange rates and safe currency conversion helpers."""

from __future__ import annotations

import json
import math
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.request import Request, urlopen


SUPPORTED_CURRENCIES = {
    "INR": "Indian Rupee", "USD": "US Dollar", "EUR": "Euro", "GBP": "British Pound",
    "AED": "UAE Dirham", "CAD": "Canadian Dollar", "AUD": "Australian Dollar", "JPY": "Japanese Yen",
}
PROVIDER = "ExchangeRate-API Open Access"
PROVIDER_URL = "https://open.er-api.com/v6/latest/USD"
MAX_STALE_SECONDS = 7 * 24 * 60 * 60


class CurrencyRateUnavailable(RuntimeError):
    """No valid rate feed or cached rate feed is available."""


def validate_currency_code(value: Any) -> str:
    if not isinstance(value, str) or value not in SUPPORTED_CURRENCIES:
        raise ValueError("Choose a supported display currency.")
    return value


@contextmanager
def _connect(path: str | Path):
    database = sqlite3.connect(Path(path), timeout=10)
    try:
        database.execute(
            """CREATE TABLE IF NOT EXISTS currency_exchange_cache (
                   base_code TEXT PRIMARY KEY,
                   rates_json TEXT NOT NULL,
                   last_updated_utc TEXT NOT NULL,
                   next_update_unix INTEGER NOT NULL,
                   fetched_at_unix INTEGER NOT NULL
               )"""
        )
        yield database
        database.commit()
    except Exception:
        database.rollback()
        raise
    finally:
        database.close()


def _cache_row(database_path: str | Path) -> dict[str, Any] | None:
    with _connect(database_path) as connection:
        row = connection.execute(
            "SELECT rates_json,last_updated_utc,next_update_unix,fetched_at_unix FROM currency_exchange_cache WHERE base_code='USD'"
        ).fetchone()
    if not row:
        return None
    try:
        rates = json.loads(row[0])
        if not isinstance(rates, dict) or any(not isinstance(rates.get(code), (int, float)) or rates[code] <= 0 for code in SUPPORTED_CURRENCIES):
            return None
        return {
            "rates": {code: float(rates[code]) for code in SUPPORTED_CURRENCIES},
            "last_updated_utc": str(row[1]), "next_update_unix": int(row[2]),
            "fetched_at_unix": int(row[3]),
        }
    except (TypeError, ValueError, json.JSONDecodeError):
        return None


def get_exchange_rates(
    database_path: str | Path,
    *,
    now: int | None = None,
    opener: Callable[..., Any] | None = None,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Read or refresh the provider's USD-base daily feed, using stale cache on outage."""
    current = int(time.time() if now is None else now)
    cached = _cache_row(database_path)
    if cached and not force_refresh and current < cached["next_update_unix"]:
        return {**cached, "provider": PROVIDER, "stale": False}

    request = Request(PROVIDER_URL, headers={"User-Agent": "Sentinel-Financial-Security/1.0", "Accept": "application/json"})
    try:
        response = (opener or urlopen)(request, timeout=5)
        with _response_context(response) as opened:
            payload = json.loads(opened.read().decode("utf-8"))
        rates = payload.get("rates") if isinstance(payload, dict) else None
        if payload.get("result") != "success" or payload.get("base_code") != "USD" or not isinstance(rates, dict):
            raise CurrencyRateUnavailable("The exchange-rate provider returned an invalid response.")
        selected: dict[str, float] = {}
        for code in SUPPORTED_CURRENCIES:
            value = rates.get(code)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) or value <= 0:
                raise CurrencyRateUnavailable("The exchange-rate provider omitted a supported currency.")
            selected[code] = float(value)
        updated = payload.get("time_last_update_utc")
        next_update = payload.get("time_next_update_unix")
        if not isinstance(updated, str) or not isinstance(next_update, int):
            raise CurrencyRateUnavailable("The exchange-rate provider omitted its update timestamp.")
        with _connect(database_path) as connection:
            connection.execute(
                """INSERT INTO currency_exchange_cache(base_code,rates_json,last_updated_utc,next_update_unix,fetched_at_unix)
                   VALUES('USD',?,?,?,?) ON CONFLICT(base_code) DO UPDATE SET
                   rates_json=excluded.rates_json,last_updated_utc=excluded.last_updated_utc,
                   next_update_unix=excluded.next_update_unix,fetched_at_unix=excluded.fetched_at_unix""",
                (json.dumps(selected, separators=(",", ":")), updated, next_update, current),
            )
        return {"rates": selected, "last_updated_utc": updated, "next_update_unix": next_update,
                "fetched_at_unix": current, "provider": PROVIDER, "stale": False}
    except Exception as exc:
        if cached and current - cached["fetched_at_unix"] <= MAX_STALE_SECONDS:
            return {**cached, "provider": PROVIDER, "stale": True}
        if cached:
            raise CurrencyRateUnavailable("Cached exchange rates are too old to use safely.") from exc
        if isinstance(exc, CurrencyRateUnavailable):
            raise
        raise CurrencyRateUnavailable("Exchange rates are currently unavailable.") from exc


class _response_context:
    def __init__(self, response: Any):
        self.response = response

    def __enter__(self) -> Any:
        return self.response

    def __exit__(self, *_: Any) -> None:
        close = getattr(self.response, "close", None)
        if close:
            close()


def convert_amount(amount: float, source: str, target: str, rates: dict[str, float] | None) -> tuple[float, float] | None:
    """Return converted amount and source-to-target rate, or None without required rates."""
    source, target = validate_currency_code(source), validate_currency_code(target)
    value = float(amount)
    if not math.isfinite(value):
        raise ValueError("Amount must be a finite number.")
    if source == target:
        return value, 1.0
    if not rates or source not in rates or target not in rates:
        return None
    rate = float(rates[target]) / float(rates[source])
    if not math.isfinite(rate) or rate <= 0:
        return None
    return value * rate, rate


def utc_display_time() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
