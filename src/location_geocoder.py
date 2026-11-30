"""Consent-triggered, cached reverse geocoding for device location labels."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import urlencode
from urllib.request import Request, urlopen


NOMINATIM_URL = "https://nominatim.openstreetmap.org/reverse"
PROVIDER = "OpenStreetMap Nominatim"
ATTRIBUTION = "© OpenStreetMap contributors"
MIN_REQUEST_INTERVAL_SECONDS = 1.0


class GeocodingUnavailable(RuntimeError):
    """Reverse geocoding did not return a usable locality."""


class GeocodingRateLimited(RuntimeError):
    """The app-wide public geocoder request interval has not elapsed."""


@contextmanager
def _connect(path: str | Path) -> Iterator[sqlite3.Connection]:
    database = Path(path)
    database.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(database, timeout=10)
    try:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS location_geocode_cache (
                   cache_key TEXT PRIMARY KEY,
                   location_name TEXT NOT NULL,
                   cached_at INTEGER NOT NULL
               )"""
        )
        connection.execute(
            """CREATE TABLE IF NOT EXISTS location_geocode_state (
                   state_key TEXT PRIMARY KEY,
                   last_request_at REAL NOT NULL
               )"""
        )
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _coordinate_values(latitude: Any, longitude: Any) -> tuple[float, float]:
    if isinstance(latitude, bool) or not isinstance(latitude, (int, float)):
        raise ValueError("Latitude must be a number.")
    if isinstance(longitude, bool) or not isinstance(longitude, (int, float)):
        raise ValueError("Longitude must be a number.")
    latitude, longitude = float(latitude), float(longitude)
    if not math.isfinite(latitude) or not -90 <= latitude <= 90:
        raise ValueError("Latitude is outside the valid range.")
    if not math.isfinite(longitude) or not -180 <= longitude <= 180:
        raise ValueError("Longitude is outside the valid range.")
    return latitude, longitude


def _cache_key(latitude: float, longitude: float) -> str:
    # Coarse precision avoids storing raw coordinates in the cache key and is
    # appropriate for city/region names. Assessment coordinates remain intact
    # in the existing transaction store for anomaly calculations.
    coarse = f"{latitude:.3f},{longitude:.3f}"
    return hashlib.sha256(coarse.encode("ascii")).hexdigest()


def _locality(payload: Any) -> str | None:
    if not isinstance(payload, dict) or not isinstance(payload.get("address"), dict):
        return None
    address = payload["address"]
    city = next((address[key] for key in ("city", "town", "village", "municipality") if isinstance(address.get(key), str) and address[key].strip()), None)
    region = next((address[key] for key in ("state", "province", "region", "county") if isinstance(address.get(key), str) and address[key].strip()), None)
    if not city:
        return None
    return f"{city.strip()}, {region.strip()}" if region else city.strip()


def reverse_geocode(
    database_path: str | Path,
    latitude: Any,
    longitude: Any,
    *,
    user_agent: str,
    now: float | None = None,
    opener: Callable[..., Any] | None = None,
) -> dict[str, str] | None:
    """Return an attributed city/region label after explicit caller consent.

    Repeated nearby lookups are cached. Uncached public requests are spaced at
    least one second apart across app workers, as required by the public service
    policy. A failure returns no label; callers should display "Location captured".
    """
    latitude, longitude = _coordinate_values(latitude, longitude)
    if not isinstance(user_agent, str) or not user_agent.strip():
        raise ValueError("A descriptive geocoder User-Agent is required.")
    clock = float(time.time() if now is None else now)
    key = _cache_key(latitude, longitude)
    with _connect(database_path) as connection:
        cached = connection.execute(
            "SELECT location_name FROM location_geocode_cache WHERE cache_key=?",
            (key,),
        ).fetchone()
    if cached:
        return {"location_name": cached[0], "provider": PROVIDER, "attribution": ATTRIBUTION}

    with _connect(database_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        previous = connection.execute(
            "SELECT last_request_at FROM location_geocode_state WHERE state_key='nominatim'"
        ).fetchone()
        if previous and clock - float(previous[0]) < MIN_REQUEST_INTERVAL_SECONDS:
            raise GeocodingRateLimited("Location lookup is busy. The assessment can continue without a city label.")
        connection.execute(
            """INSERT INTO location_geocode_state(state_key,last_request_at) VALUES('nominatim',?)
               ON CONFLICT(state_key) DO UPDATE SET last_request_at=excluded.last_request_at""",
            (clock,),
        )

    query = urlencode({
        "format": "jsonv2", "lat": f"{latitude:.7f}", "lon": f"{longitude:.7f}",
        "zoom": "10", "addressdetails": "1",
    })
    request = Request(f"{NOMINATIM_URL}?{query}", headers={
        "User-Agent": user_agent[:256], "Accept": "application/json",
    })
    try:
        response = (opener or urlopen)(request, timeout=4)
        try:
            payload = json.loads(response.read().decode("utf-8"))
        finally:
            close = getattr(response, "close", None)
            if close:
                close()
    except Exception as exc:
        raise GeocodingUnavailable("Location name lookup is unavailable.") from exc

    location_name = _locality(payload)
    if not location_name:
        return None
    with _connect(database_path) as connection:
        connection.execute(
            "INSERT OR REPLACE INTO location_geocode_cache(cache_key,location_name,cached_at) VALUES(?,?,?)",
            (key, location_name, int(clock)),
        )
    return {"location_name": location_name, "provider": PROVIDER, "attribution": ATTRIBUTION}
