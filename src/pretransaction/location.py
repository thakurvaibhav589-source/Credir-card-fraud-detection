"""Location comparison using explicitly supplied current-device coordinates.

These points describe a device location captured with consent. They are not a
verified merchant or payment-gateway transaction location.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any


def haversine_km(latitude_a: float, longitude_a: float, latitude_b: float, longitude_b: float) -> float:
    """Great-circle distance between two WGS84 coordinates, in kilometres."""
    values = (latitude_a, longitude_a, latitude_b, longitude_b)
    if not all(math.isfinite(float(value)) for value in values):
        raise ValueError("Coordinates must be finite numbers.")
    if not (-90 <= latitude_a <= 90 and -90 <= latitude_b <= 90):
        raise ValueError("Latitude must be between -90 and 90 degrees.")
    if not (-180 <= longitude_a <= 180 and -180 <= longitude_b <= 180):
        raise ValueError("Longitude must be between -180 and 180 degrees.")
    radius_km = 6371.0088
    lat_a, lat_b = math.radians(latitude_a), math.radians(latitude_b)
    delta_lat = math.radians(latitude_b - latitude_a)
    delta_lon = math.radians(longitude_b - longitude_a)
    hav = math.sin(delta_lat / 2) ** 2 + math.cos(lat_a) * math.cos(lat_b) * math.sin(delta_lon / 2) ** 2
    return 2 * radius_km * math.asin(min(1.0, math.sqrt(hav)))


def assess_location(current: dict[str, Any], history: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare current consented device GPS with this account's earlier GPS.

    A rapid-travel indicator is a review heuristic, not proof of impossible
    travel or a verified transaction location.
    """
    latitude, longitude = current.get("gps_latitude"), current.get("gps_longitude")
    permission = current.get("gps_permission_status", "not_requested")
    result: dict[str, Any] = {
        "location_anomaly_score": None,
        "location_anomaly_status": "unavailable",
        "location_distance_km": None,
        "location_elapsed_minutes": None,
        "location_speed_kmh": None,
        "location_suspicious_indicators": [],
        "location_source": "current_device_gps" if latitude is not None else "not_provided",
    }
    if latitude is None or longitude is None:
        result["location_anomaly_status"] = permission if permission in {"denied", "unsupported"} else "missing"
        return result

    current_time = datetime.fromisoformat(current["transaction_time"])
    earlier: list[tuple[datetime, dict[str, Any]]] = []
    for row in history:
        old_lat, old_lon = row.get("gps_latitude"), row.get("gps_longitude")
        if old_lat is None or old_lon is None:
            continue
        try:
            old_time = datetime.fromisoformat(row["transaction_time"])
        except (KeyError, TypeError, ValueError):
            continue
        if old_time < current_time:
            earlier.append((old_time, row))
    if not earlier:
        result["location_anomaly_status"] = "baseline_unavailable"
        result["location_suspicious_indicators"] = [
            "No earlier consented device GPS point is available for comparison."
        ]
        return result

    previous_time, previous = max(earlier, key=lambda item: item[0])
    elapsed_seconds = (current_time - previous_time).total_seconds()
    if elapsed_seconds <= 0:
        result["location_anomaly_status"] = "comparison_unavailable"
        return result
    distance = haversine_km(float(previous["gps_latitude"]), float(previous["gps_longitude"]), float(latitude), float(longitude))
    minutes = elapsed_seconds / 60
    speed = distance / (elapsed_seconds / 3600)
    rapid = minutes <= 180 and speed > 900
    result.update({
        "location_anomaly_score": round(min(100.0, speed / 900 * 100), 2) if rapid else 0.0,
        "location_anomaly_status": "potential_rapid_travel" if rapid else "compared",
        "location_distance_km": round(distance, 2),
        "location_elapsed_minutes": round(minutes, 2),
        "location_speed_kmh": round(speed, 2),
        "location_suspicious_indicators": ([
            "Current device GPS is far from the previous consented point for the recorded elapsed time; review this possible rapid-travel signal."
        ] if rapid else []),
    })
    return result
