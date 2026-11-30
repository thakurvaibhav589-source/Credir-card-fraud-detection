"""Reverse geocoder tests use a mocked upstream and never transmit real coordinates."""

import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from src.location_geocoder import (
    ATTRIBUTION,
    GeocodingRateLimited,
    GeocodingUnavailable,
    reverse_geocode,
)


class MockResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def read(self):
        return self.payload

    def close(self):
        pass


class LocationGeocoderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "geo.db"

    def tearDown(self):
        self.temp.cleanup()

    def test_returns_city_and_region_with_provider_attribution_and_caches_without_raw_coordinates(self):
        calls = []

        def opener(request, timeout):
            calls.append((request, timeout))
            return MockResponse({"address": {"city": "Pune", "state": "Maharashtra"}})

        result = reverse_geocode(
            self.database, 18.5204, 73.8567, user_agent="Sentinel test/1.0 (https://localhost)",
            now=100, opener=opener,
        )
        self.assertEqual(result["location_name"], "Pune, Maharashtra")
        self.assertEqual(result["attribution"], ATTRIBUTION)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1], 4)
        self.assertIn("Sentinel test/1.0", calls[0][0].get_header("User-agent"))
        query = parse_qs(urlparse(calls[0][0].full_url).query)
        self.assertEqual(query["addressdetails"], ["1"])
        cached = reverse_geocode(
            self.database, 18.52041, 73.85671, user_agent="Sentinel test/1.0", now=101,
            opener=lambda *_args, **_kwargs: self.fail("cached lookup called upstream"),
        )
        self.assertEqual(cached["location_name"], "Pune, Maharashtra")
        connection = sqlite3.connect(self.database)
        try:
            cache_row = connection.execute("SELECT cache_key, location_name FROM location_geocode_cache").fetchone()
            self.assertNotIn("18.5204", repr(cache_row))
            self.assertNotIn("73.8567", repr(cache_row))
        finally:
            connection.close()

    def test_does_not_invent_city_when_only_region_is_available(self):
        result = reverse_geocode(
            self.database, 1.0, 2.0, user_agent="Sentinel test/1.0", now=100,
            opener=lambda *_args, **_kwargs: MockResponse({"address": {"state": "Some Region"}}),
        )
        self.assertIsNone(result)

    def test_enforces_public_provider_interval_and_handles_unavailable_provider(self):
        response = lambda *_args, **_kwargs: MockResponse({"address": {"town": "Pune"}})
        reverse_geocode(self.database, 3.0, 4.0, user_agent="Sentinel test/1.0", now=100, opener=response)
        with self.assertRaises(GeocodingRateLimited):
            reverse_geocode(self.database, 5.0, 6.0, user_agent="Sentinel test/1.0", now=100.5, opener=response)
        with self.assertRaises(GeocodingUnavailable):
            reverse_geocode(
                self.database, 7.0, 8.0, user_agent="Sentinel test/1.0", now=102,
                opener=lambda *_args, **_kwargs: (_ for _ in ()).throw(TimeoutError("test")),
            )

    def test_rejects_invalid_coordinates_and_missing_user_agent(self):
        with self.assertRaises(ValueError):
            reverse_geocode(self.database, 91, 0, user_agent="Sentinel test/1.0")
        with self.assertRaises(ValueError):
            reverse_geocode(self.database, 0, 0, user_agent="")


if __name__ == "__main__":
    unittest.main()
