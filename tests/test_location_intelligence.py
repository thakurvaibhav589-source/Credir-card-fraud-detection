"""Pure tests for consented device-location comparisons."""

import unittest

from src.pretransaction.location import assess_location, haversine_km
from src.pretransaction.service import assess_transaction_timing, validate_assessment


class LocationIntelligenceTests(unittest.TestCase):
    def current(self, **changes):
        values = {
            "transaction_time": "2025-01-01T01:00:00+00:00",
            "gps_latitude": None,
            "gps_longitude": None,
            "gps_permission_status": "not_requested",
        }
        return {**values, **changes}

    def test_haversine_distance_and_coordinate_ranges(self):
        self.assertAlmostEqual(haversine_km(0, 0, 0, 1), 111.195, delta=0.1)
        with self.assertRaises(ValueError):
            haversine_km(91, 0, 0, 0)

    def test_cold_start_and_denied_permission_are_not_anomalies(self):
        first = assess_location(self.current(gps_latitude=37.77, gps_longitude=-122.42, gps_permission_status="manual"), [])
        self.assertEqual(first["location_anomaly_status"], "baseline_unavailable")
        self.assertIsNone(first["location_anomaly_score"])
        denied = assess_location(self.current(gps_permission_status="denied"), [])
        self.assertEqual(denied["location_anomaly_status"], "denied")
        self.assertEqual(denied["location_suspicious_indicators"], [])

    def test_rapid_travel_compares_only_prior_device_points(self):
        history = [{
            "transaction_time": "2025-01-01T00:00:00+00:00",
            "gps_latitude": 37.77,
            "gps_longitude": -122.42,
        }]
        current = self.current(gps_latitude=40.71, gps_longitude=-74.01, gps_permission_status="granted")
        result = assess_location(current, history)
        self.assertEqual(result["location_anomaly_status"], "potential_rapid_travel")
        self.assertGreater(result["location_anomaly_score"], 0)
        self.assertGreater(result["location_distance_km"], 4000)
        self.assertEqual(result["location_elapsed_minutes"], 60)
        self.assertNotIn("transaction_location", result)

    def test_assessment_accepts_optional_context_and_requires_coordinate_pair(self):
        payload = {
            "profile_id": "profile", "amount": 12.5, "merchant": "Market", "category": "grocery_pos",
            "transaction_location": "Market street", "transaction_time": "2025-01-01T00:00:00+00:00",
            "payment_mode": "Online", "device_status": "Recognized device",
            "transaction_context": "Weekly purchase", "device_type": "Mobile",
            "gps_latitude": 10.5, "gps_longitude": 76.2, "gps_permission_status": "manual",
        }
        self.assertEqual(validate_assessment(payload)["device_type"], "Mobile")
        with self.assertRaises(ValueError):
            validate_assessment({**payload, "gps_longitude": None})

    def test_denied_unavailable_and_timeout_permissions_are_valid_without_coordinates(self):
        base = {
            "profile_id": "profile", "amount": 12.5, "merchant": "Market", "category": "grocery_pos",
            "transaction_time": "2025-01-01T00:00:00+00:00", "transaction_location": "",
            "payment_mode": "", "device_status": "",
        }
        for permission in ("denied", "unavailable", "timeout", "unsupported", "not_requested"):
            clean = validate_assessment({**base, "gps_permission_status": permission})
            self.assertEqual(clean["gps_permission_status"], permission)
            self.assertIsNone(clean["gps_latitude"])
            self.assertIsNone(clean["gps_longitude"])

    def test_timing_anomaly_is_separate_and_requires_sufficient_prior_history(self):
        current = {"transaction_time": "2025-01-02T03:00:00+00:00"}
        insufficient = assess_transaction_timing(current, [
            {"transaction_time": "2025-01-01T12:00:00+00:00"}
        ])
        self.assertEqual(insufficient["timing_anomaly_status"], "insufficient_history")
        self.assertIsNone(insufficient["timing_anomaly_score"])
        self.assertIn("needs 5", insufficient["timing_explanation"].lower())

        history = [{"transaction_time": f"2025-01-01T12:{minute:02d}:00+00:00"} for minute in range(6)]
        history.append({"transaction_time": "2025-02-01T03:00:00+00:00"})  # future row is ignored
        unusual = assess_transaction_timing(current, history)
        self.assertEqual(unusual["timing_anomaly_status"], "unusual")
        self.assertGreater(unusual["timing_anomaly_score"], 60)
        self.assertTrue(unusual["timing_suspicious_indicators"])

        consistent = assess_transaction_timing(
            {"transaction_time": "2025-01-02T12:30:00+00:00"}, history[:6]
        )
        self.assertEqual(consistent["timing_anomaly_status"], "consistent")
        self.assertFalse(consistent["timing_suspicious_indicators"])


if __name__ == "__main__":
    unittest.main()
