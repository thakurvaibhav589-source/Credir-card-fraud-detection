"""Integration checks for the parallel human-readable assessment API."""

import tempfile
import unittest
from pathlib import Path

from app import DEFAULT_MODEL_PATH, DEFAULT_PRETRANSACTION_MODEL_PATH, create_app


class PretransactionApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.client = create_app(
            DEFAULT_MODEL_PATH,
            Path(self.temp.name) / "profiles.db",
            pretransaction_model_path=DEFAULT_PRETRANSACTION_MODEL_PATH,
        ).test_client()
        self.client.application.config["TESTING"] = True

    def tearDown(self) -> None:
        self.temp.cleanup()

    def create_profile(self, name: str) -> str:
        response = self.client.post("/api/pretransaction/profiles", json={"display_name": name})
        self.assertEqual(response.status_code, 201, response.get_json())
        return response.get_json()["profile"]["profile_id"]

    @staticmethod
    def payload(profile_id: str, when: str, amount: float = 42.5) -> dict:
        return {
            "profile_id": profile_id,
            "amount": amount,
            "merchant": "Online Retailer",
            "category": "shopping_net",
            "transaction_location": "Declared: Boston, MA",
            "transaction_time": when,
            "payment_mode": "Mobile wallet",
            "device_status": "Recognized device",
        }

    def test_cold_start_returns_separate_scores_and_persists_analysis(self) -> None:
        profile_id = self.create_profile("Demo profile")
        response = self.client.post(
            "/api/pretransaction/assess",
            json=self.payload(profile_id, "2025-01-01T12:00:00Z"),
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        result = response.get_json()
        self.assertIsInstance(result["ml_fraud_probability"], float)
        self.assertIsNone(result["behavioral_anomaly_score"])
        self.assertEqual(result["history_status"], "cold_start")
        self.assertEqual(result["timing_anomaly_status"], "insufficient_history")
        self.assertIsNone(result["timing_anomaly_score"])
        self.assertIn(result["recommendation"], {"Low Risk", "Medium Risk", "High Risk"})
        self.assertTrue(result["payment_mode_and_device_are_informational"])
        self.assertTrue(result["location_is_user_declared_not_live_gps"])
        self.assertIn("no payment", result["payment_action"].lower())
        self.assertEqual(self.client.get(
            f"/api/pretransaction/history?profile_id={profile_id}"
        ).get_json()["total"], 1)
        saved = self.client.get(f"/api/pretransaction/history?profile_id={profile_id}").get_json()["transactions"][0]
        self.assertIn("timing_anomaly_status", saved)
        self.assertIn("timing_suspicious_indicators", saved)
        analytics = self.client.get(
            f"/api/pretransaction/analytics?profile_id={profile_id}"
        ).get_json()
        self.assertEqual(analytics["total_analyses"], 1)
        self.assertEqual(analytics["low_risk"] + analytics["medium_risk"] + analytics["high_risk"], 1)
        self.assertEqual(sum(day["total"] for day in analytics["daily_analyses"]), 1)

    def test_profiles_have_isolated_history_and_behavior(self) -> None:
        first = self.create_profile("First")
        second = self.create_profile("Second")
        for index in range(6):
            response = self.client.post(
                "/api/pretransaction/assess",
                json=self.payload(first, f"2025-01-01T12:{index:02d}:00Z", amount=20),
            )
            self.assertEqual(response.status_code, 200, response.get_json())
        first_next = self.client.post(
            "/api/pretransaction/assess",
            json=self.payload(first, "2025-01-01T13:00:00Z", amount=500),
        ).get_json()
        second_first = self.client.post(
            "/api/pretransaction/assess",
            json=self.payload(second, "2025-01-01T13:00:00Z", amount=500),
        ).get_json()
        self.assertEqual(first_next["profile_summary"]["prior_transaction_count"], 6)
        self.assertIsNotNone(first_next["behavioral_anomaly_score"])
        self.assertEqual(second_first["profile_summary"]["prior_transaction_count"], 0)
        self.assertIsNone(second_first["behavioral_anomaly_score"])
        first_history = self.client.get(f"/api/pretransaction/history?profile_id={first}").get_json()
        second_history = self.client.get(f"/api/pretransaction/history?profile_id={second}").get_json()
        self.assertEqual(first_history["total"], 7)
        self.assertEqual(second_history["total"], 1)

    def test_validation_and_unknown_profile_errors(self) -> None:
        profile = self.create_profile("Validation")
        bad = self.payload(profile, "2025-01-01T12:00:00")
        self.assertEqual(self.client.post("/api/pretransaction/assess", json=bad).status_code, 400)
        bad = self.payload(profile, "2025-01-01T12:00:00Z")
        bad["amount"] = -1
        self.assertEqual(self.client.post("/api/pretransaction/assess", json=bad).status_code, 400)
        unknown = self.payload("unknown-profile", "2025-01-01T12:00:00Z")
        self.assertEqual(self.client.post("/api/pretransaction/assess", json=unknown).status_code, 404)


if __name__ == "__main__":
    unittest.main()
