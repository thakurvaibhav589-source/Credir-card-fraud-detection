"""Integration checks for the Flask API using its real saved model."""

import csv
import re
import tempfile
import unittest
from pathlib import Path
from werkzeug.exceptions import MethodNotAllowed, NotFound

from app import DEFAULT_MODEL_PATH, create_app
from src.data_loader import EXPECTED_FEATURES


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FraudApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        database_path = Path(self.temporary_directory.name) / "test.db"
        self.app = create_app(DEFAULT_MODEL_PATH, database_path)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        with (PROJECT_ROOT / "data" / "sample_transactions.csv").open(
            newline="", encoding="utf-8"
        ) as csv_file:
            sample = next(csv.DictReader(csv_file))
        self.features = {key: float(sample[key]) for key in EXPECTED_FEATURES}

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_health_endpoint(self) -> None:
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["features"], 30)

    def test_dashboard_and_static_assets(self) -> None:
        self.assertTrue(self.app.jinja_env.auto_reload)
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"overview", page.data)
        self.assertIn(b"view-pretransaction", page.data)
        self.assertIn(b"login-form", page.data)
        self.assertIn(b"register-form", page.data)
        self.assertIn(b"password-checklist", page.data)
        self.assertIn(b"data-password-toggle", page.data)
        self.assertIn(b"view-settings", page.data)
        self.assertIn(b'id="preferred-currency-section"', page.data)
        self.assertIn(b"Preferred Currency", page.data)
        self.assertIn(b'id="preferred-currency"', page.data)
        for currency in (b"INR", b"USD", b"EUR", b"GBP", b"AED", b"CAD", b"AUD", b"JPY"):
            self.assertIn(currency, page.data)
        self.assertIn(b"assessment-conversion-note", page.data)
        self.assertIn(b"FINANCIAL SECURITY", page.data)
        self.assertIn(b"Sentinel Guardian", page.data)
        self.assertIn(b"Website Security", page.data)
        self.assertIn(b"Recent security alerts", page.data)
        self.assertIn(b"Recent device location", page.data)
        self.assertIn(b"TRANSACTION DATE", page.data)
        for view in (b"Dashboard", b"Transaction Analysis", b"Transaction History", b"Risk Intelligence", b"Spending Analytics", b"Security Center", b"Reports", b"Settings / My Account"):
            self.assertIn(view, page.data)
        self.assertNotIn(b"Legacy PCA demo", page.data)
        self.assertIn(b"id=\"view-predict\"", page.data)  # Retained outside primary navigation for compatibility.
        stylesheet = self.client.get("/static/css/style.css")
        script = self.client.get("/static/js/app.js")
        self.assertEqual(stylesheet.status_code, 200)
        self.assertEqual(script.status_code, 200)
        self.assertIn(b".currency-preference-section", stylesheet.data)
        self.assertIn(b".currency-preference-form", stylesheet.data)
        self.assertIn(b"/api/v2/auth/availability", script.data)
        self.assertIn(b"checkRegistrationAvailability", script.data)
        self.assertIn(b"/api/v2/guardian/alerts?limit=5", script.data)
        self.assertIn(b"renderDashboardLocation", script.data)
        self.assertIn(b"/api/v2/security/email-notifications", script.data)
        self.assertIn(b"/api/v2/guardian/alerts/", script.data)
        self.assertIn(b"/api/v2/security/sessions/", script.data)
        self.assertIn(b"/api/v2/security/analyze-website", script.data)
        self.assertIn(b"timing_anomaly_status", script.data)
        self.assertIn(b"/api/v2/currency/rates", script.data)
        self.assertIn(b"formatTransactionMoneyMarkup", script.data)
        self.assertIn(b"Rates by ExchangeRate-API", script.data)
        self.assertIn(b"submitCurrencyPreference", script.data)
        self.assertIn(b"currency-preference-form", script.data)
        self.assertIn(b"function bindEvent(element, eventName, handler", script.data)
        self.assertIn(b"handler was not attached", script.data)
        self.assertIn(b"await loadOverview()", script.data)
        self.assertIn(b"await loadPreHistory()", script.data)
        self.assertIn(b"error.code === 1", script.data)
        self.assertIn(b"error.code === 3", script.data)
        self.assertIn(b"setGpsPermission('granted'", script.data)
        self.assertIn(b"setGpsPermission('denied'", script.data)
        self.assertIn(b"setGpsPermission('unavailable'", script.data)
        self.assertIn(b"Current Device Location", page.data)
        self.assertIn(b"Allow Location Access", page.data)
        self.assertIn(b"device-location-name", page.data)
        self.assertIn(b"reverse-geocode", script.data)
        self.assertNotIn(b"Manual device coordinates", page.data)
        self.assertNotIn(b'name="gps_latitude" type="number"', page.data)
        self.assertNotIn(b'name="gps_longitude" type="number"', page.data)
        self.assertIn(b"security-action-status", page.data)
        self.assertIn(b"timing-score", page.data)
        stylesheet.close()
        script.close()

    def test_every_frontend_api_path_matches_a_registered_flask_route(self) -> None:
        source = (PROJECT_ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
        literals = re.findall(r"['\"](/api/[^'\"]+)|`(/api/[^`]+)`", source)
        paths = {left or right for left, right in literals}
        self.assertTrue(paths)
        adapter = self.app.url_map.bind("localhost")
        unmatched = []
        for raw_path in paths:
            if raw_path.rstrip("/") == "/api/v2":  # Prefix check used by the 401 handler, not a request.
                continue
            route_path = re.sub(r"\$\{[^}]+\}", "1", raw_path.split("?", 1)[0])
            found = False
            for method in ("GET", "POST", "PATCH", "DELETE", "PUT"):
                try:
                    adapter.match(route_path, method=method)
                    found = True
                    break
                except (MethodNotAllowed, NotFound):
                    continue
            if not found:
                unmatched.append(raw_path)
        self.assertEqual(unmatched, [], f"Frontend API paths without Flask routes: {unmatched}")

    def test_optional_page_control_listener_is_null_safe_and_does_not_abort_later_bindings(self) -> None:
        source = (PROJECT_ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
        helper = source.split("function bindEvent(", 1)[1].split("function bindSelector(", 1)[0]
        self.assertIn("if (!element)", helper)
        self.assertIn("console.warn", helper)
        self.assertIn("return false", helper)
        currency_binding = "bindSelector('#currency-preference-form', 'submit', submitCurrencyPreference)"
        next_binding = "bindSelector('#change-password-form', 'submit', submitPasswordChange)"
        self.assertIn(currency_binding, source)
        self.assertIn(next_binding, source)
        self.assertLess(source.index(currency_binding), source.index(next_binding))

    def test_analytics_are_based_on_saved_history(self) -> None:
        analytics = self.client.get("/api/analytics").get_json()
        self.assertEqual(analytics["total_transactions"], 0)
        self.assertEqual(analytics["fraudulent_transactions"], 0)
        self.assertEqual(analytics["legitimate_transactions"], 0)
        self.client.post("/api/predict", json=self.features)
        analytics = self.client.get("/api/analytics").get_json()
        self.assertEqual(analytics["total_transactions"], 1)
        self.assertEqual(
            analytics["fraudulent_transactions"] + analytics["legitimate_transactions"], 1
        )

    def test_prediction_and_persisted_history(self) -> None:
        response = self.client.post("/api/predict", json=self.features)
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertIn(result["prediction"], {"Fraud", "Legitimate"})
        self.assertGreaterEqual(result["fraud_probability_percent"], 0)
        self.assertLessEqual(result["fraud_probability_percent"], 100)
        self.assertTrue(result["timestamp"].endswith("+00:00"))

        history_response = self.client.get("/api/transactions")
        self.assertEqual(history_response.status_code, 200)
        history = history_response.get_json()
        self.assertEqual(history["count"], 1)
        self.assertEqual(history["total"], 1)
        self.assertEqual(history["transactions"][0]["transaction_id"], result["transaction_id"])
        self.assertEqual(history["transactions"][0]["transaction"], self.features)
        self.assertNotIn("actual_dataset_label", result)

    def test_real_dataset_demo_samples_hide_target_until_prediction(self) -> None:
        for sample_type, actual_class, actual_label in (
            ("legitimate", 0, "Legitimate"),
            ("fraudulent", 1, "Fraud"),
        ):
            sample_response = self.client.get(f"/api/demo-samples/{sample_type}")
            self.assertEqual(sample_response.status_code, 200)
            sample = sample_response.get_json()
            self.assertEqual(set(sample), {"sample_token", "features"})
            self.assertEqual(set(sample["features"]), set(EXPECTED_FEATURES))
            self.assertNotIn("Class", sample["features"])

            prediction_response = self.client.post(
                f"/api/predict?demo_sample_token={sample['sample_token']}",
                json=sample["features"],
            )
            self.assertEqual(prediction_response.status_code, 200)
            prediction = prediction_response.get_json()
            self.assertEqual(prediction["actual_dataset_class"], actual_class)
            self.assertEqual(prediction["actual_dataset_label"], actual_label)
            self.assertIsInstance(prediction["demo_prediction_matches"], bool)

    def test_prediction_rejects_incomplete_schema(self) -> None:
        payload = dict(self.features)
        payload.pop("V28")
        response = self.client.post("/api/predict", json=payload)
        self.assertEqual(response.status_code, 400)
        self.assertIn("V28", response.get_json()["error"])

    def test_prediction_rejects_non_numeric_and_non_finite_values(self) -> None:
        payload = dict(self.features, Amount="twelve")
        self.assertEqual(self.client.post("/api/predict", json=payload).status_code, 400)
        payload["Amount"] = float("nan")
        self.assertEqual(self.client.post("/api/predict", json=payload).status_code, 400)

    def test_prediction_requires_json(self) -> None:
        response = self.client.post("/api/predict", data="not json")
        self.assertEqual(response.status_code, 415)

    def test_history_pagination_validation(self) -> None:
        self.assertEqual(self.client.get("/api/transactions?limit=abc").status_code, 400)
        self.assertEqual(self.client.get("/api/transactions?limit=0").status_code, 400)
        self.assertEqual(self.client.get("/api/transactions?offset=-1").status_code, 400)


if __name__ == "__main__":
    unittest.main()
