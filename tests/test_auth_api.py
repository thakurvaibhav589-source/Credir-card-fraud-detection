"""Security and ownership tests for account registration, sessions, and recovery."""

import hashlib
import csv
import io
import os
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from PIL import Image

from app import DEFAULT_MODEL_PATH, DEFAULT_PRETRANSACTION_MODEL_PATH, create_app, load_project_environment
from src.auth_routes import _smtp_configuration_status
from src.currency import CurrencyRateUnavailable
from src.location_geocoder import GeocodingRateLimited, GeocodingUnavailable


STRONG_PASSWORD = "River!Garnet%2026"


class AuthApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.database = root / "auth.db"
        self.app = create_app(
            DEFAULT_MODEL_PATH,
            self.database,
            pretransaction_model_path=DEFAULT_PRETRANSACTION_MODEL_PATH,
        )
        self.app.config["TESTING"] = True
        self.app.config["AVATAR_DIR"] = str(root / "private-avatars")
        self.client = self.app.test_client()
        self.csrf = self.token(self.client)
        rates = {"USD": 1.0, "INR": 80.0, "EUR": 0.8, "GBP": 0.7, "AED": 3.6, "CAD": 1.3, "AUD": 1.5, "JPY": 150.0}
        self.rate_patch = patch("src.auth_routes.get_exchange_rates", return_value={
            "rates": rates, "provider": "test feed", "last_updated_utc": "Tue, 25 Nov 2026 00:00:00 +0000",
            "next_update_unix": 2_000_000_000, "stale": False,
        })
        self.rate_mock = self.rate_patch.start()

    def tearDown(self) -> None:
        self.rate_patch.stop()
        self.temp.cleanup()

    @staticmethod
    def token(client) -> str:
        return client.get("/api/v2/auth/csrf").get_json()["csrf_token"]

    def headers(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.csrf}

    @staticmethod
    def registration_data(username: str, email: str, name: str = "Asha Demo") -> dict:
        return {
            "full_name": name,
            "email": email,
            "phone": "+91 98765 43210",
            "username": username,
            "password": STRONG_PASSWORD,
            "confirm_password": STRONG_PASSWORD,
            "monthly_spending_range": "25000_50000",
            "preferred_categories": ["grocery_pos", "travel"],
            "primary_city": "Pune",
        }

    def register(self, client=None, username="asha_demo", email="asha@example.com"):
        client = client or self.client
        csrf = self.token(client)
        response = client.post(
            "/api/v2/auth/register",
            data=self.registration_data(username, email),
            headers={"X-CSRF-Token": csrf},
        )
        return response

    def login(self, client, identifier, password=STRONG_PASSWORD):
        csrf = self.token(client)
        return client.post(
            "/api/v2/auth/login",
            json={"identifier": identifier, "password": password},
            headers={"X-CSRF-Token": csrf},
        )

    def test_registration_stores_argon2_hash_and_creates_owned_profile(self) -> None:
        response = self.register()
        self.assertEqual(response.status_code, 201, response.get_json())
        cookie = response.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        user = response.get_json()["user"]
        self.assertEqual(user["full_name"], "Asha Demo")
        self.assertEqual(user["preferred_categories"], ["grocery_pos", "travel"])
        self.assertEqual(user["currency_code"], "INR")
        self.assertNotIn("password", user)
        self.assertNotIn("password_hash", user)
        conn = sqlite3.connect(self.database)
        try:
            password_hash = conn.execute("SELECT password_hash FROM users WHERE user_id=?", (user["user_id"],)).fetchone()[0]
            ownership = conn.execute("SELECT user_id FROM pretransaction_profiles WHERE user_id=?", (user["user_id"],)).fetchone()
        finally:
            conn.close()
        self.assertTrue(password_hash.startswith("$argon2id$"))
        self.assertNotEqual(password_hash, STRONG_PASSWORD)
        self.assertIsNotNone(ownership)
        self.assertEqual(self.client.get("/api/v2/auth/me").status_code, 200)

    def test_registration_availability_validates_email_and_username(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        email = self.client.get("/api/v2/auth/availability?field=email&value=asha%40example.com").get_json()
        username = self.client.get("/api/v2/auth/availability?field=username&value=asha_demo").get_json()
        invalid = self.client.get("/api/v2/auth/availability?field=email&value=not-an-email").get_json()
        self.assertFalse(email["available"])
        self.assertFalse(username["available"])
        self.assertFalse(invalid["valid"])

    def test_invalid_registration_posts_do_not_consume_registration_limit(self) -> None:
        self.app.config["REGISTRATION_LIMIT_PER_IP"] = 2
        self.app.config["REGISTRATION_LIMIT_PER_SESSION"] = 2
        for attempt in range(8):
            data = self.registration_data(f"valid_{attempt}", f"bad-{attempt}")
            response = self.client.post(
                "/api/v2/auth/register", data=data, headers=self.headers()
            )
            self.assertEqual(response.status_code, 400, response.get_json())
            self.assertIn("field_errors", response.get_json())
        success = self.register(username="first_valid", email="first@example.com")
        self.assertEqual(success.status_code, 201, success.get_json())

    def test_registration_success_quota_returns_retry_after_and_recovers(self) -> None:
        self.app.config["REGISTRATION_LIMIT_PER_IP"] = 20
        self.app.config["REGISTRATION_LIMIT_PER_SESSION"] = 2
        self.assertEqual(self.register(username="first_demo", email="first@example.com").status_code, 201)
        self.assertEqual(self.register(username="second_demo", email="second@example.com").status_code, 201)
        blocked = self.register(username="third_demo", email="third@example.com")
        self.assertEqual(blocked.status_code, 429)
        self.assertGreater(blocked.get_json()["retry_after_seconds"], 0)
        self.assertTrue(blocked.headers.get("Retry-After"))
        conn = sqlite3.connect(self.database)
        try:
            conn.execute(
                "UPDATE auth_rate_limits SET window_started=window_started-7200, blocked_until=0 "
                "WHERE action='register_success_v2'"
            )
            conn.commit()
        finally:
            conn.close()
        recovered = self.register(username="third_demo", email="third@example.com")
        self.assertEqual(recovered.status_code, 201, recovered.get_json())

    def test_csrf_is_required_and_auth_routes_reject_unapproved_fields(self) -> None:
        bad = self.client.post("/api/v2/auth/login", json={"identifier": "x", "password": "y"})
        self.assertEqual(bad.status_code, 400)
        csrf = self.token(self.client)
        data = self.registration_data("card_user", "card@example.com")
        data["card_number"] = "4111111111111111"
        response = self.client.post("/api/v2/auth/register", data=data, headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/api/v2/auth/me").status_code, 401)

    def test_password_strength_and_confirmation_are_validated_server_side(self) -> None:
        weak_passwords = [
            "abcdefghijkl1!", "ABCDEFGHIJKL1!", "Abcdefghijkl!", "Abcdefghijkl1", "password"
        ]
        for attempt, password in enumerate(weak_passwords):
            data = self.registration_data(f"weak_user_{attempt}", f"weak{attempt}@example.com")
            data["password"] = password
            data["confirm_password"] = password
            response = self.client.post("/api/v2/auth/register", data=data, headers=self.headers())
            self.assertEqual(response.status_code, 400)
            self.assertIn("password", response.get_json()["field_errors"])
        data = self.registration_data("mismatch_user", "mismatch@example.com")
        data["confirm_password"] = "Another!Password2026"
        mismatch = self.client.post("/api/v2/auth/register", data=data, headers=self.headers())
        self.assertEqual(mismatch.status_code, 400)
        self.assertIn("confirm_password", mismatch.get_json()["field_errors"])
        self.assertEqual(self.client.get("/api/v2/auth/me").status_code, 401)

    def test_login_rate_limit_and_logout_revoke_server_session(self) -> None:
        registered = self.register()
        self.assertEqual(registered.status_code, 201)
        other = self.app.test_client()
        self.assertEqual(self.login(other, "asha_demo", "bad-password").status_code, 401)
        for _ in range(4):
            self.assertEqual(self.login(other, "asha_demo", "bad-password").status_code, 401)
        self.assertEqual(self.login(other, "asha_demo", "bad-password").status_code, 429)
        csrf = self.token(self.client)
        logout = self.client.post("/api/v2/auth/logout", json={}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(self.client.get("/api/v2/auth/me").status_code, 401)

    def test_reset_link_is_hashed_single_use_and_invalidates_sessions(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        sent: list[tuple[str, str]] = []
        self.app.config["RESET_EMAIL_SENDER"] = lambda email, link: sent.append((email, link)) or True
        csrf = self.token(self.client)
        response = self.client.post(
            "/api/v2/auth/forgot-password", json={"email": "asha@example.com"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 202)
        self.assertEqual(len(sent), 1)
        token = parse_qs(urlparse(sent[0][1]).fragment)["reset_token"][0]
        digest = hashlib.sha256(token.encode()).hexdigest()
        conn = sqlite3.connect(self.database)
        try:
            stored = conn.execute("SELECT token_hash FROM password_reset_tokens").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(stored, digest)
        self.assertNotEqual(stored, token)
        csrf = self.token(self.client)
        reset = self.client.post(
            "/api/v2/auth/reset-password",
            json={"token": token, "password": "Pine!Comet@4815", "confirm_password": "Pine!Comet@4815"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(reset.status_code, 200, reset.get_json())
        self.assertEqual(self.client.get("/api/v2/auth/me").status_code, 401)
        csrf = self.token(self.client)
        second_use = self.client.post(
            "/api/v2/auth/reset-password",
            json={"token": token, "password": "Pine!Comet@4815", "confirm_password": "Pine!Comet@4815"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(second_use.status_code, 400)
        self.assertEqual(self.login(self.client, "asha@example.com", "Pine!Comet@4815").status_code, 200)

    def test_recovery_status_and_unconfigured_mail_return_clear_global_error(self) -> None:
        self.app.config.update(
            SMTP_HOST=None, SMTP_PORT=587, SMTP_USERNAME=None,
            SMTP_PASSWORD=None, SMTP_FROM=None, RESET_EMAIL_SENDER=None,
        )
        status = self.client.get("/api/v2/auth/recovery-status")
        self.assertEqual(status.status_code, 200)
        self.assertFalse(status.get_json()["configured"])
        response = self.client.post(
            "/api/v2/auth/forgot-password",
            json={"email": "not-shared@example.test"},
            headers=self.headers(),
        )
        self.assertEqual(response.status_code, 503)
        self.assertIn("not configured", response.get_json()["error"])

    def test_project_dotenv_loader_uses_explicit_root_path(self) -> None:
        variable = f"SENTINEL_TEST_DOTENV_{uuid.uuid4().hex.upper()}"
        with tempfile.TemporaryDirectory() as root:
            env_file = Path(root) / ".env"
            env_file.write_text(f"{variable}=loaded-from-project-root\n", encoding="utf-8")
            try:
                self.assertTrue(load_project_environment(root))
                self.assertEqual(os.environ.get(variable), "loaded-from-project-root")
            finally:
                os.environ.pop(variable, None)

    def test_smtp_configuration_detection_does_not_send_email(self) -> None:
        self.app.config.update(
            SMTP_HOST="smtp.test.invalid",
            SMTP_PORT=587,
            SMTP_USERNAME="sentinel@example.test",
            SMTP_PASSWORD="test-only-not-a-real-secret",
            SMTP_FROM="sentinel@example.test",
        )
        response = self.client.get("/api/v2/auth/recovery-status")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["configured"])
        csrf = self.token(self.client)
        with (
            patch("src.auth_routes._smtp_configuration_status", wraps=_smtp_configuration_status) as validate_smtp,
            patch("src.auth_routes._deliver_reset_email") as deliver_email,
        ):
            result = self.client.post(
                "/api/v2/auth/forgot-password",
                json={"email": "unknown-user@example.test"},
                headers={"X-CSRF-Token": csrf},
            )
        self.assertEqual(result.status_code, 202, result.get_json())
        validate_smtp.assert_called_once()
        deliver_email.assert_not_called()

    def test_assessment_report_requires_login_and_returns_csv(self) -> None:
        self.assertEqual(self.client.get("/api/v2/reports/assessments.csv").status_code, 401)
        self.assertEqual(self.register().status_code, 201)
        response = self.client.get("/api/v2/reports/assessments.csv")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/csv")
        self.assertIn("charset=utf-8", response.headers["Content-Type"])
        self.assertIn("attachment; filename=sentinel-assessment-report.csv", response.headers["Content-Disposition"])
        self.assertIn("analysis_id,analyzed_at,transaction_time", response.get_data(as_text=True))

    def test_settings_avatar_and_password_change(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        image_buffer = io.BytesIO()
        Image.new("RGB", (64, 64), color="purple").save(image_buffer, format="PNG")
        image_buffer.seek(0)
        csrf = self.token(self.client)
        response = self.client.patch(
            "/api/v2/profile/settings",
            data={
                "full_name": "Asha Updated", "email": "asha.updated@example.com", "phone": "",
                "monthly_spending_range": "50000_100000", "primary_city": "Mumbai",
                "preferred_categories": ["home", "shopping_net"],
                "avatar": (image_buffer, "photo.png", "image/png"),
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["user"]["full_name"], "Asha Updated")
        avatar = self.client.get("/api/v2/profile/avatar")
        self.assertEqual(avatar.status_code, 200)
        self.assertEqual(avatar.mimetype, "image/jpeg")
        avatar.close()
        other = self.app.test_client()
        self.assertEqual(self.register(other, "another_user", "another@example.com").status_code, 201)
        private_avatar = other.get("/api/v2/profile/avatar")
        self.assertEqual(private_avatar.status_code, 404)
        self.assertEqual(self.login(other, "asha_demo").status_code, 200)
        csrf = self.token(self.client)
        changed = self.client.post(
            "/api/v2/auth/change-password",
            json={"current_password": STRONG_PASSWORD, "new_password": "Silver!Meadow#7731", "confirm_password": "Silver!Meadow#7731"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(changed.status_code, 200, changed.get_json())
        self.assertEqual(self.client.get("/api/v2/auth/me").status_code, 200)
        self.assertEqual(other.get("/api/v2/auth/me").status_code, 401)
        self.assertEqual(self.login(other, "asha_demo", STRONG_PASSWORD).status_code, 401)
        self.assertEqual(self.login(other, "asha_demo", "Silver!Meadow#7731").status_code, 200)

    def test_account_transaction_history_cannot_be_read_by_another_account_or_legacy_routes(self) -> None:
        self.assertEqual(self.register(self.client, "account_one", "one@example.com").status_code, 201)
        from src.authentication import profile_for_user
        from src.pretransaction.service import INPUT_FIELDS
        user_one = self.client.get("/api/v2/auth/me").get_json()["user"]["user_id"]
        profile_id = profile_for_user(self.database, user_one)
        timestamp_payload = {
            "amount": 19.5, "merchant": "Corner Market", "category": "grocery_pos",
            "transaction_location": "Pune", "transaction_time": "2026-01-01T12:00:00Z",
            "payment_mode": "Credit card", "device_status": "Recognized device",
        }
        self.assertEqual(set(timestamp_payload) | {"profile_id"}, INPUT_FIELDS)
        csrf = self.token(self.client)
        assessed = self.client.post("/api/v2/pretransaction/assess", json=timestamp_payload, headers={"X-CSRF-Token": csrf})
        self.assertEqual(assessed.status_code, 200, assessed.get_json())
        self.assertEqual(self.client.get("/api/v2/pretransaction/history").get_json()["total"], 1)
        other = self.app.test_client()
        self.assertEqual(self.register(other, "account_two", "two@example.com").status_code, 201)
        self.assertEqual(other.get("/api/v2/pretransaction/history").get_json()["total"], 0)
        self.assertEqual(other.get("/api/v2/pretransaction/analytics?profile_id=" + str(profile_id)).get_json()["total_analyses"], 0)
        # The legacy account-less profile API cannot read an account-owned profile.
        self.assertEqual(self.client.get(f"/api/pretransaction/history?profile_id={profile_id}").status_code, 404)
        self.assertNotIn(profile_id, [row["profile_id"] for row in self.client.get("/api/pretransaction/profiles").get_json()["profiles"]])

    def test_security_center_actions_are_authenticated_and_account_scoped(self) -> None:
        self.assertEqual(self.client.get("/api/v2/security/overview").status_code, 401)
        self.assertEqual(self.register().status_code, 201)
        own_id = self.client.get("/api/v2/auth/me").get_json()["user"]["user_id"]
        overview = self.client.get("/api/v2/security/overview").get_json()
        self.assertEqual(len(overview["sessions"]), 1)
        self.assertFalse(overview["email_notifications_enabled"])

        csrf = self.token(self.client)
        enabled = self.client.patch(
            "/api/v2/security/email-notifications", json={"enabled": True},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(enabled.status_code, 200, enabled.get_json())
        self.assertTrue(self.client.get("/api/v2/security/overview").get_json()["email_notifications_enabled"])
        invalid = self.client.patch(
            "/api/v2/security/email-notifications", json={"enabled": "yes"},
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(invalid.status_code, 400)

        # Two sessions for one account can see/revoke only that account's own sessions.
        second_session = self.app.test_client()
        self.assertEqual(self.login(second_session, "asha_demo").status_code, 200)
        session_rows = self.client.get("/api/v2/security/sessions").get_json()["sessions"]
        other_row = next(row for row in session_rows if not row["is_current"])
        revoked = self.client.delete(
            f"/api/v2/security/sessions/{other_row['session_hash']}",
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(revoked.status_code, 200, revoked.get_json())
        self.assertEqual(second_session.get("/api/v2/auth/me").status_code, 401)

        from src.security_store import create_guardian_alert
        alert = create_guardian_alert(self.database, own_id, None, "test", "warning", "Review", "Test alert")
        self.assertIsNotNone(alert)
        alert_id = alert["alert_id"]
        other_user = self.app.test_client()
        self.assertEqual(self.register(other_user, "other_account", "other@example.com").status_code, 201)
        self.assertFalse(other_user.get("/api/v2/security/overview").get_json()["email_notifications_enabled"])
        foreign_session = other_user.delete(
            f"/api/v2/security/sessions/{other_row['session_hash']}",
            headers={"X-CSRF-Token": self.token(other_user)},
        )
        self.assertEqual(foreign_session.status_code, 404)
        self.assertEqual(other_user.get("/api/v2/guardian/alerts").get_json()["total"], 0)
        foreign = other_user.post(
            f"/api/v2/guardian/alerts/{alert_id}/read", json={"read": True},
            headers={"X-CSRF-Token": self.token(other_user)},
        )
        self.assertEqual(foreign.status_code, 404)
        mark = self.client.post(
            f"/api/v2/guardian/alerts/{alert_id}/read", json={"read": True},
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(mark.status_code, 200, mark.get_json())
        self.assertEqual(self.client.get("/api/v2/guardian/alerts").get_json()["unread"], 0)
        unread = self.client.post(
            f"/api/v2/guardian/alerts/{alert_id}/read", json={"read": False},
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(unread.status_code, 200, unread.get_json())
        self.assertEqual(self.client.get("/api/v2/guardian/alerts").get_json()["unread"], 1)

    def test_website_scanner_requires_login_validates_url_and_returns_scanner_report(self) -> None:
        self.assertEqual(self.client.post("/api/v2/security/analyze-website", json={"url": "https://example.com"}).status_code, 401)
        self.assertEqual(self.register().status_code, 201)
        headers = {"X-CSRF-Token": self.token(self.client)}
        invalid = self.client.post("/api/v2/security/analyze-website", json={"url": "http://127.0.0.1"}, headers=headers)
        self.assertEqual(invalid.status_code, 200, invalid.get_json())
        self.assertEqual(invalid.get_json()["redirect_check"]["status"], "blocked_private_target")
        self.assertEqual(invalid.get_json()["verdict"], "High Risk")
        malformed = self.client.post(
            "/api/v2/security/analyze-website", json={"url": "javascript:alert(1)"},
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(malformed.status_code, 400)
        expected = {
            "verdict": "Low Risk", "hostname": "example.test", "heuristic_score": 5,
            "interpretation": "No proof of safety.", "heuristic_indicators": [],
            "redirect_check": {"status": "unavailable", "redirect_count": 0},
            "threat_intelligence": {"available": False, "status": "not_configured"},
        }
        with patch("src.auth_routes.analyze_url", return_value=expected) as scanner:
            result = self.client.post(
                "/api/v2/security/analyze-website", json={"url": "https://example.test"},
                headers={"X-CSRF-Token": self.token(self.client)},
            )
        self.assertEqual(result.status_code, 200, result.get_json())
        self.assertEqual(result.get_json(), expected)
        scanner.assert_called_once()
        self.assertEqual(result.get_json()["redirect_check"]["status"], "unavailable")

    def test_dashboard_location_summary_and_guardian_alerts_are_real_and_account_scoped(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        empty = self.client.get("/api/v2/dashboard").get_json()["analytics"]
        self.assertEqual(empty["total_analyses"], 0)
        self.assertEqual(empty["location_summary"]["gps_permission_status"], "not_requested")
        self.assertIsNone(empty["location_summary"]["recent_detected_location"])
        self.assertEqual(empty["location_summary"]["location_anomaly_count"], 0)

        assessed = self.client.post(
            "/api/v2/pretransaction/assess",
            json={
                "amount": 28.5, "merchant": "Local Market", "category": "grocery_pos",
                "transaction_location": "Declared market", "transaction_time": "2026-04-01T12:00:00Z",
                "payment_mode": "", "device_status": "", "gps_latitude": 18.5204,
                "gps_longitude": 73.8567, "gps_permission_status": "manual",
            },
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(assessed.status_code, 200, assessed.get_json())
        rapid = self.client.post(
            "/api/v2/pretransaction/assess",
            json={
                "amount": 31, "merchant": "City Shop", "category": "shopping_pos",
                "transaction_location": "Declared city", "transaction_time": "2026-04-01T13:00:00Z",
                "payment_mode": "", "device_status": "", "gps_latitude": 40.7128,
                "gps_longitude": -74.0060, "gps_permission_status": "granted",
            },
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(rapid.status_code, 200, rapid.get_json())
        self.assertEqual(rapid.get_json()["location_anomaly_status"], "potential_rapid_travel")
        summary = self.client.get("/api/v2/dashboard").get_json()["analytics"]["location_summary"]
        self.assertEqual(summary["gps_permission_status"], "granted")
        self.assertAlmostEqual(summary["recent_detected_location"]["latitude"], 40.7128)
        self.assertAlmostEqual(summary["recent_detected_location"]["longitude"], -74.0060)
        self.assertEqual(summary["location_anomaly_count"], 1)
        self.assertIsNotNone(summary["last_location_assessment"])

        self.assertGreater(self.client.get("/api/v2/guardian/alerts?limit=5").get_json()["total"], 0)

        other = self.app.test_client()
        self.assertEqual(self.register(other, "location_other", "location-other@example.com").status_code, 201)
        other_analytics = other.get("/api/v2/dashboard").get_json()["analytics"]
        self.assertEqual(other_analytics["total_analyses"], 0)
        self.assertIsNone(other_analytics["location_summary"]["recent_detected_location"])
        self.assertEqual(other.get("/api/v2/guardian/alerts").get_json()["total"], 0)

    def test_reverse_geocoding_requires_auth_csrf_and_valid_coordinates(self) -> None:
        self.assertEqual(self.client.post(
            "/api/v2/location/reverse-geocode", json={"latitude": 18.5, "longitude": 73.8},
        ).status_code, 401)
        self.assertEqual(self.register().status_code, 201)
        missing_csrf = self.client.post(
            "/api/v2/location/reverse-geocode", json={"latitude": 18.5, "longitude": 73.8},
        )
        self.assertEqual(missing_csrf.status_code, 400)
        invalid = self.client.post(
            "/api/v2/location/reverse-geocode", json={"latitude": 91, "longitude": 73.8},
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(invalid.status_code, 400)
        with patch("src.auth_routes.reverse_geocode", return_value={
            "location_name": "Pune, Maharashtra", "provider": "OpenStreetMap Nominatim",
            "attribution": "© OpenStreetMap contributors",
        }) as lookup:
            result = self.client.post(
                "/api/v2/location/reverse-geocode", json={"latitude": 18.5, "longitude": 73.8},
                headers={"X-CSRF-Token": self.token(self.client)},
            )
        self.assertEqual(result.status_code, 200, result.get_json())
        self.assertEqual(result.get_json()["location_name"], "Pune, Maharashtra")
        self.assertEqual(lookup.call_args.args[0], str(self.database))
        self.assertIn("Sentinel Financial Security", lookup.call_args.kwargs["user_agent"])

    def test_reverse_geocoding_failures_return_nonfabricated_empty_result_or_clear_error(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        headers = {"X-CSRF-Token": self.token(self.client)}
        with patch("src.auth_routes.reverse_geocode", return_value=None):
            result = self.client.post(
                "/api/v2/location/reverse-geocode", json={"latitude": 0, "longitude": 0}, headers=headers,
            )
        self.assertEqual(result.status_code, 200)
        self.assertIsNone(result.get_json()["location_name"])
        with patch("src.auth_routes.reverse_geocode", side_effect=GeocodingUnavailable("offline")):
            unavailable = self.client.post(
                "/api/v2/location/reverse-geocode", json={"latitude": 0, "longitude": 1},
                headers={"X-CSRF-Token": self.token(self.client)},
            )
        self.assertEqual(unavailable.status_code, 503)
        with patch("src.auth_routes.reverse_geocode", side_effect=GeocodingRateLimited("busy")):
            limited = self.client.post(
                "/api/v2/location/reverse-geocode", json={"latitude": 0, "longitude": 2},
                headers={"X-CSRF-Token": self.token(self.client)},
            )
        self.assertEqual(limited.status_code, 429)

    def test_currency_preference_persists_and_original_amount_survives_conversion_and_export(self) -> None:
        registered = self.register()
        self.assertEqual(registered.status_code, 201)
        self.assertEqual(registered.get_json()["user"]["currency_code"], "INR")
        self.assertEqual(self.client.get("/api/v2/currency/rates").get_json()["display_currency"], "INR")
        assessed = self.client.post(
            "/api/v2/pretransaction/assess",
            json={
                "amount": 800, "merchant": "Currency Market", "category": "grocery_pos",
                "transaction_location": "Pune", "transaction_time": "2026-05-01T10:00:00Z",
                "payment_mode": "", "device_status": "",
            },
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(assessed.status_code, 200, assessed.get_json())
        self.assertEqual(assessed.get_json()["transaction"]["amount_currency"], "INR")
        self.assertAlmostEqual(assessed.get_json()["model_amount_usd"], 10.0)

        current = self.client.get("/api/v2/auth/me").get_json()["user"]
        settings = {
            "full_name": current["full_name"], "email": current["email"], "phone": current["phone"],
            "monthly_spending_range": current["monthly_spending_range"], "primary_city": current["primary_city"],
            "preferred_categories": current["preferred_categories"], "currency_code": "USD",
        }
        updated = self.client.patch(
            "/api/v2/profile/settings", data=settings,
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(updated.status_code, 200, updated.get_json())
        self.assertEqual(updated.get_json()["user"]["currency_code"], "USD")
        self.assertEqual(self.client.get("/api/v2/auth/me").get_json()["user"]["currency_code"], "USD")
        history = self.client.get("/api/v2/pretransaction/history").get_json()["transactions"]
        self.assertEqual(history[0]["amount"], 800)
        self.assertEqual(history[0]["amount_currency"], "INR")

        report = self.client.get("/api/v2/reports/assessments.csv")
        self.assertEqual(report.status_code, 200)
        rows = list(csv.DictReader(report.get_data(as_text=True).lstrip("\ufeff").splitlines()))
        self.assertEqual(rows[0]["original_amount"], "800.0")
        self.assertEqual(rows[0]["original_currency"], "INR")
        self.assertEqual(rows[0]["display_currency"], "USD")
        self.assertEqual(rows[0]["display_amount"], "10.00")
        self.assertEqual(rows[0]["exchange_rate_to_display_currency"], "0.01250000")
        self.assertTrue(rows[0]["rate_last_updated_utc"])

        other = self.app.test_client()
        self.assertEqual(self.register(other, "currency_other", "currency-other@example.com").status_code, 201)
        self.assertEqual(other.get("/api/v2/auth/me").get_json()["user"]["currency_code"], "INR")

    def test_authenticated_settings_page_serves_visible_currency_selector_and_frontend_handler(self) -> None:
        registered = self.register()
        self.assertEqual(registered.status_code, 201)
        self.assertEqual(self.client.get("/api/v2/auth/me").get_json()["user"]["currency_code"], "INR")

        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn("static/js/app.js?v=", html)
        self.assertIn('id="view-settings"', html)
        self.assertIn('id="preferred-currency-section"', html)
        self.assertIn('<h2 id="preferred-currency-heading">Preferred Currency</h2>', html)
        self.assertIn('<select id="preferred-currency" name="currency_code" required>', html)
        self.assertIn('id="currency-preference-message"', html)
        self.assertEqual(html.count('id="preferred-currency"'), 1)
        for code in ("INR", "USD", "EUR", "GBP", "AED", "CAD", "AUD", "JPY"):
            self.assertIn(f'<option value="{code}">', html)

        script = self.client.get("/static/js/app.js")
        js = script.get_data(as_text=True)
        script.close()
        self.assertIn("$('#preferred-currency').value = user.currency_code || 'INR'", js)
        self.assertIn("bindSelector('#currency-preference-form', 'submit', submitCurrencyPreference)", js)
        self.assertIn("if (name === 'settings') { populateSettings(); }", js)
        self.assertIn("else changeView(link.dataset.view)", js)
        handler = js.split("async function submitCurrencyPreference(event)", 1)[1].split("async function submitSettings(event)", 1)[0]
        self.assertIn("/api/v2/profile/settings", handler)
        self.assertIn("await loadCurrencyRates()", handler)
        self.assertIn("await loadOverview()", handler)
        self.assertIn("await loadPreHistory()", handler)
        self.assertIn("Original transaction amounts are unchanged.", handler)
        self.assertIn("message.classList.add('is-error')", handler)
        self.assertIn("Preferred currency saved as", handler)

    def test_frontend_currency_and_guardian_urls_are_registered_and_authorized(self) -> None:
        routes = {(rule.rule, method) for rule in self.app.url_map.iter_rules() for method in rule.methods}
        self.assertIn(("/api/v2/currency/rates", "GET"), routes)
        self.assertIn(("/api/v2/guardian/alerts", "GET"), routes)
        self.assertEqual(self.client.get("/api/v2/currency/rates").status_code, 401)
        self.assertEqual(self.client.get("/api/v2/guardian/alerts?limit=5&offset=0").status_code, 401)

        registered = self.register()
        self.assertEqual(registered.status_code, 201)
        currency = self.client.get("/api/v2/currency/rates")
        alerts = self.client.get("/api/v2/guardian/alerts?limit=5&offset=0")
        self.assertEqual(currency.status_code, 200, currency.get_json())
        self.assertEqual(alerts.status_code, 200, alerts.get_json())
        self.assertEqual(alerts.get_json()["alerts"], [])

    def test_missing_exchange_rates_are_reported_and_do_not_save_foreign_currency_assessments(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        self.rate_mock.side_effect = CurrencyRateUnavailable("offline")
        self.assertEqual(self.client.get("/api/v2/currency/rates").status_code, 503)
        response = self.client.post(
            "/api/v2/pretransaction/assess",
            json={
                "amount": 50, "merchant": "Offline Shop", "category": "shopping_pos",
                "transaction_location": "Pune", "transaction_time": "2026-05-01T10:00:00Z",
                "payment_mode": "", "device_status": "",
            },
            headers={"X-CSRF-Token": self.token(self.client)},
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.client.get("/api/v2/pretransaction/history").get_json()["total"], 0)


if __name__ == "__main__":
    unittest.main()
