"""URL scanner tests keep external network access mocked and explicit."""

import unittest
from unittest.mock import patch

from src.website_security import UnsafeTarget, analyze_url


class WebsiteSecurityTests(unittest.TestCase):
    @patch("src.website_security._web_risk_lookup", return_value={"available": False, "source": None, "threat_match": None, "status": "not_configured"})
    @patch("src.website_security._redirect_check", return_value={"status": "checked", "http_status": 200, "redirect_count": 0, "chain": ["https://example.com/"]})
    def test_https_domain_without_heuristic_flags_is_low_and_reputation_is_unknown(self, _redirect, _risk):
        result = analyze_url("https://example.com/account")
        self.assertEqual(result["verdict"], "Low Risk")
        self.assertFalse(result["threat_intelligence"]["available"])
        self.assertIsNone(result["threat_intelligence"]["threat_match"])

    @patch("src.website_security._web_risk_lookup", return_value={"available": False, "source": None, "threat_match": None, "status": "not_configured"})
    @patch("src.website_security._redirect_check", return_value={"status": "checked", "http_status": 200, "redirect_count": 0, "chain": ["http://secure-login.example.com/"]})
    def test_http_and_credential_bait_patterns_raise_heuristic_risk(self, _redirect, _risk):
        result = analyze_url("http://secure-login.example.com/verify-account")
        self.assertEqual(result["verdict"], "Suspicious")
        self.assertIn("http_only", {row["code"] for row in result["heuristic_indicators"]})
        self.assertIn("credential_bait_pattern", {row["code"] for row in result["heuristic_indicators"]})

    @patch("src.website_security._web_risk_lookup", return_value={"available": True, "source": "Google Web Risk", "threat_match": True, "status": "match"})
    @patch("src.website_security._redirect_check", return_value={"status": "checked", "http_status": 200, "redirect_count": 0, "chain": ["https://example.com/"]})
    def test_verified_threat_match_is_separate_and_overrides_heuristics(self, _redirect, _risk):
        result = analyze_url("https://example.com/")
        self.assertEqual(result["verdict"], "High Risk")
        self.assertEqual(result["heuristic_score"], 100)
        self.assertEqual(result["threat_intelligence"]["source"], "Google Web Risk")

    @patch("src.website_security._redirect_check", return_value={"status": "not_checked_userinfo", "redirect_count": 0, "chain": []})
    @patch("src.website_security._web_risk_lookup")
    def test_credentials_in_url_are_not_sent_to_external_reputation_provider(self, lookup, _redirect):
        result = analyze_url("https://person:secret@example.com/path?token=private", "test-key")
        lookup.assert_not_called()
        self.assertNotIn("person", str(result))
        self.assertEqual(result["threat_intelligence"]["status"], "skipped_sensitive_url")

    def test_invalid_scheme_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze_url("file:///etc/passwd")

    @patch("src.website_security._public_addresses", side_effect=UnsafeTarget("blocked"))
    def test_private_network_targets_are_not_fetched(self, _resolve):
        from src.website_security import _redirect_check
        self.assertEqual(_redirect_check("http://127.0.0.1/")["status"], "blocked_private_target")


if __name__ == "__main__":
    unittest.main()
