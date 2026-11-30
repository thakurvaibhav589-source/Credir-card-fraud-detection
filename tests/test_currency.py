"""Currency preference conversion and rate-cache tests."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from src.currency import MAX_STALE_SECONDS, CurrencyRateUnavailable, convert_amount, get_exchange_rates


TEST_RATES = {"USD": 1.0, "INR": 80.0, "EUR": 0.8, "GBP": 0.7, "AED": 3.6, "CAD": 1.3, "AUD": 1.5, "JPY": 150.0}


class CurrencyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "currency.db"

    def tearDown(self):
        self.temp.cleanup()

    def response(self, rates=None, next_update=2000):
        return io.BytesIO(json.dumps({
            "result": "success", "base_code": "USD", "rates": rates or TEST_RATES,
            "time_last_update_utc": "Tue, 25 Nov 2026 00:00:00 +0000",
            "time_next_update_unix": next_update,
        }).encode())

    def test_provider_rates_are_cached_and_conversion_uses_source_and_target(self):
        opener = Mock(return_value=self.response())
        feed = get_exchange_rates(self.database, now=1000, opener=opener)
        self.assertEqual(feed["provider"], "ExchangeRate-API Open Access")
        self.assertFalse(feed["stale"])
        self.assertEqual(convert_amount(100, "INR", "USD", feed["rates"]), (1.25, 0.0125))
        self.assertEqual(convert_amount(1, "USD", "AED", feed["rates"]), (3.6, 3.6))
        cached = get_exchange_rates(self.database, now=1500, opener=Mock(side_effect=AssertionError("fresh cache should be used")))
        self.assertEqual(cached["rates"], feed["rates"])

    def test_stale_cache_is_marked_when_provider_is_down(self):
        get_exchange_rates(self.database, now=1000, opener=Mock(return_value=self.response(next_update=1200)))
        cached = get_exchange_rates(self.database, now=1300, opener=Mock(side_effect=OSError("offline")))
        self.assertTrue(cached["stale"])
        self.assertEqual(cached["last_updated_utc"], "Tue, 25 Nov 2026 00:00:00 +0000")

    def test_cache_older_than_stale_limit_is_not_used(self):
        get_exchange_rates(self.database, now=1000, opener=Mock(return_value=self.response(next_update=1200)))
        with self.assertRaises(CurrencyRateUnavailable):
            get_exchange_rates(
                self.database, now=1000 + MAX_STALE_SECONDS + 1,
                opener=Mock(side_effect=OSError("offline")),
            )

    def test_unavailable_or_missing_rates_are_not_fabricated(self):
        with self.assertRaises(CurrencyRateUnavailable):
            get_exchange_rates(self.database, now=1000, opener=Mock(side_effect=OSError("offline")))
        self.assertIsNone(convert_amount(10, "INR", "EUR", None))
        with self.assertRaises(ValueError):
            convert_amount(10, "XYZ", "USD", TEST_RATES)


if __name__ == "__main__":
    unittest.main()
