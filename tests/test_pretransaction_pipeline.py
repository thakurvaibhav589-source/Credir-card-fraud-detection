"""Synthetic unit fixtures test data-preparation logic only; no model is trained."""

import tempfile
import unittest
from pathlib import Path

import pandas as pd

from src.pretransaction.pipeline import (
    MODEL_FEATURES,
    SOURCE_COLUMNS,
    TARGET,
    PreparationError,
    build_causal_features,
    prepare_dataset,
)
from src.pretransaction.model import compute_behavioral_anomaly


def make_record(index: int, timestamp: str, fraud: int, customer: str = "card-A") -> dict:
    record = {column: None for column in SOURCE_COLUMNS}
    record.update(
        {
            "Unnamed: 0": index,
            "trans_date_trans_time": timestamp,
            "cc_num": customer,
            "merchant": "fraud_Market" if fraud else "Market",
            "category": "grocery",
            "amt": float(20 + index),
            "first": "Example",
            "last": "Person",
            "gender": "X",
            "street": "1 Example Street",
            "city": "Home City",
            "state": "HS",
            "zip": 12345,
            "lat": 40.0,
            "long": -74.0,
            "city_pop": 1000,
            "job": "Example",
            "dob": "1990-01-01",
            "trans_num": f"tx-{index}",
            "unix_time": index,
            "merch_lat": 40.1,
            "merch_long": -74.1,
            "is_fraud": fraud,
        }
    )
    return record


class PretransactionPipelineTests(unittest.TestCase):
    def test_features_use_strictly_prior_rows_and_drop_card_number(self) -> None:
        frame = pd.DataFrame(
            [
                {
                    "transaction_time": "2020-01-01T00:00:00Z", "_source_cc_num": "123456789",
                    "merchant": "Market", "category": "grocery", "amount": 20.0,
                    "home_lat": 40.0, "home_lon": -74.0, "merchant_lat": 40.1,
                    "merchant_lon": -74.1, TARGET: 0,
                },
                {
                    "transaction_time": "2020-01-01T00:00:00Z", "_source_cc_num": "123456789",
                    "merchant": "Market", "category": "grocery", "amount": 999.0,
                    "home_lat": 40.0, "home_lon": -74.0, "merchant_lat": 40.1,
                    "merchant_lon": -74.1, TARGET: 1,
                },
                {
                    "transaction_time": "2020-01-01T01:00:00Z", "_source_cc_num": "123456789",
                    "merchant": "Market", "category": "grocery", "amount": 30.0,
                    "home_lat": 40.0, "home_lon": -74.0, "merchant_lat": 40.1,
                    "merchant_lon": -74.1, TARGET: 0,
                },
            ]
        )
        prepared = build_causal_features(frame)
        self.assertEqual(prepared.loc[0, "prior_transaction_count"], 0)
        self.assertEqual(prepared.loc[1, "prior_transaction_count"], 0)
        self.assertEqual(prepared.loc[2, "prior_transaction_count"], 2)
        self.assertEqual(prepared.loc[2, "prior_transactions_1h"], 2)
        self.assertEqual(prepared.loc[2, "prior_merchant_count"], 2)
        self.assertEqual(prepared.loc[2, "prior_category_count"], 2)
        self.assertAlmostEqual(prepared.loc[2, "prior_mean_amount"], 509.5)
        self.assertNotIn("_source_cc_num", prepared.columns)
        self.assertEqual(set(MODEL_FEATURES) - set(prepared.columns), set())

    def test_behavioral_score_is_separate_and_cold_start_is_unavailable(self) -> None:
        features = pd.DataFrame(
            {
                "prior_transaction_count": [0, 2, 8],
                "amount_z_score": [float("nan"), 1.0, 4.0],
                "prior_transactions_1h": [0, 1, 5],
                "prior_transactions_24h": [0, 2, 17],
                "merchant_is_new": [1, 1, 0],
                "prior_category_count": [0, 1, 12],
            }
        )
        scores = compute_behavioral_anomaly(features)
        self.assertTrue(pd.isna(scores.loc[0, "behavioral_anomaly_score"]))
        self.assertEqual(scores.loc[0, "history_status"], "cold_start")
        self.assertEqual(scores.loc[1, "history_status"], "limited_history")
        self.assertGreaterEqual(scores.loc[2, "behavioral_anomaly_score"], 0)
        self.assertLessEqual(scores.loc[2, "behavioral_anomaly_score"], 100)
        self.assertFalse(scores.loc[2, "reason_new_merchant"])

    def test_preparation_writes_chronological_safe_partitions(self) -> None:
        records = []
        for idx in range(40):
            day = idx // 2
            fraud = idx % 2
            records.append(make_record(idx, f"2020-01-{day + 1:02d}T12:00:00Z", fraud))
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            train_path, test_path = root / "fraudTrain.csv", root / "fraudTest.csv"
            pd.DataFrame(records[:24]).to_csv(train_path, index=False)
            pd.DataFrame(records[24:]).to_csv(test_path, index=False)
            out = root / "prepared"
            audit = prepare_dataset(train_path, test_path, out, 0.6, 0.2)
            train = pd.read_csv(out / "train.csv", parse_dates=["transaction_time"])
            validation = pd.read_csv(out / "validation.csv", parse_dates=["transaction_time"])
            test = pd.read_csv(out / "test.csv", parse_dates=["transaction_time"])
            self.assertLess(train.transaction_time.max(), validation.transaction_time.min())
            self.assertLess(validation.transaction_time.max(), test.transaction_time.min())
            for partition in (train, validation, test):
                self.assertEqual(set(partition[TARGET]), {0, 1})
                self.assertNotIn("cc_num", partition.columns)
                self.assertNotIn("_source_cc_num", partition.columns)
                self.assertNotIn("first", partition.columns)
                self.assertNotIn("device_status", partition.columns)
            self.assertFalse(audit["payment_mode_available_in_source"])
            self.assertFalse(audit["device_status_available_in_source"])
            self.assertIn("home/reference", audit["location_semantics"])

    def test_missing_source_fails_without_falling_back_to_pca_data(self) -> None:
        with self.assertRaisesRegex(PreparationError, "fraudTrain.csv"):
            prepare_dataset("missing/fraudTrain.csv", "missing/fraudTest.csv", "unused")


if __name__ == "__main__":
    unittest.main()
