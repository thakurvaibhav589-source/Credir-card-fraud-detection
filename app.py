"""Flask API for credit-card transaction predictions and SQLite history."""

import logging
import math
import os
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

# Resolve and load the project-root environment file before importing any
# application modules. Explicitly passing the path avoids python-dotenv's
# working-directory/call-stack search behavior when Flask is launched elsewhere.
PROJECT_ROOT = Path(__file__).resolve().parent


def load_project_environment(project_root: str | Path = PROJECT_ROOT) -> bool:
    """Load the project's root .env without overriding deployment environment."""
    env_path = (Path(project_root).resolve() / ".env").resolve()
    return load_dotenv(dotenv_path=env_path, override=False)


load_project_environment()

import joblib
import pandas as pd
from flask import Flask, jsonify, request, url_for
from werkzeug.exceptions import HTTPException

from src.data_loader import EXPECTED_FEATURES
from src.database import (
    get_history,
    get_statistics,
    get_transaction_count,
    initialize_database,
    save_prediction,
)
from src.pretransaction.service import get_risk_result, validate_assessment
from src.pretransaction.store import (
    create_profile,
    get_analyses,
    initialize_pretransaction_store,
    list_profiles,
    get_profile_statistics,
    prior_transactions,
    profile_exists,
    save_analysis,
)
from src.auth_routes import register_auth_routes
from src.authentication import initialize_auth_database


DEFAULT_MODEL_PATH = PROJECT_ROOT / "models" / "random_forest.joblib"
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "instance" / "fraud_detection.db"
DEFAULT_DATASET_PATH = PROJECT_ROOT / "data" / "creditcard.csv"
DEFAULT_PRETRANSACTION_MODEL_PATH = PROJECT_ROOT / "models" / "pretransaction_risk_v1.joblib"
logger = logging.getLogger(__name__)


def _validate_transaction(payload: Any) -> dict[str, float]:
    """Validate a JSON object containing exactly the trained 30 features."""
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object containing transaction features.")
    received = set(payload)
    required = set(EXPECTED_FEATURES)
    missing = sorted(required - received)
    unexpected = sorted(received - required)
    if missing or unexpected:
        details = []
        if missing:
            details.append(f"missing features: {', '.join(missing)}")
        if unexpected:
            details.append(f"unexpected features: {', '.join(unexpected)}")
        raise ValueError("Invalid transaction schema (" + "; ".join(details) + ").")

    features: dict[str, float] = {}
    for feature in EXPECTED_FEATURES:
        value = payload[feature]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"Feature '{feature}' must be a JSON number.")
        try:
            numeric_value = float(value)
        except (OverflowError, TypeError, ValueError) as exc:
            raise ValueError(f"Feature '{feature}' must be a finite number.") from exc
        if not math.isfinite(numeric_value):
            raise ValueError(f"Feature '{feature}' must be finite.")
        features[feature] = numeric_value
    if features["Time"] < 0:
        raise ValueError("Feature 'Time' must be zero or greater.")
    if features["Amount"] < 0:
        raise ValueError("Feature 'Amount' must be zero or greater.")
    return features


def create_app(
    model_path: str | Path = DEFAULT_MODEL_PATH,
    database_path: str | Path = DEFAULT_DATABASE_PATH,
    dataset_path: str | Path = DEFAULT_DATASET_PATH,
    pretransaction_model_path: str | Path = DEFAULT_PRETRANSACTION_MODEL_PATH,
) -> Flask:
    """Create the API, load the trained pipeline once, and initialize SQLite."""
    app = Flask(__name__)
    # Keep local template edits and the versioned frontend assets in sync even
    # when the development server is running with debug mode disabled.
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    configured_secret = os.environ.get("SENTINEL_SECRET_KEY")
    if not configured_secret:
        logger.warning("SENTINEL_SECRET_KEY is unset; using an ephemeral development secret")
    app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024
    app.config["SECRET_KEY"] = configured_secret or secrets.token_urlsafe(48)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SENTINEL_COOKIE_SECURE", "0") == "1"
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)
    app.config["REGISTRATION_LIMIT_PER_IP"] = max(
        1, int(os.environ.get("SENTINEL_REGISTRATION_LIMIT_PER_HOUR", "20"))
    )
    app.config["REGISTRATION_LIMIT_PER_SESSION"] = max(
        1, int(os.environ.get("SENTINEL_REGISTRATION_LIMIT_PER_SESSION", "5"))
    )
    app.config["REGISTRATION_REQUESTS_PER_MINUTE"] = max(
        1, int(os.environ.get("SENTINEL_REGISTRATION_REQUESTS_PER_MINUTE", "60"))
    )
    app.config["DATABASE_PATH"] = str(database_path)
    app.config["AVATAR_DIR"] = str(PROJECT_ROOT / "instance" / "uploads" / "avatars")
    app.config["PUBLIC_BASE_URL"] = os.environ.get("SENTINEL_PUBLIC_BASE_URL", "http://127.0.0.1:5000")
    app.config["SMTP_HOST"] = os.environ.get("SENTINEL_SMTP_HOST")
    app.config["SMTP_PORT"] = int(os.environ.get("SENTINEL_SMTP_PORT", "587"))
    app.config["SMTP_USERNAME"] = os.environ.get("SENTINEL_SMTP_USERNAME")
    app.config["SMTP_PASSWORD"] = os.environ.get("SENTINEL_SMTP_PASSWORD")
    app.config["SMTP_FROM"] = os.environ.get("SENTINEL_SMTP_FROM") or os.environ.get("SENTINEL_SMTP_USERNAME")
    app.config["SMTP_USE_SSL"] = os.environ.get("SENTINEL_SMTP_USE_SSL", "0") == "1"
    app.config["SMTP_TIMEOUT_SECONDS"] = max(3, int(os.environ.get("SENTINEL_SMTP_TIMEOUT_SECONDS", "15")))
    app.config["GOOGLE_WEBRISK_API_KEY"] = os.environ.get("SENTINEL_GOOGLE_WEBRISK_API_KEY")
    app.config["DATASET_PATH"] = str(dataset_path)
    app.config["DEMO_SAMPLES"] = {}
    app.config["PRETRANSACTION_MODEL"] = None
    # Static files are mutable during local development. Include each file's
    # modification time in its URL so browsers cannot keep an older auth UI.
    app.jinja_env.globals["static_asset_url"] = lambda filename: url_for(
        "static",
        filename=filename,
        v=(Path(app.static_folder) / filename).stat().st_mtime_ns,
    )

    try:
        model = joblib.load(model_path)
    except (OSError, ValueError, EOFError) as exc:
        raise RuntimeError(f"Unable to load trained model at '{model_path}': {exc}") from exc

    model_features = list(getattr(model, "feature_names_in_", []))
    if model_features and model_features != EXPECTED_FEATURES:
        raise RuntimeError("Saved model feature order does not match the 30-feature dataset schema.")
    if getattr(model, "n_features_in_", None) != len(EXPECTED_FEATURES):
        raise RuntimeError("Saved model must accept exactly 30 transaction features.")
    if set(getattr(model, "classes_", [])) != {0, 1}:
        raise RuntimeError("Saved model must support class 0 and class 1.")

    app.config["FRAUD_MODEL"] = model
    initialize_database(database_path)
    initialize_pretransaction_store(database_path)
    initialize_auth_database(database_path)
    pretransaction_artifact_path = Path(pretransaction_model_path)
    if pretransaction_artifact_path.is_file():
        try:
            artifact = joblib.load(pretransaction_artifact_path)
            required_artifact_keys = {
                "model_version", "estimator", "calibrator", "threshold", "feature_names"
            }
            if not required_artifact_keys.issubset(artifact):
                raise ValueError("pre-transaction model artifact is missing required fields")
            from src.pretransaction.pipeline import MODEL_FEATURES

            if list(artifact["feature_names"]) != MODEL_FEATURES:
                raise ValueError("pre-transaction model feature schema does not match the service")
            app.config["PRETRANSACTION_MODEL"] = artifact
        except (OSError, ValueError, EOFError, KeyError):
            logger.exception("Pre-transaction model is unavailable; legacy PCA routes remain active")

    @app.get("/api/health")
    def health() -> Any:
        return jsonify({
            "status": "ok",
            "model": "random_forest",
            "features": 30,
            "pretransaction_model": bool(app.config["PRETRANSACTION_MODEL"]),
        })

    @app.get("/api/pretransaction/health")
    def pretransaction_health() -> Any:
        available = app.config["PRETRANSACTION_MODEL"] is not None
        return jsonify({
            "status": "ok" if available else "unavailable",
            "model_version": (
                app.config["PRETRANSACTION_MODEL"]["model_version"] if available else None
            ),
            "dataset_notice": "Sparkov training data is synthetic and not real-world validated.",
        }), (200 if available else 503)

    @app.get("/api/pretransaction/profiles")
    def pretransaction_profiles() -> Any:
        try:
            return jsonify({"profiles": list_profiles(app.config["DATABASE_PATH"])}), 200
        except Exception:
            logger.exception("Could not retrieve pre-transaction profiles")
            return jsonify({"error": "Profiles could not be retrieved."}), 500

    @app.post("/api/pretransaction/profiles")
    def create_pretransaction_profile() -> Any:
        if not request.is_json:
            return jsonify({"error": "Content-Type must be application/json."}), 415
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"display_name"}:
            return jsonify({"error": "Provide only a display_name field."}), 400
        name = payload["display_name"]
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 60:
            return jsonify({"error": "display_name must contain 1 to 60 characters."}), 400
        try:
            profile = create_profile(
                app.config["DATABASE_PATH"], secrets.token_urlsafe(24), name.strip()
            )
            return jsonify({"profile": profile}), 201
        except Exception:
            logger.exception("Could not create pre-transaction profile")
            return jsonify({"error": "Profile could not be created."}), 500

    @app.post("/api/pretransaction/assess")
    def assess_pretransaction() -> Any:
        if app.config["PRETRANSACTION_MODEL"] is None:
            return jsonify({"error": "The pre-transaction model is unavailable."}), 503
        if not request.is_json:
            return jsonify({"error": "Content-Type must be application/json."}), 415
        try:
            current = validate_assessment(request.get_json(silent=False))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        try:
            if not profile_exists(app.config["DATABASE_PATH"], current["profile_id"]):
                return jsonify({"error": "Unknown profile. Select or create a profile first."}), 404
            history = prior_transactions(
                app.config["DATABASE_PATH"], current["profile_id"], current["transaction_time"]
            )
            risk = get_risk_result(current, history, app.config["PRETRANSACTION_MODEL"])
            saved = save_analysis(app.config["DATABASE_PATH"], {**current, **risk})
            return jsonify({
                **saved,
                **risk,
                "ml_fraud_probability": round(risk["ml_fraud_probability"], 6),
                "ml_fraud_probability_percent": round(risk["ml_fraud_probability"] * 100, 2),
                "transaction": {
                    key: current[key] for key in (
                        "amount", "merchant", "category", "transaction_location",
                        "transaction_time", "payment_mode", "device_status",
                    )
                },
                "payment_mode_and_device_are_informational": True,
                "location_is_user_declared_not_live_gps": True,
                "payment_action": "Assessment only; no payment is authorized, blocked, or submitted.",
            }), 200
        except Exception:
            logger.exception("Pre-transaction assessment failed")
            return jsonify({"error": "Assessment could not be completed."}), 500

    @app.get("/api/pretransaction/history")
    def pretransaction_history() -> Any:
        profile_id = request.args.get("profile_id", "")
        if not profile_id:
            return jsonify({"error": "profile_id is required."}), 400
        try:
            limit = int(request.args.get("limit", "20"))
            offset = int(request.args.get("offset", "0"))
        except ValueError:
            return jsonify({"error": "limit and offset must be integers."}), 400
        if not 1 <= limit <= 100 or offset < 0:
            return jsonify({"error": "limit must be 1–100 and offset must be zero or greater."}), 400
        try:
            if not profile_exists(app.config["DATABASE_PATH"], profile_id):
                return jsonify({"error": "Unknown profile."}), 404
            transactions, total = get_analyses(
                app.config["DATABASE_PATH"], profile_id, limit, offset
            )
            return jsonify({
                "profile_id": profile_id, "transactions": transactions,
                "count": len(transactions), "total": total, "limit": limit, "offset": offset,
            }), 200
        except Exception:
            logger.exception("Could not retrieve profile transaction history")
            return jsonify({"error": "Profile transaction history could not be retrieved."}), 500

    @app.get("/api/pretransaction/analytics")
    def pretransaction_analytics() -> Any:
        profile_id = request.args.get("profile_id", "")
        if not profile_id:
            return jsonify({"error": "profile_id is required."}), 400
        try:
            if not profile_exists(app.config["DATABASE_PATH"], profile_id):
                return jsonify({"error": "Unknown profile."}), 404
            return jsonify(get_profile_statistics(app.config["DATABASE_PATH"], profile_id)), 200
        except Exception:
            logger.exception("Could not retrieve profile analytics")
            return jsonify({"error": "Profile analytics could not be retrieved."}), 500

    @app.get("/api/analytics")
    def analytics() -> Any:
        try:
            return jsonify(get_statistics(app.config["DATABASE_PATH"]))
        except Exception:
            logger.exception("Could not retrieve transaction statistics")
            return jsonify({"error": "Transaction statistics could not be retrieved."}), 500

    @app.post("/api/predict")
    def predict() -> Any:
        if not request.is_json:
            return jsonify({"error": "Content-Type must be application/json."}), 415
        try:
            features = _validate_transaction(request.get_json(silent=False))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        demo_token = request.args.get("demo_sample_token")
        demo_sample = app.config["DEMO_SAMPLES"].get(demo_token) if demo_token else None
        if demo_token and demo_sample is None:
            return jsonify({"error": "Demo sample expired. Load the sample again before predicting."}), 400
        if demo_sample and features != demo_sample["features"]:
            return jsonify({"error": "Demo sample values changed. Load the sample again before comparing."}), 400

        try:
            feature_frame = pd.DataFrame([features], columns=EXPECTED_FEATURES)
            probabilities = app.config["FRAUD_MODEL"].predict_proba(feature_frame)[0]
            classes = list(app.config["FRAUD_MODEL"].classes_)
            fraud_probability = float(probabilities[classes.index(1)])
            predicted_class = int(app.config["FRAUD_MODEL"].predict(feature_frame)[0])
            saved = save_prediction(
                app.config["DATABASE_PATH"], features, predicted_class, fraud_probability
            )
        except Exception:
            logger.exception("Prediction or transaction persistence failed")
            return jsonify({"error": "Prediction could not be completed."}), 500

        response_data = {
            "transaction_id": saved["transaction_id"],
            "timestamp": saved["timestamp"],
            "prediction": saved["prediction"],
            "predicted_class": predicted_class,
            "fraud_probability": round(fraud_probability, 6),
            "fraud_probability_percent": round(fraud_probability * 100, 2),
        }
        if demo_sample:
            app.config["DEMO_SAMPLES"].pop(demo_token, None)
            actual_class = demo_sample["actual_class"]
            response_data.update(
                {
                    "actual_dataset_class": actual_class,
                    "actual_dataset_label": "Fraud" if actual_class == 1 else "Legitimate",
                    "demo_prediction_matches": predicted_class == actual_class,
                }
            )

        return jsonify(response_data), 200

    @app.get("/api/demo-samples/<sample_type>")
    def demo_sample(sample_type: str) -> Any:
        """Return real dataset features while keeping the target on the server."""
        sample_class_by_name = {"legitimate": 0, "fraudulent": 1}
        if sample_type not in sample_class_by_name:
            return jsonify({"error": "Sample type must be 'legitimate' or 'fraudulent'."}), 400

        dataset_file = Path(app.config["DATASET_PATH"])
        if not dataset_file.is_file():
            return jsonify({"error": "The real creditcard.csv dataset is not available."}), 503

        wanted_class = sample_class_by_name[sample_type]
        try:
            selected = None
            with dataset_file.open("r", encoding="utf-8", newline="") as dataset_stream:
                for chunk in pd.read_csv(
                    dataset_stream,
                    usecols=EXPECTED_FEATURES + ["Class"],
                    chunksize=4096,
                ):
                    matches = chunk.loc[chunk["Class"] == wanted_class]
                    if not matches.empty:
                        selected = matches.iloc[0][EXPECTED_FEATURES + ["Class"]]
                        break
            if selected is None:
                return jsonify({"error": f"No {sample_type} transaction was found in the dataset."}), 404
            features = {name: float(selected[name]) for name in EXPECTED_FEATURES}
            actual_class = int(selected["Class"])
            if not all(math.isfinite(value) for value in features.values()):
                return jsonify({"error": "The selected dataset example contains non-finite values."}), 500
        except (OSError, ValueError, KeyError, pd.errors.ParserError):
            logger.exception("Could not read a demonstration example from the dataset")
            return jsonify({"error": "A dataset example could not be loaded."}), 500

        token = secrets.token_urlsafe(24)
        demo_samples = app.config["DEMO_SAMPLES"]
        if len(demo_samples) >= 100:
            demo_samples.pop(next(iter(demo_samples)))
        demo_samples[token] = {"features": features, "actual_class": actual_class}
        return jsonify({"sample_token": token, "features": features}), 200

    @app.get("/api/transactions")
    def transaction_history() -> Any:
        try:
            limit = int(request.args.get("limit", "50"))
            offset = int(request.args.get("offset", "0"))
        except ValueError:
            return jsonify({"error": "'limit' and 'offset' must be integers."}), 400
        if not 1 <= limit <= 200:
            return jsonify({"error": "'limit' must be between 1 and 200."}), 400
        if offset < 0:
            return jsonify({"error": "'offset' must be zero or greater."}), 400
        try:
            transactions = get_history(app.config["DATABASE_PATH"], limit, offset)
            total = get_transaction_count(app.config["DATABASE_PATH"])
        except Exception:
            logger.exception("Could not retrieve transaction history")
            return jsonify({"error": "Transaction history could not be retrieved."}), 500
        return jsonify(
            {
                "count": len(transactions),
                "total": total,
                "limit": limit,
                "offset": offset,
                "transactions": transactions,
            }
        )

    @app.get("/")
    def dashboard() -> Any:
        from flask import render_template

        return render_template("index.html")

    @app.get("/favicon.ico")
    def favicon() -> Any:
        return app.send_static_file("favicon.svg")

    register_auth_routes(app)

    @app.errorhandler(HTTPException)
    def handle_http_error(error: HTTPException) -> Any:
        return jsonify({"error": error.description}), error.code

    @app.errorhandler(Exception)
    def handle_unexpected_error(error: Exception) -> Any:
        logger.exception("Unhandled API error", exc_info=error)
        return jsonify({"error": "An unexpected server error occurred."}), 500

    @app.after_request
    def add_security_headers(response: Any) -> Any:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.endpoint == "dashboard":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        return response

    return app


app = create_app()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    app.run(host="127.0.0.1", port=5000, debug=False)
