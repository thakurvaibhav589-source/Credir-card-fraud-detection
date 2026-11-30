"""Session-authenticated API routes; account identity always comes from DB session state."""

from __future__ import annotations

import hashlib
import csv
import html
import ipaddress
import io
import logging
import secrets
import smtplib
import ssl
import time
from email.message import EmailMessage
from functools import wraps
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from flask import Blueprint, Response, current_app, g, jsonify, request, send_file, session
from sqlite3 import IntegrityError

from src.auth_service import (
    PASSWORD_HASHER,
    hash_password,
    password_rehash_needed,
    registration_values,
    sanitize_avatar,
    settings_values,
    validate_password,
    validate_username,
    verify_password,
)
from src.authentication import (
    clear_rate_attempts,
    consume_reset_token,
    create_account,
    create_session,
    delete_session,
    get_active_sessions,
    get_login_history,
    get_session_user,
    get_session_version,
    get_user,
    get_user_by_identifier,
    mark_security_alert_read,
    profile_for_user,
    rate_limited,
    rate_limit_retry_after,
    registration_value_available,
    record_login_event,
    record_rate_attempt,
    revoke_session,
    set_security_email_notifications,
    touch_session,
    save_reset_token,
    update_account,
    update_password,
)
from src.database import get_transaction_count
from src.pretransaction.service import get_risk_result, validate_assessment
from src.pretransaction.location import assess_location
from src.pretransaction.store import (
    get_analyses,
    get_profile_statistics,
    prior_transactions,
    save_analysis,
)
from src.security_store import create_guardian_alert, get_guardian_alerts, mark_alert_email_sent
from src.website_security import analyze_url
from src.currency import CurrencyRateUnavailable, SUPPORTED_CURRENCIES, convert_amount, get_exchange_rates, validate_currency_code
from src.location_geocoder import GeocodingRateLimited, GeocodingUnavailable, reverse_geocode


logger = logging.getLogger(__name__)
auth_api = Blueprint("auth_api", __name__, url_prefix="/api/v2")
_dummy_hash: str | None = None


@auth_api.after_request
def private_auth_responses(response: Any) -> Any:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def _user_json(user: dict[str, Any]) -> dict[str, Any]:
    result = {key: value for key, value in user.items() if key != "avatar_filename"}
    result["avatar_url"] = "/api/v2/profile/avatar" if user.get("avatar_filename") else None
    return result


def _csrf_ok() -> bool:
    supplied = request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    return bool(supplied and expected and secrets.compare_digest(supplied, expected))


def _csrf_error() -> tuple[Any, int]:
    return jsonify({"error": "Security token expired. Refresh the page and try again."}), 400


def _require_csrf() -> tuple[Any, int] | None:
    return None if _csrf_ok() else _csrf_error()


def _require_user(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        user_id = session.get("user_id")
        session_id = session.get("session_id")
        if not user_id or not session_id:
            return jsonify({"error": "Sign in to continue."}), 401
        user = get_session_user(
            current_app.config["DATABASE_PATH"], session_id, user_id, int(time.time())
        )
        if user is None:
            session.clear()
            return jsonify({"error": "Your session expired. Sign in again."}), 401
        g.auth_user = user
        touch_session(current_app.config["DATABASE_PATH"], session_id)
        return fn(*args, **kwargs)
    return wrapped


def _new_session(user_id: str) -> str:
    database = current_app.config["DATABASE_PATH"]
    user = get_user(database, user_id)
    if user is None:
        raise ValueError("Account is unavailable.")
    version = get_session_version(database, user_id)
    if version is None:
        raise ValueError("Account is unavailable.")
    registration_actor = session.get("registration_actor_id")
    session.clear()
    if registration_actor:
        session["registration_actor_id"] = registration_actor
    session.permanent = True
    session_id = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    expiry = int(time.time()) + int(current_app.permanent_session_lifetime.total_seconds())
    create_session(
        database, user_id, version, session_id, expiry,
        request.user_agent.string or "", _client_ip_prefix(),
    )
    session["user_id"] = user_id
    session["session_id"] = session_id
    session["csrf_token"] = csrf_token
    return csrf_token


def _client_ip() -> str:
    # Deliberately ignore X-Forwarded-For unless a trusted proxy is configured.
    return request.remote_addr or "unknown"


def _client_ip_prefix() -> str:
    """Store a coarse network prefix for account security review, not precise IP."""
    try:
        address = ipaddress.ip_address(_client_ip())
        prefix = 24 if address.version == 4 else 64
        return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
    except ValueError:
        return "unknown"


def _remove_avatar_file(name: str | None) -> None:
    if not name or Path(name).name != name:
        return
    try:
        (Path(current_app.config["AVATAR_DIR"]) / name).unlink(missing_ok=True)
    except OSError:
        logger.warning("Unable to remove unused profile image")


def _rate_key(identifier: str) -> str:
    return f"{identifier.casefold()}|{_client_ip()}"


def _validate_password_payload(payload: Any) -> tuple[str, str]:
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    password = validate_password(payload.get("password"), payload.get("confirm_password"))
    return password, payload.get("confirm_password")


def _deliver_reset_email(email: str, link: str) -> bool:
    sender = current_app.config.get("RESET_EMAIL_SENDER")
    if callable(sender):
        try:
            return bool(sender(email, link))
        except Exception:
            logger.exception("Configured password reset email sender failed")
            return False
    host = current_app.config.get("SMTP_HOST")
    from_address = current_app.config.get("SMTP_FROM")
    username = current_app.config.get("SMTP_USERNAME")
    password = current_app.config.get("SMTP_PASSWORD")
    if not host or not from_address:
        logger.error("Password reset email delivery is unavailable: SMTP host or sender is missing")
        return False
    if bool(username) != bool(password):
        logger.error("Password reset email delivery is unavailable: SMTP username and password must both be set")
        return False
    message = EmailMessage()
    message["Subject"] = "Sentinel password reset"
    message["From"] = from_address
    message["To"] = email
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(
        "We received a request to reset your Sentinel password. "
        f"Use this one-time link within 30 minutes:\n\n{link}\n\n"
        "If you did not request this, you can ignore this email. Sentinel support will never ask for your password, "
        "card number, CVV, PIN, or OTP."
    )
    safe_link = html.escape(link, quote=True)
    message.add_alternative(
        "<html><body style='margin:0;background:#0c1214;color:#e7eeea;font-family:Arial,sans-serif'>"
        "<main style='max-width:520px;margin:32px auto;padding:32px;border:1px solid #263835;border-radius:14px;background:#111a1c'>"
        "<p style='color:#69d7aa;font-weight:bold;letter-spacing:2px'>SENTINEL SECURITY</p>"
        "<h1 style='font-size:24px'>Reset your password</h1>"
        "<p style='color:#a5b2ad;line-height:1.6'>We received a request to reset your Sentinel password. "
        "This one-time link expires in 30 minutes.</p>"
        f"<p style='margin:28px 0'><a href=\"{safe_link}\" style='display:inline-block;padding:13px 18px;border-radius:8px;background:#76e2b1;color:#07130f;text-decoration:none;font-weight:bold'>Reset password</a></p>"
        f"<p style='font-size:12px;color:#86938e;line-height:1.6'>If the button does not work, copy this address:<br><a style='color:#77baff;word-break:break-all' href=\"{safe_link}\">{safe_link}</a></p>"
        "<p style='font-size:12px;color:#77837f;line-height:1.6'>If you did not request this, ignore this email. "
        "Sentinel support will never ask for your password, card number, CVV, PIN, or OTP.</p>"
        "</main></body></html>",
        subtype="html",
    )
    try:
        port = int(current_app.config.get("SMTP_PORT", 587))
        timeout = int(current_app.config.get("SMTP_TIMEOUT_SECONDS", 15))
        if current_app.config.get("SMTP_USE_SSL", False):
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context()) as smtp:
                if username:
                    smtp.login(username, password)
                smtp.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as smtp:
                smtp.ehlo()
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
                if username:
                    smtp.login(username, password)
                smtp.send_message(message)
        logger.info("Password reset email accepted by configured SMTP server")
        return True
    except Exception:
        logger.exception("Password reset email could not be accepted by the configured SMTP server")
        return False


def _smtp_configuration_status(config: Any) -> dict[str, bool]:
    """Validate every setting needed for a usable SMTP password-reset link."""
    sender = config.get("RESET_EMAIL_SENDER")
    if callable(sender):
        return {
            "host_present": True,
            "port_valid": True,
            "username_present": True,
            "password_present": True,
            "sender_present": True,
            "public_base_url_valid": True,
            "credentials_complete": True,
            "configured": True,
        }
    host = str(config.get("SMTP_HOST") or "").strip()
    from_address = str(config.get("SMTP_FROM") or "").strip()
    username = str(config.get("SMTP_USERNAME") or "").strip()
    password = str(config.get("SMTP_PASSWORD") or "").strip()
    base_url = str(config.get("PUBLIC_BASE_URL") or "").strip()
    try:
        port = int(config.get("SMTP_PORT", 587))
    except (TypeError, ValueError):
        port = 0
    try:
        parsed_base_url = urlsplit(base_url)
        base_url_valid = bool(
            parsed_base_url.scheme in {"http", "https"}
            and parsed_base_url.hostname
            and not parsed_base_url.username
            and not parsed_base_url.password
            and not parsed_base_url.fragment
        )
    except ValueError:
        base_url_valid = False
        parsed_base_url = urlsplit("")
    return {
        "host_present": bool(host),
        "port_valid": 1 <= port <= 65535,
        "username_present": bool(username),
        "password_present": bool(password),
        "sender_present": bool(from_address),
        "public_base_url_valid": base_url_valid,
        "credentials_complete": bool(username and password),
        "configured": bool(
            host and from_address and username and password
            and 1 <= port <= 65535
            and base_url_valid
        ),
    }


def _reset_email_is_configured() -> bool:
    status = _smtp_configuration_status(current_app.config)
    # Safe diagnostics deliberately contain presence/validity flags only.
    logger.info(
        "Password reset configuration: host_present=%s port_valid=%s "
        "username_present=%s password_present=%s sender_present=%s "
        "public_base_url_valid=%s credentials_complete=%s configured=%s",
        status["host_present"], status["port_valid"], status["username_present"],
        status["password_present"], status["sender_present"],
        status["public_base_url_valid"], status["credentials_complete"], status["configured"],
    )
    return status["configured"]


def _send_security_alert_email(user: dict[str, Any], alert: dict[str, Any]) -> bool:
    """Send opted-in Guardian email using the configured authenticated SMTP transport."""
    if not user.get("security_email_notifications") or not _reset_email_is_configured():
        return False
    message = EmailMessage()
    message["Subject"] = f"Sentinel security alert: {alert['title']}"
    message["From"] = current_app.config["SMTP_FROM"]
    message["To"] = user["email"]
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(
        f"Hello {user['full_name']},\n\n{alert['title']}\n{alert['summary']}\n\n"
        "This is a Sentinel assessment alert based on information entered in your account. "
        "It is not a report from your bank and Sentinel cannot block payments. "
        "Review your bank's official app or contact your card issuer if you are concerned.\n"
    )
    try:
        host = current_app.config["SMTP_HOST"]
        port = int(current_app.config["SMTP_PORT"])
        timeout = int(current_app.config.get("SMTP_TIMEOUT_SECONDS", 15))
        username = current_app.config["SMTP_USERNAME"]
        password = current_app.config["SMTP_PASSWORD"]
        if current_app.config.get("SMTP_USE_SSL", False):
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context()) as smtp:
                smtp.login(username, password)
                smtp.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as smtp:
                smtp.ehlo(); smtp.starttls(context=ssl.create_default_context()); smtp.ehlo()
                smtp.login(username, password)
                smtp.send_message(message)
        return True
    except Exception as exc:
        logger.warning("Guardian notification email could not be sent (%s)", type(exc).__name__)
        return False


def _assessment_alert_specs(risk: dict[str, Any], location: dict[str, Any]) -> list[dict[str, str]]:
    """Create review alerts only when saved analysis outputs contain the signal."""
    reasons = set(risk.get("suspicious_indicators", []))
    specs: list[dict[str, str]] = []
    if risk.get("recommendation") == "High Risk":
        specs.append({
            "alert_type": "high_risk_assessment", "severity": "high",
            "title": "High-risk assessment needs review",
            "summary": (
                f"The model predicted {risk.get('model_prediction')} with "
                f"{float(risk.get('ml_fraud_probability', 0)) * 100:.1f}% fraud probability. "
                "This is an educational assessment, not a bank-confirmed event."
            ),
        })
    if location.get("location_anomaly_status") == "potential_rapid_travel":
        specs.append({
            "alert_type": "rapid_device_location_change", "severity": "high",
            "title": "Possible rapid device-location change",
            "summary": "Two consented device GPS points are unusually far apart for their recorded elapsed time. Review the location signal; it is not a verified transaction location.",
        })
    high_velocity = any("unusually frequent" in reason for reason in reasons)
    unusual_amount = any("unusually high" in reason for reason in reasons)
    new_merchant = any("merchant has not appeared" in reason for reason in reasons)
    if high_velocity and (unusual_amount or new_merchant):
        specs.append({
            "alert_type": "possible_compromise_pattern", "severity": "high",
            "title": "Possible card-compromise pattern",
            "summary": "This assessment combines a high transaction-frequency signal with another unusual pattern. It does not confirm a compromised card; review your issuer's official activity and contact them if needed.",
        })
    elif risk.get("behavioral_anomaly_score") is not None and risk["behavioral_anomaly_score"] >= 70:
        specs.append({
            "alert_type": "behavioral_anomaly", "severity": "warning",
            "title": "Unusual spending pattern",
            "summary": "This assessment has a high behavioral anomaly score compared with the earlier history saved in this profile.",
        })
    return specs


@auth_api.get("/auth/csrf")
def csrf_token() -> Any:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    if not session.get("registration_actor_id"):
        session["registration_actor_id"] = secrets.token_urlsafe(24)
    return jsonify({"csrf_token": token})


@auth_api.get("/auth/recovery-status")
def recovery_status() -> Any:
    """Expose only global mail setup status, never whether an address exists."""
    configured = _reset_email_is_configured()
    return jsonify({
        "configured": configured,
        "message": (
            "Password reset email is configured."
            if configured else "Password reset email is not configured on this server. Contact the administrator."
        ),
    }), 200


@auth_api.get("/auth/availability")
def registration_availability() -> Any:
    """Validate and check one registration identifier, with a small probe limit."""
    database = current_app.config["DATABASE_PATH"]
    key = _rate_key("registration-availability")
    now = int(time.time())
    limit, window = 60, 60
    if rate_limited(database, "availability", key, now, limit, window):
        retry_after = rate_limit_retry_after(database, "availability", key, now, window)
        response = jsonify({
            "valid": False,
            "available": False,
            "error": f"Too many checks. Try again in about {max(1, retry_after // 60)} minute(s).",
            "retry_after_seconds": retry_after,
        })
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response
    record_rate_attempt(database, "availability", key, now, limit, window, window)
    field = request.args.get("field", "")
    raw_value = request.args.get("value", "")
    try:
        if field == "email":
            from src.auth_service import validate_email
            value = validate_email(raw_value)
        elif field == "username":
            value = validate_username(raw_value)
        else:
            return jsonify({"valid": False, "available": False, "error": "Choose email or username."}), 400
    except ValueError as exc:
        return jsonify({"valid": False, "available": False, "error": str(exc)}), 200
    available = registration_value_available(database, field, value)
    return jsonify({
        "valid": True,
        "available": available,
        "message": f"{field.title()} is available." if available else f"That {field} is already registered.",
    }), 200


def _registration_field_error(message: str) -> str:
    lowered = message.casefold()
    if "picture" in lowered or "avatar" in lowered:
        return "avatar"
    if "passwords do not match" in lowered:
        return "confirm_password"
    if "password" in lowered:
        return "password"
    if "email" in lowered:
        return "email"
    if "username" in lowered:
        return "username"
    if "phone" in lowered:
        return "phone"
    if "city" in lowered:
        return "primary_city"
    if "category" in lowered:
        return "preferred_categories"
    if "spending" in lowered or "monthly" in lowered:
        return "monthly_spending_range"
    return "full_name"


@auth_api.post("/auth/register")
def register() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    ip_limiter = _rate_key("registration-ip")
    if not session.get("registration_actor_id"):
        session["registration_actor_id"] = secrets.token_urlsafe(24)
    session_limiter = _rate_key(f"registration-session:{session['registration_actor_id']}")
    now = int(time.time())
    database = current_app.config["DATABASE_PATH"]
    ip_limit = int(current_app.config.get("REGISTRATION_LIMIT_PER_IP", 20))
    session_limit, window = int(current_app.config.get("REGISTRATION_LIMIT_PER_SESSION", 5)), 3600
    # A distinct burst brake protects against request floods. It is deliberately
    # high enough that ordinary inline validation corrections do not hit it.
    burst_action, burst_window = "register_post_burst_v1", 60
    burst_limit = int(current_app.config.get("REGISTRATION_REQUESTS_PER_MINUTE", 60))
    if rate_limited(database, burst_action, ip_limiter, now, burst_limit, burst_window):
        retry_after = rate_limit_retry_after(database, burst_action, ip_limiter, now, burst_window)
        response = jsonify({
            "error": f"Too many registration requests. Please retry in {retry_after} seconds.",
            "retry_after_seconds": retry_after,
        })
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response
    record_rate_attempt(database, burst_action, ip_limiter, now, burst_limit, burst_window, burst_window)
    # This bucket is versioned because the previous limiter counted every invalid
    # form submission and may have left localhost blocked for an hour.
    rate_action = "register_success_v2"
    limited_buckets = [
        (key, limit)
        for key, limit in ((ip_limiter, ip_limit), (session_limiter, session_limit))
        if rate_limited(database, rate_action, key, now, limit, window)
    ]
    if limited_buckets:
        retry_after = max(
            rate_limit_retry_after(database, rate_action, key, now, window)
            for key, _ in limited_buckets
        )
        minutes = max(1, (retry_after + 59) // 60)
        response = jsonify({
            "error": f"Registration limit reached. Please try again in about {minutes} minute(s).",
            "retry_after_seconds": retry_after,
        })
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response
    allowed_fields = {
        "full_name", "email", "phone", "username", "password", "confirm_password",
        "monthly_spending_range", "preferred_categories", "primary_city",
    }
    if set(request.form.keys()) != allowed_fields - {"phone"} and set(request.form.keys()) != allowed_fields:
        # Categories are repeated multipart fields; phone is optional.
        unknown = set(request.form.keys()) - allowed_fields
        missing = {"full_name", "email", "username", "password", "confirm_password",
                   "monthly_spending_range", "preferred_categories", "primary_city"} - set(request.form.keys())
        if unknown or missing:
            return jsonify({"error": "Registration form has missing or unsupported fields."}), 400
    if set(request.files.keys()) - {"avatar"}:
        return jsonify({"error": "Unsupported upload field."}), 400
    avatar_name = None
    try:
        values = registration_values(request.form)
        field_errors = {}
        if not registration_value_available(database, "email", values["email"]):
            field_errors["email"] = "That email address is already registered."
        if not registration_value_available(database, "username", values["username"]):
            field_errors["username"] = "That username is already taken."
        if field_errors:
            return jsonify({"error": "Please choose another email address or username.", "field_errors": field_errors}), 409
        avatar_name = sanitize_avatar(request.files.get("avatar"), current_app.config["AVATAR_DIR"])
        values["password_hash"] = hash_password(values.pop("password"))
        values["avatar_filename"] = avatar_name
        result = create_account(database, values)
        # Only successful, fully validated account creations consume this quota.
        # A separate hourly IP cap protects registration while allowing normal
        # form corrections and multiple people sharing localhost.
        record_rate_attempt(database, rate_action, ip_limiter, now, ip_limit, window, window)
        record_rate_attempt(database, rate_action, session_limiter, now, session_limit, window, window)
        csrf = _new_session(result["user"]["user_id"])
        return jsonify({"user": _user_json(result["user"]), "csrf_token": csrf}), 201
    except ValueError as exc:
        _remove_avatar_file(avatar_name)
        message = str(exc)
        return jsonify({"error": message, "field_errors": {_registration_field_error(message): message}}), 400
    except IntegrityError:
        _remove_avatar_file(avatar_name)
        conflicts = {}
        if registration_value_available(database, "email", request.form.get("email", "").casefold()):
            pass
        else:
            conflicts["email"] = "That email address is already registered."
        if registration_value_available(database, "username", request.form.get("username", "").casefold()):
            pass
        else:
            conflicts["username"] = "That username is already taken."
        return jsonify({"error": "Please choose another email address or username.", "field_errors": conflicts}), 409
    except Exception:
        _remove_avatar_file(avatar_name)
        logger.exception("Account registration failed")
        return jsonify({"error": "Registration could not be completed."}), 500


@auth_api.post("/auth/login")
def login() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400
    if set(payload) != {"identifier", "password"}:
        return jsonify({"error": "Provide only username/email and password."}), 400
    identifier, password = payload.get("identifier"), payload.get("password")
    if not isinstance(identifier, str) or not isinstance(password, str) or len(identifier) > 254 or len(password) > 256:
        return jsonify({"error": "Enter your username or email and password."}), 400
    identifier = identifier.strip().casefold()
    database = current_app.config["DATABASE_PATH"]
    key = _rate_key(identifier)
    now = int(time.time())
    if rate_limited(database, "login", key, now, 5, 900):
        return jsonify({"error": "Sign-in is temporarily unavailable. Try again in 15 minutes."}), 429
    record = get_user_by_identifier(database, identifier)
    global _dummy_hash
    stored_hash = record["password_hash"] if record else (_dummy_hash or "")
    if not stored_hash:
        _dummy_hash = PASSWORD_HASHER.hash("unusable-dummy-sentinel-password")
        stored_hash = _dummy_hash
    verified = verify_password(stored_hash, password)
    if not record or not verified:
        if record:
            record_login_event(
                database, record["user_id"], "login_failed",
                request.user_agent.string or "", _client_ip_prefix(),
            )
        record_rate_attempt(database, "login", key, now, 5, 900, 900)
        return jsonify({"error": "Invalid username/email or password."}), 401
    clear_rate_attempts(database, "login", key)
    if password_rehash_needed(record["password_hash"]):
        from src.authentication import connect
        with connect(database) as conn:
            conn.execute("UPDATE users SET password_hash=? WHERE user_id=?", (hash_password(password), record["user_id"]))
    record_login_event(
        database, record["user_id"], "login_success",
        request.user_agent.string or "", _client_ip_prefix(),
    )
    csrf = _new_session(record["user_id"])
    user = get_user(database, record["user_id"])
    return jsonify({"user": _user_json(user), "csrf_token": csrf}), 200


@auth_api.post("/auth/logout")
@_require_user
def logout() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    delete_session(current_app.config["DATABASE_PATH"], session.get("session_id", ""))
    registration_actor = session.get("registration_actor_id")
    session.clear()
    if registration_actor:
        session["registration_actor_id"] = registration_actor
    return jsonify({"message": "Signed out."}), 200


@auth_api.get("/auth/me")
@_require_user
def me() -> Any:
    return jsonify({"user": _user_json(g.auth_user), "csrf_token": session.get("csrf_token")}), 200


@auth_api.post("/auth/forgot-password")
def forgot_password() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"email"}:
        return jsonify({"error": "Provide only an email address."}), 400
    if not _reset_email_is_configured():
        # This result is global and identical for every submitted address, so it
        # reports a server setup issue without revealing whether an account exists.
        logger.error("Password reset requested while mail delivery is not configured")
        return jsonify({
            "error": "Password reset email is not configured on this server. Contact the administrator."
        }), 503
    raw_email = payload.get("email") if isinstance(payload, dict) else None
    try:
        from src.auth_service import validate_email
        email = validate_email(raw_email)
    except ValueError:
        # Same response for malformed and unknown addresses to avoid account enumeration.
        email = "invalid-address"
    database = current_app.config["DATABASE_PATH"]
    now = int(time.time())
    key = _rate_key(email)
    if rate_limited(database, "reset", key, now, 3, 3600):
        return jsonify({"message": "If an account matches that email, reset instructions will be sent."}), 202
    record_rate_attempt(database, "reset", key, now, 3, 3600, 3600)
    record = get_user_by_identifier(database, email) if email != "invalid-address" else None
    if record and "@" in email:
        token = secrets.token_urlsafe(32)
        expires = now + 1800
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        base = current_app.config["PUBLIC_BASE_URL"].rstrip("/")
        # Put the secret in the fragment so it is not sent in HTTP requests,
        # server access logs, or Referer headers for third-party assets.
        reset_link = f"{base}/#reset_token={token}"
        save_reset_token(database, record["user_id"], token_hash, expires)
        if not _deliver_reset_email(email, reset_link):
            from src.authentication import connect
            with connect(database) as conn:
                conn.execute("DELETE FROM password_reset_tokens WHERE token_hash=?", (token_hash,))
    return jsonify({"message": "If an account matches that email, reset instructions will be sent."}), 202


@auth_api.post("/auth/reset-password")
def reset_password() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400
    if set(payload) != {"token", "password", "confirm_password"}:
        return jsonify({"error": "Reset request has missing or unsupported fields."}), 400
    token = payload.get("token")
    try:
        if not isinstance(token, str) or not 32 <= len(token) <= 200:
            raise ValueError("The reset link is invalid or expired.")
        password = validate_password(payload.get("password"), payload.get("confirm_password"))
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if not consume_reset_token(current_app.config["DATABASE_PATH"], token_hash, hash_password(password), int(time.time())):
            return jsonify({"error": "The reset link is invalid or expired."}), 400
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"message": "Password reset. Sign in with your new password."}), 200


@auth_api.patch("/profile/settings")
@_require_user
def update_settings() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    allowed = {"full_name", "email", "phone", "monthly_spending_range", "primary_city", "preferred_categories", "currency_code"}
    if set(request.form.keys()) - allowed or set(request.files.keys()) - {"avatar"}:
        return jsonify({"error": "Profile settings contain unsupported fields."}), 400
    avatar_name = None
    try:
        values = settings_values(request.form, g.auth_user.get("currency_code", "USD"))
        avatar_name = sanitize_avatar(request.files.get("avatar"), current_app.config["AVATAR_DIR"])
        old_name = g.auth_user.get("avatar_filename")
        values["avatar_filename"] = avatar_name
        user = update_account(current_app.config["DATABASE_PATH"], g.auth_user["user_id"], values)
        if avatar_name and old_name:
            try:
                (Path(current_app.config["AVATAR_DIR"]) / old_name).unlink(missing_ok=True)
            except OSError:
                logger.warning("Unable to remove replaced avatar file")
        return jsonify({"user": _user_json(user)}), 200
    except ValueError as exc:
        _remove_avatar_file(avatar_name)
        return jsonify({"error": str(exc)}), 400
    except IntegrityError:
        _remove_avatar_file(avatar_name)
        return jsonify({"error": "That email address is already in use."}), 409
    except Exception:
        _remove_avatar_file(avatar_name)
        logger.exception("Account settings update failed")
        return jsonify({"error": "Profile settings could not be saved."}), 500


@auth_api.post("/auth/change-password")
@_require_user
def change_password() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400
    if set(payload) != {"current_password", "new_password", "confirm_password"}:
        return jsonify({"error": "Password change has missing or unsupported fields."}), 400
    current = payload.get("current_password")
    if not isinstance(current, str) or len(current) > 256:
        return jsonify({"error": "Enter your current password."}), 400
    record = get_user_by_identifier(current_app.config["DATABASE_PATH"], g.auth_user["username"])
    if record is None or not verify_password(record["password_hash"], current):
        return jsonify({"error": "Current password is incorrect."}), 400
    try:
        password = validate_password(payload.get("new_password"), payload.get("confirm_password"), g.auth_user["full_name"], g.auth_user["username"], g.auth_user["email"].split("@")[0])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if verify_password(record["password_hash"], password):
        return jsonify({"error": "Choose a new password different from your current one."}), 400
    version = update_password(current_app.config["DATABASE_PATH"], g.auth_user["user_id"], hash_password(password))
    csrf = _new_session(g.auth_user["user_id"])
    return jsonify({"message": "Password updated. Other active sessions were signed out.", "csrf_token": csrf, "session_version": version}), 200


@auth_api.get("/profile/avatar")
@_require_user
def avatar() -> Any:
    name = g.auth_user.get("avatar_filename")
    if not name or Path(name).name != name:
        return jsonify({"error": "No profile picture is available."}), 404
    path = Path(current_app.config["AVATAR_DIR"]) / name
    if not path.is_file():
        return jsonify({"error": "No profile picture is available."}), 404
    return send_file(path, mimetype="image/jpeg", conditional=True, max_age=0)


@auth_api.post("/pretransaction/assess")
@_require_user
def assess_for_account() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    artifact = current_app.config.get("PRETRANSACTION_MODEL")
    if artifact is None:
        return jsonify({"error": "The pre-transaction model is unavailable."}), 503
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json."}), 415
    payload = request.get_json(silent=True)
    if isinstance(payload, dict) and "profile_id" in payload:
        return jsonify({"error": "Profile ownership is determined by your signed-in account."}), 400
    try:
        current = validate_assessment({**payload, "profile_id": "session"})
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    profile_id = profile_for_user(current_app.config["DATABASE_PATH"], g.auth_user["user_id"])
    if profile_id is None:
        return jsonify({"error": "Your behavioral profile is unavailable."}), 500
    current["profile_id"] = profile_id
    currency_code = validate_currency_code(g.auth_user.get("currency_code", "INR"))
    try:
        rate_data = get_exchange_rates(current_app.config["DATABASE_PATH"]) if currency_code != "USD" else None
    except CurrencyRateUnavailable:
        return jsonify({"error": "Exchange rates are unavailable. Your transaction was not saved; retry when rates are available."}), 503
    model_conversion = convert_amount(
        current["amount"], currency_code, "USD", rate_data["rates"] if rate_data else {"USD": 1.0},
    )
    if model_conversion is None:
        return jsonify({"error": "The selected currency cannot currently be converted to the model's USD input scale. Your transaction was not saved."}), 503
    current["amount_currency"] = currency_code
    current["model_amount_usd"], current["exchange_rate_to_usd"] = model_conversion
    current["exchange_rate_timestamp"] = rate_data["last_updated_utc"] if rate_data else None
    # Browser/device details are informational; never pass them to the trained model.
    current["device_info"] = (request.user_agent.string or "")[:256]
    history = prior_transactions(current_app.config["DATABASE_PATH"], profile_id, current["transaction_time"])
    risk = get_risk_result(current, history, artifact)
    location = assess_location(current, history)
    saved = save_analysis(current_app.config["DATABASE_PATH"], {**current, **risk, **location})
    guardian_alerts = []
    database = current_app.config["DATABASE_PATH"]
    for spec in _assessment_alert_specs(risk, location):
        alert = create_guardian_alert(
            database, g.auth_user["user_id"], saved["analysis_id"],
            spec["alert_type"], spec["severity"], spec["title"], spec["summary"],
        )
        if alert:
            guardian_alerts.append(alert)
            if alert["severity"] == "high" and _send_security_alert_email(g.auth_user, alert):
                mark_alert_email_sent(database, g.auth_user["user_id"], alert["alert_id"])
    return jsonify({
        **saved, **risk, **location,
        "guardian_alerts_created": guardian_alerts,
        "ml_fraud_probability": round(risk["ml_fraud_probability"], 6),
        "ml_fraud_probability_percent": round(risk["ml_fraud_probability"] * 100, 2),
        "transaction": {key: current[key] for key in (
            "amount", "merchant", "category", "transaction_location", "transaction_time",
            "payment_mode", "device_status", "transaction_context", "device_type", "amount_currency",
        )},
        "model_amount_usd": round(current["model_amount_usd"], 6),
        "model_conversion_rate_to_usd": round(current["exchange_rate_to_usd"], 8),
        "model_conversion_rate_updated_at": current["exchange_rate_timestamp"],
        "device_info": current["device_info"],
        "device_location": {
            "latitude": current["gps_latitude"], "longitude": current["gps_longitude"],
            "accuracy_m": current["gps_accuracy_m"],
            "permission_status": current["gps_permission_status"],
            **location,
        },
        "payment_mode_and_device_are_informational": True,
        "location_is_assessment_context_not_verified_transaction_location": True,
        "payment_action": "Assessment only; no payment is authorized, blocked, or submitted.",
    }), 200


@auth_api.post("/location/reverse-geocode")
@_require_user
def account_reverse_geocode() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"latitude", "longitude"}:
        return jsonify({"error": "Provide latitude and longitude from an explicitly shared device location."}), 400
    try:
        result = reverse_geocode(
            current_app.config["DATABASE_PATH"], payload["latitude"], payload["longitude"],
            user_agent=f"Sentinel Financial Security/1.0 ({current_app.config['PUBLIC_BASE_URL']})",
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except GeocodingRateLimited:
        return jsonify({"error": "Location naming is temporarily busy. The assessment can continue without a city label."}), 429
    except GeocodingUnavailable:
        return jsonify({"error": "A location name is unavailable right now."}), 503
    return jsonify(result or {
        "location_name": None,
        "provider": "OpenStreetMap Nominatim",
        "attribution": "© OpenStreetMap contributors",
    }), 200


@auth_api.get("/guardian/alerts")
@_require_user
def account_guardian_alerts() -> Any:
    try:
        limit, offset = int(request.args.get("limit", "50")), int(request.args.get("offset", "0"))
    except ValueError:
        return jsonify({"error": "limit and offset must be integers."}), 400
    if not 1 <= limit <= 100 or offset < 0:
        return jsonify({"error": "limit must be 1-100 and offset must be non-negative."}), 400
    alerts, total, unread = get_guardian_alerts(
        current_app.config["DATABASE_PATH"], g.auth_user["user_id"], limit, offset,
    )
    return jsonify({"alerts": alerts, "total": total, "unread": unread, "limit": limit, "offset": offset}), 200


@auth_api.post("/guardian/alerts/<int:alert_id>/read")
@_require_user
def mark_guardian_alert_as_read(alert_id: int) -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True)
    if payload is None:
        read = True  # Preserve the original mark-read endpoint contract.
    elif isinstance(payload, dict) and set(payload) == {"read"} and isinstance(payload["read"], bool):
        read = payload["read"]
    else:
        return jsonify({"error": "Provide read as a true or false value."}), 400
    if not mark_security_alert_read(current_app.config["DATABASE_PATH"], g.auth_user["user_id"], alert_id, read):
        return jsonify({"error": "Alert not found."}), 404
    return jsonify({"message": "Alert marked read." if read else "Alert marked unread.", "read": read}), 200


@auth_api.get("/security/sessions")
@_require_user
def account_security_sessions() -> Any:
    current_hash = hashlib.sha256(session["session_id"].encode("utf-8")).hexdigest()
    rows = get_active_sessions(
        current_app.config["DATABASE_PATH"], g.auth_user["user_id"], int(time.time()), current_hash,
    )
    return jsonify({"sessions": rows, "count": len(rows)}), 200


@auth_api.delete("/security/sessions/<string:session_hash>")
@_require_user
def revoke_account_session(session_hash: str) -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    current_hash = hashlib.sha256(session["session_id"].encode("utf-8")).hexdigest()
    if not secrets.compare_digest(session_hash, current_hash) and len(session_hash) == 64:
        revoked = revoke_session(current_app.config["DATABASE_PATH"], g.auth_user["user_id"], session_hash)
        if revoked:
            return jsonify({"message": "Session revoked."}), 200
    return jsonify({"error": "Session not found or cannot be revoked here."}), 404


@auth_api.get("/security/login-history")
@_require_user
def account_login_history() -> Any:
    return jsonify({
        "events": get_login_history(current_app.config["DATABASE_PATH"], g.auth_user["user_id"], 30),
    }), 200


@auth_api.patch("/security/email-notifications")
@_require_user
def update_security_notification_preference() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"enabled"} or not isinstance(payload["enabled"], bool):
        return jsonify({"error": "Provide enabled as a true or false value."}), 400
    set_security_email_notifications(
        current_app.config["DATABASE_PATH"], g.auth_user["user_id"], payload["enabled"],
    )
    return jsonify({"enabled": payload["enabled"], "message": "Security email preference updated."}), 200


@auth_api.get("/security/overview")
@_require_user
def account_security_overview() -> Any:
    user_id = g.auth_user["user_id"]
    database = current_app.config["DATABASE_PATH"]
    session_hash = hashlib.sha256(session["session_id"].encode("utf-8")).hexdigest()
    sessions = get_active_sessions(database, user_id, int(time.time()), session_hash)
    alerts, alert_count, unread = get_guardian_alerts(database, user_id, limit=5)
    return jsonify({
        "sessions": sessions,
        "login_history": get_login_history(database, user_id, 10),
        "alerts": alerts,
        "alert_count": alert_count,
        "unread_alerts": unread,
        "email_notifications_enabled": bool(g.auth_user.get("security_email_notifications", 0)),
        "payment_gateway_connected": False,
        "payment_blocking_available": False,
    }), 200


@auth_api.post("/security/analyze-website")
@_require_user
def analyze_website_for_account() -> Any:
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"url"}:
        return jsonify({"error": "Provide only a url field."}), 400
    try:
        database = current_app.config["DATABASE_PATH"]
        rate_key = _rate_key(f"website-analysis:{g.auth_user['user_id']}")
        now = int(time.time())
        if rate_limited(database, "website_analysis", rate_key, now, 5, 900):
            retry_after = rate_limit_retry_after(database, "website_analysis", rate_key, now, 900)
            return jsonify({"error": "Website checks are temporarily rate-limited.", "retry_after_seconds": retry_after}), 429
        result = analyze_url(payload["url"], current_app.config.get("GOOGLE_WEBRISK_API_KEY"))
        record_rate_attempt(database, "website_analysis", rate_key, now, 5, 900, 900)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result), 200


@auth_api.get("/pretransaction/history")
@_require_user
def account_history() -> Any:
    try:
        limit, offset = int(request.args.get("limit", "20")), int(request.args.get("offset", "0"))
    except ValueError:
        return jsonify({"error": "limit and offset must be integers."}), 400
    if not 1 <= limit <= 100 or offset < 0:
        return jsonify({"error": "limit must be 1-100 and offset must be non-negative."}), 400
    profile_id = profile_for_user(current_app.config["DATABASE_PATH"], g.auth_user["user_id"])
    if profile_id is None:
        return jsonify({"error": "Your behavioral profile is unavailable."}), 500
    transactions, total = get_analyses(current_app.config["DATABASE_PATH"], profile_id, limit, offset)
    return jsonify({"transactions": transactions, "count": len(transactions), "total": total, "limit": limit, "offset": offset}), 200


@auth_api.get("/pretransaction/analytics")
@_require_user
def account_analytics() -> Any:
    profile_id = profile_for_user(current_app.config["DATABASE_PATH"], g.auth_user["user_id"])
    if profile_id is None:
        return jsonify({"error": "Your behavioral profile is unavailable."}), 500
    analytics = get_profile_statistics(current_app.config["DATABASE_PATH"], profile_id)
    analytics.pop("profile_id", None)
    return jsonify(analytics), 200


@auth_api.get("/dashboard")
@_require_user
def personalized_dashboard() -> Any:
    profile_id = profile_for_user(current_app.config["DATABASE_PATH"], g.auth_user["user_id"])
    analytics = get_profile_statistics(current_app.config["DATABASE_PATH"], profile_id) if profile_id else None
    if analytics:
        analytics.pop("profile_id", None)
    return jsonify({
        "welcome_name": g.auth_user["full_name"].split()[0],
        "user": _user_json(g.auth_user),
        "analytics": analytics,
    }), 200


@auth_api.get("/currency/rates")
@_require_user
def account_currency_rates() -> Any:
    try:
        rate_data = get_exchange_rates(current_app.config["DATABASE_PATH"])
    except CurrencyRateUnavailable:
        return jsonify({"error": "Exchange rates are currently unavailable."}), 503
    return jsonify({
        "base_code": "USD", "rates": rate_data["rates"], "provider": rate_data["provider"],
        "last_updated_utc": rate_data["last_updated_utc"], "next_update_unix": rate_data["next_update_unix"],
        "stale": rate_data["stale"], "display_currency": g.auth_user.get("currency_code", "INR"),
        "supported_currencies": SUPPORTED_CURRENCIES,
    }), 200


@auth_api.get("/reports/assessments.csv")
@_require_user
def account_assessment_report() -> Any:
    """Export only the signed-in user's saved assessments."""
    database = current_app.config["DATABASE_PATH"]
    profile_id = profile_for_user(database, g.auth_user["user_id"])
    if profile_id is None:
        return jsonify({"error": "Your behavioral profile is unavailable."}), 500
    rows, total = get_analyses(database, profile_id, limit=500, offset=0)
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow([
        "analysis_id", "analyzed_at", "transaction_time", "merchant", "category",
        "original_amount", "original_currency", "display_amount", "display_currency",
        "exchange_rate_to_display_currency", "exchange_rate_provider", "rate_last_updated_utc",
        "location", "payment_mode", "device_status", "recommendation", "model_prediction",
        "ml_fraud_probability_percent", "behavioral_anomaly_score", "history_status",
        "suspicious_indicators",
    ])

    def safe_cell(value: Any) -> Any:
        if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + value
        return value

    offset = len(rows)
    display_currency = validate_currency_code(g.auth_user.get("currency_code", "USD"))
    try:
        rate_data = get_exchange_rates(database)
    except CurrencyRateUnavailable:
        rate_data = None
    while True:
        for row in rows:
            original_currency = row.get("amount_currency", "USD")
            converted = convert_amount(
                row["amount"], original_currency, display_currency,
                rate_data["rates"] if rate_data else None,
            )
            writer.writerow([safe_cell(value) for value in [
                row["analysis_id"], row["created_at"], row["transaction_time"], row["merchant"],
                row["category"], row["amount"], original_currency,
                f"{converted[0]:.2f}" if converted is not None else "", display_currency,
                f"{converted[1]:.8f}" if converted is not None else "",
                rate_data["provider"] if rate_data and converted and original_currency != display_currency else "",
                rate_data["last_updated_utc"] if rate_data and converted and original_currency != display_currency else "",
                row["transaction_location"], row["payment_mode"],
                row["device_status"], row["recommendation"], row["model_prediction"],
                row["ml_fraud_probability_percent"], row["behavioral_anomaly_score"],
                row["history_status"], " | ".join(row["suspicious_indicators"]),
            ]])
        if offset >= total:
            break
        rows, _ = get_analyses(database, profile_id, limit=500, offset=offset)
        if not rows:
            break
        offset += len(rows)

    return Response(
        "\ufeff" + output.getvalue(),
        content_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": "attachment; filename=sentinel-assessment-report.csv",
            "Cache-Control": "no-store",
        },
    )


def register_auth_routes(app: Any) -> None:
    app.register_blueprint(auth_api)
