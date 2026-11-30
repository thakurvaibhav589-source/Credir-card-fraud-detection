"""Validation, Argon2 password handling, and private avatar sanitization."""

from __future__ import annotations

import re
import secrets
from io import BytesIO
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from PIL import Image, ImageOps, UnidentifiedImageError
from src.currency import SUPPORTED_CURRENCIES, validate_currency_code


PASSWORD_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
SPENDING_RANGES = {
    "under_10000", "10000_25000", "25000_50000", "50000_100000", "over_100000", "prefer_not_to_say"
}
PREFERRED_CATEGORIES = {
    "personal_care", "health_fitness", "misc_pos", "travel", "kids_pets",
    "shopping_pos", "food_dining", "grocery_pos", "home", "entertainment",
    "gas_transport", "grocery_net", "misc_net", "shopping_net",
}
_COMMON_PASSWORDS = {"password123!", "sentinel123!", "qwerty123456", "letmein12345", "admin123456"}


def hash_password(password: str) -> str:
    return PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_rehash_needed(password_hash: str) -> bool:
    try:
        return PASSWORD_HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def validate_password(password: Any, confirmation: Any, *identity_values: str) -> str:
    if not isinstance(password, str) or not isinstance(confirmation, str):
        raise ValueError("Enter and confirm a password.")
    if password != confirmation:
        raise ValueError("Passwords do not match.")
    if not 12 <= len(password) <= 256:
        raise ValueError("Use a password between 12 and 256 characters.")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password needs at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password needs at least one lowercase letter.")
    if not re.search(r"[0-9]", password):
        raise ValueError("Password needs at least one number.")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise ValueError("Password needs at least one special character.")
    lowered = password.casefold()
    if lowered in _COMMON_PASSWORDS:
        raise ValueError("Choose a less common password.")
    if any(value and len(value) >= 3 and value.casefold() in lowered for value in identity_values):
        raise ValueError("Your password must not contain your name, username, or email.")
    if len(set(password)) < 5:
        raise ValueError("Choose a more varied password.")
    return password


def _text(value: Any, field: str, minimum: int, maximum: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} is required.")
    value = value.strip()
    if not minimum <= len(value) <= maximum:
        raise ValueError(f"{field} must be between {minimum} and {maximum} characters.")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} contains invalid characters.")
    return value


def validate_email(value: Any) -> str:
    email = _text(value, "Email", 5, 254).casefold()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}", email):
        raise ValueError("Enter a valid email address.")
    return email


def validate_username(value: Any) -> str:
    username = _text(value, "Username", 3, 24)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", username):
        raise ValueError("Username may contain letters, numbers, dots, underscores, and hyphens.")
    return username.casefold()


def validate_phone(value: Any) -> str | None:
    phone = (value or "").strip() if isinstance(value, str) or value is None else None
    if phone is None:
        raise ValueError("Phone number must be text.")
    if not phone:
        return None
    if len(phone) > 24 or not re.fullmatch(r"\+?[0-9 ()-]{7,24}", phone):
        raise ValueError("Enter a valid phone number or leave it blank.")
    return phone


def validate_categories(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple)):
        raise ValueError("Choose categories from the provided list.")
    categories = sorted({item for item in values if isinstance(item, str) and item in PREFERRED_CATEGORIES})
    if len(categories) != len(set(values)):
        raise ValueError("One or more preferred categories are invalid.")
    if not 1 <= len(categories) <= 5:
        raise ValueError("Choose between one and five preferred categories.")
    return categories


def validate_spending_range(value: Any) -> str:
    if value not in SPENDING_RANGES:
        raise ValueError("Choose a valid monthly spending range.")
    return value


def registration_values(form: Any) -> dict[str, Any]:
    full_name = _text(form.get("full_name"), "Full name", 2, 100)
    email = validate_email(form.get("email"))
    username = validate_username(form.get("username"))
    password = validate_password(form.get("password"), form.get("confirm_password"), full_name, username, email.split("@")[0])
    phone = validate_phone(form.get("phone", ""))
    spending = validate_spending_range(form.get("monthly_spending_range"))
    city = _text(form.get("primary_city"), "Primary city", 2, 100)
    categories = validate_categories(form.getlist("preferred_categories"))
    return {
        "full_name": full_name, "email": email, "phone": phone, "username": username,
        "password": password, "monthly_spending_range": spending,
        "primary_city": city, "preferred_categories": categories, "currency_code": "INR",
    }


def settings_values(form: Any, default_currency: str = "USD") -> dict[str, Any]:
    return {
        "full_name": _text(form.get("full_name"), "Full name", 2, 100),
        "email": validate_email(form.get("email")),
        "phone": validate_phone(form.get("phone", "")),
        "monthly_spending_range": validate_spending_range(form.get("monthly_spending_range")),
        "primary_city": _text(form.get("primary_city"), "Primary city", 2, 100),
        "preferred_categories": validate_categories(form.getlist("preferred_categories")),
        "currency_code": validate_currency_code(form.get("currency_code", default_currency)),
    }


def sanitize_avatar(file_storage: Any, upload_dir: str | Path) -> str | None:
    if file_storage is None or not getattr(file_storage, "filename", ""):
        return None
    raw = file_storage.stream.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("Profile pictures must be 2 MB or smaller.")
    try:
        with Image.open(BytesIO(raw)) as probe:
            if probe.format not in {"JPEG", "PNG", "WEBP"}:
                raise ValueError("Upload a JPEG, PNG, or WEBP profile picture.")
            if probe.width > 6000 or probe.height > 6000 or probe.width * probe.height > 20_000_000:
                raise ValueError("The profile picture dimensions are too large.")
            probe.verify()
        with Image.open(BytesIO(raw)) as image:
            image = ImageOps.exif_transpose(image).convert("RGB")
            image.thumbnail((1200, 1200))
            name = secrets.token_hex(20) + ".jpg"
            destination = Path(upload_dir)
            destination.mkdir(parents=True, exist_ok=True)
            image.save(destination / name, format="JPEG", quality=88, optimize=True)
            return name
    except (UnidentifiedImageError, OSError) as exc:
        raise ValueError("The uploaded profile picture could not be decoded.") from exc
