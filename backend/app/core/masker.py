import re
from typing import Any

EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{6,}\d")
ISO_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)

BASE_KEYS = {"full_name", "email", "company", "phone", "website"}

SENSITIVE_KEY_HINTS = (
    "name",
    "email",
    "mail",
    "phone",
    "mobile",
    "whatsapp",
    "contact",
    "address",
    "street",
    "pincode",
    "zip",
    "pan",
    "aadhaar",
    "aadhar",
    "gst",
    "tax",
    "ssn",
    "passport",
    "license",
    "dob",
    "birth",
    "linkedin",
    "password",
    "secret",
    "token",
    "key",
)


def _redact_inline_pii(text: str) -> str:
    text = EMAIL_RE.sub("[EMAIL_REDACTED]", text)
    text = PHONE_RE.sub(
        lambda m: m.group(0) if ISO_DATE_RE.fullmatch(m.group(0)) else "[PHONE_REDACTED]",
        text,
    )
    return text


def _is_sensitive_key(key: str) -> bool:
    key_lower = key.strip().lower()
    return any(hint in key_lower for hint in SENSITIVE_KEY_HINTS)


def _mask_dynamic_value(
    key: str,
    value: Any,
    token_map: dict[str, str],
    counter: list[int],
) -> Any:
    if value is None:
        return None
    if isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, list):
        return [_mask_dynamic_value(key, item, token_map, counter) for item in value]
    if isinstance(value, dict):
        return {
            sub_k: _mask_dynamic_value(sub_k, sub_v, token_map, counter)
            for sub_k, sub_v in value.items()
        }

    text = str(value)
    if not text.strip():
        return text

    if _is_sensitive_key(key):
        counter[0] += 1
        token = f"[PII_{counter[0]}]"
        token_map[token] = text
        return token

    redacted = _redact_inline_pii(text)
    redacted = URL_RE.sub("[URL_REDACTED]", redacted)
    return redacted


def mask_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """Replace PII fields and sensitive dynamic columns with anonymous tokens in RAM."""
    token_map: dict[str, str] = {}
    masked: dict[str, Any] = {}
    counter = [0]

    if payload.get("full_name"):
        token_map["[PARTY_1]"] = str(payload["full_name"])
        masked["full_name"] = "[PARTY_1]"
    else:
        masked["full_name"] = ""

    if payload.get("email"):
        token_map["[EMAIL_1]"] = str(payload["email"])
        masked["email"] = "[EMAIL_1]"
    else:
        masked["email"] = ""

    if "phone" in payload:
        if payload.get("phone"):
            token_map["[PHONE_1]"] = str(payload["phone"])
            masked["phone"] = "[PHONE_1]"
        else:
            masked["phone"] = payload["phone"]

    if "website" in payload:
        if payload.get("website"):
            token_map["[URL_1]"] = str(payload["website"])
            masked["website"] = "[URL_1]"
        else:
            masked["website"] = payload["website"]

    # Keep company text for drift check, but strip accidental inline PII
    company = str(payload.get("company") or "")
    masked["company"] = _redact_inline_pii(company)

    # Dynamically mask all extra columns
    for key, value in payload.items():
        if key in BASE_KEYS:
            continue
        masked[key] = _mask_dynamic_value(key, value, token_map, counter)

    return masked, token_map