import os
import re
from datetime import date
from typing import Any

BASE_FIELDS = {"full_name", "email", "company", "phone", "website"}

EXACT_ERROR_VALUES = {
    "404",
    "403",
    "429",
    "500",
    "502",
    "503",
    "504",
    "undefined",
    "null",
    "none",
    "n/a",
    "na",
    "nan",
    "tbd",
    "not available",
    "unknown",
    "error",
    "timeout",
    "timed out",
    "forbidden",
    "captcha",
    "cloudflare",
}

PHRASE_ERRORS = (
    "404 not found",
    "page not found",
    "access denied",
    "403 forbidden",
    "internal server error",
    "bad gateway",
    "service unavailable",
    "gateway timeout",
    "verify you are human",
    "enable javascript",
    "javascript required",
    "attention required",
    "just a moment",
    "too many requests",
    "rate limit exceeded",
    "lorem ipsum",
    "something went wrong",
    "connection refused",
)

PUBLIC_EMAIL_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.in",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
    "rediffmail.com",
    "aol.com",
    "zoho.com",
}

FAKE_EMAIL_DOMAINS = {
    "test.com",
    "example.com",
    "example.org",
    "example.net",
    "mailinator.com",
    "tempmail.com",
    "temp-mail.org",
    "yopmail.com",
    "guerrillamail.com",
    "10minutemail.com",
    "throwaway.email",
    "fake.com",
    "dummy.com",
    "localhost",
    "invalid",
}

FAKE_EMAIL_LOCALS = {
    "test",
    "testing",
    "fake",
    "dummy",
    "asdf",
    "qwerty",
    "noreply",
    "no-reply",
    "null",
    "none",
    "na",
}

FAKE_PHONE_SEQUENCES = {
    "1234567890",
    "0123456789",
    "9876543210",
    "0987654321",
    "1111111111",
    "0000000000",
    "9999999999",
    "8888888888",
    "7777777777",
    "6666666666",
}

HTML_TAG_RE = re.compile(
    r"<\s*/?\s*(?:html|head|body|div|span|p|br|script|style|a|h[1-6]|table|tr|td|li|ul|img|title|meta|form|input|button)\b[^>]*>",
    re.IGNORECASE,
)

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

MONTH_ABBR = (
    "",
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)

SLASH_DATE_RE = re.compile(r"^(\d{1,2})([/\-.])(\d{1,2})\2(\d{2}|\d{4})$")
DATE_KEY_HINTS = (
    "date",
    "expir",
    "renew",
    "due",
    "deadline",
    "dob",
    "birth",
    "valid",
    "follow",
    "schedule",
)
NON_DATE_KEY_HINTS = ("version", "ver", "ip", "score", "ratio", "code", "id")


def _expand_year(year_str: str, key: str) -> int | None:
    year = int(year_str)
    if len(year_str) == 4:
        return year if 1900 <= year <= 2100 else None
    # Do not guess century on 2-digit birth years
    if any(tok in key.lower() for tok in ("dob", "birth")):
        return None
    return 2000 + year


def inspect_date_value(
    key: str,
    value: str,
    date_format_hint: str | None = None,
) -> tuple[str, str | None, str | None]:
    """Return (normalized_value, check_note, ambiguity_flag).
    Ambiguous DD/MM vs MM/DD dates (both <= 12 and unequal) stay untouched and get flagged.
    Unambiguous dates normalize safely to ISO YYYY-MM-DD.
    """
    trimmed = value.strip()
    match = SLASH_DATE_RE.match(trimmed)
    if not match:
        return trimmed, None, None

    key_lower = key.lower()
    p1_str, sep, p2_str, year_str = match.groups()

    if any(tok in key_lower for tok in NON_DATE_KEY_HINTS) and "date" not in key_lower:
        return trimmed, None, None
    if sep == "." and not any(tok in key_lower for tok in DATE_KEY_HINTS):
        return trimmed, None, None

    p1, p2 = int(p1_str), int(p2_str)
    full_year = _expand_year(year_str, key)
    if full_year is None:
        return (
            trimmed,
            None,
            f"ambiguous_date:{key} ({trimmed} -> 2-digit birth year century unclear)",
        )

    hint = (date_format_hint or "").strip().upper()
    month: int | None = None
    day: int | None = None

    if hint in ("DMY", "DD/MM/YYYY", "DD/MM/YY", "DD-MM-YYYY", "DD-MM-YY"):
        day, month = p1, p2
    elif hint in ("MDY", "MM/DD/YYYY", "MM/DD/YY", "MM-DD-YYYY", "MM-DD-YY"):
        month, day = p1, p2
    elif hint in ("YMD", "YY/MM/DD", "YYYY/MM/DD", "YY-MM-DD", "YYYY-MM-DD"):
        try:
            iso_date = date(full_year, p2, p1).isoformat()
        except ValueError:
            return trimmed, None, None
        return iso_date, f"{key}_iso_normalized", None    
    elif 1 <= p1 <= 12 and 1 <= p2 <= 12:
        if p1 == p2:
            month, day = p1, p2
        else:
            valid_mdy = valid_dmy = True
            try:
                date(full_year, p1, p2)
            except ValueError:
                valid_mdy = False
            try:
                date(full_year, p2, p1)
            except ValueError:
                valid_dmy = False

            if valid_mdy and valid_dmy:
                return (
                    trimmed,
                    None,
                    f"ambiguous_date:{key} ({trimmed} -> {MONTH_ABBR[p1]} {p2} vs {MONTH_ABBR[p2]} {p1})",
                )
            if valid_dmy:
                day, month = p1, p2
            elif valid_mdy:
                month, day = p1, p2
    elif p1 > 12 and 1 <= p2 <= 12:
        day, month = p1, p2
    elif p2 > 12 and 1 <= p1 <= 12:
        month, day = p1, p2
    else:
        return trimmed, None, None

    if month is None or day is None:
        return trimmed, None, None

    try:
        iso_date = date(full_year, month, day).isoformat()
    except ValueError:
        return trimmed, None, None

    return iso_date, f"{key}_iso_normalized", None


def normalize_phone(
    phone: str | None,
    default_country_code: str = "",
    country_code: str | None = None,
) -> tuple[str | None, str | None]:
    """Normalize international numbers without guessing a country for local ones."""
    if not phone or not phone.strip():
        return None, None

    raw = phone.strip()
    digits = re.sub(r"\D", "", raw)
    if len(digits) < 8 or len(digits) > 15:
        return raw, "phone_invalid_format"

    # + and 00 both explicitly identify an international number.
    if raw.startswith("+"):
        normalized = f"+{digits}"
        return normalized, "phone_valid_e164" if normalized == raw else "phone_normalized"
    if raw.startswith("00"):
        normalized = f"+{digits[2:]}"
        return normalized, "phone_normalized"

    def _dial_code(value: str | None) -> str:
        code_digits = re.sub(r"\D", "", value or "")
        return f"+{code_digits}" if code_digits else ""

    code = _dial_code(country_code) or _dial_code(default_country_code)
    if code:
        return f"{code}{digits}", "phone_normalized"
    # A local number can be cleaned, but its country must remain explicit rather than guessed.
    return digits, "phone_country_code_missing"


def normalize_url(url: str | None) -> tuple[str | None, str | None]:
    if not url or not url.strip():
        return None, None

    raw = url.strip().rstrip("/")
    if not raw.startswith(("http://", "https://")):
        fixed = f"https://{raw}"
        return fixed, f"url_normalized: {fixed}"
    return raw, None


def normalize_person_name(name: str) -> tuple[str, bool]:
    """Title-case only all-lower or all-upper names so mixed case like McDonald stays intact."""
    if name == name.lower() or name == name.upper():
        fixed = " ".join(part.capitalize() for part in name.split())
        return fixed, fixed != name
    return name, False


def _is_fake_email(email: str) -> str | None:
    if "@" not in email:
        return None
    local, domain = email.rsplit("@", 1)
    if domain in FAKE_EMAIL_DOMAINS:
        return f"Placeholder or disposable email domain '{domain}'"
    if local in FAKE_EMAIL_LOCALS:
        return f"Placeholder email prefix '{local}@'"
    return None


def _is_fake_phone(phone: str | None) -> str | None:
    if not phone:
        return None
    digits = re.sub(r"\D", "", phone)
    if len(digits) < 10:
        return None
    last10 = digits[-10:]
    if len(set(last10)) == 1 or last10 in FAKE_PHONE_SEQUENCES:
        return f"Placeholder/fake phone number '{phone}'"
    return None


def _contains_error_string(value: str | None, strict_words: bool = False) -> str | None:
    if not value:
        return None
    if HTML_TAG_RE.search(value):
        return f"HTML markup detected in '{value[:60]}'"

    normalized = " ".join(value.strip().lower().split())
    if normalized in EXACT_ERROR_VALUES:
        return value.strip()

    for phrase in PHRASE_ERRORS:
        if phrase in normalized:
            return value.strip()

    if strict_words:
        for err in ("forbidden", "captcha", "cloudflare", "timeout", "undefined"):
            if re.search(rf"\b{re.escape(err)}\b", normalized):
                return value.strip()

    return None


def _looks_like_url_column(key: str, value: str) -> bool:
    key_lower = key.lower()
    if not any(tag in key_lower for tag in ("url", "website", "linkedin", "site", "domain")):
        return False
    return "." in value and " " not in value


def evaluate_payload(
    payload_dict: dict[str, Any],
    seen_emails: set[str],
    rules_enabled: dict[str, bool],
    seen_domains: set[str] | None = None,
) -> dict[str, Any]:
    checks_passed: list[str] = []
    ambiguity_flags: list[str] = []
    updated = dict(payload_dict)
    active_domains = seen_domains or set()

    detected_columns = list(updated.keys())
    extra_columns = [k for k in detected_columns if k not in BASE_FIELDS]

    default_cc = os.getenv("DEFAULT_PHONE_COUNTRY_CODE", "")
    auto_fixed = False

    def _result(
        status: str,
        error_caught: str | None = None,
        re_anchor_instruction: str | None = None,
    ) -> dict[str, Any]:
        return {
            "status": status,
            "checks_passed": checks_passed,
            "ambiguity_flags": ambiguity_flags,
            "error_caught": error_caught,
            "re_anchor_instruction": re_anchor_instruction,
            "detected_columns": detected_columns,
            "extra_columns": extra_columns,
            "cleaned_payload": updated,
        }

    full_name = str(updated.get("full_name") or "").strip()
    email = str(updated.get("email") or "").strip().lower()
    company = str(updated.get("company") or "").strip()
    phone = updated.get("phone")
    website = updated.get("website")

    if full_name != updated.get("full_name"):
        auto_fixed = True
    if rules_enabled.get("auto_fix_casing", True) and full_name:
        cased_name, was_cased = normalize_person_name(full_name)
        if was_cased:
            full_name = cased_name
            auto_fixed = True
            checks_passed.append("name_cased")

    updated["full_name"] = full_name
    updated["email"] = email
    updated["company"] = company

    # 1. Required fields & email format
    if not full_name:
        return _result(
            "RECOVERED_AND_REANCHORED",
            "Missing required field 'full_name'",
            "Extract valid contact full_name before retrying CRM sync.",
        )

    if not EMAIL_REGEX.match(email):
        return _result(
            "RECOVERED_AND_REANCHORED",
            f"Invalid email format '{email}'",
            "Verify and provide a valid lead email address before retrying.",
        )

    # 2. Fake email check
    if rules_enabled.get("block_fake_contacts", True):
        fake_email_reason = _is_fake_email(email)
        if fake_email_reason:
            return _result(
                "RECOVERED_AND_REANCHORED",
                fake_email_reason,
                "Replace placeholder/disposable email with the lead's real business email.",
            )

    # 3. Auto-normalize phone, website & extra columns
    phone_error: str | None = None
    if phone:
        country_hint = updated.get("country_code") or updated.get("country")
        norm_phone, phone_note = normalize_phone(str(phone), default_cc, str(country_hint or ""))
        # Strict validation is deliberately independent of the formatter toggle.
        if phone_note == "phone_invalid_format" and rules_enabled.get("strict_phone_check", False):
            phone_error = f"Invalid phone number format: '{phone}'"
        if rules_enabled.get("auto_format_phones", True):
            if norm_phone and norm_phone != phone:
                updated["phone"] = norm_phone
                auto_fixed = True
            if phone_note == "phone_normalized":
                checks_passed.append("phone_normalized")
            elif phone_note == "phone_valid_e164":
                checks_passed.append("phone_valid_e164")
            elif phone_note == "phone_country_code_missing":
                checks_passed.append("phone_country_code_missing")

    if rules_enabled.get("auto_normalize_url", True) and website:
        norm_url, url_note = normalize_url(str(website))
        if norm_url and norm_url != website:
            updated["website"] = norm_url
            auto_fixed = True
        if url_note:
            checks_passed.append(url_note)

    for key in extra_columns:
        val = updated.get(key)
        if isinstance(val, str):
            trimmed = val.strip()
            if trimmed != val:
                updated[key] = trimmed
                auto_fixed = True
            if (
                rules_enabled.get("auto_normalize_url", True)
                and trimmed
                and _looks_like_url_column(key, trimmed)
            ):
                norm_extra_url, extra_url_note = normalize_url(trimmed)
                if norm_extra_url and norm_extra_url != trimmed:
                    updated[key] = norm_extra_url
                    auto_fixed = True
                if extra_url_note:
                    checks_passed.append(f"{key}_normalized")
            elif rules_enabled.get("guard_ambiguous_dates", True) and trimmed:
                date_hint = updated.get("date_format")
                norm_date, date_note, date_flag = inspect_date_value(
                    key,
                    trimmed,
                    str(date_hint) if isinstance(date_hint, str) else None,
                )
                if date_flag:
                    ambiguity_flags.append(date_flag)
                elif norm_date != trimmed:
                    updated[key] = norm_date
                    auto_fixed = True
                if date_note:
                    checks_passed.append(date_note)

    # 4. Duplicate email & domain checks
    domain = email.split("@")[-1] if "@" in email else ""
    if rules_enabled.get("block_duplicates", True):
        if email in seen_emails:
            return _result(
                "BLOCKED_DUPLICATE",
                f"Duplicate email '{email}' already processed in active session",
                "Skip duplicate lead or fetch existing CRM record instead of creating a new one.",
            )
        checks_passed.insert(0, "unique_email")

    if (
        rules_enabled.get("block_duplicate_domains", True)
        and domain
        and domain not in PUBLIC_EMAIL_DOMAINS
    ):
        if domain in active_domains:
            return _result(
                "BLOCKED_DUPLICATE",
                f"Duplicate company domain '{domain}' already processed in active session",
                "Check if this company already exists in the CRM before creating another lead.",
            )
        checks_passed.append("unique_domain")

    # 5. Fake phone check
    if rules_enabled.get("block_fake_contacts", True) and updated.get("phone"):
        fake_phone_reason = _is_fake_phone(str(updated["phone"]))
        if fake_phone_reason:
            return _result(
                "RECOVERED_AND_REANCHORED",
                fake_phone_reason,
                "Provide a valid phone number instead of repeated/sequential dummy digits.",
            )

    # 6. Scraped error / HTML check across base + dynamic extra columns
    if rules_enabled.get("block_error_text", True):
        bad_company = _contains_error_string(company, strict_words=True)
        if bad_company:
            target_domain = domain or "the lead's domain"
            return _result(
                "RECOVERED_AND_REANCHORED",
                f"Company field contained error/garbage text '{bad_company}'",
                (
                    f"Discard previous page scrape. Extract actual organization name from domain "
                    f"'{target_domain}' or company website before retrying."
                ),
            )

        bad_name = _contains_error_string(full_name, strict_words=True)
        if bad_name:
            return _result(
                "RECOVERED_AND_REANCHORED",
                f"Full name field contained error/placeholder text '{bad_name}'",
                "Re-extract real person name from source record without error/placeholder text.",
            )

        if updated.get("website"):
            bad_site = _contains_error_string(str(updated["website"]), strict_words=False)
            if bad_site:
                return _result(
                    "RECOVERED_AND_REANCHORED",
                    f"Website field contained error/garbage text '{bad_site}'",
                    "Re-verify the company website URL before retrying CRM sync.",
                )

        for key in extra_columns:
            val = updated.get(key)
            if isinstance(val, str) and val:
                bad_extra = _contains_error_string(val, strict_words=False)
                if bad_extra:
                    return _result(
                        "RECOVERED_AND_REANCHORED",
                        f"Dynamic field '{key}' contained error/garbage text '{bad_extra}'",
                        f"Clean or re-extract field '{key}' without scraped errors/HTML before retrying.",
                    )

        checks_passed.append("no_error_strings")
        if extra_columns:
            checks_passed.append(f"dynamic_columns_checked: {len(extra_columns)}")

    # 7. Strict phone failure (if enabled)
    if phone_error:
        return _result(
            "RECOVERED_AND_REANCHORED",
            phone_error,
            "Provide a valid phone number with country/area digits before syncing.",
        )

    status = "AUTO_FIXED_AND_PASSED" if auto_fixed else "PASSED"
    return _result(status)