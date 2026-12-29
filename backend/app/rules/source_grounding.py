import hashlib
import json
import re
from difflib import SequenceMatcher
from typing import Any

# Safeguard against oversized PDFs or embedded base64/binary blobs
MAX_SOURCE_TEXT_CHARS = 50_000
BASE64_BLOB_PATTERN = re.compile(r"[A-Za-z0-9+/=]{500,}")

MULTIPLIERS = {
    "k": 1_000,
    "thousand": 1_000,
    "l": 100_000,
    "lac": 100_000,
    "lacs": 100_000,
    "lakh": 100_000,
    "lakhs": 100_000,
    "cr": 10_000_000,
    "crore": 10_000_000,
    "crores": 10_000_000,
    "m": 1_000_000,
    "million": 1_000_000,
    "b": 1_000_000_000,
    "bn": 1_000_000_000,
    "billion": 1_000_000_000,
}

CURRENCY_ALIASES = {
    "₹": "INR",
    "rs": "INR",
    "rs.": "INR",
    "inr": "INR",
    "rupee": "INR",
    "rupees": "INR",
    "$": "USD",
    "usd": "USD",
    "dollar": "USD",
    "dollars": "USD",
    "€": "EUR",
    "eur": "EUR",
    "euro": "EUR",
    "euros": "EUR",
}

COMPANY_ALIASES = {
    "pvt": "private",
    "ltd": "limited",
    "inc": "incorporated",
    "corp": "corporation",
    "co": "company",
    "tech": "technologies",
    "techs": "technologies",
    "soln": "solutions",
    "solns": "solutions",
    "sol": "solutions",
    "mgmt": "management",
    "intl": "international",
    "svc": "services",
    "svcs": "services",
    "mfg": "manufacturing",
    "grp": "group",
    "org": "organization",
    "dir": "director",
    "mgr": "manager",
    "mob": "mobile",
}

LEGAL_SUFFIXES = {
    "private",
    "limited",
    "incorporated",
    "corporation",
    "company",
    "llp",
    "llc",
}

PUBLIC_EMAIL_DOMAINS = {
    "gmail",
    "yahoo",
    "outlook",
    "hotmail",
    "icloud",
    "proton",
    "protonmail",
    "live",
    "aol",
    "rediffmail",
}

AMOUNT_FIELD_KEYWORDS = (
    "budget",
    "amount",
    "price",
    "value",
    "revenue",
    "salary",
    "cost",
    "fee",
    "deal",
    "quote",
    "total",
    "inr",
    "usd",
    "eur",
    "arr",
    "mrr",
)

SOURCE_AMOUNT_CONTEXT_WORDS = re.compile(
    r"\b(budget|amount|price|cost|quote|quoted|deal|revenue|salary|fee|total|value|revised|retainer|inr|usd|eur|rs|rupees|dollars)\b",
    re.IGNORECASE,
)

# Negative lookbehind avoids matching product codes like "TX-20K"
NUMBER_PATTERN = re.compile(
    r"(?<![a-zA-Z0-9-])"
    r"(?:(₹|rs\.?|inr|\$|usd|€|eur)\s*)?"
    r"(\d{1,3}(?:,\d{2,3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?:\s*(k|thousand|l|lacs?|lakhs?|cr|crores?|m|million|bn?|billion)(?![a-zA-Z0-9]))?"
    r"(?:\s*(inr|rs\.?|rupees?|usd|dollars?|eur|euros?)(?![a-zA-Z0-9]))?",
    re.IGNORECASE,
)

EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
PHONE_PATTERN = re.compile(r"(?:\+?\d[\d\s\-()]{7,18}\d)")
THREAD_MARKER_PATTERN = re.compile(
    r"(forwarded message|-{3,}\s*original message\s*-{3,}|^from:\s+.+$)",
    re.IGNORECASE | re.MULTILINE,
)


def compute_normalized_loop_hash(
    payload: dict[str, Any],
    agent_id: str | None = None,
) -> str:
    """SHA-256 fingerprint scoped by agent_id, ignoring whitespace/casing drift."""

    def _norm(value: Any) -> Any:
        if isinstance(value, str):
            return re.sub(r"\s+", " ", value.strip().lower())
        if isinstance(value, dict):
            return {str(k).strip().lower(): _norm(v) for k, v in sorted(value.items())}
        if isinstance(value, list):
            return [_norm(item) for item in value]
        return value

    canonical_obj = {
        "agent_id": (agent_id or "").strip().lower(),
        "payload": _norm(payload),
    }
    canonical = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _normalize_text(text: str) -> str:
    cleaned = text.replace("&", " and ")
    cleaned = re.sub(r"[^a-zA-Z0-9\s]", " ", cleaned.lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def _normalize_currency(raw: str | None) -> str | None:
    if not raw:
        return None
    return CURRENCY_ALIASES.get(raw.strip().lower())


def _expand_aliases(text: str, strip_legal_suffixes: bool = False) -> str:
    tokens = _normalize_text(text).split()
    expanded = [COMPANY_ALIASES.get(tok, tok) for tok in tokens]
    if strip_legal_suffixes:
        core = [tok for tok in expanded if tok not in LEGAL_SUFFIXES]
        if core:
            expanded = core
    return " ".join(expanded)


def _extract_numbers(text: str) -> list[dict[str, Any]]:
    results = []
    for match in NUMBER_PATTERN.finditer(text):
        lead_curr, raw_num, suffix, trail_curr = match.groups()
        try:
            value = float(raw_num.replace(",", ""))
        except ValueError:
            continue

        mult_key = suffix.lower() if suffix else None
        if mult_key and mult_key in MULTIPLIERS:
            value *= MULTIPLIERS[mult_key]

        currency = _normalize_currency(lead_curr or trail_curr)

        # Check if number looks like a money/budget amount (reduces phone/year false positives)
        start, end = match.span()
        window = text[max(0, start - 25) : min(len(text), end + 25)]
        is_amount_like = bool(
            currency
            or mult_key
            or ("," in raw_num)
            or SOURCE_AMOUNT_CONTEXT_WORDS.search(window)
        )

        results.append(
            {
                "value": value,
                "currency": currency,
                "is_amount_like": is_amount_like,
            }
        )
    return results


def _parse_single_number(raw_value: Any) -> tuple[float | None, str | None]:
    if isinstance(raw_value, bool):
        return None, None
    if isinstance(raw_value, (int, float)):
        return float(raw_value), None
    if isinstance(raw_value, str):
        matches = _extract_numbers(raw_value.strip())
        if len(matches) == 1:
            return matches[0]["value"], matches[0]["currency"]
    return None, None


def _expected_currency_from_field(field_name: str, payload: dict[str, Any]) -> str | None:
    lower_field = field_name.lower()
    if lower_field.endswith("_inr") or lower_field == "inr":
        return "INR"
    if lower_field.endswith("_usd") or lower_field == "usd":
        return "USD"
    if lower_field.endswith("_eur") or lower_field == "eur":
        return "EUR"
    payload_currency = payload.get("currency")
    if isinstance(payload_currency, str):
        return _normalize_currency(payload_currency)
    return None


def _extract_phones(text: str) -> list[str]:
    phones = []
    for match in PHONE_PATTERN.findall(text):
        digits = re.sub(r"\D", "", match)
        if 10 <= len(digits) <= 13:
            phones.append(digits)
    return list(dict.fromkeys(phones))


def _phone_matches(payload_phone: str, source_phones: list[str]) -> bool:
    digits = re.sub(r"\D", "", payload_phone)
    # 00 is the international access prefix equivalent of E.164's leading +.
    if digits.startswith("00"):
        digits = digits[2:]
    if len(digits) < 7:
        return False
    tail10 = digits[-10:] if len(digits) >= 10 else digits
    for src in source_phones:
        if src.startswith("00"):
            src = src[2:]
        if digits == src:
            return True
        if len(digits) >= 10 and len(src) >= 10 and tail10 == src[-10:]:
            return True
    return False


def _fuzzy_name_or_phrase_match(target: str, source_norm: str) -> bool:
    target_norm = _normalize_text(target)
    if not target_norm:
        return True
    if target_norm in source_norm:
        return True

    target_tokens = target_norm.split()
    source_tokens = source_norm.split()
    win = len(target_tokens)
    if win == 0 or win > len(source_tokens):
        return False

    for i in range(len(source_tokens) - win + 1):
        window = source_tokens[i : i + win]
        all_match = True
        for t_tok, s_tok in zip(target_tokens, window):
            if t_tok == s_tok:
                continue
            # Support initials like "R. Sharma" <-> "Rohan Sharma"
            if (len(t_tok) == 1 and s_tok.startswith(t_tok)) or (
                len(s_tok) == 1 and t_tok.startswith(s_tok)
            ):
                continue
            if SequenceMatcher(None, t_tok, s_tok).ratio() >= 0.82:
                continue
            all_match = False
            break
        if all_match:
            return True
    return False


def _company_matches_email_domain(company: str, payload_email: str | None) -> bool:
    if not payload_email or "@" not in payload_email:
        return False
    domain = payload_email.split("@", 1)[1].lower()
    domain_base = domain.split(".")[0]
    if domain_base in PUBLIC_EMAIL_DOMAINS or len(domain_base) < 3:
        return False

    compact_company = _expand_aliases(company, strip_legal_suffixes=True).replace(" ", "")
    if not compact_company:
        return False
    if compact_company in domain_base or domain_base in compact_company:
        return True
    return SequenceMatcher(None, compact_company, domain_base).ratio() >= 0.82


def _numbers_close(a: float, b: float) -> bool:
    return abs(a - b) <= 1.0


def verify_payload_against_source(
    payload: dict[str, Any],
    source_text: str | None,
    verify_enabled: bool = True,
) -> dict[str, Any]:
    """Cross-check extracted payload against raw source_text in volatile RAM.
    Returns metadata only — never echoes raw source_text back into logs.
    """
    if not verify_enabled:
        return {
            "source_check": "SKIPPED",
            "matched_fields": [],
            "mismatched_fields": [],
            "ambiguity_flags": [],
            "notes": ["verify_source_text toggle is OFF"],
            "score_delta": 0,
        }

    if not source_text or not source_text.strip():
        return {
            "source_check": "SKIPPED",
            "matched_fields": [],
            "mismatched_fields": [],
            "ambiguity_flags": [],
            "notes": ["no source_text provided (e.g. web form or scanned PDF without OCR)"],
            "score_delta": -10,
        }

    if len(source_text) > MAX_SOURCE_TEXT_CHARS:
        return {
            "source_check": "SKIPPED",
            "matched_fields": [],
            "mismatched_fields": [],
            "ambiguity_flags": [],
            "notes": [f"source_text exceeded {MAX_SOURCE_TEXT_CHARS} char limit"],
            "score_delta": -10,
        }

    if BASE64_BLOB_PATTERN.search(source_text):
        return {
            "source_check": "SKIPPED",
            "matched_fields": [],
            "mismatched_fields": [],
            "ambiguity_flags": [],
            "notes": ["binary/base64-like blob detected in source_text"],
            "score_delta": -15,
        }

    source_norm = _normalize_text(source_text)
    source_expanded_core = _expand_aliases(source_text, strip_legal_suffixes=True)
    source_emails = {e.lower() for e in EMAIL_PATTERN.findall(source_text)}
    source_phones = _extract_phones(source_text)
    text_for_numbers = EMAIL_PATTERN.sub(" ", source_text)
    text_for_numbers = PHONE_PATTERN.sub(
        lambda m: " " if 10 <= len(re.sub(r"\D", "", m.group(0))) <= 13 else m.group(0),
        text_for_numbers,
    )
    source_numbers = _extract_numbers(text_for_numbers)
    source_amount_values = []
    for item in source_numbers:
        if item["is_amount_like"]:
            if not any(_numbers_close(item["value"], seen) for seen in source_amount_values):
                source_amount_values.append(item["value"])

    matched_fields: list[str] = []
    mismatched_fields: list[dict[str, str]] = []
    ambiguity_flags: list[str] = []
    notes: list[str] = []
    score_delta = 0
    has_critical_mismatch = False

    # 1. Detect multi-party / conflicting source clues
    if len(source_emails) > 1:
        ambiguity_flags.append("multiple_emails_in_source")
        score_delta -= 15
    if len(source_phones) > 1:
        ambiguity_flags.append("multiple_phones_in_source")
        score_delta -= 15
    if len(THREAD_MARKER_PATTERN.findall(source_text)) >= 2:
        ambiguity_flags.append("multi_party_thread")
        score_delta -= 15

    has_amount_field_in_payload = any(
        any(k in field.lower() for k in AMOUNT_FIELD_KEYWORDS)
        for field in payload.keys()
    )
    if has_amount_field_in_payload and len(source_amount_values) > 1:
        ambiguity_flags.append("multiple_amounts_in_source")
        score_delta -= 15

    payload_email = payload.get("email") if isinstance(payload.get("email"), str) else None

    # 2. Validate each populated field
    for field, value in payload.items():
        if value is None or (isinstance(value, str) and not value.strip()):
            continue

        fname = field.lower()

        # Email check
        if "email" in fname and isinstance(value, str):
            if source_emails and value.strip().lower() in source_emails:
                matched_fields.append(field)
            elif value.strip().lower() in source_text.lower():
                matched_fields.append(field)
            else:
                has_critical_mismatch = True
                score_delta -= 50
                mismatched_fields.append(
                    {"field": field, "reason": "Email address not found in source_text"}
                )
            continue

        # Phone check
        if any(tok in fname for tok in ("phone", "mobile", "contact_no", "whatsapp")) and isinstance(value, str):
            if _phone_matches(value, source_phones):
                matched_fields.append(field)
            else:
                has_critical_mismatch = True
                score_delta -= 50
                mismatched_fields.append(
                    {"field": field, "reason": "Phone digits not found in source_text"}
                )
            continue

        # Person name check (exact, initials, or minor typo fuzzy)
        if fname in ("full_name", "name", "contact_name", "lead_name") and isinstance(value, str):
            if _fuzzy_name_or_phrase_match(value, source_norm):
                matched_fields.append(field)
            else:
                has_critical_mismatch = True
                score_delta -= 50
                mismatched_fields.append(
                    {"field": field, "reason": "Name not found in source_text"}
                )
            continue

        # Company check (alias expansion + legal suffix stripping + email domain fallback)
        if any(tok in fname for tok in ("company", "organization", "org_name")) and isinstance(value, str):
            company_core = _expand_aliases(value, strip_legal_suffixes=True)
            if company_core and (
                company_core in source_expanded_core
                or _fuzzy_name_or_phrase_match(company_core, source_expanded_core)
            ):
                matched_fields.append(field)
            elif _company_matches_email_domain(value, payload_email):
                matched_fields.append(field)
                notes.append(f"{field} matched via email domain")
            else:
                has_critical_mismatch = True
                score_delta -= 50
                mismatched_fields.append(
                    {"field": field, "reason": "Company name not found in source_text or email domain"}
                )
            continue

        # Numeric / currency / shorthand fields (e.g. 20k vs 20000, 1.5L vs 150000)
        is_amount_field = any(k in fname for k in AMOUNT_FIELD_KEYWORDS)
        if isinstance(value, (int, float)) or (is_amount_field and isinstance(value, str)):
            target_num, val_curr = _parse_single_number(value)
            if target_num is not None:
                expected_curr = val_curr or _expected_currency_from_field(fname, payload)
                num_matches = [n for n in source_numbers if _numbers_close(n["value"], target_num)]
                if not num_matches:
                    has_critical_mismatch = True
                    score_delta -= 50
                    mismatched_fields.append(
                        {"field": field, "reason": "Numeric value not found in source_text (after shorthand normalization)"}
                    )
                else:
                    # Catch obvious currency conflicts (e.g. source "$50k" vs payload "budget_inr": 50000)
                    src_currencies = {m["currency"] for m in num_matches if m["currency"]}
                    if expected_curr and src_currencies and expected_curr not in src_currencies:
                        has_critical_mismatch = True
                        score_delta -= 50
                        mismatched_fields.append(
                            {
                                "field": field,
                                "reason": f"Currency mismatch: source has {'/'.join(sorted(src_currencies))}, payload implies {expected_curr}",
                            }
                        )
                    else:
                        matched_fields.append(field)
            continue

        # Role / title (softer check -> NEEDS_REVIEW instead of hard block)
        if fname in ("title", "role", "designation") and isinstance(value, str):
            expanded_title = _expand_aliases(value)
            if _fuzzy_name_or_phrase_match(expanded_title, source_expanded_core):
                matched_fields.append(field)
            else:
                score_delta -= 20
                ambiguity_flags.append(f"{field}_not_exact_in_source")
            continue

        # Generic string codes (e.g. product_code "TX-20K") — plain match, no k/L expansion
        if isinstance(value, str) and ("code" in fname or "id" in fname):
            if value.strip().lower() in source_text.lower():
                matched_fields.append(field)
            else:
                score_delta -= 20
                ambiguity_flags.append(f"{field}_unverified_in_source")

    if has_critical_mismatch:
        source_check = "MISMATCH"
    elif ambiguity_flags:
        source_check = "NEEDS_REVIEW"
    else:
        source_check = "PASSED"

    return {
        "source_check": source_check,
        "matched_fields": matched_fields,
        "mismatched_fields": mismatched_fields,
        "ambiguity_flags": ambiguity_flags,
        "notes": notes,
        "score_delta": score_delta,
    }


def compute_trust_score(
    core_errors: list[str],
    auto_fixes: list[str],
    source_result: dict[str, Any],
    is_loop: bool = False,
    rule_ambiguity_flags: list[str] | None = None,
) -> tuple[int, str]:
    """Return (trust_score_0_to_100, review_flag: CLEAN | NEEDS_REVIEW | BLOCKED)."""
    if is_loop:
        return 0, "BLOCKED"
    if core_errors:
        return max(0, min(20, 20 - 5 * len(core_errors))), "BLOCKED"

    extra_flags = rule_ambiguity_flags or []
    score = 100
    score -= min(10, 3 * len(auto_fixes))
    score += source_result.get("score_delta", 0)
    score -= min(25, 15 * len(extra_flags))
    score = max(0, min(100, score))

    source_check = source_result.get("source_check", "SKIPPED")
    if source_check == "MISMATCH" or score < 55:
        return score, "BLOCKED"
    if source_check == "NEEDS_REVIEW" or extra_flags or score < 80:
        return min(score, 75), "NEEDS_REVIEW"
    return score, "CLEAN"