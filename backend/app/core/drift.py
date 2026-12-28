import hashlib
import json
import math
import os
import re
from collections import Counter
from typing import Any

import httpx

JUNK_COMPANY_EXACT = {
    "test",
    "testing",
    "sample",
    "dummy",
    "asdf",
    "qwerty",
    "lorem ipsum",
    "unsubscribe",
    "click here",
}


def compute_payload_fingerprint(agent_id: str, payload: dict[str, Any]) -> str:
    """Canonical SHA-256 hash for deterministic loop detection."""
    canonical = {
        "agent_id": agent_id.strip().lower(),
        "email": (payload.get("email") or "").strip().lower(),
        "company": (payload.get("company") or "").strip().lower(),
        "phone": re.sub(r"\D", "", payload.get("phone") or ""),
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def shannon_entropy(text: str) -> float:
    compact = re.sub(r"\s+", "", text.lower())
    if not compact:
        return 0.0
    counts = Counter(compact)
    total = len(compact)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def deterministic_drift_check(
    root_goal: str,
    masked_payload: dict[str, Any],
    mode_label: str = "deterministic_fallback",
) -> dict[str, Any]:
    company = (masked_payload.get("company") or "").strip()
    compact = re.sub(r"\s+", "", company.lower())
    entropy = round(shannon_entropy(company), 3)

    if compact in JUNK_COMPANY_EXACT or company.lower() in JUNK_COMPANY_EXACT:
        return {
            "drift_detected": True,
            "mode": mode_label,
            "reason": f"Company value '{company}' looks like dummy/non-B2B placeholder text.",
            "entropy_score": entropy,
        }

    if re.search(r"(.)\1{3,}", compact):
        return {
            "drift_detected": True,
            "mode": mode_label,
            "reason": f"Company value '{company}' contains repeated-character gibberish.",
            "entropy_score": entropy,
        }

    if len(compact) >= 6 and entropy < 1.2:
        return {
            "drift_detected": True,
            "mode": mode_label,
            "reason": f"Company value '{company}' failed low-entropy gibberish check (H={entropy}).",
            "entropy_score": entropy,
        }

    return {
        "drift_detected": False,
        "mode": mode_label,
        "reason": None,
        "entropy_score": entropy,
    }


async def observe_drift(root_goal: str, masked_payload: dict[str, Any]) -> dict[str, Any]:
    api_key = os.getenv("OPENROUTER_API_KEY", "").strip()
    model = os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini").strip()
    timeout_s = float(os.getenv("OPENROUTER_TIMEOUT_SECONDS", "4.0"))

    if not api_key:
        return deterministic_drift_check(root_goal, masked_payload, mode_label="deterministic_fallback")

    system_prompt = (
        "You are a strict semantic drift observer for CRM sync payloads. "
        "All personal data is masked as tokens like [PARTY_1], [EMAIL_1], [PHONE_1]. "
        "Ignore masked tokens and judge only whether the payload's company value and structure "
        "make sense for the root_goal (not gibberish, spam, dummy test text, or off-topic). "
        'Reply ONLY with valid JSON: {"drift_detected": false, "reason": null} or '
        '{"drift_detected": true, "reason": "short explanation"}.'
    )
    user_content = json.dumps(
        {"root_goal": root_goal, "masked_payload": masked_payload},
        ensure_ascii=True,
    )

    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            resp = await client.post(
                "https://openrouter.ai/api/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model,
                    "temperature": 0,
                    "max_tokens": 120,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_content},
                    ],
                },
            )
            resp.raise_for_status()
            data = resp.json()
            raw_text = data["choices"][0]["message"]["content"].strip()
            cleaned_json = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text)
            parsed = json.loads(cleaned_json)
            return {
                "drift_detected": bool(parsed.get("drift_detected", False)),
                "mode": f"openrouter:{model}",
                "reason": parsed.get("reason"),
                "entropy_score": round(shannon_entropy(str(masked_payload.get("company") or "")), 3),
            }
    except Exception as exc:
        result = deterministic_drift_check(
            root_goal,
            masked_payload,
            mode_label="deterministic_fallback (openrouter_error)",
        )
        result["fallback_error"] = type(exc).__name__
        return result