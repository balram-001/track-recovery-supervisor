import os
from typing import Any
from urllib.parse import urlparse

import httpx


def _validate_http_url(raw_url: str | None, label: str) -> tuple[str | None, str | None]:
    if not raw_url or not raw_url.strip():
        return None, f"No {label} provided."
    url = raw_url.strip()
    parsed = urlparse(url)
    # In production, also block private/internal IP ranges to prevent SSRF
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None, f"Invalid {label} URL (must start with http:// or https://)."
    return url, None


async def forward_to_destination(
    destination_webhook: str | None,
    agent_id: str,
    root_goal: str,
    cleaned_payload: dict[str, Any],
    record_ref: str | None = None,
    event_id: int | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    if not destination_webhook or not destination_webhook.strip():
        return {
            "forwarded": False,
            "outcome": "NOT_CONFIGURED",
            "status_code": None,
            "detail": "No destination_webhook provided.",
        }

    url, err = _validate_http_url(destination_webhook, "destination_webhook")
    if err or not url:
        return {
            "forwarded": False,
            "outcome": "FAILED_DEFINITELY",
            "status_code": None,
            "detail": err or "Invalid destination_webhook URL.",
        }

    if os.getenv("DRY_RUN_FORWARD", "false").strip().lower() == "true":
        return {
            "forwarded": True,
            "outcome": "COMMITTED",
            "status_code": 200,
            "detail": "DRY_RUN_FORWARD=true (forwarding simulated).",
        }

    body: dict[str, Any] = {
        "agent_id": agent_id,
        "root_goal": root_goal,
        "lead": cleaned_payload,
    }
    if record_ref:
        body["record_ref"] = record_ref
    if event_id is not None:
        body["event_id"] = event_id
    if idempotency_key:
        body["idempotency_key"] = idempotency_key

    headers: dict[str, str] = {}
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    if record_ref:
        headers["X-Record-Ref"] = record_ref
    if event_id is not None:
        headers["X-Event-Id"] = str(event_id)

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, json=body, headers=headers)
            code = resp.status_code

            if 200 <= code < 300:
                return {
                    "forwarded": True,
                    "outcome": "COMMITTED",
                    "status_code": code,
                    "detail": "Forwarded to destination webhook.",
                }

            # 408 (timeout), 409 (conflict / possible existing record), and 5xx can be ambiguous
            if code in (408, 409) or code >= 500:
                return {
                    "forwarded": False,
                    "outcome": "TIMEOUT_UNKNOWN",
                    "status_code": code,
                    "detail": f"Destination returned HTTP {code}; write outcome is unconfirmed.",
                }

            # Other 4xx (400/401/403/404/422/429) indicate explicit rejection before commit
            return {
                "forwarded": False,
                "outcome": "FAILED_DEFINITELY",
                "status_code": code,
                "detail": f"Destination explicitly rejected request with HTTP {code}; no write committed.",
            }
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        return {
            "forwarded": False,
            "outcome": "FAILED_DEFINITELY",
            "status_code": None,
            "detail": f"Connection failed before sending payload ({type(exc).__name__}); safe to retry.",
        }
    except httpx.RequestError as exc:
        return {
            "forwarded": False,
            "outcome": "TIMEOUT_UNKNOWN",
            "status_code": None,
            "detail": f"Forward outcome unconfirmed after request started ({type(exc).__name__}).",
        }


async def lookup_destination_record(
    lookup_webhook: str | None,
    idempotency_key: str,
    record_ref: str | None = None,
    email: str | None = None,
) -> dict[str, Any]:
    """
    Lightweight GET reconciliation check against destination CRM/n8n lookup endpoint.
    Returns status in {"FOUND", "NOT_FOUND", "UNKNOWN", "NOT_CONFIGURED"}.
    """
    if not lookup_webhook or not lookup_webhook.strip():
        return {
            "status": "NOT_CONFIGURED",
            "status_code": None,
            "detail": "No lookup_webhook configured for automated timeout reconciliation.",
            "existing_record": None,
        }

    url, err = _validate_http_url(lookup_webhook, "lookup_webhook")
    if err or not url:
        return {
            "status": "UNKNOWN",
            "status_code": None,
            "detail": err or "Invalid lookup_webhook URL.",
            "existing_record": None,
        }

    if os.getenv("DRY_RUN_FORWARD", "false").strip().lower() == "true":
        return {
            "status": "UNKNOWN",
            "status_code": None,
            "detail": "DRY_RUN_FORWARD=true (lookup simulated as UNKNOWN).",
            "existing_record": None,
        }

    params: dict[str, str] = {"idempotency_key": idempotency_key}
    headers: dict[str, str] = {"Idempotency-Key": idempotency_key}
    if record_ref:
        params["record_ref"] = record_ref
        headers["X-Record-Ref"] = record_ref
    if isinstance(email, str) and email.strip():
        params["email"] = email.strip()

    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(url, params=params, headers=headers)
            code = resp.status_code

            if code == 404:
                return {
                    "status": "NOT_FOUND",
                    "status_code": code,
                    "detail": "Lookup endpoint returned 404: record was not found in destination.",
                    "existing_record": None,
                }

            if 200 <= code < 300:
                try:
                    data = resp.json()
                except ValueError:
                    return {
                        "status": "UNKNOWN",
                        "status_code": code,
                        "detail": "Lookup returned HTTP 2xx with non-JSON body; outcome remains unconfirmed.",
                        "existing_record": None,
                    }

                if isinstance(data, dict):
                    if isinstance(data.get("found"), bool):
                        return {
                            "status": "FOUND" if data["found"] else "NOT_FOUND",
                            "status_code": code,
                            "detail": (
                                "Lookup confirmed existing record in destination."
                                if data["found"]
                                else "Lookup confirmed record does not exist in destination."
                            ),
                            "existing_record": data if data["found"] else None,
                        }
                    if isinstance(data.get("exists"), bool):
                        return {
                            "status": "FOUND" if data["exists"] else "NOT_FOUND",
                            "status_code": code,
                            "detail": (
                                "Lookup confirmed existing record in destination."
                                if data["exists"]
                                else "Lookup confirmed record does not exist in destination."
                            ),
                            "existing_record": data if data["exists"] else None,
                        }
                    if data.get("id") or data.get("record_id") or data.get("record"):
                        return {
                            "status": "FOUND",
                            "status_code": code,
                            "detail": "Lookup returned a matching destination record.",
                            "existing_record": data,
                        }

                if isinstance(data, list):
                    if len(data) > 0:
                        return {
                            "status": "FOUND",
                            "status_code": code,
                            "detail": "Lookup returned matching record(s) in destination.",
                            "existing_record": data[0],
                        }
                    return {
                        "status": "NOT_FOUND",
                        "status_code": code,
                        "detail": "Lookup returned empty list: record not found in destination.",
                        "existing_record": None,
                    }

                return {
                    "status": "UNKNOWN",
                    "status_code": code,
                    "detail": "Lookup response format ambiguous; keeping write held for verification.",
                    "existing_record": None,
                }

            return {
                "status": "UNKNOWN",
                "status_code": code,
                "detail": f"Lookup returned HTTP {code}; unable to confirm first write outcome.",
                "existing_record": None,
            }
    except httpx.RequestError as exc:
        return {
            "status": "UNKNOWN",
            "status_code": None,
            "detail": f"Lookup failed ({type(exc).__name__}); unable to confirm first write outcome.",
            "existing_record": None,
        }


async def forward_to_review_webhook(
    review_webhook: str | None,
    agent_id: str,
    root_goal: str,
    cleaned_payload: dict[str, Any],
    ambiguity_flags: list[str],
    record_ref: str | None = None,
    event_id: int | None = None,
) -> dict[str, Any]:
    if not review_webhook or not review_webhook.strip():
        return {
            "forwarded": False,
            "status_code": None,
            "detail": "Held for human review (NEEDS_REVIEW); not auto-forwarded.",
        }

    url, err = _validate_http_url(review_webhook, "review_webhook")
    if err or not url:
        return {
            "forwarded": False,
            "status_code": None,
            "detail": err or "Invalid review_webhook URL.",
        }

    if os.getenv("DRY_RUN_FORWARD", "false").strip().lower() == "true":
        return {
            "forwarded": True,
            "status_code": 200,
            "detail": "DRY_RUN_FORWARD=true (review_webhook simulated).",
        }

    body: dict[str, Any] = {
        "status": "NEEDS_REVIEW",
        "agent_id": agent_id,
        "root_goal": root_goal,
        "ambiguity_flags": ambiguity_flags,
        "lead": cleaned_payload,
    }
    if record_ref:
        body["record_ref"] = record_ref
    if event_id is not None:
        body["event_id"] = event_id

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, json=body)
            is_ok = 200 <= resp.status_code < 300
            return {
                "forwarded": is_ok,
                "status_code": resp.status_code,
                "detail": (
                    "Parked in review_webhook for human confirmation; CRM write held."
                    if is_ok
                    else f"review_webhook returned HTTP {resp.status_code}; CRM write held."
                ),
            }
    except httpx.RequestError as exc:
        return {
            "forwarded": False,
            "status_code": None,
            "detail": f"review_webhook failed ({type(exc).__name__}); CRM write held.",
        }