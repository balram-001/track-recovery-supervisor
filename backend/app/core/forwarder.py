import os
from typing import Any
from urllib.parse import urlparse

import httpx


async def forward_to_destination(
    destination_webhook: str | None,
    agent_id: str,
    root_goal: str,
    cleaned_payload: dict[str, Any],
    record_ref: str | None = None,
    event_id: int | None = None,
) -> dict[str, Any]:
    if not destination_webhook or not destination_webhook.strip():
        return {
            "forwarded": False,
            "status_code": None,
            "detail": "No destination_webhook provided.",
        }

    url = destination_webhook.strip()
    parsed = urlparse(url)
    # In production, also block private/internal IP ranges to prevent SSRF
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {
            "forwarded": False,
            "status_code": None,
            "detail": "Invalid destination_webhook URL (must start with http:// or https://).",
        }

    if os.getenv("DRY_RUN_FORWARD", "false").strip().lower() == "true":
        return {
            "forwarded": True,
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

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, json=body)
            is_ok = 200 <= resp.status_code < 300
            return {
                "forwarded": is_ok,
                "status_code": resp.status_code,
                "detail": (
                    "Forwarded to destination webhook."
                    if is_ok
                    else f"Destination returned HTTP {resp.status_code}."
                ),
            }
    except httpx.RequestError as exc:
        return {
            "forwarded": False,
            "status_code": None,
            "detail": f"Forward failed: {type(exc).__name__}",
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

    url = review_webhook.strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {
            "forwarded": False,
            "status_code": None,
            "detail": "Invalid review_webhook URL (must start with http:// or https://).",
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