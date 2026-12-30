import time
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.core.drift import observe_drift
from app.core.forwarder import forward_to_destination, forward_to_review_webhook
from app.core.masker import mask_payload
from app.core.state import state
from app.models.schemas import ProxySyncRequest, ProxySyncResponse
from app.rules.engine import BASE_FIELDS, evaluate_payload
from app.rules.source_grounding import (
    compute_normalized_loop_hash,
    compute_trust_score,
    verify_payload_against_source,
)

load_dotenv()

# Ensure independent toggles are registered in /v1/control/rules
state.rules_enabled.setdefault("verify_source_text", True)
state.rules_enabled.setdefault("guard_ambiguous_dates", True)

app = FastAPI(title="Track-Recovery Supervisor", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://track-recovery-supervisor.vercel.app",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class RuleToggleRequest(BaseModel):
    rule_name: str
    enabled: bool


class FreezeRequest(BaseModel):
    frozen: bool


class ResolveReviewRequest(BaseModel):
    action: Literal["approve", "reject"]
    updated_payload: dict[str, Any] | None = None


def _serialize_resp(resp: ProxySyncResponse) -> dict:
    data = resp.model_dump()
    if not data.get("extra_columns"):
        data.pop("extra_columns", None)
    return data


@app.get("/health")
def health_check():
    return {"status": "ok", "disk_storage_bytes": 0, "frozen_all": state.frozen_all}


@app.post("/v1/proxy/sync", response_model=ProxySyncResponse)
async def proxy_sync(request: ProxySyncRequest):
    start_time = time.perf_counter()
    raw_payload = request.payload.model_dump(exclude_unset=True)
    detected_columns = list(raw_payload.keys())
    extra_columns = [k for k in detected_columns if k not in BASE_FIELDS]
    token_map: dict[str, str] = {}

    # Hold raw source_text strictly in a local RAM reference and drop from request object
    source_text = request.source_text
    request.source_text = None
    dest_webhook = (request.destination_webhook or "").strip() or None
    review_webhook = (request.review_webhook or "").strip() or None
    record_ref = (request.record_ref or "").strip() or None

    try:
        # 0. Global Kill-Switch check
        if state.frozen_all:
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            steps = ["FREEZE", "HALT_ALL_WRITES"]
            resp = ProxySyncResponse(
                record_ref=record_ref,
                status="FROZEN",
                recovery_steps=steps,
                error_caught="Global FREEZE ALL switch is active.",
                re_anchor_instruction="Pause all CRM write operations until supervisor resumes agents.",
                detected_columns=detected_columns,
                extra_columns=extra_columns or None,
                trust_score=0,
                review_flag="BLOCKED",
                source_check="SKIPPED",
                latency_ms=latency_ms,
            )
            ev = state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=None,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                record_ref=record_ref,
                detected_columns=detected_columns,
                extra_columns=extra_columns,
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
            )
            resp.event_id = ev["id"]
            return JSONResponse(status_code=503, content=_serialize_resp(resp))

        # 1. Local PII Masker (RAM-only, includes dynamic columns)
        masked_payload, token_map = mask_payload(raw_payload)

        # 1B. Idempotency & Timeout Outcome Check (RAM-only)
        fingerprint = compute_normalized_loop_hash(raw_payload, agent_id=request.agent_id)
        idem_key = state.build_idempotency_key(
            agent_id=request.agent_id,
            payload=raw_payload,
            record_ref=record_ref,
            fingerprint=fingerprint,
        )
        prior_outcome = state.get_commit_outcome(idem_key)
        if prior_outcome and prior_outcome.get("status") == "COMMITTED":
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            steps = ["IDEMPOTENCY_HIT", "SKIP_DUPLICATE_COMMIT"]
            resp = ProxySyncResponse(
                record_ref=record_ref,
                status="ALREADY_COMMITTED",
                recovery_steps=steps,
                error_caught="Duplicate retry after an already-committed write.",
                re_anchor_instruction=(
                    f"First write for key '{idem_key}' already succeeded "
                    f"(event #{prior_outcome.get('event_id')}). Do not re-insert; use existing record."
                ),
                detected_columns=detected_columns,
                extra_columns=extra_columns or None,
                cleaned_payload=raw_payload,
                pii_masked_payload=masked_payload,
                trust_score=100,
                review_flag="CLEAN",
                source_check="SKIPPED",
                forwarded=False,
                forward_detail="Skipped duplicate destination write; prior commit already recorded in RAM.",
                latency_ms=latency_ms,
            )
            ev = state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=raw_payload,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                record_ref=record_ref,
                detected_columns=detected_columns,
                extra_columns=extra_columns,
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
            )
            resp.event_id = ev["id"]
            return JSONResponse(status_code=200, content=_serialize_resp(resp))

        if prior_outcome and prior_outcome.get("status") == "TIMEOUT_UNKNOWN":
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            steps = ["TIMEOUT_OUTCOME_UNKNOWN", "HOLD_FOR_VERIFICATION"]
            resp = ProxySyncResponse(
                record_ref=record_ref,
                status="TIMEOUT_UNKNOWN",
                recovery_steps=steps,
                error_caught="Previous destination call timed out; first write outcome is unconfirmed.",
                re_anchor_instruction=(
                    "Verify destination CRM/Sheet for this record before retrying blind insert "
                    "(or escalate to human verification)."
                ),
                detected_columns=detected_columns,
                extra_columns=extra_columns or None,
                cleaned_payload=raw_payload,
                pii_masked_payload=masked_payload,
                trust_score=40,
                review_flag="NEEDS_REVIEW",
                source_check="SKIPPED",
                forwarded=False,
                forward_detail="Blocked blind retry because prior write timed out without confirmed response.",
                latency_ms=latency_ms,
            )
            ev = state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=raw_payload,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                record_ref=record_ref,
                detected_columns=detected_columns,
                extra_columns=extra_columns,
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
            )
            resp.event_id = ev["id"]
            return JSONResponse(status_code=409, content=_serialize_resp(resp))

        # 2. Deterministic Normalized SHA-256 Loop Breaker (>3 repeats inside TTL)
        if state.rules_enabled.get("loop_breaker", True):
            is_loop, repeat_count = state.record_and_check_loop(request.agent_id, fingerprint)
            if is_loop:
                latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
                steps = ["FREEZE", "ROLLBACK_PRE_COMMIT", "BREAK_LOOP", "RE_ANCHOR"]
                resp = ProxySyncResponse(
                    record_ref=record_ref,
                    status="LOOP_BLOCKED",
                    recovery_steps=steps,
                    error_caught=(
                        f"Infinite retry loop detected: identical payload sent {repeat_count} times "
                        f"(limit: {state.loop_threshold})."
                    ),
                    re_anchor_instruction=(
                        "Stop retrying identical payload. Change extraction strategy or escalate to human review."
                    ),
                    detected_columns=detected_columns,
                    extra_columns=extra_columns or None,
                    pii_masked_payload=masked_payload,
                    drift_mode="sha256_loop_breaker",
                    trust_score=0,
                    review_flag="BLOCKED",
                    source_check="SKIPPED",
                    latency_ms=latency_ms,
                )
                ev = state.record_event(
                    agent_id=request.agent_id,
                    status=resp.status,
                    raw_payload=raw_payload,
                    cleaned_payload=None,
                    error_caught=resp.error_caught,
                    re_anchor_instruction=resp.re_anchor_instruction,
                    latency_ms=latency_ms,
                    recovery_steps=steps,
                    drift_mode=resp.drift_mode,
                    record_ref=record_ref,
                    detected_columns=detected_columns,
                    extra_columns=extra_columns,
                    trust_score=resp.trust_score,
                    review_flag=resp.review_flag,
                    source_check=resp.source_check,
                )
                resp.event_id = ev["id"]
                return JSONResponse(status_code=422, content=_serialize_resp(resp))

        # 3. Deterministic Rule Gate (100% Python, dynamic columns + expanded rules)
        seen_emails = state.get_active_emails()
        seen_domains = state.get_active_domains()
        result = evaluate_payload(raw_payload, seen_emails, state.rules_enabled, seen_domains)

        if result["status"] in ("RECOVERED_AND_REANCHORED", "BLOCKED_DUPLICATE"):
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            steps = ["FREEZE", "ROLLBACK_PRE_COMMIT", "RE_ANCHOR", "AWAIT_RETRY"]
            trust_score, review_flag = compute_trust_score(
                core_errors=[result["error_caught"] or result["status"]],
                auto_fixes=[],
                source_result={"source_check": "SKIPPED", "score_delta": 0},
                is_loop=False,
            )
            resp = ProxySyncResponse(
                record_ref=record_ref,
                status=result["status"],
                checks_passed=result["checks_passed"],
                recovery_steps=steps,
                error_caught=result["error_caught"],
                re_anchor_instruction=result["re_anchor_instruction"],
                detected_columns=result["detected_columns"],
                extra_columns=result["extra_columns"] or None,
                cleaned_payload=result["cleaned_payload"],
                pii_masked_payload=masked_payload,
                trust_score=trust_score,
                review_flag=review_flag,
                source_check="SKIPPED",
                latency_ms=latency_ms,
            )
            ev = state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=resp.cleaned_payload,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                record_ref=record_ref,
                detected_columns=resp.detected_columns,
                extra_columns=result["extra_columns"],
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
            )
            resp.event_id = ev["id"]
            return JSONResponse(status_code=422, content=_serialize_resp(resp))

        # 3B. Universal source_text Cross-Check (RAM-only, independent toggle)
        cleaned_payload = result.get("cleaned_payload") or raw_payload
        auto_fix_keys = [
            k
            for k in set(raw_payload.keys()) | set(cleaned_payload.keys())
            if raw_payload.get(k) != cleaned_payload.get(k)
        ]

        source_result = verify_payload_against_source(
            payload=cleaned_payload,
            source_text=source_text,
            verify_enabled=state.rules_enabled.get("verify_source_text", True),
        )
        # Drop raw source_text immediately after matching; never logged or sent to external LLM
        source_text = None

        rule_ambiguity_flags = result.get("ambiguity_flags") or []
        combined_ambiguity_flags = list(
            dict.fromkeys([*rule_ambiguity_flags, *source_result["ambiguity_flags"]])
        )

        trust_score, review_flag = compute_trust_score(
            core_errors=[],
            auto_fixes=auto_fix_keys,
            source_result=source_result,
            is_loop=False,
            rule_ambiguity_flags=rule_ambiguity_flags,
        )

        checks_passed = list(result["checks_passed"])
        checks_passed.extend(f"source_matched:{f}" for f in source_result["matched_fields"])

        if source_result["source_check"] == "MISMATCH":
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            steps = ["FREEZE", "ROLLBACK_PRE_COMMIT", "SOURCE_MISMATCH", "RE_ANCHOR", "AWAIT_RETRY"]
            bad_summary = "; ".join(
                f"{m['field']} ({m['reason']})" for m in source_result["mismatched_fields"]
            )
            resp = ProxySyncResponse(
                record_ref=record_ref,
                status="SOURCE_MISMATCH",
                checks_passed=checks_passed,
                recovery_steps=steps,
                error_caught=f"Source grounding mismatch: {bad_summary}",
                re_anchor_instruction=(
                    f"Re-read the original source carefully and re-extract mismatched fields: {bad_summary}."
                ),
                detected_columns=result["detected_columns"],
                extra_columns=result["extra_columns"] or None,
                cleaned_payload=cleaned_payload,
                pii_masked_payload=masked_payload,
                trust_score=trust_score,
                review_flag=review_flag,
                source_check=source_result["source_check"],
                mismatched_fields=source_result["mismatched_fields"],
                ambiguity_flags=combined_ambiguity_flags,
                source_notes=source_result["notes"],
                latency_ms=latency_ms,
            )
            ev = state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=cleaned_payload,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                record_ref=record_ref,
                detected_columns=resp.detected_columns,
                extra_columns=result["extra_columns"],
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
                mismatched_fields=resp.mismatched_fields,
                ambiguity_flags=resp.ambiguity_flags,
            )
            resp.event_id = ev["id"]
            return JSONResponse(status_code=422, content=_serialize_resp(resp))

        # 4. Masked Drift Observer (OpenRouter on masked tokens ONLY — never receives source_text)
        masked_cleaned, _ = mask_payload(cleaned_payload)
        drift_result = await observe_drift(request.root_goal, masked_cleaned)

        if drift_result["drift_detected"]:
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            steps = ["FREEZE", "ROLLBACK_PRE_COMMIT", "RE_ANCHOR", "AWAIT_RETRY"]
            drift_score = min(trust_score, 25)
            resp = ProxySyncResponse(
                record_ref=record_ref,
                status="DRIFT_DETECTED",
                checks_passed=checks_passed,
                recovery_steps=steps,
                error_caught=drift_result["reason"] or "Goal drift detected on masked payload.",
                re_anchor_instruction=(
                    f"Re-align output with root_goal: '{request.root_goal}'. "
                    "Verify actual company name and resend."
                ),
                detected_columns=result["detected_columns"],
                extra_columns=result["extra_columns"] or None,
                cleaned_payload=cleaned_payload,
                pii_masked_payload=masked_cleaned,
                drift_mode=drift_result["mode"],
                trust_score=drift_score,
                review_flag="BLOCKED",
                source_check=source_result["source_check"],
                mismatched_fields=source_result["mismatched_fields"],
                ambiguity_flags=combined_ambiguity_flags,
                source_notes=source_result["notes"],
                latency_ms=latency_ms,
            )
            ev = state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=cleaned_payload,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                drift_mode=resp.drift_mode,
                record_ref=record_ref,
                detected_columns=resp.detected_columns,
                extra_columns=result["extra_columns"],
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
                mismatched_fields=resp.mismatched_fields,
                ambiguity_flags=resp.ambiguity_flags,
            )
            resp.event_id = ev["id"]
            return JSONResponse(status_code=422, content=_serialize_resp(resp))

        # 5. Park ONLY this ambiguous record for Human Review OR Commit immediately (non-blocking)
        checks_passed.append("drift_clear")
        review_forwarded = False
        can_resolve = False

        if review_flag == "NEEDS_REVIEW":
            final_status = "NEEDS_REVIEW"
            can_resolve = True
            recovery_steps = ["FLAGGED_NEEDS_REVIEW", "PIPELINE_NON_BLOCKING"]
            if any(f.startswith("ambiguous_date:") for f in combined_ambiguity_flags):
                recovery_steps.insert(0, "AMBIGUOUS_DATE_GUARD")

            review_res = await forward_to_review_webhook(
                review_webhook=review_webhook,
                agent_id=request.agent_id,
                root_goal=request.root_goal,
                cleaned_payload=cleaned_payload,
                ambiguity_flags=combined_ambiguity_flags,
                record_ref=record_ref,
                event_id=state.total_actions + 1,
            )
            review_forwarded = review_res["forwarded"]
            if review_forwarded:
                recovery_steps.append("SENT_TO_REVIEW_WEBHOOK")

            forward_res = {
                "forwarded": False,
                "status_code": None,
                "detail": review_res["detail"],
            }
        else:
            final_status = result["status"]
            if dest_webhook:
                state.set_commit_outcome(idem_key, "IN_FLIGHT", record_ref=record_ref)
                forward_res = await forward_to_destination(
                    destination_webhook=dest_webhook,
                    agent_id=request.agent_id,
                    root_goal=request.root_goal,
                    cleaned_payload=cleaned_payload,
                    record_ref=record_ref,
                    event_id=state.total_actions + 1,
                )
                if forward_res.get("forwarded"):
                    state.set_commit_outcome(
                        idem_key,
                        "COMMITTED",
                        record_ref=record_ref,
                        event_id=state.total_actions + 1,
                    )
                else:
                    state.set_commit_outcome(
                        idem_key,
                        "TIMEOUT_UNKNOWN",
                        record_ref=record_ref,
                        event_id=state.total_actions + 1,
                    )
            else:
                forward_res = {
                    "forwarded": False,
                    "status_code": None,
                    "detail": "Option B mode: no destination_webhook provided; clean payload returned.",
                }
            recovery_steps = ["COMMIT_FORWARDED" if forward_res["forwarded"] else "PASSED_NO_FORWARD"]

            # Mark email & domain seen in RAM only for clean passes (so reviewed items aren't blocked later)
            if isinstance(cleaned_payload.get("email"), str) and cleaned_payload["email"].strip():
                email_clean = cleaned_payload["email"].strip().lower()
                state.mark_email_seen(email_clean)
                if "@" in email_clean:
                    state.mark_domain_seen(email_clean.split("@")[-1])

        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        ev = state.record_event(
            agent_id=request.agent_id,
            status=final_status,
            raw_payload=raw_payload,
            cleaned_payload=cleaned_payload,
            error_caught=None,
            re_anchor_instruction=None,
            latency_ms=latency_ms,
            recovery_steps=recovery_steps,
            drift_mode=drift_result["mode"],
            forwarded=forward_res["forwarded"],
            forward_status_code=forward_res["status_code"],
            forward_detail=forward_res["detail"],
            review_forwarded=review_forwarded,
            record_ref=record_ref,
            can_resolve=can_resolve,
            detected_columns=result["detected_columns"],
            extra_columns=result["extra_columns"],
            trust_score=trust_score,
            review_flag=review_flag,
            source_check=source_result["source_check"],
            mismatched_fields=source_result["mismatched_fields"],
            ambiguity_flags=combined_ambiguity_flags,
        )

        if can_resolve:
            state.store_pending_review(
                event_id=ev["id"],
                agent_id=request.agent_id,
                root_goal=request.root_goal,
                destination_webhook=dest_webhook,
                record_ref=record_ref,
                cleaned_payload=cleaned_payload,
            )

        resp = ProxySyncResponse(
            event_id=ev["id"],
            record_ref=record_ref,
            status=final_status,
            checks_passed=checks_passed,
            recovery_steps=recovery_steps,
            detected_columns=result["detected_columns"],
            extra_columns=result["extra_columns"] or None,
            cleaned_payload=cleaned_payload,
            pii_masked_payload=masked_cleaned,
            drift_mode=drift_result["mode"],
            forwarded=forward_res["forwarded"],
            forward_status_code=forward_res["status_code"],
            forward_detail=forward_res["detail"],
            review_forwarded=review_forwarded,
            trust_score=trust_score,
            review_flag=review_flag,
            source_check=source_result["source_check"],
            mismatched_fields=source_result["mismatched_fields"],
            ambiguity_flags=combined_ambiguity_flags,
            source_notes=source_result["notes"],
            latency_ms=latency_ms,
        )
        return JSONResponse(status_code=200, content=_serialize_resp(resp))
    finally:
        token_map.clear()
        source_text = None


# --- Control Room Endpoints ---

@app.get("/v1/control/kpis")
def get_kpis():
    return state.get_kpis()


@app.get("/v1/control/events")
def get_events():
    return {"events": list(state.events)}


@app.post("/v1/control/events/{event_id}/resolve")
async def resolve_review_event(event_id: int, req: ResolveReviewRequest):
    pending = state.get_pending_review(event_id)
    ev = state.get_event(event_id)
    if not pending or not ev or not ev.get("can_resolve"):
        return JSONResponse(
            status_code=404,
            content={"error": "Pending review event not found or already resolved."},
        )

    if req.action == "reject":
        state.pop_pending_review(event_id)
        steps = list(ev.get("recovery_steps") or [])
        steps.append("HUMAN_CANCELLED")
        updated = state.update_event(
            event_id,
            {
                "status": "REJECTED_BY_HUMAN",
                "review_flag": "REJECTED",
                "can_resolve": False,
                "forwarded": False,
                "forward_status_code": None,
                "forward_detail": "Cancelled by human reviewer; CRM write aborted and RAM flushed.",
                "recovery_steps": steps,
            },
        )
        return {"event": updated}

    # Approve & Resume into the original slot / destination_webhook
    if state.frozen_all:
        return JSONResponse(
            status_code=503,
            content={"error": "Global FREEZE ALL switch is active. Resume agents before approving."},
        )

    final_payload = dict(pending["cleaned_payload"])
    if req.updated_payload:
        for k, v in req.updated_payload.items():
            final_payload[k] = v.strip() if isinstance(v, str) else v

    dest_webhook = pending.get("destination_webhook")
    record_ref = pending.get("record_ref")
    idem_key = state.build_idempotency_key(
        agent_id=pending["agent_id"],
        payload=final_payload,
        record_ref=record_ref,
        fingerprint=compute_normalized_loop_hash(final_payload, agent_id=pending["agent_id"]),
    )

    if dest_webhook:
        state.set_commit_outcome(idem_key, "IN_FLIGHT", record_ref=record_ref, event_id=event_id)
        forward_res = await forward_to_destination(
            destination_webhook=dest_webhook,
            agent_id=pending["agent_id"],
            root_goal=pending["root_goal"],
            cleaned_payload=final_payload,
            record_ref=record_ref,
            event_id=event_id,
        )
        state.set_commit_outcome(
            idem_key,
            "COMMITTED" if forward_res.get("forwarded") else "TIMEOUT_UNKNOWN",
            record_ref=record_ref,
            event_id=event_id,
        )
    else:
        forward_res = {
            "forwarded": False,
            "status_code": None,
            "detail": "Approved by human reviewer (no destination_webhook configured).",
        }

    if isinstance(final_payload.get("email"), str) and final_payload["email"].strip():
        email_clean = final_payload["email"].strip().lower()
        state.mark_email_seen(email_clean)
        if "@" in email_clean:
            state.mark_domain_seen(email_clean.split("@")[-1])

    state.pop_pending_review(event_id)
    steps = list(ev.get("recovery_steps") or [])
    steps.append("HUMAN_APPROVED_RESUMED")
    if forward_res["forwarded"]:
        steps.append("COMMIT_FORWARDED")

    updated = state.update_event(
        event_id,
        {
            "status": "APPROVED_BY_HUMAN",
            "review_flag": "CLEAN",
            "can_resolve": False,
            "cleaned_payload": final_payload,
            "ambiguity_flags": [],
            "trust_score": 100,
            "forwarded": forward_res["forwarded"],
            "forward_status_code": forward_res["status_code"],
            "forward_detail": forward_res["detail"],
            "recovery_steps": steps,
        },
    )
    return {"event": updated}


@app.get("/v1/control/rules")
def get_rules():
    return {"rules": state.rules_enabled}


@app.post("/v1/control/rules")
def toggle_rule(req: RuleToggleRequest):
    if req.rule_name not in state.rules_enabled:
        return JSONResponse(status_code=404, content={"error": "Unknown rule"})
    state.rules_enabled[req.rule_name] = req.enabled
    return {"rules": state.rules_enabled}


@app.post("/v1/control/freeze")
def set_freeze(req: FreezeRequest):
    state.frozen_all = req.frozen
    return {"frozen_all": state.frozen_all}