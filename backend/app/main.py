import time
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.core.drift import observe_drift
from app.core.forwarder import forward_to_destination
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

    try:
        # 0. Global Kill-Switch check
        if state.frozen_all:
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            steps = ["FREEZE", "HALT_ALL_WRITES"]
            resp = ProxySyncResponse(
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
            state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=None,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                detected_columns=detected_columns,
                extra_columns=extra_columns,
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
            )
            return JSONResponse(status_code=503, content=_serialize_resp(resp))

        # 1. Local PII Masker (RAM-only, includes dynamic columns)
        masked_payload, token_map = mask_payload(raw_payload)

        # 2. Deterministic Normalized SHA-256 Loop Breaker (>3 repeats inside TTL)
        if state.rules_enabled.get("loop_breaker", True):
            fingerprint = compute_normalized_loop_hash(raw_payload, agent_id=request.agent_id)
            is_loop, repeat_count = state.record_and_check_loop(request.agent_id, fingerprint)
            if is_loop:
                latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
                steps = ["FREEZE", "ROLLBACK_PRE_COMMIT", "BREAK_LOOP", "RE_ANCHOR"]
                resp = ProxySyncResponse(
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
                state.record_event(
                    agent_id=request.agent_id,
                    status=resp.status,
                    raw_payload=raw_payload,
                    cleaned_payload=None,
                    error_caught=resp.error_caught,
                    re_anchor_instruction=resp.re_anchor_instruction,
                    latency_ms=latency_ms,
                    recovery_steps=steps,
                    drift_mode=resp.drift_mode,
                    detected_columns=detected_columns,
                    extra_columns=extra_columns,
                    trust_score=resp.trust_score,
                    review_flag=resp.review_flag,
                    source_check=resp.source_check,
                )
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
            state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=resp.cleaned_payload,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                detected_columns=resp.detected_columns,
                extra_columns=result["extra_columns"],
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
            )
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
            state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=cleaned_payload,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                detected_columns=resp.detected_columns,
                extra_columns=result["extra_columns"],
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
                mismatched_fields=resp.mismatched_fields,
                ambiguity_flags=resp.ambiguity_flags,
            )
            return JSONResponse(status_code=422, content=_serialize_resp(resp))

        # 4. Masked Drift Observer (OpenRouter on masked tokens ONLY — never receives source_text)
        masked_cleaned, _ = mask_payload(cleaned_payload)
        drift_result = await observe_drift(request.root_goal, masked_cleaned)

        if drift_result["drift_detected"]:
            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
            steps = ["FREEZE", "ROLLBACK_PRE_COMMIT", "RE_ANCHOR", "AWAIT_RETRY"]
            drift_score = min(trust_score, 25)
            resp = ProxySyncResponse(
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
            state.record_event(
                agent_id=request.agent_id,
                status=resp.status,
                raw_payload=raw_payload,
                cleaned_payload=cleaned_payload,
                error_caught=resp.error_caught,
                re_anchor_instruction=resp.re_anchor_instruction,
                latency_ms=latency_ms,
                recovery_steps=steps,
                drift_mode=resp.drift_mode,
                detected_columns=resp.detected_columns,
                extra_columns=result["extra_columns"],
                trust_score=resp.trust_score,
                review_flag=resp.review_flag,
                source_check=resp.source_check,
                mismatched_fields=resp.mismatched_fields,
                ambiguity_flags=resp.ambiguity_flags,
            )
            return JSONResponse(status_code=422, content=_serialize_resp(resp))

        # 5. Hold ambiguous records for Human Review OR Commit (Option A / Option B)
        checks_passed.append("drift_clear")

        if review_flag == "NEEDS_REVIEW":
            final_status = "NEEDS_REVIEW"
            recovery_steps = ["FLAGGED_NEEDS_REVIEW"]
            if any(f.startswith("ambiguous_date:") for f in combined_ambiguity_flags):
                recovery_steps.insert(0, "AMBIGUOUS_DATE_GUARD")
            forward_res = {
                "forwarded": False,
                "status_code": None,
                "detail": "Held for human review (NEEDS_REVIEW); not auto-forwarded.",
            }
        else:
            final_status = result["status"]
            if dest_webhook:
                forward_res = await forward_to_destination(
                    destination_webhook=dest_webhook,
                    agent_id=request.agent_id,
                    root_goal=request.root_goal,
                    cleaned_payload=cleaned_payload,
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
        resp = ProxySyncResponse(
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
            trust_score=trust_score,
            review_flag=review_flag,
            source_check=source_result["source_check"],
            mismatched_fields=source_result["mismatched_fields"],
            ambiguity_flags=combined_ambiguity_flags,
            source_notes=source_result["notes"],
            latency_ms=latency_ms,
        )
        state.record_event(
            agent_id=request.agent_id,
            status=resp.status,
            raw_payload=raw_payload,
            cleaned_payload=cleaned_payload,
            error_caught=None,
            re_anchor_instruction=None,
            latency_ms=latency_ms,
            recovery_steps=resp.recovery_steps,
            drift_mode=resp.drift_mode,
            forwarded=resp.forwarded,
            forward_status_code=resp.forward_status_code,
            detected_columns=resp.detected_columns,
            extra_columns=result["extra_columns"],
            trust_score=resp.trust_score,
            review_flag=resp.review_flag,
            source_check=resp.source_check,
            mismatched_fields=resp.mismatched_fields,
            ambiguity_flags=resp.ambiguity_flags,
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