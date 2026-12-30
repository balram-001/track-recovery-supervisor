from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field


class LeadPayload(BaseModel):
    model_config = ConfigDict(extra="allow")

    full_name: str = Field(..., min_length=1)
    email: str = Field(..., min_length=3)
    company: str = Field(..., min_length=1)
    phone: str | None = None
    website: str | None = None


class ProxySyncRequest(BaseModel):
    agent_id: str = Field(..., min_length=1)
    root_goal: str = Field(..., min_length=1)
    destination_webhook: str | None = None
    review_webhook: str | None = None
    lookup_webhook: str | None = None
    record_ref: str | None = None
    source_text: str | None = None
    payload: LeadPayload


class ProxySyncResponse(BaseModel):
    event_id: int | None = None
    record_ref: str | None = None
    idempotency_key: str | None = None
    commit_outcome: str | None = None
    status: Literal[
        "PASSED",
        "AUTO_FIXED_AND_PASSED",
        "RECOVERED_AND_REANCHORED",
        "BLOCKED_DUPLICATE",
        "LOOP_BLOCKED",
        "DRIFT_DETECTED",
        "SOURCE_MISMATCH",
        "NEEDS_REVIEW",
        "APPROVED_BY_HUMAN",
        "REJECTED_BY_HUMAN",
        "FROZEN",
        "ALREADY_COMMITTED",
        "CONFIRMED_ALREADY_COMMITTED",
        "TIMEOUT_UNKNOWN",
        "IN_FLIGHT",
        "DESTINATION_FAILED",
    ]
    checks_passed: list[str] = Field(default_factory=list)
    recovery_steps: list[str] = Field(default_factory=list)
    error_caught: str | None = None
    re_anchor_instruction: str | None = None
    detected_columns: list[str] = Field(default_factory=list)
    extra_columns: list[str] | None = None
    cleaned_payload: dict[str, Any] | None = None
    pii_masked_payload: dict[str, Any] | None = None
    drift_mode: str | None = None
    forwarded: bool = False
    forward_status_code: int | None = None
    forward_detail: str | None = None
    review_forwarded: bool = False
    trust_score: int | None = None
    review_flag: str | None = None
    source_check: str | None = None
    mismatched_fields: list[dict[str, str]] = Field(default_factory=list)
    ambiguity_flags: list[str] = Field(default_factory=list)
    source_notes: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0