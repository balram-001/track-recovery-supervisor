import os
import time
from collections import deque
from typing import Any


class EphemeralState:
    def __init__(self) -> None:
        self.ttl_seconds: int = int(os.getenv("SESSION_TTL_SECONDS", "300"))
        self.loop_threshold: int = int(os.getenv("LOOP_REPEAT_THRESHOLD", "3"))
        self.frozen_all: bool = False

        self.rules_enabled: dict[str, bool] = {
            "block_duplicates": True,
            "block_duplicate_domains": False,
            "block_error_text": True,
            "block_fake_contacts": True,
            "auto_fix_casing": True,
            "auto_format_phones": True,
            "strict_phone_check": False,
            "auto_normalize_url": True,
            "loop_breaker": True,
            "verify_source_text": True,
            "guard_ambiguous_dates": True,
        }

        # RAM-only duplicate trackers: {value: timestamp}
        self._seen_emails: dict[str, float] = {}
        self._seen_domains: dict[str, float] = {}

        # RAM-only per-agent hash window: {agent_id: deque[(sha256, timestamp)]}
        self._agent_fingerprints: dict[str, deque[tuple[str, float]]] = {}

        # RAM-only pending NEEDS_REVIEW context keyed by event_id
        self.pending_reviews: dict[int, dict[str, Any]] = {}

        # RAM-only idempotency / commit outcome tracker:
        # {idem_key: {"status": "IN_FLIGHT"|"COMMITTED"|"TIMEOUT_UNKNOWN", "ts": float, ...}}
        self._commit_outcomes: dict[str, dict[str, Any]] = {}

        # KPI metrics & monotonic event ID counter (prevents concurrent ID collisions)
        self.total_actions: int = 0
        self._next_event_id: int = 1
        self.clean_pass: int = 0
        self.caught_and_fixed: int = 0
        self.total_latency_ms: float = 0.0

        # Recent events for Control Room live feed (RAM-only, max 100)
        self.events: deque[dict[str, Any]] = deque(maxlen=100)

    def allocate_event_id(self) -> int:
        eid = self._next_event_id
        self._next_event_id += 1
        return eid

    def _purge_expired_map(self, store: dict[str, float]) -> None:
        now = time.time()
        expired = [k for k, ts in store.items() if (now - ts) > self.ttl_seconds]
        for k in expired:
            del store[k]

    def _purge_expired_commits(self) -> None:
        now = time.time()
        expired = [
            k
            for k, v in self._commit_outcomes.items()
            if (now - v.get("ts", 0.0)) > self.ttl_seconds
        ]
        for k in expired:
            del self._commit_outcomes[k]

    def build_idempotency_key(
        self,
        agent_id: str,
        fingerprint: str,
        record_ref: str | None = None,
    ) -> str:
        if record_ref and record_ref.strip():
            return f"{agent_id}:ref:{record_ref.strip()}"
        return f"{agent_id}:fp:{fingerprint}"

    def get_commit_outcome(self, idem_key: str) -> dict[str, Any] | None:
        self._purge_expired_commits()
        return self._commit_outcomes.get(idem_key)

    def set_commit_outcome(
        self,
        idem_key: str,
        status: str,
        record_ref: str | None = None,
        event_id: int | None = None,
        detail: str | None = None,
        lookup_webhook: str | None = None,
    ) -> None:
        self._purge_expired_commits()
        self._commit_outcomes[idem_key] = {
            "status": status,
            "ts": time.time(),
            "record_ref": record_ref,
            "event_id": event_id,
            "detail": detail,
            "lookup_webhook": lookup_webhook,
        }

    def clear_commit_outcome(self, idem_key: str) -> None:
        self._commit_outcomes.pop(idem_key, None)

    def get_active_emails(self) -> set[str]:
        self._purge_expired_map(self._seen_emails)
        return set(self._seen_emails.keys())

    def mark_email_seen(self, email: str) -> None:
        self._purge_expired_map(self._seen_emails)
        self._seen_emails[email.strip().lower()] = time.time()

    def get_active_domains(self) -> set[str]:
        self._purge_expired_map(self._seen_domains)
        return set(self._seen_domains.keys())

    def mark_domain_seen(self, domain: str) -> None:
        self._purge_expired_map(self._seen_domains)
        self._seen_domains[domain.strip().lower()] = time.time()

    def record_and_check_loop(self, agent_id: str, fingerprint: str) -> tuple[bool, int]:
        now = time.time()
        window = self._agent_fingerprints.get(agent_id, deque(maxlen=50))
        fresh_window = deque(
            ((fp, ts) for fp, ts in window if (now - ts) <= self.ttl_seconds),
            maxlen=50,
        )
        fresh_window.append((fingerprint, now))
        self._agent_fingerprints[agent_id] = fresh_window
        repeat_count = sum(1 for fp, _ in fresh_window if fp == fingerprint)
        return repeat_count > self.loop_threshold, repeat_count

    def store_pending_review(
        self,
        event_id: int,
        agent_id: str,
        root_goal: str,
        destination_webhook: str | None,
        record_ref: str | None,
        cleaned_payload: dict[str, Any],
        idem_key: str | None = None,
        lookup_webhook: str | None = None,
        review_type: str = "ambiguity",
    ) -> None:
        self.pending_reviews[event_id] = {
            "agent_id": agent_id,
            "root_goal": root_goal,
            "destination_webhook": destination_webhook,
            "lookup_webhook": lookup_webhook,
            "record_ref": record_ref,
            "idem_key": idem_key,
            "review_type": review_type,
            "cleaned_payload": dict(cleaned_payload),
        }

    def get_pending_review(self, event_id: int) -> dict[str, Any] | None:
        return self.pending_reviews.get(event_id)

    def pop_pending_review(self, event_id: int) -> dict[str, Any] | None:
        return self.pending_reviews.pop(event_id, None)

    def get_event(self, event_id: int) -> dict[str, Any] | None:
        for ev in self.events:
            if ev.get("id") == event_id:
                return ev
        return None

    def update_event(self, event_id: int, updates: dict[str, Any]) -> dict[str, Any] | None:
        ev = self.get_event(event_id)
        if not ev:
            return None
        ev.update(updates)
        return ev

    def record_event(
        self,
        agent_id: str,
        status: str,
        raw_payload: dict[str, Any],
        cleaned_payload: dict[str, Any] | None,
        error_caught: str | None,
        re_anchor_instruction: str | None,
        latency_ms: float,
        recovery_steps: list[str] | None = None,
        drift_mode: str | None = None,
        forwarded: bool = False,
        forward_status_code: int | None = None,
        forward_detail: str | None = None,
        review_forwarded: bool = False,
        record_ref: str | None = None,
        can_resolve: bool = False,
        detected_columns: list[str] | None = None,
        extra_columns: list[str] | None = None,
        trust_score: int | None = None,
        review_flag: str | None = None,
        source_check: str | None = None,
        mismatched_fields: list[dict[str, str]] | None = None,
        ambiguity_flags: list[str] | None = None,
        event_id: int | None = None,
    ) -> dict[str, Any]:
        self.total_actions += 1
        self.total_latency_ms += latency_ms

        if event_id is not None:
            eid = event_id
            if self._next_event_id <= eid:
                self._next_event_id = eid + 1
        else:
            eid = self.allocate_event_id()

        if status == "PASSED":
            self.clean_pass += 1
        elif status in (
            "AUTO_FIXED_AND_PASSED",
            "RECOVERED_AND_REANCHORED",
            "BLOCKED_DUPLICATE",
            "LOOP_BLOCKED",
            "DRIFT_DETECTED",
            "SOURCE_MISMATCH",
            "NEEDS_REVIEW",
            "ALREADY_COMMITTED",
            "CONFIRMED_ALREADY_COMMITTED",
            "TIMEOUT_UNKNOWN",
            "IN_FLIGHT",
            "DESTINATION_FAILED",
        ):
            self.caught_and_fixed += 1

        event = {
            "id": eid,
            "record_ref": record_ref,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "agent_id": agent_id,
            "status": status,
            "detected_columns": detected_columns or list(raw_payload.keys()),
            "extra_columns": extra_columns or [],
            "raw_payload": raw_payload,
            "cleaned_payload": cleaned_payload,
            "error_caught": error_caught,
            "re_anchor_instruction": re_anchor_instruction,
            "recovery_steps": recovery_steps or [],
            "drift_mode": drift_mode,
            "forwarded": forwarded,
            "forward_status_code": forward_status_code,
            "forward_detail": forward_detail,
            "review_forwarded": review_forwarded,
            "can_resolve": can_resolve,
            "trust_score": trust_score,
            "review_flag": review_flag,
            "source_check": source_check,
            "mismatched_fields": mismatched_fields or [],
            "ambiguity_flags": ambiguity_flags or [],
            "latency_ms": round(latency_ms, 2),
        }
        self.events.appendleft(event)

        # Keep pending_reviews aligned with the bounded RAM event deque
        active_ids = {ev["id"] for ev in self.events}
        stale_ids = [pid for pid in self.pending_reviews if pid not in active_ids]
        for pid in stale_ids:
            self.pending_reviews.pop(pid, None)

        return event

    def get_kpis(self) -> dict[str, Any]:
        avg_latency = (
            round(self.total_latency_ms / self.total_actions, 2)
            if self.total_actions > 0
            else 0.0
        )
        return {
            "total_actions": self.total_actions,
            "clean_pass": self.clean_pass,
            "caught_and_fixed": self.caught_and_fixed,
            "avg_latency_ms": avg_latency,
            "frozen_all": self.frozen_all,
            "disk_storage_bytes": 0,
        }


state = EphemeralState()