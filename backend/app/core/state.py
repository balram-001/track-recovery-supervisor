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

        # KPI metrics
        self.total_actions: int = 0
        self.clean_pass: int = 0
        self.caught_and_fixed: int = 0
        self.total_latency_ms: float = 0.0

        # Recent events for Control Room live feed (RAM-only, max 100)
        self.events: deque[dict[str, Any]] = deque(maxlen=100)

    def _purge_expired_map(self, store: dict[str, float]) -> None:
        now = time.time()
        expired = [k for k, ts in store.items() if (now - ts) > self.ttl_seconds]
        for k in expired:
            del store[k]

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
        detected_columns: list[str] | None = None,
        extra_columns: list[str] | None = None,
        trust_score: int | None = None,
        review_flag: str | None = None,
        source_check: str | None = None,
        mismatched_fields: list[dict[str, str]] | None = None,
        ambiguity_flags: list[str] | None = None,
    ) -> dict[str, Any]:
        self.total_actions += 1
        self.total_latency_ms += latency_ms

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
        ):
            self.caught_and_fixed += 1

        event = {
            "id": self.total_actions,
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
            "trust_score": trust_score,
            "review_flag": review_flag,
            "source_check": source_check,
            "mismatched_fields": mismatched_fields or [],
            "ambiguity_flags": ambiguity_flags or [],
            "latency_ms": round(latency_ms, 2),
        }
        self.events.appendleft(event)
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