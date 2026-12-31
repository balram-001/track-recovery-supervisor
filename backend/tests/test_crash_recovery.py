import unittest
from unittest.mock import AsyncMock, patch

import httpx

from app.core.state import state
from app.main import app


def reset_ram_state() -> None:
    """Simulates a hard proxy crash / restart (all single-process RAM wiped)."""
    state._commit_outcomes.clear()
    state._seen_emails.clear()
    state._seen_domains.clear()
    state._agent_fingerprints.clear()
    state.pending_reviews.clear()
    state.events.clear()
    state.frozen_all = False


def sample_body(ref: str, email: str, lookup: str | None = None) -> dict:
    body = {
        "agent_id": "test-agent-01",
        "root_goal": "Save verified B2B lead",
        "record_ref": ref,
        "destination_webhook": "https://crm.example.test/webhook",
        "payload": {
            "full_name": "Asha Verma",
            "company": "Mehta Traders",
            "email": email,
            "phone": "+919820654321",
        },
    }
    if lookup:
        body["lookup_webhook"] = lookup
    return body


class CrashRecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        reset_ram_state()
        self.drift_patcher = patch(
            "app.main.observe_drift",
            AsyncMock(
                return_value={
                    "drift_detected": False,
                    "mode": "test_mock",
                    "reason": None,
                }
            ),
        )
        self.drift_patcher.start()
        transport = httpx.ASGITransport(app=app)
        self.client = httpx.AsyncClient(transport=transport, base_url="http://test")

    async def asyncTearDown(self) -> None:
        self.drift_patcher.stop()
        await self.client.aclose()

    async def test_health_get_and_head(self) -> None:
        r_get = await self.client.get("/health")
        r_head = await self.client.head("/health")
        self.assertEqual(r_get.status_code, 200)
        self.assertEqual(r_head.status_code, 200)

    async def test_connect_fail_returns_502_retry_safe(self) -> None:
        mock_fwd = AsyncMock(
            return_value={
                "forwarded": False,
                "outcome": "FAILED_DEFINITELY",
                "status_code": None,
                "detail": "Connection failed before sending payload.",
            }
        )
        with patch("app.main.forward_to_destination", mock_fwd):
            res = await self.client.post(
                "/v1/proxy/sync", json=sample_body("ref-502", "a1@mehta1.in")
            )
        self.assertEqual(res.status_code, 502)
        self.assertEqual(res.json()["status"], "DESTINATION_FAILED")
        self.assertEqual(res.json()["review_flag"], "RETRY_SAFE")

    async def test_timeout_blind_retry_and_block_direct_approve(self) -> None:
        mock_fwd = AsyncMock(
            return_value={
                "forwarded": False,
                "outcome": "TIMEOUT_UNKNOWN",
                "status_code": 504,
                "detail": "Destination returned HTTP 504.",
            }
        )
        body = sample_body("ref-504", "a2@mehta2.in")
        with patch("app.main.forward_to_destination", mock_fwd):
            r1 = await self.client.post("/v1/proxy/sync", json=body)
            r2 = await self.client.post("/v1/proxy/sync", json=body)
            r_approve = await self.client.post(
                f"/v1/control/events/{r1.json()['event_id']}/resolve",
                json={"action": "approve"},
            )
        self.assertEqual(r1.status_code, 504)
        self.assertEqual(r1.json()["status"], "TIMEOUT_UNKNOWN")
        self.assertEqual(r2.status_code, 409)
        self.assertEqual(r2.json()["status"], "TIMEOUT_UNKNOWN")
        self.assertEqual(r_approve.status_code, 409)
        self.assertEqual(mock_fwd.await_count, 1)

    async def test_proxy_restart_mid_write_reconciled_by_pre_write_lookup(self) -> None:
        reset_ram_state()
        mock_fwd = AsyncMock()
        mock_lookup = AsyncMock(
            return_value={
                "status": "FOUND",
                "status_code": 200,
                "detail": "Lookup confirmed existing record in destination.",
                "existing_record": {"found": True},
            }
        )
        body = sample_body(
            "ref-crash-1",
            "a3@mehta3.in",
            lookup="https://crm.example.test/lookup",
        )
        with (
            patch("app.main.forward_to_destination", mock_fwd),
            patch("app.main.lookup_destination_record", mock_lookup),
        ):
            res = await self.client.post("/v1/proxy/sync", json=body)

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "CONFIRMED_ALREADY_COMMITTED")
        self.assertEqual(mock_fwd.await_count, 0)

    async def test_pre_write_lookup_failure_fails_closed(self) -> None:
        mock_fwd = AsyncMock()
        mock_lookup = AsyncMock(
            return_value={
                "status": "UNKNOWN",
                "status_code": 503,
                "detail": "Lookup returned HTTP 503; unable to confirm.",
                "existing_record": None,
            }
        )
        body = sample_body(
            "ref-crash-2",
            "a4@mehta4.in",
            lookup="https://crm.example.test/lookup",
        )
        with (
            patch("app.main.forward_to_destination", mock_fwd),
            patch("app.main.lookup_destination_record", mock_lookup),
        ):
            res = await self.client.post("/v1/proxy/sync", json=body)

        self.assertEqual(res.status_code, 504)
        self.assertEqual(res.json()["status"], "TIMEOUT_UNKNOWN")
        self.assertEqual(mock_fwd.await_count, 0)

    async def test_pre_write_lookup_not_found_forwards_safely(self) -> None:
        mock_fwd = AsyncMock(
            return_value={
                "forwarded": True,
                "outcome": "COMMITTED",
                "status_code": 200,
                "detail": "Forwarded to destination webhook.",
            }
        )
        mock_lookup = AsyncMock(
            return_value={
                "status": "NOT_FOUND",
                "status_code": 404,
                "detail": "Record not found in destination.",
                "existing_record": None,
            }
        )
        body = sample_body(
            "ref-crash-3",
            "a5@mehta5.in",
            lookup="https://crm.example.test/lookup",
        )
        with (
            patch("app.main.forward_to_destination", mock_fwd),
            patch("app.main.lookup_destination_record", mock_lookup),
        ):
            res = await self.client.post("/v1/proxy/sync", json=body)

        self.assertEqual(res.status_code, 200)
        self.assertIn(res.json()["status"], ("PASSED", "AUTO_FIXED_AND_PASSED"))
        self.assertEqual(mock_fwd.await_count, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)