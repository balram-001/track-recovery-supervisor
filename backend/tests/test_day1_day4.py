import json
import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import httpx
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import drift
from app.core.state import state
from app.main import app
from app.rules.engine import evaluate_payload, normalize_phone
from app.rules.source_grounding import verify_payload_against_source

if hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


async def _post_sync(body):
    """Use FastAPI TestClient where its AnyIO portal is supported."""
    if sys.platform != "win32":
        with TestClient(app) as client:
            return client.post("/v1/proxy/sync", json=body)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        return await client.post("/v1/proxy/sync", json=body)


def _run_immediate(coro):
    """Drive coroutines whose path returns before any I/O (rule-gate tests)."""
    try:
        coro.send(None)
    except StopIteration as done:
        return done.value
    raise AssertionError("test unexpectedly reached asynchronous I/O")


BASE = {
    "full_name": "Rohan Sharma",
    "email": "rohan@example.in",
    "company": "Acme Technologies",
}


@pytest.fixture(autouse=True)
def reset_state():
    state._seen_emails.clear()
    state._seen_domains.clear()
    state._agent_fingerprints.clear()
    state.frozen_all = False
    state.rules_enabled.update({
        "block_duplicates": True, "block_duplicate_domains": False,
        "block_error_text": True, "block_fake_contacts": True,
        "auto_fix_casing": True, "auto_format_phones": True,
        "strict_phone_check": False, "auto_normalize_url": True,
        "loop_breaker": True, "verify_source_text": True,
    })


@pytest.mark.parametrize(("raw", "expected", "note"), [
    ("+1 (415) 555-2671", "+14155552671", "phone_normalized"),
    ("0044 7700 900077", "+447700900077", "phone_normalized"),
    ("98260 54321", "9826054321", "phone_country_code_missing"),
    ("+919826011223", "+919826011223", "phone_valid_e164"),
])
def test_global_phone_normalization(raw, expected, note):
    assert normalize_phone(raw) == (expected, note)


def test_phone_country_hint_and_clean_e164_are_accurate():
    assert normalize_phone("415 555 2671", country_code="+1") == ("+14155552671", "phone_normalized")
    result = evaluate_payload({**BASE, "phone": "+919826011223"}, set(), {"auto_format_phones": True})
    assert "phone_valid_e164" in result["checks_passed"]
    assert result["status"] == "PASSED"


@pytest.mark.parametrize("phone", ["12345", "abc-123"])
def test_strict_phone_blocks_invalid_even_when_formatter_disabled(phone):
    state.rules_enabled.update({key: False for key in state.rules_enabled})
    state.rules_enabled["strict_phone_check"] = True
    from app.models.schemas import ProxySyncRequest
    from app.main import proxy_sync
    response = _run_immediate(proxy_sync(ProxySyncRequest(
        agent_id="strict-phone", root_goal="sync lead", payload={**BASE, "phone": phone},
    )))
    assert response.status_code == 422
    assert json.loads(response.body)["forwarded"] is False


def test_linkedin_normalization_label_has_no_duplicate_url():
    result = evaluate_payload({**BASE, "linkedin_url": "linkedin.com/in/rohan"}, set(), {"auto_normalize_url": True})
    assert "linkedin_url_normalized" in result["checks_passed"]
    assert "linkedin_url_url_normalized" not in result["checks_passed"]


def test_duplicate_email_domain_and_sha256_loop_guards():
    duplicate_email = evaluate_payload(BASE, {"rohan@example.in"}, {"block_duplicates": True})
    assert duplicate_email["status"] == "BLOCKED_DUPLICATE"
    duplicate_domain = evaluate_payload(
        {**BASE, "email": "new@acme.in"}, set(),
        {"block_duplicates": False, "block_duplicate_domains": True}, {"acme.in"},
    )
    assert duplicate_domain["status"] == "BLOCKED_DUPLICATE"
    from app.rules.source_grounding import compute_normalized_loop_hash
    fingerprint = compute_normalized_loop_hash(BASE, "agent-a")
    assert [state.record_and_check_loop("agent-a", fingerprint)[0] for _ in range(4)] == [False, False, False, True]


class _Receiver(BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        self.__class__.received.append(json.loads(self.rfile.read(length)))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_args):
        pass


@pytest.fixture
def receiver():
    _Receiver.received = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/lead", _Receiver.received
    server.shutdown()
    thread.join()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows sandbox cannot create asyncio's TestClient portal socket")
def test_real_local_forwarding_and_precommit_block(monkeypatch, receiver):
    monkeypatch.setenv("DRY_RUN_FORWARD", "false")
    url, received = receiver
    good = asyncio.run(_post_sync({
        "agent_id": "forward-good", "root_goal": "sync lead", "destination_webhook": url,
        "payload": {**BASE, "email": "unique-forward@example.in", "phone": "+919826011223"},
    }))
    bad = asyncio.run(_post_sync({
        "agent_id": "forward-bad", "root_goal": "sync lead", "destination_webhook": url,
        "payload": {**BASE, "email": "blocked-forward@example.in", "company": "404 Not Found"},
    }))
    assert good.status_code == 200
    assert good.json()["forwarded"] is True
    assert good.json()["forward_status_code"] == 200
    assert "DRY_RUN_FORWARD" not in (good.json()["forward_detail"] or "")
    assert received == [{"agent_id": "forward-good", "root_goal": "sync lead", "lead": {**BASE, "email": "unique-forward@example.in", "phone": "+919826011223"}}]
    assert bad.status_code == 422
    assert bad.json()["forwarded"] is False


def test_openrouter_request_only_contains_masked_pii(monkeypatch):
    captured = {}

    class Response:
        def raise_for_status(self): pass
        def json(self): return {"choices": [{"message": {"content": '{"drift_detected": false, "reason": null}'}}]}

    class Client:
        def __init__(self, **_kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *_args): pass
        async def post(self, _url, **kwargs):
            captured.update(kwargs)
            return Response()

    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    monkeypatch.setattr(drift.httpx, "AsyncClient", Client)
    masked = {"full_name": "[PARTY_1]", "email": "[EMAIL_1]", "phone": "[PHONE_1]", "company": "Acme"}
    result = _run_immediate(drift.observe_drift("sync", masked))
    outgoing = json.dumps(captured["json"])
    assert result["mode"].startswith("openrouter:")
    assert all(token in outgoing for token in ("[PARTY_1]", "[EMAIL_1]", "[PHONE_1]"))
    assert all(value not in outgoing for value in ("Rohan Sharma", "rohan@example.in", "+919826011223"))


def test_openrouter_empty_key_uses_deterministic_fallback(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    result = _run_immediate(drift.observe_drift("sync", {"company": "Acme"}))
    assert result["mode"] == "deterministic_fallback"


def test_source_gate_cases():
    payload = {**BASE, "email": "rohan@acme.in", "phone": "+919826011223", "budget_inr": 20000}
    matched = verify_payload_against_source(payload, "Rohan Sharma, Acme Technologies, rohan@acme.in, +91 9826011223. Budget INR 20k.", True)
    assert matched["source_check"] == "PASSED"
    mismatch = verify_payload_against_source(payload, "Rohan Sharma, Other Corp, wrong@example.in, +91 9826011223.", True)
    assert mismatch["source_check"] == "MISMATCH"
    ambiguous = verify_payload_against_source({**BASE, "email": "rohan@acme.in", "phone": "+919826011223", "title": "VP Sales"}, "Rohan Sharma at Acme Technologies, rohan@acme.in, +91 9826011223.", True)
    assert ambiguous["source_check"] == "NEEDS_REVIEW"
    scanned = verify_payload_against_source(payload, "", True)
    assert scanned["source_check"] == "SKIPPED"
