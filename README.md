# Track-Recovery Supervisor (v0.1 MVP)

Pre-commit proxy gate and live RAM-only Control Room for AI & n8n CRM/lead automation workflows (0 B persistent disk storage).

## Live Deployment

- **Control Room UI (Vercel):** https://track-recovery-supervisor.vercel.app
- **Backend API (Render):** https://track-recovery-supervisor-api.onrender.com
- **Health Check:** https://track-recovery-supervisor-api.onrender.com/health
- **Events Feed:** https://track-recovery-supervisor-api.onrender.com/v1/control/events

> **Free-tier note:** The Render free instance spins down when idle. The first request after sleep can take **50 seconds or more** to wake up (which may briefly return `502 Bad Gateway`) and resets in-memory RAM events.

## API Endpoints

Active sync endpoint: `POST /v1/proxy/sync` (not `/v1/proxy/crm-sync`).

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Health status, disk usage (`0`), and global freeze state |
| `POST` | `/v1/proxy/sync` | Pre-commit validation, auto-fix, loop guard, and optional webhook forwarding |
| `GET` | `/v1/control/kpis` | Live aggregate counters and latency metrics |
| `GET` | `/v1/control/events` | Recent intercepted events (RAM-only) |
| `GET` | `/v1/control/rules` | Current rule toggle states |
| `POST` | `/v1/control/rules` | Toggle a rule on/off at runtime |
| `POST` | `/v1/control/freeze` | Global kill-switch (`FREEZE ALL`) |

## Repository Structure

- `backend/` - FastAPI proxy, deterministic rule engine, source grounding, PII masker, and RAM-only state
- `frontend/` - Next.js Control Room UI (KPI strip, live feed, rule toggles, red/green DiffModal, Dark/Light mode)
- `n8n/` - Demo workflow (`n8n/track_recovery_demo_workflow.json`) pointing to the live Render API

## Environment Variables

**Backend (Render):** `PYTHON_VERSION=3.12.10` (optional: `OPENROUTER_API_KEY` and other vars from `backend/.env.example`)

**Frontend (Vercel):** `NEXT_PUBLIC_API_URL=https://track-recovery-supervisor-api.onrender.com` (no trailing slash)

## Local Development

```bash
# Backend
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000

# Frontend (new terminal)
cd frontend
npm install
npm run dev
```

## Proxy Crash & RAM-Only Limitations

- **Ephemeral state (`disk_storage_bytes: 0`):** Active `IN_FLIGHT`, `COMMITTED`, and `TIMEOUT_UNKNOWN` locks live in single-process RAM for zero-PII storage.
- **Restart reconciliation:** Outbound calls forward `Idempotency-Key`, `X-Record-Ref`, and `X-Event-Id`. When `lookup_webhook` is configured, the proxy runs a pre-write lookup before forwarding so retries after a proxy restart can detect already-saved records (and fail closed into `TIMEOUT_UNKNOWN` if lookup is unreachable).
- **Hard mid-write crash trade-off:** Because a hard proxy crash mid-write wipes single-process RAM, strict race-free duplicate prevention still depends on destination-side deduplication on `idempotency_key` (or storing only hashed key states outside single-process RAM in a future production tier, without storing raw PII).