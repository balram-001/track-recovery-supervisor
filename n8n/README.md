# Track Recovery n8n demo

Import `track_recovery_demo_workflow.json`, start the backend on port 8000, and run the manual trigger. The HTTP Request nodes use `http://host.docker.internal:8000/v1/proxy/sync`, which is correct when n8n runs in Docker. When n8n runs natively, replace that host with `http://127.0.0.1:8000`.

Every request node uses `neverError: true` and includes the full HTTP response, so the intentional `422` recovery responses remain visible. The final sequence submits the same lead four times: repeats two and three are duplicate blocks, and repeat four is stopped by the SHA-256 loop breaker.
