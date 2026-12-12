# Q-TRUST

Q-TRUST is a local research prototype for continuous authorization of autonomous AI agent actions. Five deterministic agents exercise the same signed-request gateway used by enrolled clients. All tools and data are synthetic.

## Run locally

Use Node 24.16 or later with native ML-DSA-65 and ML-KEM-768 support. No npm packages or external services are required.

1. Copy `.env.example` to `.env` and supply a unique operator password of at least 16 characters. Optionally set a separate `QTRUST_ANALYST_PASSWORD` for read and export access.
2. Run `npm start` from this directory. If port 8080 is occupied, set `QTRUST_PORT` in `.env`.
3. Open [the local dashboard](http://127.0.0.1:8080). Try the landing-page walkthrough, then launch the console and run **Run five-agent workflow** in **Security overview**.
4. Open **Live request inspection** to submit a signed request using a demonstration agent. Open **Controlled laboratory** to run one scenario or all 15.
5. Open **Audit verification** to verify the local event chain and inspect the checkpoint.

Alternatively, run `docker compose up --build --wait` with the same environment file. The Compose service binds only to IPv4 loopback and creates a named data volume. Use `docker compose stop` to stop the service while preserving data. When changing the port, open that port in the dashboard URL. The SQLite schema is initialized during application startup.

## Verify

```sh
npm test
node benchmarks/matched.mjs 30
```

The integration tests open a temporary loopback server. To rerun browser verification against a running deployment, set `QTRUST_CHROME` to a Chromium executable, `QTRUST_URL` to the deployment URL and `QTRUST_ADMIN_PASSWORD` in the invoking shell. Run `node scripts/browser-smoke.mjs`. It creates a temporary browser profile and runs a synthetic workflow in the target deployment.

Set `QTRUST_SCREENSHOTS=docs/screenshots` to capture the verified screens. Generate the dashboard's benchmark data with `node benchmarks/matched.mjs 30 --write`. Run portfolio captures on synthetic workspaces.

## Local console roles

The operator can enroll and manage agents, adjust tool availability and the quarantine threshold, acknowledge alerts, approve protected operations, and run controlled workflows. The analyst can inspect and export security events. Event exports apply the current filters, include up to 1,000 rows, and include only selected decision metadata. Each process keeps one active five-agent demonstration batch, reused until expiry. Restart or expiry begins a new batch on demand. Older identities and decisions remain in the registry and audit trail.

## Integrate an agent

1. Generate an ML-DSA-65 pair using `identity()` from `security/crypto.mjs`. Keep the private key on the agent and export the public SPKI with `publicBytes()`.
2. Enroll the public identity in **Agent registry**. Confirm the fingerprint against the SHA-256 digest of the DER SPKI. Obtain this deployment's audience from **Cryptographic laboratory** using the authenticated operator channel.
3. Construct the unsigned request with `agent`, `audience`, `fingerprint`, `action`, `resource`, `timestamp` (UTC epoch milliseconds), `nonce` (UUID recommended) and `payload` (an object of strings). For a finance records read, use `action: 'read'`, `resource: 'financials'` and `payload: {}`.
4. Call `signRequest(unsignedRequest, privateKey)` and POST JSON `{ "request": signedRequest }` to `/api/request`. The verified agent receives a decision and any permitted result. Each request needs a fresh nonce.
5. For `REQUIRE_APPROVAL`, retain the returned `approvalId`. After an operator reviews and approves the matching binding, sign a fresh request for the identical operation and submit `{ "request": signedRequest, "approvalId": approvalId }`.

## Project references

- [Architecture](ARCHITECTURE.md) and [STRIDE threat model](THREAT_MODEL.md)
- [Security boundaries and operating assumptions](SECURITY.md)
- [Verification report](TEST_REPORT.md) and [evaluation report](EVALUATION_REPORT.md)
- [Research notes](RESEARCH_NOTES.md) and [portfolio materials](PORTFOLIO.md)
- [Screenshot index](docs/screenshots/README.md)
