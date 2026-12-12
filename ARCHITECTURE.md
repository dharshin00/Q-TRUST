# Architecture

```mermaid
flowchart LR
  A[Agent signer] -->|Signed request| G
  B[Operator browser] -->|Bearer session| H[HTTP operator API]
  H -->|Enroll, rotate, review| G
  G[Gateway enforcement] --> I[Identity and nonce verification]
  G --> P[Pure policy decision]
  G --> D[Behaviour and content checks]
  G --> T[Allowlisted tool broker]
  G --> M[Memory and mailbox]
  G --> S[(SQLite audit and state)]
  T --> F[Synthetic data and simulated operations]
  M --> S
  H --> S
```

The operator API is the trust bootstrap. The operator independently checks agent ownership and its public-key fingerprint before enrollment. Registration assigns a server-side role and credential expiry. A client signer binds the agent, deployment audience, public-key fingerprint, action, resource, timestamp, nonce and SHA-256 payload digest to the versioned request. The payload encoding is deterministic JSON with sorted object keys and is scoped to the accepted request profile. Each deployment has its own persisted audience. Signatures use ML-DSA-65. The nonce is reserved within the same database transaction as the decision and protected write.

The policy module evaluates agent role, action, resource, schema and peer attributes. The gateway additionally checks active status, expiry, request freshness, durable replay state, rate, risk, content and one-use approval state. Explicit permission denials take precedence over behavioural heuristics. The broker exposes six fixed actions with synthetic resources. The same transaction records the outcome and simulated resource state. Tool results and memory are marked as untrusted where they contain text.

Operators can suspend or restore the availability of a tool. These changes apply to the next request and are recorded in the audit chain. Role and action grants remain defined in the policy source.

Memory is namespaced by authenticated agent ID. Writes produce a version, provenance and HMAC over the owner, name, version, provenance and redacted content. Reads verify that HMAC and record integrity failures. Restoration verifies a previous version and appends a new version.

A sender signs the message submission to the gateway, which verifies and inspects the plaintext. The gateway uses ML-KEM-768 to establish a per-message shared key and derives an AES-256-GCM key using HKDF-SHA-256. It binds audience, sender, recipient, message ID and expiration. A gateway HMAC authenticates the persisted envelope. Only the authorized recipient can retrieve it through an authenticated request. The gateway retains the mailbox private key and can access plaintext. This is a mediated mailbox.

The audit store records structured decisions and lifecycle events without payloads. The local verifier recomputes each hash and validates chain continuity. Export the head and count through an independently trusted channel to detect full rewrites or truncation.

## Deployment boundaries

A single Node process serves the operator dashboard and API, with SQLite WAL persisted to disk. Browser sessions are process-local. We selected this deployment to verify post-quantum operations and localhost startup using the available runtime. The reference deployment uses one container and a persistent volume. TLS termination, central operator identity and distributed enforcement would require deployment-specific designs.
