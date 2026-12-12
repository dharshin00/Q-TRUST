# Portfolio materials

## Project description

Q-TRUST is a local agent authorization research prototype. It evaluates signed actions across five simulated agent roles and records an operator-visible decision trace. The prototype integrates native ML-DSA-65 request authentication, ML-KEM-768 mailbox encryption, deterministic authorization and auditable simulation workflows.

## Resume bullets

- Implemented a deny-by-default agent gateway with signed requests, key lifecycle controls, durable replay protection and one-use approvals.
- Built a five-agent synthetic environment with versioned memory, authenticated mailbox encryption and a verifiable audit chain.
- Measured three matched gateway configurations and three ablations on a synthetic holdout, including the false-positive cost of conservative content inspection.
- Built local operator and analyst workflows for signed request inspection, lifecycle changes, approvals, alert acknowledgement and structured event export.

## LinkedIn draft

I built Q-TRUST to study how signed agent identity, least-privilege permissions and explainable security decisions work together. The demo runs locally with synthetic data, provides five agent roles and lets an operator inspect the real gateway decisions. The repository includes reproducible comparisons and a threat model describing the trust boundaries.

## Two-minute walkthrough

- **0:00–0:25** Show the illustrative landing walkthrough, then sign in and run the five-agent workflow. Select a node in the network to open its identity.
- **0:25–0:55** In Live request inspection, select Finance and submit a permitted Financial Records read. Select the unauthorised-resource scenario and inspect the real signed denial.
- **0:55–1:25** Run an individual controlled lab check, then run the full suite and inspect the timing and controls.
- **1:25–2:00** Show cryptographic metadata and the research ablations. Explain why detection and blocking differ and point out the benign content rejection.

The [screenshot index](docs/screenshots/README.md) shows the running local prototype. Enterprise SSO and SIEM forwarding are outside the verified deployment.

## Interview questions

- **Where is trust established?** The operator enrolls verified public keys and assigns a role. The gateway verifies a domain-bound signature before checking policy.
- **How do you stop approval reuse?** The database transaction consumes an approval bound to identity, key, exact payload and operation.
- **What does mailbox encryption protect?** It authenticates and encrypts stored message envelopes. The gateway opens messages after verifying recipient access.
- **Which source files should I read?** Start with `backend/gateway.mjs`, `policies/control.mjs`, `security/crypto.mjs` and `backend/store.mjs`. The boundary diagram is in [Architecture](ARCHITECTURE.md).
