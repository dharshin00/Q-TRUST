# Security and operating assumptions

Run on a trusted workstation using synthetic data. Use the default loopback binding outside containers. Restrict data-directory permissions and protect backups. On Windows, apply suitable filesystem ACLs to the data directory. Keep the environment password out of version control. Agents need a trusted path to the audience identifier and their registered fingerprint. Separate each client's private key from the enrollment API.

The demo generates ephemeral signing keys for one active demonstration batch per process and reuses the batch until expiry. Registry and audit records persist after the corresponding demo signers are gone. The gateway uses persistent local HMAC and mailbox keys. Application restart invalidates bearer sessions. Releasing quarantine immediately can lead to re-quarantine while the same activity remains in the rolling window.

Review a sensitive request through a trusted workflow before authorizing its digest. The operator console displays approval metadata and avoids persisting plaintext operation input in the audit log. The simulated operation records only an ID, tool, agent and timestamp.

The local hash chain is tamper-evident against isolated changes. An administrator with write access can rebuild the chain, replace the database or truncate its tail. Preserve the latest verified count and head independently. A database snapshot can also roll back nonce and version state.

The content rules and redaction patterns cover a small collection of indicators. Memory provenance supports accountability and integrity checks. Semantic accuracy requires independent validation. Current risk scoring considers verified request velocity, repeated denials and peer fanout. Unverified attempts are recorded for operator review.

The demonstration uses HTTP on loopback, SQLite, an operator credential and an optional separate analyst credential. Both roles have process-local bearer sessions. Analyst access includes event metadata and structured exports. Review those exports before sharing externally. Individual operator identities, MFA, federation, SIEM forwarding, external secret custody, shared session storage, durable retention policies and independently anchored checkpoints require additional integration. Standardized algorithm names describe the primitives in use. The application makes no cryptographic-module validation or compliance claim.
