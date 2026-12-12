# STRIDE threat model

| Surface | STRIDE | Implemented control | Residual risk |
| --- | --- | --- | --- |
| Identity | Spoofing, elevation | ML-DSA-65, pinned fingerprint, expiry, rotation and revocation | Operator enrollment mistakes and compromised client keys |
| Communication | Spoofing, tampering, disclosure | Signed ingress, peer checks, nonce protection, context-bound encrypted mailbox | Trusted gateway sees plaintext. Host compromise exposes keys. |
| Tools | Elevation, denial of service | Fixed operations, exact schemas, rolling limits and one-use approval | Global budget can affect other agents. Policies are code-defined. |
| Memory | Tampering, disclosure | Owner namespace, HMAC, redaction, versions and quarantine | Redaction is partial. Same-record rollback or deletion needs independent retention. |
| Policy | Elevation, tampering | Separate deterministic decision logic and default denial | Source or operator compromise can change effective policy. |
| Key storage | Disclosure, spoofing | Native API, client-held signer keys, restricted local gateway files | Backups and host administrators can read gateway keys. |
| Audit | Repudiation, tampering | Transactional event records, chain continuity and verification head | Independent checkpoints are needed to detect replacement or truncation. |
| Admin interface | Spoofing, elevation, denial of service | Scrypt verifiers, expiring bearer tokens, login cap, operator-only mutations, analyst reads and structured export | Shared credentials per local role, no MFA, process-local session loss at restart |
| Event export | Disclosure, tampering | Authenticated, allowlisted metadata, bounded export, CSV formula escaping | Agent identifiers and operational metadata can be sensitive |
| Demo signer | Spoofing, elevation | Operator-only, process-local enrolled demo keys and fixed synthetic payloads; signed gateway evaluation for every call | Demo credentials live in the trusted process; historical identities remain in the registry |
| Untrusted content | Tampering, elevation | Transparent input and output inspection with independent tool policy | Novel phrasing, contextual false positives and semantic poisoning remain possible. |

## Standards crosswalk

- Per-request subject checks and explicit resource policies reflect resource-centric authorization in the August 2020 final edition of NIST SP 800-207. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final)
- The mailbox calls ML-KEM-768 and the agent registry verifies ML-DSA-65. Both standards were published in August 2024. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- Content inspection, least-privilege tools and explicit provenance address risks discussed in the 2026 OWASP LLM guidance and the 2026 Agentic Applications guidance. [OWASP LLM Top 10 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) [OWASP Agentic Applications 2026](https://genai.owasp.org/wp-content/uploads/2026/11/OWASP-Top-10-for-Agentic-Applications-2026-12.6-1-1.pdf)
- The MITRE ATLAS live catalog provides taxonomy context for prompt injection and poisoning. Technique IDs are omitted pending a version-pinned data crosswalk. [MITRE ATLAS](https://atlas.mitre.org/)
