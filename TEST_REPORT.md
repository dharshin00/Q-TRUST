# Test report

## Automated checks

Final run on Node 24.16.0 passed all ten automated tests. The fixed laboratory test passed all 15 gateway cases.

Run `npm test` with Node 24.16 or later. The suite covers registration, key rotation, invalid signatures, deployment binding, replay, expiry, revocation, deny-by-default policy, schema enforcement, tool enable and disable, one-time approvals, content rules, memory integrity and restoration, mailbox authorization and expiry, quarantine, and audit verification.

The HTTP integration test starts an isolated server and reopens its SQLite database after restart. It verifies role restrictions, sign-in and session invalidation, signed request replay rejection, demo batch reuse, individual and full lab execution, alert acknowledgement, filtered event export, and persistence of audit, mailbox identity and the quarantine threshold. It directly checks the protected operation table before and after denied, pending and approved requests.

## Browser and Compose

Headless Chrome verified the illustrative walkthrough, sign-in, the five-agent workflow, network and registry, live signed allow and deny decisions, tool disable and re-enable, all 15 lab rows, the cryptographic laboratory, research and audit verification against Docker Compose. The narrow 390-pixel overview passed the horizontal overflow check and the collapsible navigation check. The healthy local service uses port 38741. Seven screenshots are available in the [screenshot index](docs/screenshots/README.md).

The initial Docker build failed because the non-root runtime user could not create the data directory. The image now creates it before switching users. The default desktop sandbox blocked the HTTP integration test's loopback connection. Running the test with loopback access succeeded.

## Scope

Fixtures use synthetic data and fixed scenarios. Browser verification used desktop headless Chromium. The project has no cross-browser, mobile-device, independent cryptographic conformance, sustained load or distributed deployment results.
