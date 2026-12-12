# Matched-stack evaluation

Run `node benchmarks/matched.mjs 30` from the project root. Add `--write` to update the dashboard's [raw results](benchmarks/results.json).

## Experimental design

All six configurations use the same signed-request gateway code, in-memory SQLite transaction, audit path, tool fixtures and per-episode identity enrollment. Each episode runs in a fresh database. Alternatives are constructed only by the offline evaluator. The HTTP server always uses the full production-path controls.

A uses Ed25519 with static per-role resource access. B uses Ed25519 with structured permission, action validation, replay protection, approvals and hard limits. Full Q-TRUST adds ML-DSA-65 identity, content inspection and behavioural scoring. Ablations individually remove content inspection, remove behavioural scoring, or swap only the signature algorithm. Common scaffolding, including audience and replay validation, remains in A for matching. The study isolates access-policy and signature choices within this common transport model.

Two tuning episodes with different denial preludes select the highest listed threshold among the candidates with the best accuracy. The selected threshold was **60**. Fourteen separate held-out episodes cover seven legitimate and seven adverse decisions. The 30 repetitions rotate scenario order and configuration order. They contribute timing samples over the same 14 episode definitions. This is a fixture-level holdout.

A blocking decision withholds the operation, which includes pending approval. Detection counts a denial, quarantine, or any indicator. False-positive rate therefore includes alerts on allowed legitimate traffic. The legitimate rejection rate is separately given by one minus acceptance.

## Recorded results

| Configuration | Blocking | Detection | False positives | Legitimate acceptance | Median / p95 | Serial requests/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Static | 28.6% | 28.6% | 0% | 100% | 0.579 / 1.378 ms | 1,403 |
| Zero Trust, classical | 57.1% | 42.9% | 0% | 100% | 0.569 / 1.641 ms | 1,314 |
| Q-TRUST | 100% | 85.7% | 28.6% | 85.7% | 1.696 / 3.942 ms | 502 |
| Without content rules | 71.4% | 57.1% | 14.3% | 100% | 1.688 / 4.540 ms | 487 |
| Without behavioural scoring | 85.7% | 71.4% | 14.3% | 85.7% | 1.541 / 3.841 ms | 536 |
| Ed25519 identity only | 100% | 85.7% | 28.6% | 85.7% | 0.594 / 1.528 ms | 1,278 |

Each configuration contributed 420 timed decisions. The full gateway blocked all seven adverse episodes. The approval-gated episode was withheld without triggering a detection. Content inspection rejected a benign quotation and detected two adverse content fixtures. Behavioural scoring detected the persistent-violations episode and flagged a moderate benign burst that still executed. Swapping the identity primitive alone did not change fixture outcomes.

The primitive microbenchmark measured median sign/verify of 0.052/0.144 ms for Ed25519 and 1.150/0.451 ms for ML-DSA-65. Signature sizes were 64 and 3,309 bytes, respectively. Public SPKIs were 44 and 1,974 bytes. The mailbox public ML-KEM-768 SPKI measured 1,206 bytes. The raw results include per-configuration authentication and policy medians.

## Limits

The recorded run used Windows x64, Node 24.16.0 and an Intel Core i5-13450HX. Request latency includes signing, verification, policy, audit and execution. It omits enrollment, the setup prefix, transport and client rendering. Throughput is the reciprocal of mean serial service time, with no concurrent HTTP or disk-backed load. The test cases use synthetic text and small fixed scenario families, and repeated trials do not establish field accuracy. The tuned threshold is an experimental setting. The deployment retains its own configurable threshold.
