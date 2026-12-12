# Research notes

## Candidate questions

1. What is the marginal latency and message-size cost of ML-DSA-65 in a fixed signed request profile?
2. What decisions change after adding structured action permissions, human approval, content inspection and rolling behaviour controls?
3. How stable are false-positive estimates across benign workloads with varied vocabulary and burst patterns?

## Hypotheses and evidence

- Signature size and primitive latency increase relative to Ed25519. Compare both on identical messages and report raw public SPKI and signature byte lengths.
- Action and role checks reduce inappropriate access in the synthetic matrix. Evaluate content checks and risk separately against preregistered outcomes before generalizing.
- Rule-based inspection is sensitive to wording and benign lookalikes. Build an independently labeled holdout with safe examples, report confidence intervals and publish the labeling criteria.

## Preliminary paper structure

1. Problem and workload model.
2. Related work in Zero Trust decision points, agent security gateways and post-quantum transport or request identity.
3. Trust boundaries, cryptographic bindings and decision semantics.
4. Experimental design and reproducibility.
5. Component costs, case results, error analysis and threats to validity.
6. Deployment limits, integration and future evaluations.

The matched benchmark rotates scenario and configuration order, separates threshold tuning from a fixed held-out fixture set, and includes three single-control ablations. Extend it with independently labeled workloads, a factorial design and matched disk-backed HTTP deployments under concurrency. See the [evaluation report](EVALUATION_REPORT.md).
