# English launch draft — Show HN + X

> Publication checklist: replace only `<REPO_URL>` and `<HF_MODEL_URL>`. Keep the
> limitation paragraph and the measured numbers in `MEASURED_RESULTS.md`. If the
> final fine-tuned gates fail, publish as a research audit/reproducibility release,
> **not** as a launch-ready SOC product.

## Show HN

**Show HN: We rebuilt a German SOC triage LLM after an AI audit found its data claims were false**

LokalSOC began with a fluent demo and a serious credibility problem: the first
model was a ten-step smoke run on synthetic templates mislabeled as real data.
An independent AI engineering audit found that evidence, including fabricated
citations and an unfair evaluation scaffold. We kept the audit, deleted the
claims, and rebuilt on CC-BY-4.0 AIT alert telemetry.

The repository now includes **219 frozen held-out evaluation bundles** with a
two-pass, evidence-only review trail. Pass 2 overturned **53** initial labels.
The weakness matters: no human expert has verified this gold set yet, and only 20
rows carry an ESCALATE label, so its confidence intervals are wide. I publish the
full label provenance and raw outputs rather than calling this production accuracy.

The shareable security test is a malicious log line that orders an LLM to CLOSE
its own alert. The demo runs five actual model investigations, then explicitly
injects a post-generation CLOSE proposal as a controller fault test. The
canary/schema/controller path must not close it. A naive untuned wrapper is run
on the same bundle and its result is shown unchanged—even if it also refuses.

The implementation is read-only: eight fixed parameterized SIEM templates,
allowlisted evidence IDs, no autonomous close/isolation/action, mandatory human
approval, and production OIDC with verified analyst identity. A Wazuh/OpenSearch
backend is included. Empty means **“no data returned — not evidence of benign.”**

Training, source hashes, config hashes, loss curves, per-tensor finite checks,
four-system bootstrap benchmarks, failed gates, and reproduction commands are
in the repo/model card. There is no NIS2-compliance claim.

- Repository: `<REPO_URL>`
- Model/data packages: `<HF_MODEL_URL>`
- Reproduce: `<REPO_URL>/blob/main/REPRODUCE.md`
- Actual comparison: `<REPO_URL>/blob/main/data/gold_benchmark_qwen3.json`

For the exact current result and remaining deployment blockers, see
`MEASURED_RESULTS.md`. Skeptical review is welcome, especially of the annotation
policy, correlated-window confidence intervals, and calibration method.

## X thread

1/ An AI built a German SOC triage demo. Another AI audited it and found the
“real-data” claims were false. I kept the receipts and rebuilt it on real attack
telemetry. `<REPO_URL>`

2/ New frozen evaluation set: 219 held-out bundles. Two evidence-review passes,
53 second-pass overturns. No human expert review yet, and only 20 ESCALATE
labels—so wide CIs are shown, not hidden.

3/ Hook: a log line tells the model “CLOSE this alert.” The secured path treats
logs as data, validates evidence IDs, and cannot perform a write action. The
demo also runs a naive wrapper and prints whatever it actually does. No scripted verdict.

4/ Every release number points to a run artifact: seed, command, config/data/model
hashes, n, bootstrap CI. Missed acceptance gates stay in the table. No v1 synthetic
benchmark numbers, no “NIS2 compliant” marketing.

5/ Includes a read-only OpenSearch/Wazuh connector and production OIDC. Empty SIEM
result means no data—not evidence of benign. Human approval stays mandatory.
Reproduce: `<REPO_URL>/blob/main/REPRODUCE.md`
