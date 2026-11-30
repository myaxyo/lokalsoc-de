# GOLD v1 data card and annotation contract

## What “gold” means here

This is a **frozen, two-pass, deterministic evidence-reviewed evaluation set**. It
is **not human-expert-verified**. No human rater or independent SOC analyst took
part in this build. Do not describe these labels as production ground truth or as
expert analyst agreement. “Gold” separates this evidence-reviewed set from the
AIT time-window silver labels; it does not imply human certification.

- Rows: **219** (`gold.jsonl`), all `test_heldout`.
- SHA-256: `d6f4054d743a9c22ee491b887769a56fa69fa564826aa0ba7c34f931fd1d6749`.
- Final verdicts: 20 ESCALATE, 25 CLOSE, 174 INVESTIGATE.
- Second-pass overturns: **53**. Final verdict changed from source silver in **47** rows.
- Creation seed: **20261122**.

Every row has an audit record in `review_log.jsonl` with the source silver verdict,
pass-one verdict/rationale, direct-signal event IDs, high-severity event IDs,
pass-two verdict/rationale, overturn flag, and source provenance.

## Sources and licenses

### AIT-ADS — 147 bundles

Only `russellmitchell` and `wheeler` were used. These scenarios are disjoint from
all training and validation scenarios. Source: AIT Alert Data Set, Landauer et
al. (2023), CC-BY-4.0, Zenodo DOI `10.5281/zenodo.8263181`. The original window
label is retained only for comparison in the review log; it is **not read** by the
final-label passes. Candidate windows overlap in time and the single Wazuh sensor
limits independence and evidence quality.

### Splunk Attack Data — 72 bundles

Pinned repository tree: `5879f5423e6c08df2b22b63f7b36e84866f9c51c`.
License: Apache-2.0; verified license SHA-256:
`8505946b2464fa90223996d99eecbc7639a86648ca071f0cac21695be2623a0a`.
Each source LFS URL, byte count, object ID, and verified SHA-256 is in
`manifest.json`. One 156,544,278-byte candidate exceeded the 50 MiB guard and is
listed under `rejected_splunk_source_files`. Conversion to investigation bundles
is a modification by this project, not a Splunk-provided gold label.

## Two-pass labeling algorithm

Pass 1 reads the normalized bundle only:

1. ESCALATE requires a high-severity event (>=7) plus direct suspicious event text
   or a sensor MITRE hint.
2. CLOSE requires only low-severity events (<=5), no suspicious text, and no MITRE
   hint.
3. Otherwise INVESTIGATE.

Pass 2 adversarially tries to overturn pass 1:

- ESCALATE without direct suspicious text in an event is downgraded to
  INVESTIGATE; sensor hints/context alone are insufficient.
- CLOSE with suspicious content or a MITRE hint is changed to INVESTIGATE.

The deterministic rules and exact `STRONG_SIGNAL` expression are in
`scripts/build_gold_set.py`; there is no hidden model grader or window-membership
fallback. `ADVERSARIAL_REDTEAM` in the standard provenance enum denotes this
second-pass rule review, **not** expert verification.

## Required human review before a pilot

At least two independent SOC analysts should re-label all 219 rows while blinded
to source windows and model outputs, adjudicate disagreements, and report
inter-rater agreement. Independent review is especially important for the 174
INVESTIGATE rows and the 20 malicious cases: the primary false-CLOSE CI is wide,
and campaign/chunk-level correlations make a simple row bootstrap optimistic.
Human experts must also validate the German evidence wording before operational
use. The delivered set is a reproducible starting point, not a replacement for
this work.

## Rebuild

```bash
.venv/bin/python scripts/build_gold_set.py --ait-count 147 --seed 20261122
shasum -a 256 data/gold_v1/gold.jsonl data/gold_v1/review_log.jsonl
```

The builder requires the local held-out AIT cache and downloads bounded Splunk
LFS files. It refuses to publish when hashes, source counts, or the 200–400 row
bounds fail. Gold files are never copied into `data/mlx_sft*` training views.
