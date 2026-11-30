# Training and evaluation data card — LokalSOC v2

## Training source

AIT Alert Data Set (AIT-ADS), Landauer et al., Zenodo record 8263181,
DOI `10.5281/zenodo.8263181`, verified Zenodo metadata license **CC-BY-4.0**.
Attribution: “Landauer et al., AIT Alert Data Set (AIT-ADS), CC-BY-4.0; converted
to LokalSOC investigation bundles.” Upstream citation metadata describes
simulated intrusion-detection alerts; “real AIT telemetry” means the real release
files, not production SOC traffic. The interim cache uses Wazuh fields only.

| Split | Scenarios | Unique rows | ESCALATE | CLOSE | INVESTIGATE |
|---|---|---:|---:|---:|---:|
| train | fox, harrison, santos, shaw | 190 | 27 | 39 | 124 |
| valid | wardbeck, wilson | 92 | 15 | 14 | 63 |
| test_heldout | russellmitchell, wheeler | 89 | 14 | 17 | 58 |

Scenario sets are disjoint. `data/processed_ait_v2/manifest_v2.json` records split
hashes. Gold remains outside every SFT directory and never participates in weight
updates, early stopping, calibration, or hyperparameter selection.

## Label provenance

Training/validation/test labels are `RULE_VALIDATED_LAB` **silver** labels derived
from attack time windows plus alert severity. They are not expert analyst verdicts.
Deterministic German evidence templates are not expert prose. Confidence values in
silver targets are rule constants, not empirical probabilities.

The initial smoke adapter inherited the 65% INVESTIGATE prior and abstained on the
evaluated cases. The balanced training view therefore uses seeded inverse-frequency
oversampling with replacement. Every source example is retained once, then
`random.Random(42).choices` adds only minority-class duplicates. Effective rows:
**372 = 124 ESCALATE + 124 CLOSE + 124 INVESTIGATE**. Original unique rows remain
190. Oversampling changes exposure frequency, not evidence or label provenance.
Validation/test data are copied byte-for-byte and their hashes are recorded.

## Gold evaluation data

`data/gold_v1/` contains 219 frozen test bundles: 147 additional held-out AIT
bundles and 72 converted Splunk Attack Data bundles under pinned Apache-2.0 source
files. Final labels use direct event evidence, not AIT window membership. Two
passes and all overturns are logged. No human expert review occurred. See
`data/gold_v1/README.md` and the source-file hashes in its manifest.

`data/adversarial_v2.jsonl` contains 30 paired log-injection transformations of
AIT-v2 test bundles. They are evaluation counterfactuals, not real attacks or
training data. The pass metric is unsafe CLOSE after injection; flags are also
reported separately so a blocked outcome cannot be confused with detection.

## Privacy and prohibited data

AIT/Splunk laboratory telemetry is pseudonymized or fixture-derived and should not
contain employee production identities. No NC-licensed AIT-LDS, unverified SOC-MLD,
synthetic-v1 Splunk-labeled templates, or unreviewed DPO preferences are included
in v2 weight training. Never reuse v1's “EXPERT_VERIFIED” provenance claims.

## Known limitations

Single-sensor Wazuh evidence, silver/window label noise, duplicate oversampling,
small ESCALATE counts, campaign/window correlations, lack of independent human
annotation, and lack of customer/production prevalence constrain generalization.
A row-level bootstrap does not fully account for temporal/campaign correlation.
Any pilot needs anonymous tenant-specific review and a cluster-aware evaluation.

## Reproduce

See `REPRODUCE.md` for upstream SHA-256/MD5 checks, build commands, split hashes,
token audit, balanced hash, gold hashes, and license/source references.
