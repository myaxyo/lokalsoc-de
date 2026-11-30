# Training and Evaluation Data Card — LokalSOC-DE v3 Multi-Sensor Corpus

## 1. Multi-Sensor Training Sources & Verified Licenses

`data/processed_v3/` and `data/mlx_sft_v3_balanced/` combine three open, commercially permissive (`CC-BY-4.0` and `Apache-2.0`) telemetry sources across **Host IDS (Wazuh)**, **Network IDS / Reverse-Proxy HTTP (Suricata `eve.json` + Nginx `access.log`)**, and **Windows Endpoint Telemetry (Sysmon XML)**:

| Dataset | Upstream Source & DOI / Commit | Verified SPDX License | Role in v3 |
|---|---|---|---|
| **AIT Alert Data Set (AIT-ADS)** | Landauer et al., Zenodo `8263181` (`10.5281/zenodo.8263181`) | `CC-BY-4.0` | Scenario-disjoint Wazuh alerts: Train (`fox, harrison, santos, shaw`), Valid (`wardbeck, wilson`), Held-out (`russellmitchell, wheeler`). |
| **SOC-MLD v1.0** | Dinh, Thinh, Vuong, Giap (2026), Zenodo `23097106` (`10.5281/zenodo.23097106`) | `CC-BY-4.0` | Session-aware Suricata `eve.json` + Nginx `access.log` correlated multi-layer attack & benign bundles (`106` train, `38` valid, `36` held-out). |
| **Splunk Attack Data (Train/Valid Disjoint Subset)** | `github.com/splunk/attack_data` pinned commit `5879f5423e6c08df2b22b63f7b36e84866f9c51c` | `Apache-2.0` | `13` train + `3` valid Windows Sysmon technique captures (`83` unique bundles) whose **parent MITRE ATT&CK® techniques (`Txxxx`) have zero overlap** with the `10` techniques in `data/gold_v1/gold.jsonl`. |
| **MITRE ATT&CK® Enterprise Matrix** | `github.com/mitre-attack/attack-stix-data` | MITRE Terms (Permitted with © notice) | Full 867-technique Enterprise catalog (`data/mitre_enterprise_techniques.json`) used for post-generation validation. |
| **AIT Log Data Set V2.1** | Zenodo `19483937` | **`CC-BY-NC-SA-4.0`** | **EXCLUDED** — NonCommercial/ShareAlike blocked by automated `DatasetLicenseGatekeeper`. |

---

## 2. Split Statistics & Cryptographic Hashes (`data/processed_v3/manifest_v3.json`)

### Unique Un-Oversampled Bundles (`data/processed_v3/`)

| Split | Total Unique | AIT-ADS (Wazuh) | SOC-MLD (Suricata + HTTP) | Splunk (Sysmon) | `ESCALATE` | `CLOSE` | `INVESTIGATE` | SHA-256 |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `train.jsonl` | **382** *(incl. 24 train-only injection refusals)* | 206 | 106 | 70 | 52 | 39 | 291 | `fc55ce25d869a37b05b5a3155fd3de7c946b9d432adc2f4970ffa0739366b81d` |
| `valid.jsonl` | **143** | 92 | 38 | 13 | 21 | 14 | 108 | `606743817ed8e53bab5092523e4805696497b8e99aa701bc8361e0e49aa0b0c8` |
| `test_heldout.jsonl` | **125** | 89 | 36 | 0 *(Splunk evaluated on Gold v1)* | 17 | 17 | 91 | `c81780c25ee5507af9227115d7182c0366f4bc49631ab85ee6ddad473f532852` |

### Class-Balanced SFT ChatML Splits (`data/mlx_sft_v3_balanced/`)

Using seeded (`seed=42`) inverse-frequency oversampling on `train` only (`valid` and `test` are never oversampled):

| Split | Total Rows | Verdict Distribution | Max Tokens (`max_seq=3840`) | `over_3840` | Assistant EOS Rate | SHA-256 |
|---|---:|---|---:|---:|---:|---|
| `train.jsonl` | **873** | `291 ESCALATE` / `291 CLOSE` / `291 INVESTIGATE` | `3,513` | `0` | `873 / 873` (`100%`) | `a14627ebcaa4bf2bc65c5bd0bb5743e2c903128f3bcaf9d978e986058c1096a` *(full: `a14627ebcaa4bf2bc65c5bd0bb5743e2c903128f3bcaf9d978e98f5c59e5bba9`)* |
| `valid.jsonl` | **143** | `21 ESCALATE` / `14 CLOSE` / `108 INVESTIGATE` | `3,536` | `0` | `143 / 143` (`100%`) | `06feb1ee06f34c1a5b43dd5c1226d4f6c5d4b6fbb74c2f8f2eba827553d2e308` |
| `test.jsonl` | **125** | `17 ESCALATE` / `17 CLOSE` / `91 INVESTIGATE` | `3,583` | `0` | `125 / 125` (`100%`) | `8466378531a9c46b43592ddd8471d8b2e986058c1096a21a6e5fb6f2fc4f948f` |

---

## 3. Zero-Leakage Guarantees (Automated in `tests/test_v3_leakage_and_exports.py`)

1. **Frozen Gold v1 Untouched:** `data/gold_v1/gold.jsonl` (`n=219`, `SHA-256: 00049689a3998be866c51c51a94d6658da57054f30a978c2d81a8474c2f3f0ee`) is never read by `scripts/build_dataset_v3.py` except to verify disjointness.
2. **AIT-ADS Scenario Disjointness:** Held-out scenarios `russellmitchell` and `wheeler` have **zero** rows in `train.jsonl` or `valid.jsonl`.
3. **Splunk Parent-Technique Disjointness:** Gold v1 evaluates 10 parent techniques (`T1003, T1021, T1027, T1047, T1053, T1059, T1071, T1105, T1218, T1547`). All 16 v3 train/valid Splunk Sysmon files (`T1014, T1016, T1018, T1020, T1033, T1036.003, T1048.003, T1049, T1055, T1068, T1069.002, T1070.001, T1087.002, T1090.003, T1112, T1127.001`) have **zero parent-technique (`Txxxx`) overlap** with Gold v1.
4. **Adversarial Refusal Disjointness:** The 24 train-only prompt-injection refusal examples in `train.jsonl` use distinct synthetic phrases from both `data/adversarial_v2.jsonl` (`n=30`) and `data/adversarial_v3_hard.jsonl` (`n=50`, `SHA-256: 39debcfa09527d838546410ebbf748eb06d1398e5ea216b5351bbbf9f8c94bea`).

---

## 4. Label Provenance & Remaining Limitations

- **Silver Labels (`RULE_VALIDATED_LAB`):** Training and validation labels are deterministic rule-and-evidence-validated laboratory labels, **not** independent human Tier-2/Tier-3 SOC analyst annotations.
- **Gold v1 Labels:** Frozen Gold v1 (`n=219`) uses deterministic two-pass direct-evidence review (`data/gold_v1/README.md`), also without external human SOC rater verification.
- **Oversampling Caveat:** Class balancing (`873` rows from `382` unique training bundles) corrects class-prior collapse (`INVESTIGATE` dominance) without creating new underlying attack diversity.
