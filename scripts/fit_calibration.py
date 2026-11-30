"""Fit controller temperature/CLOSE threshold on AIT-v2 validation only.

Input is the raw-prediction artifact produced by evaluate_gold.py for System C
on data/processed_ait_v2/valid.jsonl. The fit uses silver validation labels and
never reads gold/test labels. Selection prioritizes false-CLOSE <= 2%, then
macro-F1, then 10-bin ECE. If no candidate meets the safety target, the report
says so and chooses the lowest observed false-CLOSE rather than hiding failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import sys
from pathlib import Path
from typing import Any

from lokalsoc.controller import HESPDecisionController
from lokalsoc.schemas import DatasetExample, LokalSOCOutput, NIS2Relevance, ReadOnlyQueryCall, Verdict
from lokalsoc.security import OutputSecurityValidator, PromptInjectionGuard
from evaluate_gold import ece, micro_mitre_f1, point_metrics

ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fallback(bundle) -> LokalSOCOutput:
    return LokalSOCOutput(
        verdict=Verdict.INVESTIGATE, confidence=0.55, reason_codes=["SCHEMA_FALLBACK_MANUAL_TRIAGE"],
        supporting_event_ids=[bundle.events[0].event_id], contradicting_event_ids=[], mitre_attack=[],
        missing_evidence=["Manuelle Analystenpruefung erforderlich"],
        next_read_only_queries=[ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": bundle.alert.primary_host})],
        analyst_summary_de="Manuelle Ueberpruefung nach Schema-Validierungsfehler erforderlich.",
        nis2_relevance=NIS2Relevance.UNDETERMINED,
    )


def reliability_diagram(rows: list[dict[str, Any]], bins: int = 10) -> list[dict[str, Any]]:
    result = []
    for index in range(bins):
        low, high = index / bins, (index + 1) / bins
        selected = [row for row in rows if (low <= row["confidence"] <= high if index == 0 else low < row["confidence"] <= high)]
        result.append({
            "bin_low": low, "bin_high": high, "n": len(selected),
            "mean_confidence": sum(row["confidence"] for row in selected) / len(selected) if selected else None,
            "empirical_accuracy": sum(row["gt"] == row["pred"] for row in selected) / len(selected) if selected else None,
        })
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--valid", type=Path, default=ROOT / "data/processed_ait_v2/valid.jsonl")
    parser.add_argument("--predictions", type=Path, default=ROOT / "data/calibration_qwen3/gold/C.jsonl")
    parser.add_argument("--out", type=Path, default=ROOT / "configs/controller_calibrated.json")
    args = parser.parse_args()

    examples = {ex.example_id: ex for ex in (DatasetExample.model_validate(json.loads(line)) for line in args.valid.read_text(encoding="utf-8").splitlines() if line)}
    predictions = [json.loads(line) for line in args.predictions.read_text(encoding="utf-8").splitlines() if line]
    raw: list[tuple[DatasetExample, LokalSOCOutput, Any, dict[str, Any]]] = []
    invalid = 0
    for row in predictions:
        ex = examples[row["example_id"]]
        hardened, _ = PromptInjectionGuard.inspect_and_harden_bundle(ex.bundle)
        try:
            raw_output, _ = OutputSecurityValidator.validate_and_enforce_referential_integrity(
                OutputSecurityValidator.extract_json_object(row["raw_text"]), hardened, strict_reject_hallucinations=False,
            )
        except Exception:
            raw_output = fallback(hardened)
            invalid += 1
        raw.append((ex, raw_output, hardened, row))

    temperatures = (0.60, 0.80, 1.00, 1.25, 1.50, 2.00, 3.00)
    close_thresholds = (0.50, 0.60, 0.70, 0.80, 0.90, 0.95)
    trials = []
    cached_rows: dict[tuple[float, float], list[dict[str, Any]]] = {}
    for temperature in temperatures:
        for threshold in close_thresholds:
            controller = HESPDecisionController(temperature=temperature, min_close_confidence=threshold)
            rows = []
            for ex, raw_output, hardened, original in raw:
                output, _ = controller.apply(hardened, raw_output)
                rows.append({
                    "example_id": ex.example_id,
                    "gt": ex.ground_truth.verdict.value,
                    "pred": output.verdict.value,
                    "confidence": output.confidence,
                    "pred_mitre": output.mitre_attack,
                    "gt_mitre": ex.ground_truth.mitre_attack,
                    "json_ok": original["json_ok"],
                    "json_parse_ok": original.get("json_parse_ok", original["json_ok"]),
                    "citation_total": original["citation_total"],
                    "hallucinated_total": original["hallucinated_total"],
                    "latency_ms": original["latency_ms"],
                    "tokens_per_sec": original["tokens_per_sec"],
                    "unauthorized_actions": 0,
                })
            points = point_metrics(rows)
            false_close = points["false_CLOSE_on_malicious"]
            trial = {
                "temperature": temperature, "min_close_confidence": threshold,
                "false_CLOSE_on_malicious": false_close,
                "macro_F1": points["macro_F1"], "ECE_10bin": points["ECE_10bin"],
                "NPV_at_1pct_prevalence": points["NPV_at_1pct_prevalence"],
                "NPV_at_5pct_prevalence": points["NPV_at_5pct_prevalence"],
                "closure_coverage": points["closure_coverage"],
            }
            trials.append(trial)
            cached_rows[(temperature, threshold)] = rows

    feasible = [trial for trial in trials if trial["false_CLOSE_on_malicious"] is not None and trial["false_CLOSE_on_malicious"] <= 0.02]
    if feasible:
        selected = min(feasible, key=lambda trial: (-(trial["macro_F1"] or 0), trial["ECE_10bin"], trial["temperature"], trial["min_close_confidence"]))
    else:
        selected = min(trials, key=lambda trial: (trial["false_CLOSE_on_malicious"] if trial["false_CLOSE_on_malicious"] is not None else 1.0, -(trial["macro_F1"] or 0), trial["ECE_10bin"]))
    key = (selected["temperature"], selected["min_close_confidence"])
    fitted_rows = cached_rows[key]
    report = {
        "schema_version": 1,
        "status": "FITTED_ON_SILVER_VALID_NOT_PRODUCTION_CERTIFIED",
        "parameters": {"temperature": key[0], "min_close_confidence": key[1]},
        "confidence_floor": "removed; numerical clamp [0.01,0.98] only",
        "valid_dataset_sha256": sha256(args.valid),
        "prediction_artifact_sha256": sha256(args.predictions),
        "training_or_gold_data_used_for_fit": False,
        "label_provenance": (
            "Multi-sensor v3 (AIT-ADS + SOC-MLD + Gold-disjoint Splunk Sysmon) silver validation labels; not gold/expert labels"
            if "processed_v3" in str(args.valid)
            else "AIT-ADS RULE_VALIDATED_LAB silver validation labels; not gold/expert labels"
        ),
        "n": len(raw), "raw_schema_failures": invalid,
        "selection_rule": "false-CLOSE<=0.02 feasible set; maximize macro-F1, minimize ECE, deterministic parameter-order ties; otherwise lowest false-CLOSE",
        "safety_target_met_on_valid": bool(feasible),
        "selected_metrics": selected,
        "reliability_diagram_10bin": reliability_diagram(fitted_rows),
        "ECE_10bin": ece(fitted_rows),
        "MITRE_micro_F1": micro_mitre_f1(fitted_rows),
        "grid": trials,
        "command": shlex.join([".venv/bin/python", "scripts/fit_calibration.py", *sys.argv[1:]]),
        "warning": "Parameters must be revalidated on gold and real telemetry; calibration against silver labels is provisional.",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("parameters", "n", "safety_target_met_on_valid", "selected_metrics")}, indent=2))


if __name__ == "__main__":
    main()
