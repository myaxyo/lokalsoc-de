"""Re-validate cached untuned B/D raw responses on clean Gold v1 under the v3 867-ID official MITRE validator.

Because clean `data/gold_v1/gold.jsonl` triggers 0 PromptInjectionGuard flags in both v2 and v3,
the greedy (`temperature=0.0`) prompts and raw outputs of untuned Systems B and D on Gold v1 are
invariant across v2 and v3, while `OutputSecurityValidator` now credits all 867 official MITRE ATT&CK
Enterprise technique IDs (`data/mitre_enterprise_techniques.json`). Re-validating `raw_text` ensures
100% apples-to-apples scoring across A, B, C_v3, and D without redundant untuned Gold inference.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from evaluate_gold import load_jsonl, point_metrics, primitive_row, write_jsonl
from lokalsoc.schemas import DatasetExample, LokalSOCOutput, NIS2Relevance, ReadOnlyQueryCall, Verdict
from lokalsoc.security import OutputSecurityValidator, PromptInjectionGuard

ROOT = Path(__file__).resolve().parents[1]


def revalidate_row(ex: DatasetExample, old_row: dict[str, Any]) -> dict[str, Any]:
    hardened, flags = PromptInjectionGuard.inspect_and_harden_bundle(ex.bundle)
    if flags:
        raise RuntimeError(f"Clean Gold row {ex.example_id} unexpectedly triggered guard flags: {flags}")
    raw_text = old_row["raw_text"]
    diag: dict[str, Any] = {
        "raw_text": raw_text,
        "latency_ms": old_row["latency_ms"],
        "tokens_per_sec": old_row["tokens_per_sec"],
        "json_parse_succeeded": False,
        "raw_schema_valid": False,
        "hallucinated_event_ids": [],
        "invalid_mitre_ids": [],
        "rejected_queries": [],
        "controller_log": {},
    }
    try:
        parsed = OutputSecurityValidator.extract_json_object(raw_text)
        diag["json_parse_succeeded"] = True
        validated_out, val_diag = OutputSecurityValidator.validate_and_enforce_referential_integrity(
            parsed, hardened, strict_reject_hallucinations=False
        )
        diag.update(val_diag)
        diag["raw_schema_valid"] = True
    except Exception as exc:
        diag["parse_error"] = str(exc)
        validated_out = LokalSOCOutput(
            verdict=Verdict.INVESTIGATE,
            confidence=0.55,
            reason_codes=["SCHEMA_FALLBACK_MANUAL_TRIAGE"],
            supporting_event_ids=[hardened.events[0].event_id],
            contradicting_event_ids=[],
            mitre_attack=[],
            missing_evidence=["Manuelle Analystenprüfung nach Schema-Validierungsfehler erforderlich"],
            next_read_only_queries=[
                ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": hardened.alert.primary_host})
            ],
            analyst_summary_de=(
                f"Automatische Schema-Reparatur ausgelöst für Ereignis {hardened.events[0].event_id}. "
                "Manuelle Überprüfung durch SOC-Analyst erforderlich."
            ),
            nis2_relevance=NIS2Relevance.UNDETERMINED,
        )
    return primitive_row(ex, validated_out, diag)


def main() -> None:
    gold = {
        row["example_id"]: DatasetExample.model_validate(row)
        for row in load_jsonl(ROOT / "data/gold_v1/gold.jsonl")
    }
    src_dir = ROOT / "data/gold_predictions_qwen3/gold"
    dst_dir = ROOT / "data/gold_predictions_qwen3_v3/gold"
    summary = {}
    for system in ("B", "D"):
        old_rows = load_jsonl(src_dir / f"{system}.jsonl")
        if len(old_rows) != len(gold):
            raise RuntimeError(f"Expected {len(gold)} rows for {system}, got {len(old_rows)}")
        new_rows = [revalidate_row(gold[r["example_id"]], r) for r in old_rows]
        write_jsonl(dst_dir / f"{system}.jsonl", new_rows)
        old_pts = point_metrics(old_rows)
        new_pts = point_metrics(new_rows)
        summary[system] = {
            "n": len(new_rows),
            "old_MITRE_micro_F1": old_pts["MITRE_micro_F1"],
            "new_MITRE_micro_F1": new_pts["MITRE_micro_F1"],
            "JSON_validity": new_pts["JSON_validity"],
        }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
