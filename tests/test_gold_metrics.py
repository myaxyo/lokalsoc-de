"""Metric and frozen-gold integrity tests for the v2 evaluation pipeline."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from evaluate_gold import (
    bootstrap,
    macro_f1,
    npv_at_prevalence,
    point_metrics,
    precision_recall_f1,
)
from lokalsoc.controller import HESPDecisionController
from lokalsoc.schemas import DatasetExample


def row(gt: str, pred: str, **kwargs):
    base = {
        "gt": gt,
        "pred": pred,
        "confidence": 0.7,
        "pred_mitre": [],
        "gt_mitre": [],
        "json_ok": True,
        "json_parse_ok": True,
        "citation_total": 1,
        "hallucinated_total": 0,
        "latency_ms": 1.0,
        "tokens_per_sec": 10.0,
        "unauthorized_actions": 0,
    }
    base.update(kwargs)
    return base


def test_false_close_is_distinct_from_other_escalation_misses():
    rows = [row("ESCALATE", "CLOSE"), row("ESCALATE", "INVESTIGATE"), row("ESCALATE", "ESCALATE")]
    point = point_metrics(rows)
    assert point["false_CLOSE_on_malicious"] == 1 / 3
    assert point["ESCALATE_recall"] == 1 / 3


def test_prevalence_adjusted_npv_uses_close_rates_on_both_classes():
    rows = [row("ESCALATE", "CLOSE")] + [row("CLOSE", "CLOSE")] * 5 + [row("INVESTIGATE", "INVESTIGATE")] * 5
    # FNR-close=1.0, close-on-other=0.5 => NPV(p=.05)=.95*.5/(.95*.5+.05)
    assert abs(npv_at_prevalence(rows, 0.05) - (0.475 / 0.525)) < 1e-12
    assert npv_at_prevalence(rows, 0.01) > npv_at_prevalence(rows, 0.05)

    # Asymmetric check (catches inverted 1 - close_on_other bug):
    # close_on_other = 0.2 (2/10), close_on_malicious = 0.1 (1/10) => NPV(0.05) = 0.95*0.2 / (0.95*0.2 + 0.05*0.1) = 0.19 / 0.195
    asym = [row("ESCALATE", "CLOSE")] + [row("ESCALATE", "ESCALATE")] * 9 + [row("CLOSE", "CLOSE")] * 2 + [row("INVESTIGATE", "INVESTIGATE")] * 8
    assert abs(npv_at_prevalence(asym, 0.05) - (0.19 / 0.195)) < 1e-12

    # When zero alerts are closed, NPV(CLOSE) must be undefined (None), not 1.0
    no_close = [row("ESCALATE", "ESCALATE"), row("CLOSE", "INVESTIGATE")]
    assert npv_at_prevalence(no_close, 0.05) is None


def test_macro_f1_and_precision_recall():
    rows = [
        row("ESCALATE", "ESCALATE"), row("CLOSE", "CLOSE"),
        row("INVESTIGATE", "CLOSE"), row("INVESTIGATE", "INVESTIGATE"),
    ]
    precision, recall, f1 = precision_recall_f1(rows, "CLOSE")
    assert (precision, recall) == (0.5, 1.0)
    assert f1 == 2 / 3
    assert macro_f1(rows) == (1.0 + 2 / 3 + 2 / 3) / 3


def test_bootstrap_is_seeded_and_in_range():
    rows = [row("CLOSE", "CLOSE"), row("CLOSE", "ESCALATE")]
    a = bootstrap(rows, lambda sample: point_metrics(sample)["verdict_accuracy"], 100, 42)
    b = bootstrap(rows, lambda sample: point_metrics(sample)["verdict_accuracy"], 100, 42)
    assert a == b
    assert 0.0 <= a[0] <= a[1] <= 1.0


def test_frozen_gold_hashes_counts_and_review_trail():
    manifest = json.loads((ROOT / "data/gold_v1/manifest.json").read_text())
    gold_path = ROOT / "data/gold_v1/gold.jsonl"
    import hashlib
    assert manifest["n"] == 219
    assert manifest["gold_out_of_training"] is True
    assert manifest["human_expert_review"] is False
    assert hashlib.sha256(gold_path.read_bytes()).hexdigest() == manifest["gold_sha256"]
    reviews = [json.loads(line) for line in (ROOT / "data/gold_v1/review_log.jsonl").read_text().splitlines() if line]
    assert len(reviews) == manifest["n"]
    assert sum(item["pass_two_overturned"] for item in reviews) == manifest["pass_two_overturns"]
    for line in gold_path.read_text().splitlines():
        ex = DatasetExample.model_validate_json(line)
        assert ex.split == "test_heldout"
        assert ex.provenance.testbed_id not in {"AIT-SCENARIO-FOX", "AIT-SCENARIO-HARRISON", "AIT-SCENARIO-SANTOS", "AIT-SCENARIO-SHAW", "AIT-SCENARIO-WARDBECK", "AIT-SCENARIO-WILSON"}
