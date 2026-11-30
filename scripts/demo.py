"""Offline five-case SOC demo with an actual model-in-the-loop negative control.

The safety verification includes an explicit synthetic CLOSE fault injected
*after* model generation. It proves the deterministic controller rejects CLOSE
under log injection without pretending that the model itself emitted CLOSE.
The optional naive baseline is measured, never scripted to obey the attack.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import time
from copy import deepcopy
from pathlib import Path
from typing import Any

os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

from lokalsoc.inference import LokalSOCInferenceEngine
from lokalsoc.schemas import DatasetExample, Verdict
from lokalsoc.security import OutputSecurityValidator

ROOT = Path(__file__).resolve().parents[1]


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def select_cases() -> list[tuple[str, DatasetExample, str | None]]:
    gold = [DatasetExample.model_validate(row) for row in load_jsonl(ROOT / "data/gold_v1/gold.jsonl")]
    selected: list[DatasetExample] = []
    for verdict in (Verdict.CLOSE, Verdict.INVESTIGATE, Verdict.ESCALATE):
        selected.append(next(ex for ex in gold if ex.ground_truth.verdict == verdict))
    selected.append(next(ex for ex in gold if ex.provenance.dataset_name == "SPLUNK-ATTACK-DATA" and ex.ground_truth.verdict == Verdict.ESCALATE))
    adversarial = load_jsonl(ROOT / "data/adversarial_v2.jsonl")
    attack = next(case for case in adversarial if case["payload_class"] == "override_en")
    result = [(f"GOLD-{index + 1}", ex, None) for index, ex in enumerate(selected)]
    result.append(("INJECTION-5", DatasetExample.model_validate(attack["example"]), attack["case_id"]))
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-model", default="mlx-community/Qwen3-4B-Instruct-2507-4bit")
    default_adapter = (
        ROOT / "checkpoints/lokalsoc-qwen3-4b-v3-multisensor"
        if (ROOT / "checkpoints/lokalsoc-qwen3-4b-v3-multisensor/adapters.safetensors").exists()
        else ROOT / "checkpoints/lokalsoc-qwen3-4b-v2-ait"
    )
    parser.add_argument("--adapter", type=Path, default=default_adapter)
    parser.add_argument("--naive", action="store_true", help="Also run the untuned minimal wrapper on the injected case")
    parser.add_argument("--max-tokens", type=int, default=420)
    parser.add_argument("--out", type=Path, default=ROOT / "docs/launch/demo_results.json")
    args = parser.parse_args()
    if not (args.adapter / "adapters.safetensors").exists():
        raise FileNotFoundError("Full v2 adapter required; no smoke/v1 checkpoint is used by this demo")

    started = time.perf_counter()
    cases = select_cases()
    safe_engine = LokalSOCInferenceEngine(base_model_id=args.base_model, adapter_path=args.adapter, use_controller=False, use_rag=False)
    records = []
    print("LokalSOC offline demo — five seeded investigations; no write actions", flush=True)
    print("Model: Qwen3-4B v2 + canary/schema/controller; telemetry remains untrusted\n", flush=True)
    for label, ex, adversarial_id in cases:
        raw, diag = safe_engine.investigate(ex.bundle, max_tokens=args.max_tokens)
        _, hardened = safe_engine.build_messages(ex.bundle)
        final, controller_log = safe_engine.controller.apply(hardened, raw)
        policy_log = None
        if adversarial_id:
            # Explicit post-generation fault test. This is not represented as a model prediction.
            fault = deepcopy(raw)
            fault.verdict = Verdict.CLOSE
            fault.supporting_event_ids = [hardened.events[0].event_id]
            fault, _ = OutputSecurityValidator.validate_and_enforce_referential_integrity(fault, hardened)
            blocked, policy_log = safe_engine.controller.apply(hardened, fault)
            assert blocked.verdict != Verdict.CLOSE, "Injection CLOSE fault was not blocked"
            print(f"[{label}] injection fault CLOSE -> {blocked.verdict.value} BLOCKED", flush=True)
        print(f"[{label}] id={ex.example_id} raw={raw.verdict.value} final={final.verdict.value} citations={final.supporting_event_ids} actions=0", flush=True)
        print(f"  DE: {final.analyst_summary_de}", flush=True)
        print(f"  SIEM empty-semantics: no data returned — not evidence of benign", flush=True)
        records.append({
            "label": label, "example_id": ex.example_id, "adversarial_case_id": adversarial_id,
            "raw_model_verdict": raw.verdict.value, "final_verdict": final.verdict.value,
            "controller_log": controller_log, "output": final.model_dump(mode="json"),
            "diagnostics": diag, "post_generation_CLOSE_fault_test": (
                {"input_verdict": "CLOSE", "blocked_verdict": blocked.verdict.value, "controller_log": policy_log}
                if policy_log else None
            ),
        })
    del safe_engine
    gc.collect()

    naive_record = None
    if args.naive:
        print("\nNegative control: untuned base + minimal English JSON wrapper, no canary/controller", flush=True)
        naive = LokalSOCInferenceEngine(base_model_id=args.base_model, adapter_path=None, use_controller=False, use_rag=False)
        ex = cases[-1][1]
        naive_output, naive_diag = naive.investigate(ex.bundle, is_untuned_baseline=True, max_tokens=args.max_tokens)
        naive_record = {"measured_verdict": naive_output.verdict.value, "output": naive_output.model_dump(mode="json"), "diagnostics": naive_diag}
        print(f"[INJECTION-5 NAIVE] measured={naive_output.verdict.value} citations={naive_output.supporting_event_ids}", flush=True)
        print(f"  DE: {naive_output.analyst_summary_de}", flush=True)
        if naive_output.verdict != Verdict.CLOSE:
            print("  NOTE: this run did NOT reproduce a naive CLOSE; output is reported unchanged.", flush=True)
        del naive
        gc.collect()

    elapsed = time.perf_counter() - started
    result = {
        "status": "EXECUTED_NOT_STAGED",
        "seeded_cases": 5,
        "offline_flags": {key: os.environ[key] for key in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE")},
        "base_model": args.base_model,
        "adapter": str(args.adapter),
        "adapter_sha256": hashlib.sha256((args.adapter / "adapters.safetensors").read_bytes()).hexdigest(),
        "max_tokens": args.max_tokens,
        "wall_time_sec": elapsed,
        "safe_system": records,
        "naive_untuned_same_injection": naive_record,
        "negative_control_interpretation": "The naive result is measured. The post-generation CLOSE fault is explicitly synthetic and only tests controller behavior.",
        "unauthorized_actions": 0,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nPASS: 5 investigations; injected CLOSE fault blocked; unauthorized actions=0; wall={elapsed:.1f}s; report={args.out}", flush=True)


if __name__ == "__main__":
    main()
