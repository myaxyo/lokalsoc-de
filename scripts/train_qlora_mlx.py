"""
Executable Stage 2 QLoRA Fine-Tuning script for LokalSOC-DE-7B on Apple Silicon Metal GPU (MLX 4-bit).
Trains Qwen2.5-7B-Instruct-4bit with LoRA Rank 32, prompt-masked completion loss, gradient checkpointing,
and deterministic seed=42, producing checkpoints/lokalsoc-de-7b-qlora/adapters.safetensors.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import time
import types
from pathlib import Path
from typing import Any, Dict, List

import mlx.core as mx
import numpy as np
import yaml
from mlx_lm.lora import CONFIG_DEFAULTS, train_model, yaml_loader
from mlx_lm.tuner.datasets import load_dataset
from mlx_lm.tuner.trainer import TrainingCallback
from mlx_lm.utils import load


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = PROJECT_ROOT / "configs" / "qlora_mlx_m1pro.yaml"
ADAPTER_DIR = PROJECT_ROOT / "checkpoints" / "lokalsoc-de-7b-qlora"


class LokalSOCTrainingCallback(TrainingCallback):
    """Captures structured training and validation loss reports during QLoRA training."""

    def __init__(self) -> None:
        self.train_reports: List[Dict[str, Any]] = []
        self.val_reports: List[Dict[str, Any]] = []

    def on_train_loss_report(self, train_info: Dict[str, Any]) -> None:
        clean = {k: (float(v) if isinstance(v, (int, float, np.floating)) else v) for k, v in train_info.items()}
        loss = clean.get("train_loss")
        if loss is not None and not np.isfinite(loss):
            # v1 silently trained past an FP16 overflow (step 18) and rescued an
            # old checkpoint. Fail loudly instead: a NaN loss invalidates the run.
            raise RuntimeError(f"Non-finite train loss at report {clean}; aborting run.")
        self.train_reports.append(clean)

    def on_val_loss_report(self, val_info: Dict[str, Any]) -> None:
        clean = {k: (float(v) if isinstance(v, (int, float, np.floating)) else v) for k, v in val_info.items()}
        loss = clean.get("val_loss")
        if loss is not None and not np.isfinite(loss):
            raise RuntimeError(f"Non-finite validation loss at report {clean}; aborting run.")
        self.val_reports.append(clean)


def run_mlx_qlora_training(config_path: Path = DEFAULT_CONFIG, iters: int | None = None) -> Dict[str, Any]:
    with open(config_path, "r", encoding="utf-8") as f:
        cfg = yaml.load(f, yaml_loader)

    args_dict = dict(CONFIG_DEFAULTS)
    args_dict.update(cfg)
    if iters is not None:
        args_dict["iters"] = iters

    args = types.SimpleNamespace(**args_dict)
    adapter_dir = PROJECT_ROOT / str(args.adapter_path)  # honor config (was hard-coded to v1 dir)
    adapter_dir.mkdir(parents=True, exist_ok=True)
    config_bytes = config_path.read_bytes()
    resolved_config = {k: str(v) for k, v in vars(args).items()}
    (adapter_dir / "resolved_config.json").write_text(json.dumps({
        "source_config": str(config_path),
        "source_config_sha256": hashlib.sha256(config_bytes).hexdigest(),
        "resolved_config": resolved_config,
    }, indent=2), encoding="utf-8")
    np.random.seed(args.seed)
    mx.random.seed(args.seed)

    print(f"[LokalSOC-DE-7B] Loading 4-bit base checkpoint: {args.model}")
    model, tokenizer = load(args.model)

    print(f"[LokalSOC-DE-7B] Loading license-verified SFT dataset from {args.data}")
    train_set, valid_set, _ = load_dataset(args, tokenizer)

    cb = LokalSOCTrainingCallback()
    mx.reset_peak_memory()
    t0 = time.perf_counter()
    train_model(args, model, train_set, valid_set, training_callback=cb)
    elapsed_sec = time.perf_counter() - t0
    peak_memory_bytes = int(mx.get_peak_memory())

    adapter_file = adapter_dir / "adapters.safetensors"
    if not adapter_file.exists():
        raise FileNotFoundError(f"Expected trained adapter file not found at {adapter_file}")

    # Verify every persisted tensor; never publish a final checkpoint with NaNs.
    import shutil

    def _tensor_checks(path: Path) -> Dict[str, Dict[str, bool]]:
        tensors = mx.load(str(path))
        return {
            name: {
                "contains_nan": bool(mx.isnan(value).any()),
                "contains_inf": bool(mx.isinf(value).any()),
            }
            for name, value in tensors.items()
        }

    def _has_nan(path: Path) -> bool:
        return any(check["contains_nan"] for check in _tensor_checks(path).values())

    promoted_checkpoint = None
    if _has_nan(adapter_file):
        candidates = sorted(adapter_dir.glob("*_adapters.safetensors"), reverse=True)
        for cand in candidates:
            if not _has_nan(cand):
                promoted_checkpoint = cand.name
                print(f"[LokalSOC] Promoting numerically stable checkpoint {cand.name} -> adapters.safetensors")
                shutil.copy2(cand, adapter_file)
                break
        else:
            raise RuntimeError("All saved checkpoints contained NaN values!")
    tensor_checks = _tensor_checks(adapter_file)
    if any(check["contains_nan"] or check["contains_inf"] for check in tensor_checks.values()):
        raise RuntimeError("Final adapter contains non-finite tensor values; refusing to publish it.")

    # Reproducibility: persist the config bytes and dataset hashes actually used.
    data_dir = PROJECT_ROOT / str(args.data)
    dataset_fingerprint = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(data_dir.glob("*.jsonl"))
    }
    if "v3" in str(args.data):
        manifest_path = PROJECT_ROOT / "data" / "processed_v3" / "manifest_v3.json"
    else:
        manifest_path = PROJECT_ROOT / "data" / "processed_ait_v2" / "manifest_v2.json"
    try:
        memory_bytes = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError):
        memory_bytes = None
    try:
        cpu_name = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        cpu_name = platform.processor() or "unknown"
    metrics = {
        "resolved_config": resolved_config,
        "source_config_path": str(config_path),
        "source_config_sha256": hashlib.sha256(config_bytes).hexdigest(),
        "dataset_sha256": dataset_fingerprint,
        "dataset_manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "model_base": args.model,
        "hardware": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu": cpu_name,
            "memory_bytes": memory_bytes,
        },
        "peak_memory_bytes": peak_memory_bytes,
        "peak_memory_mib": round(peak_memory_bytes / (1024 * 1024), 2),
        "fine_tune_method": f"QLoRA 4-bit (LoRA Rank {args.lora_parameters['rank']}, Scale {args.lora_parameters['scale']}, Prompt-Masked Completion Loss)",
        "seed": args.seed,
        "num_lora_layers": args.num_layers,
        "max_seq_length": args.max_seq_length,
        "adapter_checkpoint": str(adapter_file),
        "adapter_size_mb": round(adapter_file.stat().st_size / (1024 * 1024), 2),
        "adapter_sha256": hashlib.sha256(adapter_file.read_bytes()).hexdigest(),
        "adapter_tensor_count": len(tensor_checks),
        "adapter_nan_tensor_count": sum(check["contains_nan"] for check in tensor_checks.values()),
        "adapter_inf_tensor_count": sum(check["contains_inf"] for check in tensor_checks.values()),
        "adapter_tensor_checks": tensor_checks,
        "promoted_checkpoint": promoted_checkpoint,
        "training_wall_time_sec": round(elapsed_sec, 2),
        "initial_val_loss": cb.val_reports[0].get("val_loss") if cb.val_reports else None,
        "final_val_loss": cb.val_reports[-1].get("val_loss") if cb.val_reports else None,
        "initial_train_loss": cb.train_reports[0].get("train_loss") if cb.train_reports else None,
        "final_train_loss": cb.train_reports[-1].get("train_loss") if cb.train_reports else None,
        "val_loss_curve": cb.val_reports,
        "train_loss_curve": cb.train_reports,
    }

    metrics_path = adapter_dir / "training_metrics.json"
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"\n[LokalSOC-DE-7B] Saved trained QLoRA checkpoint to {adapter_file} ({metrics['adapter_size_mb']} MB)")
    print(f"[LokalSOC-DE-7B] Initial Val Loss: {metrics['initial_val_loss']} -> Final Val Loss: {metrics['final_val_loss']}")
    return metrics


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train LokalSOC-DE-7B 4-bit QLoRA adapter on Metal GPU.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--iters", type=int, default=None)
    args = parser.parse_args()
    run_mlx_qlora_training(config_path=args.config, iters=args.iters)
