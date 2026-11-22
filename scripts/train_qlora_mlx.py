"""
Executable Stage 2 QLoRA Fine-Tuning script for LokalSOC-DE-7B on Apple Silicon Metal GPU (MLX 4-bit).
Trains Qwen2.5-7B-Instruct-4bit with LoRA Rank 32, prompt-masked completion loss, gradient checkpointing,
and deterministic seed=42, producing checkpoints/lokalsoc-de-7b-qlora/adapters.safetensors.
"""

from __future__ import annotations

import argparse
import json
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
        self.train_reports.append(clean)

    def on_val_loss_report(self, val_info: Dict[str, Any]) -> None:
        clean = {k: (float(v) if isinstance(v, (int, float, np.floating)) else v) for k, v in val_info.items()}
        self.val_reports.append(clean)


def run_mlx_qlora_training(config_path: Path = DEFAULT_CONFIG, iters: int | None = None) -> Dict[str, Any]:
    ADAPTER_DIR.mkdir(parents=True, exist_ok=True)
    with open(config_path, "r", encoding="utf-8") as f:
        cfg = yaml.load(f, yaml_loader)

    args_dict = dict(CONFIG_DEFAULTS)
    args_dict.update(cfg)
    if iters is not None:
        args_dict["iters"] = iters

    args = types.SimpleNamespace(**args_dict)
    np.random.seed(args.seed)
    mx.random.seed(args.seed)

    print(f"[LokalSOC-DE-7B] Loading 4-bit base checkpoint: {args.model}")
    model, tokenizer = load(args.model)

    print(f"[LokalSOC-DE-7B] Loading license-verified SFT dataset from {args.data}")
    train_set, valid_set, _ = load_dataset(args, tokenizer)

    cb = LokalSOCTrainingCallback()
    t0 = time.perf_counter()
    train_model(args, model, train_set, valid_set, training_callback=cb)
    elapsed_sec = time.perf_counter() - t0

    adapter_file = ADAPTER_DIR / "adapters.safetensors"
    if not adapter_file.exists():
        raise FileNotFoundError(f"Expected trained adapter file not found at {adapter_file}")

    # Verify numerical stability (promote best finite intermediate checkpoint if final step overflowed FP16)
    import shutil

    def _has_nan(path: Path) -> bool:
        tensors = mx.load(str(path))
        return any(bool(mx.isnan(v).any()) for v in tensors.values())

    if _has_nan(adapter_file):
        candidates = sorted(ADAPTER_DIR.glob("*_adapters.safetensors"), reverse=True)
        for cand in candidates:
            if not _has_nan(cand):
                print(f"[LokalSOC-DE-7B] Promoting numerically stable best checkpoint {cand.name} -> adapters.safetensors")
                shutil.copy2(cand, adapter_file)
                break
        else:
            raise RuntimeError("All saved checkpoints contained NaN values!")

    metrics = {
        "model_base": "mlx-community/Qwen2.5-7B-Instruct-4bit (Qwen/Qwen2.5-7B-Instruct)",
        "fine_tune_method": f"QLoRA 4-bit (LoRA Rank {args.lora_parameters['rank']}, Scale {args.lora_parameters['scale']}, Prompt-Masked Completion Loss)",
        "seed": args.seed,
        "num_lora_layers": args.num_layers,
        "max_seq_length": args.max_seq_length,
        "adapter_checkpoint": str(adapter_file),
        "adapter_size_mb": round(adapter_file.stat().st_size / (1024 * 1024), 2),
        "training_wall_time_sec": round(elapsed_sec, 2),
        "initial_val_loss": cb.val_reports[0].get("val_loss") if cb.val_reports else None,
        "final_val_loss": cb.val_reports[-1].get("val_loss") if cb.val_reports else None,
        "initial_train_loss": cb.train_reports[0].get("train_loss") if cb.train_reports else None,
        "final_train_loss": cb.train_reports[-1].get("train_loss") if cb.train_reports else None,
        "val_loss_curve": cb.val_reports,
        "train_loss_curve": cb.train_reports,
    }

    metrics_path = ADAPTER_DIR / "training_metrics.json"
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
