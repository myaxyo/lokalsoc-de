"""Fuse a completed MLX v2 adapter and execute fresh-process artifact gates."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv/bin/python"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(8 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(command: list[str], log_path: Path, allow_failure: bool = False) -> dict[str, Any]:
    started = time.perf_counter()
    completed = subprocess.run(
        command, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env=dict(os.environ, HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1"),
    )
    log_path.write_text(completed.stdout, encoding="utf-8")
    result = {
        "command": shlex.join(command), "returncode": completed.returncode,
        "wall_time_sec": round(time.perf_counter() - started, 3), "log": str(log_path),
    }
    if completed.returncode and not allow_failure:
        print(completed.stdout)
        raise RuntimeError(f"Command failed: {result}")
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-model", required=True)
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument("--fused", type=Path, required=True)
    parser.add_argument("--gguf", action="store_true")
    parser.add_argument(
        "--keep-4bit",
        action="store_true",
        help="Keep 4-bit requantization during fusion (NOT recommended: requantization step ~2.5e-3 can erase small LoRA deltas).",
    )
    parser.add_argument("--samples", type=int, default=5)
    args = parser.parse_args()
    adapter_file = args.adapter / "adapters.safetensors"
    if not adapter_file.exists():
        raise FileNotFoundError(adapter_file)
    if not (args.adapter / "training_metrics.json").exists():
        raise FileNotFoundError("training_metrics.json required; refusing to export an undocumented adapter")
    started = time.perf_counter()
    env = dict(os.environ, HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1")
    fuse_command = [
        str(PYTHON), "-m", "mlx_lm.fuse", "--model", args.base_model,
        "--adapter-path", str(args.adapter), "--save-path", str(args.fused),
    ]
    if not args.keep_4bit:
        fuse_command.append("--dequantize")
    if args.gguf:
        fuse_command += ["--export-gguf", "--gguf-path", "model-f16.gguf"]
    # mlx_lm supports llama/mistral/mixtral GGUF only in this installed version;
    # unsupported Qwen3 failure is recorded, while an already saved fused model is verified.
    fuse = run(fuse_command, args.adapter / "export_fused.log", allow_failure=args.gguf)
    if fuse["returncode"] and not (args.fused / "config.json").exists():
        raise RuntimeError("Fusion and GGUF both failed; no fused artifact exists")

    adapter_verify = run([
        str(PYTHON), "scripts/verify_artifact.py", "--model", args.base_model,
        "--adapter", str(args.adapter), "--samples", str(args.samples),
        "--out", str(args.adapter / "artifact_load_gate.json"),
    ], args.adapter / "verify_adapter.log")
    fused_verify = run([
        str(PYTHON), "scripts/verify_artifact.py", "--model", str(args.fused),
        "--samples", str(args.samples), "--out", str(args.fused / "artifact_load_gate.json"),
    ], args.adapter / "verify_fused.log")
    files = {}
    import re
    for directory in (args.adapter, args.fused):
        for path in sorted(directory.resolve().rglob("*")):
            if path.is_file() and not re.match(r"^\d{7}_adapters\.safetensors$", path.name) and path.suffix not in {".log", ".pyc"}:
                files[str(path.relative_to(ROOT.resolve()))] = {"sha256": file_sha256(path), "bytes": path.stat().st_size}
    report = {
        "status": "EXECUTED",
        "base_model": args.base_model,
        "adapter_sha256": file_sha256(adapter_file),
        "adapter_dir": str(args.adapter), "fused_dir": str(args.fused),
        "fusion": fuse, "dequantized_bf16_fusion": not args.keep_4bit, "gguf_requested": args.gguf,
        "gguf_status": "SUCCEEDED" if args.gguf and fuse["returncode"] == 0 else ("FAILED_NOT_PUBLISHED" if args.gguf else "NOT_REQUESTED"),
        "fresh_process_gates": {"mlx_adapter": adapter_verify, "fused_mlx": fused_verify},
        "artifact_files": files,
        "wall_time_sec": round(time.perf_counter() - started, 3),
        "peft_export": "NOT_EXECUTED_NO_NVIDIA_GPU_OR_RENTAL_INVOICE",
        "offline_flags_applied_to_export_commands": {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1"},
    }
    report_path = args.adapter / "export_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("adapter_sha256", "gguf_status", "fresh_process_gates", "wall_time_sec")}, indent=2))


if __name__ == "__main__":
    main()
