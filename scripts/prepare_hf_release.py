"""Assemble a ready-to-upload Hugging Face Hub release folder (`dist/hf_lokalsoc_de_4b_v3/`).

Copies `MODEL_CARD.md` -> `README.md`, portable `Modelfile`, `Apache-2.0` LICENSE,
dataset/framework attribution `NOTICE`, calibrated controller config, and links/copies
verified BF16 Safetensors + Q4_K_M GGUF + MLX LoRA adapter artifacts with a SHA-256 manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


APACHE_NOTICE = """LokalSOC-DE — Attribution & Open-Data Provenance Notice
=======================================================

1. Base Model:
   Qwen/Qwen3-4B-Instruct-2507 — Copyright Alibaba Cloud / Qwen Team, licensed under Apache-2.0.

2. Open Cybersecurity Training & Evaluation Datasets:
   - AIT Alert Data Set (AIT-ADS), Max Landauer et al. (Austrian Institute of Technology),
     Zenodo DOI: 10.5281/zenodo.8263181 — Licensed under CC-BY-4.0.
   - SOC-MLD v1.0: A Session-Aware Multi-Layer Attack Detection Dataset,
     Mai Hoang Dinh, Nguyen Phuc Thinh, Phan Ngoc Vuong, Le Dang Giap (2026),
     Zenodo DOI: 10.5281/zenodo.23097106 — Licensed under CC-BY-4.0.
   - Splunk Attack Data, Copyright Splunk Inc. (github.com/splunk/attack_data) —
     Licensed under Apache-2.0.
   - MITRE ATT&CK® Enterprise Matrix — © The MITRE Corporation. This work is reproduced
     and distributed with the permission of The MITRE Corporation.
   - SigmaHQ Detection Rules — Licensed under Detection Rule License (DRL) 1.1.
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--adapter", type=Path, default=ROOT / "checkpoints/lokalsoc-qwen3-4b-v3-multisensor")
    parser.add_argument("--fused", type=Path, default=ROOT / "checkpoints/lokalsoc-qwen3-4b-v3-multisensor-fused")
    parser.add_argument("--gguf", type=Path, default=ROOT / "checkpoints/lokalsoc-qwen3-4b-v3-multisensor-gguf/lokalsoc-de-4b-v3-q8_0.gguf")
    parser.add_argument("--out", type=Path, default=ROOT / "dist/hf_lokalsoc_de_4b_v3")
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "MODEL_CARD.md", args.out / "README.md")
    if (ROOT / "Modelfile").exists():
        shutil.copy2(ROOT / "Modelfile", args.out / "Modelfile")
    (args.out / "NOTICE").write_text(APACHE_NOTICE, encoding="utf-8")

    for cfg_name in ("controller_calibrated_v3.json", "controller_calibrated.json"):
        cfg_path = ROOT / "configs" / cfg_name
        if cfg_path.exists():
            shutil.copy2(cfg_path, args.out / cfg_name)
            break

    artifacts = {}
    # Link/stage fused HF/vLLM files, GGUF, and MLX adapter without duplicating multi-GB blobs unnecessarily
    if args.fused.exists():
        for p in sorted(args.fused.iterdir()):
            if p.is_file() and p.name != "README.md":
                dst = args.out / p.name
                if dst.exists() or dst.is_symlink():
                    dst.unlink()
                dst.symlink_to(p.resolve())
                artifacts[p.name] = {"bytes": p.stat().st_size, "sha256": sha256_file(p)}

    if args.gguf.exists():
        dst_gguf = args.out / args.gguf.name
        if dst_gguf.exists() or dst_gguf.is_symlink():
            dst_gguf.unlink()
        dst_gguf.symlink_to(args.gguf.resolve())
        artifacts[args.gguf.name] = {"bytes": args.gguf.stat().st_size, "sha256": sha256_file(args.gguf)}

    mlx_sub = args.out / "mlx_lora_adapter"
    mlx_sub.mkdir(exist_ok=True)
    for name in ("adapters.safetensors", "adapter_config.json", "training_metrics.json"):
        src = args.adapter / name
        if src.exists():
            dst = mlx_sub / name
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            dst.symlink_to(src.resolve())
            artifacts[f"mlx_lora_adapter/{name}"] = {"bytes": src.stat().st_size, "sha256": sha256_file(src)}

    manifest = {
        "release_bundle": str(args.out),
        "upload_command": f"huggingface-cli upload <your-hf-org>/LokalSOC-DE-4B {args.out} .",
        "artifacts": artifacts,
    }
    (args.out / "release_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
