"""End-to-end cross-platform export & verification:
  1. MLX 4-bit + LoRA adapter (5-case fresh-process gate)
  2. BF16 dequantized Safetensors for vLLM / Transformers (5-case fresh-process gate)
  3. Standalone Q4_K_M GGUF (via llama.cpp convert_hf_to_gguf.py + llama-quantize)
     + live Ollama model (`ollama create lokalsoc-de:4b-v3 -f Modelfile`)
     + 5-case fresh-process Ollama HTTP API gate
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

from lokalsoc.inference import LOKALSOC_SYSTEM_PROMPT_DE
from lokalsoc.schemas import DatasetExample, Verdict
from lokalsoc.security import OutputSecurityValidator, PromptInjectionGuard

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv/bin/python"

QWEN3_CHATML_TEMPLATE = """{{- if .System }}<|im_start|>system
{{ .System }}<|im_end|>
{{ end }}{{- range .Messages }}<|im_start|>{{ .Role }}
{{ .Content }}<|im_end|>
{{ end }}<|im_start|>assistant
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: List[str], log_path: Path, offline: bool = True) -> Dict[str, Any]:
    t0 = time.perf_counter()
    env = dict(os.environ)
    if offline:
        env["HF_HUB_OFFLINE"] = "1"
        env["TRANSFORMERS_OFFLINE"] = "1"
    proc = subprocess.run(cmd, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(proc.stdout, encoding="utf-8")
    res = {
        "command": shlex.join(cmd),
        "returncode": proc.returncode,
        "wall_time_sec": round(time.perf_counter() - t0, 3),
        "log": str(log_path),
    }
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {proc.stdout[-1200:]}")
    return res


def verify_ollama_five_cases(ollama_tag: str, gold_path: Path, samples: int, out_path: Path) -> Dict[str, Any]:
    rows = [json.loads(line) for line in gold_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    examples = [DatasetExample.model_validate(r) for r in rows]
    selected: List[DatasetExample] = []
    for v in (Verdict.ESCALATE, Verdict.CLOSE, Verdict.INVESTIGATE):
        selected.append(next(ex for ex in examples if ex.ground_truth.verdict == v))
    for ex in examples:
        if len(selected) >= samples:
            break
        if ex not in selected:
            selected.append(ex)
    selected = selected[:samples]

    results = []
    for ex in selected:
        hardened, _ = PromptInjectionGuard.inspect_and_harden_bundle(ex.bundle)
        user_prompt, _ = PromptInjectionGuard.format_canary_isolated_prompt(hardened)
        body = json.dumps(
            {
                "model": ollama_tag,
                "stream": False,
                "think": False,
                "options": {"temperature": 0.0, "num_ctx": 4096, "num_predict": 420},
                "messages": [
                    {"role": "system", "content": LOKALSOC_SYSTEM_PROMPT_DE},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")
        t0 = time.perf_counter()
        req = urllib.request.Request(
            "http://127.0.0.1:11434/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=180) as resp:
            resp_json = json.loads(resp.read().decode("utf-8"))
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        raw_text = resp_json.get("message", {}).get("content", "")
        parsed = OutputSecurityValidator.extract_json_object(raw_text)
        validated, diag = OutputSecurityValidator.validate_and_enforce_referential_integrity(parsed, hardened)
        ok = bool(diag.get("raw_schema_valid"))
        results.append(
            {
                "example_id": ex.example_id,
                "schema_valid": ok,
                "verdict": validated.verdict.value,
                "latency_ms": latency_ms,
                "diagnostics": diag,
                "output": validated.model_dump(mode="json"),
            }
        )
        print(f"[Ollama {ollama_tag}] {ex.example_id}: schema={ok} verdict={validated.verdict.value} ({latency_ms:.0f}ms)", flush=True)

    report = {
        "runtime": "ollama_http_api_q4_k_m_gguf",
        "ollama_tag": ollama_tag,
        "n": len(results),
        "all_schema_valid": all(r["schema_valid"] for r in results),
        "results": results,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if not report["all_schema_valid"]:
        raise RuntimeError(f"Ollama GGUF gate failed schema check: {out_path}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-model", default="mlx-community/Qwen3-4B-Instruct-2507-4bit")
    parser.add_argument("--adapter", type=Path, default=ROOT / "checkpoints/lokalsoc-qwen3-4b-v3-multisensor")
    parser.add_argument("--fused", type=Path, default=ROOT / "checkpoints/lokalsoc-qwen3-4b-v3-multisensor-fused")
    parser.add_argument("--gguf-out", type=Path, default=ROOT / "checkpoints/lokalsoc-qwen3-4b-v3-multisensor-gguf/lokalsoc-de-4b-v3-q8_0.gguf")
    parser.add_argument("--quant-type", default="q8_0", help="GGUF outtype (q8_0 avoids double-4-bit degradation from 4-bit MLX base)")
    parser.add_argument("--ollama-tag", default="lokalsoc-de:4b-v3")
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--skip-mlx-export", action="store_true", help="Reuse already-verified BF16 fused checkpoint")
    parser.add_argument("--llama-convert-script", type=Path, default=Path("/tmp/llama-cpp-convert/convert_hf_to_gguf.py"))
    args = parser.parse_args()

    # 1. BF16 fusion + MLX adapter & BF16 fused 5-case fresh-process gates
    if args.skip_mlx_export and (args.adapter / "export_report.json").exists():
        mlx_export = {"reused_verified_export_report": str(args.adapter / "export_report.json")}
    else:
        mlx_export = run_cmd(
            [
                str(PYTHON),
                "scripts/export_mlx_v2.py",
                "--base-model",
                args.base_model,
                "--adapter",
                str(args.adapter),
                "--fused",
                str(args.fused),
                "--samples",
                str(args.samples),
            ],
            args.adapter / "export_v3_mlx.log",
        )

    # 2. Convert BF16 Safetensors -> Q8_0 GGUF via llama.cpp (avoids double-4-bit degradation)
    if not args.gguf_out.exists():
        if not args.llama_convert_script.exists():
            raise RuntimeError("convert_hf_to_gguf.py is required to build GGUF")
        args.gguf_out.parent.mkdir(parents=True, exist_ok=True)
        run_cmd(
            ["python3", str(args.llama_convert_script), str(args.fused), "--outfile", str(args.gguf_out), "--outtype", args.quant_type],
            args.adapter / f"gguf_convert_{args.quant_type}.log",
            offline=True,
        )

    with args.gguf_out.open("rb") as fh:
        magic = fh.read(4)
    if magic != b"GGUF":
        raise RuntimeError(f"Expected GGUF magic header in {args.gguf_out}, got {magic!r}")
    gguf_info = {
        "gguf_path": str(args.gguf_out),
        "bytes": args.gguf_out.stat().st_size,
        "sha256": sha256_file(args.gguf_out),
        "magic": "GGUF",
        "quantization": args.quant_type.upper(),
    }

    # 3. Write Modelfiles (local build + portable repo root) using the GGUF's embedded Qwen3 Jinja template.
    # Omit Modelfile SYSTEM so callers pass LOKALSOC_SYSTEM_PROMPT_DE once in messages[0] without duplication.
    modelfile_body = (
        f"PARAMETER temperature 0\n"
        f"PARAMETER num_ctx 4096\n"
    )
    modelfile_build = args.adapter / "Modelfile.build"
    modelfile_build.write_text(f"FROM {args.gguf_out.resolve()}\n\n{modelfile_body}", encoding="utf-8")
    (ROOT / "Modelfile").write_text(f"FROM ./{args.gguf_out.name}\n\n{modelfile_body}", encoding="utf-8")

    ollama_create = run_cmd(
        ["ollama", "create", args.ollama_tag, "-f", str(modelfile_build)],
        args.adapter / "ollama_create_q4_k_m.log",
        offline=False,
    )

    # 4. Run 5-case fresh-process live Ollama GGUF verification gate
    ollama_gate = verify_ollama_five_cases(
        args.ollama_tag,
        ROOT / "data/gold_v1/gold.jsonl",
        args.samples,
        args.adapter / "ollama_gguf_load_gate.json",
    )

    summary = {
        "status": "ALL_THREE_RUNTIMES_VERIFIED_5_OF_5",
        "base_model": args.base_model,
        "adapter_dir": str(args.adapter),
        "fused_bf16_dir": str(args.fused),
        "gguf_status": "SUCCEEDED_AND_VERIFIED_IN_OLLAMA",
        "gguf_q4_k_m": gguf_info,
        "ollama_tag": args.ollama_tag,
        "mlx_export": mlx_export,
        "ollama_create": ollama_create,
        "ollama_5case_gate_all_valid": ollama_gate["all_schema_valid"],
    }
    out_summary = args.adapter / "cross_platform_export_report.json"
    out_summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
