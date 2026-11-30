"""Token-length / EOS / template audit for SFT chat files (CPU, tokenizer only).

Checks per file: token-length distribution vs max_seq_length (truncation risk),
assistant turn terminated by the template's EOS token, and prompt/completion
split sanity for completion-only loss.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from transformers import AutoTokenizer


def audit(path: Path, tok, max_seq: int) -> dict:
    lens, comp_lens, eos_ok, n = [], [], 0, 0
    for line in path.open(encoding="utf-8"):
        if not line.strip():
            continue
        msgs = json.loads(line)["messages"]
        full = tok.apply_chat_template(msgs, tokenize=False)
        prompt = tok.apply_chat_template(msgs[:-1], tokenize=False, add_generation_prompt=True)
        ids = tok.encode(full)
        lens.append(len(ids))
        comp_lens.append(len(ids) - len(tok.encode(prompt)))
        eos_ok += int(full.rstrip().endswith(tok.eos_token or "<|im_end|>"))
        n += 1
    lens.sort(); comp_lens.sort()
    def q(v, p): return v[min(len(v) - 1, int(p * len(v)))]
    return {"file": str(path), "n": n, "tok_min": lens[0], "tok_med": q(lens, .5),
            "tok_p95": q(lens, .95), "tok_max": lens[-1], f"over_{max_seq}": sum(x > max_seq for x in lens),
            "completion_tok_med": q(comp_lens, .5), "eos_terminated": f"{eos_ok}/{n}"}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="mlx-community/Qwen2.5-7B-Instruct-4bit")
    ap.add_argument("--max-seq", type=int, default=2560)
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    tok = AutoTokenizer.from_pretrained(a.model)
    for f in a.files:
        print(json.dumps(audit(Path(f), tok, a.max_seq), ensure_ascii=False))
