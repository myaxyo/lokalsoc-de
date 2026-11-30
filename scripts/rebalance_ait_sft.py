"""Create a class-balanced MLX training view without changing evaluation splits.

The source AIT-ADS v2 labels remain silver. Balancing changes sampling frequency,
not labels, examples, or validation/test data. Every source training example is
kept once; inverse-frequency resampling then adds seeded duplicates until each
verdict has the same effective count. The source and effective distributions are
recorded in the existing v2 manifest for reproducibility.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = PROJECT_ROOT / "data" / "mlx_sft_v2"
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "mlx_sft_v2_balanced"
MANIFEST = PROJECT_ROOT / "data" / "processed_ait_v2" / "manifest_v2.json"
VERDICTS = ("CLOSE", "ESCALATE", "INVESTIGATE")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verdict(line: str) -> str:
    value = json.loads(json.loads(line)["messages"][-1]["content"])["verdict"]
    if value not in VERDICTS:
        raise ValueError(f"Unexpected verdict: {value}")
    return value


def rebalance(source: Path, output: Path, seed: int) -> dict[str, Any]:
    source_lines = [line for line in (source / "train.jsonl").read_text(encoding="utf-8").splitlines() if line]
    by_verdict = {label: [line for line in source_lines if verdict(line) == label] for label in VERDICTS}
    source_counts = {label: len(lines) for label, lines in by_verdict.items()}
    if any(count == 0 for count in source_counts.values()):
        raise ValueError(f"All three verdicts are required; got {source_counts}")

    rng = random.Random(seed)
    target = max(source_counts.values())
    balanced = list(source_lines)
    added_counts: dict[str, int] = {}
    for label in VERDICTS:
        added = target - len(by_verdict[label])
        balanced.extend(rng.choices(by_verdict[label], k=added))
        added_counts[label] = added
    rng.shuffle(balanced)

    output.mkdir(parents=True, exist_ok=True)
    train_path = output / "train.jsonl"
    train_path.write_text("\n".join(balanced) + "\n", encoding="utf-8")
    copied: dict[str, str] = {}
    for name in ("valid.jsonl", "test.jsonl"):
        shutil.copyfile(source / name, output / name)
        copied[name] = sha256(output / name)
        assert copied[name] == sha256(source / name), f"Evaluation split changed: {name}"

    effective_counts = dict(Counter(verdict(line) for line in balanced))
    return {
        "method": "seeded inverse-frequency oversampling with replacement; every source example retained once",
        "seed": seed,
        "source_sft_dir": str(source.relative_to(PROJECT_ROOT)),
        "balanced_sft_dir": str(output.relative_to(PROJECT_ROOT)),
        "source_unique_examples": len(source_lines),
        "source_verdicts": source_counts,
        "target_examples_per_verdict": target,
        "added_duplicate_examples": added_counts,
        "effective_examples": len(balanced),
        "effective_verdicts": effective_counts,
        "train_sha256": sha256(train_path),
        "evaluation_files_copied_byte_for_byte": copied,
        "label_provenance": "RULE_VALIDATED_LAB silver; balancing does not create gold labels",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    record = rebalance(args.source.resolve(), args.output.resolve(), args.seed)
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    manifest["train_rebalance"] = record
    MANIFEST.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
