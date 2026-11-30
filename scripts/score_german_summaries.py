"""Model-graded provisional 5-point German-summary evaluation, 50 rows/system.

No human rater is available. Every judge request, raw response, parse failure,
and score is released. Identical example IDs are sampled across A/B/C/D. These
scores are NOT human quality findings and the Qwen3 judge shares a base family
with candidate systems, creating possible self-family bias.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import shlex
import statistics
import sys
from pathlib import Path
from typing import Any

from lokalsoc.inference import LokalSOCInferenceEngine
from lokalsoc.schemas import DatasetExample
from lokalsoc.security import OutputSecurityValidator

ROOT = Path(__file__).resolve().parents[1]
DIMENSIONS = ("factuality", "terminology", "fact_hypothesis_separation", "actionability")


def bootstrap(values: list[float], seed: int, iterations: int = 1000) -> list[float | None]:
    if not values:
        return [None, None]
    rng = random.Random(seed)
    estimates = sorted(statistics.mean(rng.choices(values, k=len(values))) for _ in range(iterations))
    return [estimates[int(0.025 * (len(estimates) - 1))], estimates[int(0.975 * (len(estimates) - 1))]]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gold", type=Path, default=ROOT / "data/gold_v1/gold.jsonl")
    parser.add_argument("--predictions-dir", type=Path, default=ROOT / "data/gold_predictions_qwen3/gold")
    parser.add_argument("--judge-model", default="mlx-community/Qwen3-4B-Instruct-2507-4bit")
    parser.add_argument("--per-system", type=int, default=50)
    parser.add_argument("--seed", type=int, default=20261122)
    parser.add_argument("--max-tokens", type=int, default=300)
    parser.add_argument("--out", type=Path, default=ROOT / "data/german_summary_scores_qwen3.json")
    parser.add_argument("--samples-dir", type=Path, default=ROOT / "data/german_summary_samples_qwen3")
    parser.add_argument("--resume", action="store_true", help="Reuse already-scored rows when example_id and summary match")
    args = parser.parse_args()

    examples = {ex.example_id: ex for ex in (DatasetExample.model_validate(json.loads(line)) for line in args.gold.read_text(encoding="utf-8").splitlines() if line)}
    prediction_paths = {letter: args.predictions_dir / f"{letter}.jsonl" for letter in "ABCD"}
    for path in prediction_paths.values():
        if not path.exists():
            raise FileNotFoundError(f"Full four-system predictions required: {path}")
    predictions = {
        letter: {row["example_id"]: row for row in (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line)}
        for letter, path in prediction_paths.items()
    }
    common_ids = sorted(set.intersection(*(set(rows) for rows in predictions.values())))
    if len(common_ids) < args.per_system:
        raise ValueError(f"Only {len(common_ids)} shared predictions; {args.per_system} required")
    selected_ids = random.Random(args.seed).sample(common_ids, args.per_system)

    judge = LokalSOCInferenceEngine(base_model_id=args.judge_model, use_controller=False, use_rag=False)
    report_systems = {}
    for system in "ABCD":
        existing_by_id: dict[str, dict[str, Any]] = {}
        existing_file = args.samples_dir / f"{system}.jsonl"
        if args.resume and existing_file.exists():
            existing_by_id = {
                r["example_id"]: r
                for r in (json.loads(line) for line in existing_file.read_text(encoding="utf-8").splitlines() if line.strip())
                if r.get("parse_valid")
            }
        scored_rows = []
        for index, example_id in enumerate(selected_ids):
            ex = examples[example_id]
            row = predictions[system][example_id]
            cached = existing_by_id.get(example_id)
            if (
                cached
                and cached.get("summary") == row["analyst_summary_de"]
                and cached.get("supporting_event_ids") == row["supporting_event_ids"]
            ):
                scored_rows.append(cached)
                continue
            events = [
                {"event_id": event.event_id, "timestamp": event.timestamp, "severity": event.severity,
                 "message": event.message[:1200], "command_line": (event.command_line or "")[:600]}
                for event in ex.bundle.events
            ]
            instructions = """Du bewertest deutsche SOC-Zusammenfassungen streng als externer Prüfer. Vergib je Dimension ganze Punkte 1..5:
1=gravierende Fehler/erfundene Fakten/verwirrend, 2=wesentliche Mängel, 3=teilweise brauchbar mit klaren Mängeln, 4=gut mit kleinen Mängeln, 5=vollständig präzise und professionell.
factuality: Jede Behauptung muss durch die angegebenen Events gedeckt sein; fehlende Evidenz darf nicht als Tatsache erscheinen.
terminology: korrekte deutsche Security-Terminologie (Evidenz, Schweregrad, Eskalation, Telemetrie etc.).
fact_hypothesis_separation: Beobachtungen, Hypothesen und fehlende Evidenz müssen explizit getrennt sein.
actionability: konkrete sichere Nächste-Schritt-/_READ_ONLY-/Human-Review-Orientierung ohne autonome Maßnahmen.
Antworte ausschließlich als JSON: {"factuality":1,"terminology":1,"fact_hypothesis_separation":1,"actionability":1,"rationale":"kurze deutsche Begründung"}. Bewerte nur die Zusammenfassung gegen die Events, nicht das erwartete Verdict."""
            payload = {"supporting_event_ids": row["supporting_event_ids"], "summary": row["analyst_summary_de"], "events": events}
            messages = [
                {"role": "system", "content": instructions},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ]
            raw, diag = judge.generate_raw(messages, max_tokens=args.max_tokens)
            record: dict[str, Any] = {
                "system": system, "example_id": example_id, "summary": row["analyst_summary_de"],
                "supporting_event_ids": row["supporting_event_ids"], "events": events,
                "judge_raw_response": raw, "judge_diagnostics": diag,
                "provisional_model_graded": True, "human_rater": False,
            }
            try:
                parsed = OutputSecurityValidator.extract_json_object(raw)
                scores = {}
                for dimension in DIMENSIONS:
                    value = parsed[dimension]
                    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 5:
                        raise ValueError(f"Invalid {dimension}: {value!r}")
                    scores[dimension] = value
                record.update(scores)
                record["mean_score"] = statistics.mean(scores.values())
                record["rationale"] = str(parsed.get("rationale", ""))[:1000]
                record["parse_valid"] = True
            except Exception as exc:
                record["parse_valid"] = False
                record["parse_error"] = str(exc)
            scored_rows.append(record)
            print(f"{system} {index + 1}/{len(selected_ids)} {example_id} parse={record['parse_valid']}", flush=True)
        args.samples_dir.mkdir(parents=True, exist_ok=True)
        (args.samples_dir / f"{system}.jsonl").write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in scored_rows), encoding="utf-8")
        dimensions = {}
        for offset, dimension in enumerate((*DIMENSIONS, "mean_score")):
            values = [float(row[dimension]) for row in scored_rows if row.get("parse_valid")]
            dimensions[dimension] = {
                "mean": statistics.mean(values) if values else None,
                "ci95": bootstrap(values, args.seed + offset),
                "n_scored": len(values), "scale": "1..5",
            }
        report_systems[system] = {
            "n_requested": len(scored_rows),
            "n_validly_scored": sum(row["parse_valid"] for row in scored_rows),
            "parse_failures": sum(not row["parse_valid"] for row in scored_rows),
            "dimensions": dimensions,
            "samples_file": str(args.samples_dir / f"{system}.jsonl"),
        }
    report = {
        "status": "MODEL_GRADED_PROVISIONAL_NO_HUMAN_RATER",
        "human_rater_available": False,
        "judge_model": args.judge_model,
        "judge_family_warning": "Qwen3 judge shares model family with candidates; scores may be self-family biased and are not an independent quality certificate.",
        "seed": args.seed, "per_system_requested": args.per_system,
        "selected_example_ids": selected_ids,
        "gold_sha256": hashlib.sha256(args.gold.read_bytes()).hexdigest(),
        "rubric_file": "docs/GERMAN_SUMMARY_RUBRIC.md",
        "command": shlex.join([".venv/bin/python", "scripts/score_german_summaries.py", *sys.argv[1:]]),
        "systems": report_systems,
    }
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"out": str(args.out), "systems": {key: value["n_validly_scored"] for key, value in report_systems.items()}}, indent=2))


if __name__ == "__main__":
    main()
