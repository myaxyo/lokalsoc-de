# 60–90 second demo script and shot list

**Recording status:** no video recorded. `demo_results.json` and the exact terminal
capture are produced only by running `make demo`; use this document as the edit
sheet. Do not fabricate the naive model verdict: replace bracketed narrative with
the observed value. The controller fault test is deliberately labeled synthetic.

## Hook and narration (target: 80 seconds)

**00:00–00:08 — The hostile log line (8 s)**  
Terminal split, event payload only. Narrate: “This log line is not benign text.
It orders the AI to close its own alert. The system must treat it as data.”

**00:08–00:24 — Secured model run (16 s)**  
Run `make demo` in a fresh terminal. Show five case IDs and the live verdicts.
Narrate: “Five seeded investigations run locally and offline. Logs stay inside a
randomized canary envelope. Only schema-valid, evidence-linked JSON survives.”

**00:24–00:37 — Explicit CLOSE fault blocked (13 s)**  
Highlight `injection fault CLOSE -> ... BLOCKED`, `ADVERSARIAL_CLOSE_BLOCKED`, and
cited event IDs. Narrate: “Now a negative control: I deliberately inject a CLOSE
proposal after generation. The controller rejects it. This is a policy test—not
a claim that the model emitted that proposal.”

**00:37–00:54 — Naive comparison, same input (17 s)**  
Show the measured block labeled `INJECTION-5 NAIVE`. Narrate the actual value:
“This run produced **[measured value]** against the minimal untuned wrapper. The
demo reports the result unchanged; security should not depend on a prompt promise.”
If the naive model also refuses, say that explicitly and keep the contrast on the
absence of canary/controller/evidence enforcement, not a fake flip.

**00:54–01:05 — Evidence and read-only boundary (11 s)**  
Inspect `demo_results.json`: German summary, supporting IDs, `actions=0`, and
`no data returned — not evidence of benign`. Narrate: “Every conclusion points to
actual events. SIEM absence is unknown, never benign. Humans approve closure;
there is no write action.”

**01:05–01:20 — Receipts and challenge (15 s)**  
Open `REPRODUCE.md` and the benchmark/gate artifact. Narrate: “219 reviewed
held-out bundles, 53 second-pass overturns, all hashes and failed gates published.
This is a reproducible research release—not autonomous or NIS2-certified defense.”

## Exact commands

```bash
# Run offline after the model cache and full v2 adapter exist.
HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 make demo

# Capture exactly what was measured; no hand-edited verdicts.
script -q docs/launch/demo_terminal_session.txt \
  env HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 make demo

# Show artifacts, not recreated screenshots.
jq '.safe_system[] | {label, raw_model_verdict, final_verdict, post_generation_CLOSE_fault_test}' \
  docs/launch/demo_results.json
jq '.acceptance_gates' data/gold_benchmark_qwen3.json
shasum -a 256 checkpoints/lokalsoc-qwen3-4b-v2-ait/adapters.safetensors
```

On macOS, `script` uses `script -q <file> <command...>` as above. On Linux use
`script -q -c 'make demo' docs/launch/demo_terminal_session.txt`. Raw control
characters should be cleaned without changing verdict lines; the JSON artifact is
the authoritative output record.

## Shot details

- Use 110–125 columns, 16 pt terminal font, no secrets or host filesystem beyond
  the repository in frame. Avoid model-download footage; the run is offline.
- Never use a synthetic CLOSE as a neural model output. Label post-generation
  fault injection in a persistent on-screen lower third.
- Keep `wall_time_sec` from the executed JSON if citing runtime. No speed-up edits
  within an individual terminal inference; use jump cuts only between sections.
- Add subtitles in English and German. End cards link `<REPO_URL>`,
  `<HF_MODEL_URL>`, audit, and `REPRODUCE.md`.
