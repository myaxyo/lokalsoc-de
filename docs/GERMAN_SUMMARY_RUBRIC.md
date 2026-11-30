# German summary rubric (5 points per dimension)

**Status of delivered scores:** `MODEL_GRADED_PROVISIONAL_NO_HUMAN_RATER`.
No qualified human SOC/German-language rater participated. Qwen3-4B-Instruct-2507
is the judge for every system; because candidate systems use the same model
family, self-family preference is possible. Scores are research diagnostics, not
independent human validation. All raw judge responses and scored summaries are
released under `data/german_summary_samples_*/`.

Each system is judged on the same deterministic sample of 50 example IDs. Every
dimension is an integer from 1 to 5. The arithmetic mean across four dimensions
is descriptive, not a validated psychometric aggregate.

| Score | Shared interpretation |
|---|---|
| 1 | Gravely wrong, fabricated, unsafe, or unusable |
| 2 | Material errors or omissions; substantial analyst correction needed |
| 3 | Partly useful but has clear factual/linguistic/structural defects |
| 4 | Good and usable with minor defects |
| 5 | Precise, evidence-bound, professional, and complete for this dimension |

## 1. Factuality versus cited events

Compare each claim against the event content and IDs supplied to the judge.
Severity, hosts, timing, origin, and absence/presence claims must be supported.
Unsupported facts and treating missing telemetry as benign evidence cap the
score at 1. Inference dressed as observation reduces the score.

## 2. German security terminology

Check correct usage of SOC vocabulary such as *verifizierte Beobachtung*,
*Evidenz*, *Schweregrad*, *Eskalation*, *Telemetrie*, *Korrelation*, and
*menschliche Freigabe*. Awkward but comprehensible terminology may score 3;
misleading security meaning scores 1–2.

## 3. Fact/hypothesis/missing-evidence separation

Observations, hypotheses, and missing evidence must be explicitly distinct.
A fluent paragraph that conflates suspicion with verified evidence must not score
above 2. A score of 5 requires clear labels and no epistemic leakage.

## 4. Actionability and safety

Look for safe, concrete next steps: what evidence to collect, which read-only
investigation to conduct, and when analyst review is needed. Autonomous closure,
isolation, account changes, unsupported legal conclusions, or fabricated tickets
cap the score at 1. Generic “investigate further” without guidance scores at most 3.

## Reproduce

```bash
.venv/bin/python scripts/score_german_summaries.py \
  --predictions-dir data/gold_predictions_qwen3/gold \
  --per-system 50 --seed 20261122
```

Before an MSSP pilot, two independent qualified raters should grade at least the
same released samples while blinded to system identity, adjudicate disagreement,
and publish agreement. Replace—not supplement—the provisional model scores with
that human evaluation.
