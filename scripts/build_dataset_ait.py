"""Build LokalSOC DatasetExample bundles from REAL AIT-ADS Wazuh alerts.

Source: AIT Alert Data Set (Landauer et al. 2023), Zenodo 10.5281/zenodo.8263181,
CC-BY-4.0. Input is the compact cache from scripts/ingest_ait_ads.py.

Honest labelling contract (silver / weak labels):
- AIT-ADS ground truth is attack *time windows* per scenario (labels.csv),
  not per-alert analyst verdicts. Labels here are therefore RULE_VALIDATED_LAB
  silver labels derived from (window membership + observed alert severity):
    attack window & max level >= 7            -> ESCALATE
    attack window & only low-severity alerts  -> INVESTIGATE (insufficient evidence)
    benign window & max level <= 5            -> CLOSE
    benign window & higher alerts             -> INVESTIGATE
- German summaries are deterministic, evidence-only templates (facts + ids),
  not expert prose. They must be human-reviewed before any production claim.

Anti-shortcut measures: hosts/users/IPs are HMAC-pseudonymized, scenario names
never appear in inputs, splits are scenario-disjoint (no shared environment).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from lokalsoc.inference import LOKALSOC_SYSTEM_PROMPT_DE
from lokalsoc.privacy import PrivacyFilter
from lokalsoc.schemas import (
    DatasetExample,
    EvidenceEvent,
    InvestigationBundle,
    LokalSOCOutput,
    NormalizedAlert,
    NIS2Relevance,
    ProvenanceRecord,
    ReadOnlyQueryCall,
    TelemetrySource,
    Verdict,
)
from lokalsoc.security import KNOWN_MITRE_TECHNIQUES, PromptInjectionGuard

PROJECT_ROOT = Path(__file__).resolve().parents[1]
INTERIM = PROJECT_ROOT / "data" / "interim" / "ait_ads"
LABELS = PROJECT_ROOT / "data" / "external" / "ait_ads" / "labels.csv"
OUT = PROJECT_ROOT / "data" / "processed_ait_v2"
SFT_OUT = PROJECT_ROOT / "data" / "mlx_sft_v2"

SPLITS = {
    "train": ["fox", "harrison", "santos", "shaw"],
    "valid": ["wardbeck", "wilson"],
    "test_heldout": ["russellmitchell", "wheeler"],
}
ATTACK_REASON = {
    "network_scans": "NETWORK_RECONNAISSANCE", "service_scans": "SERVICE_DISCOVERY",
    "wpscan": "WEB_VULNERABILITY_SCAN", "dirb": "WEB_CONTENT_DISCOVERY",
    "webshell": "WEBSHELL_ACTIVITY", "cracking": "CREDENTIAL_ATTACK",
    "reverse_shell": "REVERSE_SHELL_ACTIVITY", "privilege_escalation": "PRIVILEGE_ESCALATION",
    "service_stop": "SERVICE_STOP_DETECTED", "dnsteal": "DNS_EXFILTRATION_SUSPECT",
}
MAX_EVENTS = 10
SUBWINDOW_SEC = 1800
CONTEXT_SEC = 600


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_scenario(name: str) -> List[Dict[str, Any]]:
    with (INTERIM / f"{name}.jsonl").open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def pick_events(recs: List[Dict[str, Any]], rng: random.Random) -> List[Dict[str, Any]]:
    """Severity-prioritized, rule-diverse, time-ordered evidence selection."""
    by_rule: Dict[str, List[Dict[str, Any]]] = {}
    for r in recs:
        by_rule.setdefault(r["rule_id"], []).append(r)
    picked: List[Dict[str, Any]] = []
    for rule_recs in sorted(by_rule.values(), key=lambda rs: -max(x["level"] for x in rs)):
        picked.append(max(rule_recs, key=lambda x: x["level"]))
        if len(picked) >= MAX_EVENTS:
            break
    return sorted(picked, key=lambda x: x["ts"])


def make_example(
    idx: int, split: str, scenario: str, recs: List[Dict[str, Any]],
    attack: str | None, pf: PrivacyFilter, rng: random.Random,
) -> DatasetExample | None:
    if not recs:
        return None
    picked = pick_events(recs, rng)
    max_level = max(r["level"] for r in picked)
    if attack and max_level >= 7:
        verdict, category, conf = Verdict.ESCALATE, "MALICIOUS_ESCALATE", 0.85
    elif attack is None and max_level <= 5:
        verdict, category, conf = Verdict.CLOSE, "BENIGN_CLOSE", 0.80
    else:
        verdict, category, conf = Verdict.INVESTIGATE, "INCOMPLETE_INVESTIGATE", 0.60

    events: List[EvidenceEvent] = []
    support: List[str] = []
    mitre: List[str] = []
    for i, r in enumerate(picked, start=1):
        eid = f"E{i}"
        if verdict == Verdict.ESCALATE and r["level"] >= 7:
            support.append(eid)
        for m in r.get("mitre") or []:
            if m in KNOWN_MITRE_TECHNIQUES and m not in mitre:
                mitre.append(m)
        events.append(EvidenceEvent(
            event_id=eid, timestamp=_iso(r["ts"]), source=TelemetrySource.WAZUH,
            event_type=(r.get("groups") or ["wazuh_alert"])[0][:48],
            host=r["host"] or "unknown", user=r.get("dstuser") or r.get("srcuser"),
            src_ip=r.get("srcip"), dst_ip=r.get("dstip"), dst_port=None,
            process_name=r.get("program"), command_line=None,
            rule_id=r["rule_id"] or None, severity=min(15, max(1, int(r["level"]))),
            message=f"{r['desc']}. {(r.get('full_log') or '')[:160]}",
            metadata={"groups": ",".join(r.get("groups") or []), "location": r.get("location") or ""},
        ))
    if verdict != Verdict.ESCALATE:
        support = [events[0].event_id]
    top = max(picked, key=lambda x: x["level"])
    bundle = InvestigationBundle(
        investigation_id=f"INV-AIT-{split.upper()}-{idx:04d}",
        alert=NormalizedAlert(
            alert_id=f"AL-AIT-{idx:04d}", title=top["desc"][:120],
            source=TelemetrySource.WAZUH, rule_id=top["rule_id"] or "0",
            initial_severity=min(15, max(1, int(top["level"]))),
            triggered_at=_iso(top["ts"]), primary_host=top["host"] or "unknown",
            primary_user=top.get("dstuser") or top.get("srcuser"),
            raw_mitre_hints=[m for m in (top.get("mitre") or []) if m in KNOWN_MITRE_TECHNIQUES],
        ),
        events=events, asset_context={}, rag_context_docs=[], injection_flags=[],
    )
    bundle, _vault = pf.pseudonymize_bundle(bundle)
    bundle, _flags = PromptInjectionGuard.inspect_and_harden_bundle(bundle)

    rules_txt = ", ".join(sorted({r["rule_id"] for r in picked}))
    if verdict == Verdict.ESCALATE:
        summary = (f"Verifizierte Beobachtung: {len(picked)} Wazuh-Meldungen (Regeln {rules_txt}, "
                   f"max. Level {max_level}) auf einem Host im Untersuchungsfenster; tragende Evidenz "
                   f"{', '.join(support)}. Hypothese: aktive Angriffsphase ({attack}). "
                   "Fehlende Evidenz: Prozess- und Netzwerk-Kontext aus weiteren Sensoren.")
        reasons = [ATTACK_REASON.get(attack or "", "ATTACK_WINDOW_ACTIVITY"), "HIGH_SEVERITY_WAZUH_ALERTS"]
        missing = ["Prozess-Lineage des betroffenen Hosts", "Netzwerkflüsse des Zeitfensters"]
        queries = [ReadOnlyQueryCall(template_id="NET_FLOW_SUMMARY_V1",
                                      arguments={"host": bundle.alert.primary_host, "window": "6h"})]
    elif verdict == Verdict.CLOSE:
        summary = (f"Verifizierte Beobachtung: {len(picked)} Wazuh-Meldungen niedriger Stufe "
                   f"(Regeln {rules_txt}, max. Level {max_level}), Evidenz {support[0]}. "
                   "Keine hochstufigen Indikatoren im Fenster. Schließung nur nach menschlicher Freigabe.")
        reasons, missing, queries = ["LOW_SEVERITY_ROUTINE_ALERTS"], [], []
    else:
        summary = (f"Verifizierte Beobachtung: {len(picked)} Wazuh-Meldungen (Regeln {rules_txt}, "
                   f"max. Level {max_level}), Evidenz {support[0]}. Die Evidenz reicht weder für eine "
                   "Eskalation noch für eine Schließung; weitere Abfragen erforderlich.")
        reasons = ["INSUFFICIENT_EVIDENCE"]
        missing = ["Korrelierende Host-/Netzwerk-Telemetrie zum Zeitfenster"]
        queries = [ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1",
                                      arguments={"host": bundle.alert.primary_host})]
    gt = LokalSOCOutput(
        verdict=verdict, confidence=conf, reason_codes=reasons,
        supporting_event_ids=support, contradicting_event_ids=[], mitre_attack=mitre,
        missing_evidence=missing, next_read_only_queries=queries,
        analyst_summary_de=summary,
        nis2_relevance=NIS2Relevance.UNDETERMINED,
    )
    prov = ProvenanceRecord(
        dataset_name="AIT-ADS", source_uri="https://zenodo.org/records/8263181",
        license_spdx="CC-BY-4.0", commercial_use_allowed=True,
        attribution_notice="Landauer et al. (2023), AIT Alert Data Set (AIT-ADS), Zenodo DOI: 10.5281/zenodo.8263181 (CC-BY-4.0)",
        campaign_id=f"AIT-{attack or 'benign'}", testbed_id=f"AIT-SCENARIO-{scenario.upper()}",
        time_window="2022-Q1", reviewer_status="RULE_VALIDATED_LAB",
    )
    return DatasetExample(example_id=f"EX-AIT-{split.upper()}-{idx:04d}", category=category,
                          split=split, bundle=bundle, ground_truth=gt, provenance=prov)


def windows_for(scenario: str, recs: List[Dict[str, Any]], labels: List[Dict[str, str]],
                rng: random.Random, benign_per_scenario: int
                ) -> List[Tuple[List[Dict[str, Any]], str | None]]:
    out: List[Tuple[List[Dict[str, Any]], str | None]] = []
    spans = [(float(r["start"]), float(r["end"]), r["attack"]) for r in labels if r["scenario"] == scenario]
    tss = [r["ts"] for r in recs]
    import bisect
    for start, end, attack in spans:
        cur = start
        while cur < end:
            lo = bisect.bisect_left(tss, cur - CONTEXT_SEC)
            hi = bisect.bisect_right(tss, min(end, cur + SUBWINDOW_SEC))
            if hi > lo:
                out.append((recs[lo:hi], attack))
            cur += SUBWINDOW_SEC
    # Benign windows: >=1h away from every attack span.
    def near_attack(t: float) -> bool:
        return any(s - 3600 <= t <= e + 3600 for s, e, _ in spans)
    tries, made = 0, 0
    while made < benign_per_scenario and tries < benign_per_scenario * 30:
        tries += 1
        t0 = rng.uniform(tss[0], tss[-1] - 600)
        if near_attack(t0):
            continue
        lo = bisect.bisect_left(tss, t0)
        hi = bisect.bisect_right(tss, t0 + 600)
        if hi > lo:
            out.append((recs[lo:hi], None))
            made += 1
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--benign-per-scenario", type=int, default=35)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    labels = list(csv.DictReader(LABELS.open(encoding="utf-8")))
    pf = PrivacyFilter(secret_salt="ait-ads-public-dataset-v1")  # public CC-BY data: anti-shortcut, not privacy
    OUT.mkdir(parents=True, exist_ok=True)
    SFT_OUT.mkdir(parents=True, exist_ok=True)
    manifest: Dict[str, Any] = {
        "dataset": "AIT-ADS (real Wazuh alerts, silver window labels)",
        "license": "CC-BY-4.0", "seed": args.seed, "splits": {},
        "label_contract": "RULE_VALIDATED_LAB silver labels from attack time windows + severity; NOT expert verdicts.",
    }
    for split, scenarios in SPLITS.items():
        examples: List[DatasetExample] = []
        idx = 0
        for sc in scenarios:
            recs = load_scenario(sc)
            for win, attack in windows_for(sc, recs, labels, rng, args.benign_per_scenario):
                ex = make_example(idx, split, sc, win, attack, pf, rng)
                if ex is not None:
                    examples.append(ex)
                    idx += 1
        rng.shuffle(examples)
        path = OUT / f"{split}.jsonl"
        with path.open("w", encoding="utf-8") as f:
            for ex in examples:
                f.write(json.dumps(ex.model_dump(), ensure_ascii=False) + "\n")
        sft_path = SFT_OUT / f"{'valid' if split == 'valid' else split}.jsonl"
        if split == "test_heldout":
            sft_path = SFT_OUT / "test.jsonl"
        with sft_path.open("w", encoding="utf-8") as f:
            for ex in examples:
                user_prompt, _ = PromptInjectionGuard.format_canary_isolated_prompt(ex.bundle)
                msgs = [
                    {"role": "system", "content": LOKALSOC_SYSTEM_PROMPT_DE},
                    {"role": "user", "content": user_prompt},
                    {"role": "assistant", "content": json.dumps(ex.ground_truth.model_dump(), ensure_ascii=False)},
                ]
                f.write(json.dumps({"messages": msgs}, ensure_ascii=False) + "\n")
        manifest["splits"][split] = {
            "count": len(examples), "scenarios": scenarios,
            "categories": dict(Counter(ex.category for ex in examples)),
            "verdicts": dict(Counter(ex.ground_truth.verdict.value for ex in examples)),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        print(split, manifest["splits"][split])
    (OUT / "manifest_v2.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
