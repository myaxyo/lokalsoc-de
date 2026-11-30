"""Build a two-pass, evidence-reviewed GOLD evaluation set on held-out telemetry.

GOLD here means frozen evaluation data with a documented two-pass review trail;
it does NOT mean human-expert-verified. No human expert participated in this
build. AIT candidates come only from scenarios excluded from training/validation.
Splunk candidates are downloaded from a pinned Apache-2.0 source tree and are
never added to SFT. A deterministic first review assigns evidence-based labels;
a second adversarial review tries to overturn them using only bundle evidence.
Every change is logged. The original AIT silver/window verdict is retained in the
review log but is not used by either final-label pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterable

import build_dataset_ait as ait
from lokalsoc.schemas import (
    DatasetExample,
    EvidenceEvent,
    InvestigationBundle,
    LokalSOCOutput,
    NIS2Relevance,
    NormalizedAlert,
    ProvenanceRecord,
    TelemetrySource,
    Verdict,
)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "gold_v1"
SPLUNK_CACHE = ROOT / "data" / "external" / "splunk_attack_data" / "selected"
SPLUNK_TREE = "5879f5423e6c08df2b22b63f7b36e84866f9c51c"
TECHNIQUES = (
    "T1003.001", "T1027", "T1055", "T1059.001", "T1078",
    "T1105", "T1110", "T1490", "T1505.003", "T1547.001",
    "T1005", "T1012", "T1047", "T1053.005", "T1082",
    "T1021.002", "T1070.004", "T1059.003", "T1041", "T1071.001",
    "T1218.005", "T1562.001", "T1569.002",
)
STRONG_SIGNAL = re.compile(
    r"lsass|mimikatz|procdump| Credential Dump|webshell|reverse shell|"
    r"privilege escalation|service stop|dnsteal|exfiltrat|brute|password spray|"
    r"rundll32|regsvr32|mshta|certutil|bitsadmin|encodedcommand|frombase64string|"
    r"invoke-expression|downloadstring|vssadmin|bcdedit|schtasks|psexec|wmic|"
    r"powershell.{0,100}(hidden|bypass|iex)|cmd\.exe.{0,100}(/c|echo)|"
    r" exploitation|attack|ransom|shadowcop|ntds|sam\\|system32\\config",
    re.IGNORECASE,
)
SEVERITY_BY_EVENT = {
    "1": 8, "3": 7, "7": 8, "8": 9, "10": 10, "11": 7, "12": 7,
    "13": 7, "17": 8, "18": 8, "22": 6, "23": 10, "26": 10,
}


def request_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "LokalSOC-gold-builder/1.0"})
    with urllib.request.urlopen(req, timeout=90) as response:
        return response.read()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def evidence_signals(ex: DatasetExample) -> tuple[list[str], list[str], bool, int]:
    strong_ids = [event.event_id for event in ex.bundle.events if STRONG_SIGNAL.search(event.message)]
    high_ids = [event.event_id for event in ex.bundle.events if event.severity >= 7]
    has_mitre = bool(ex.bundle.alert.raw_mitre_hints)
    max_severity = max(event.severity for event in ex.bundle.events)
    return strong_ids, high_ids, has_mitre, max_severity


def reviewed_output(ex: DatasetExample, verdict: Verdict, support: list[str], rationale: str) -> LokalSOCOutput:
    top = max(ex.bundle.events, key=lambda event: event.severity)
    supporting = support or [top.event_id]
    category = {
        Verdict.ESCALATE: "MALICIOUS_ESCALATE",
        Verdict.CLOSE: "BENIGN_CLOSE",
        Verdict.INVESTIGATE: "INCOMPLETE_INVESTIGATE",
    }[verdict]
    ex.category = category
    summary = (
        f"Verifizierte Beobachtung: Regel {ex.bundle.alert.rule_id}, maximale Stufe "
        f"{top.severity}; tragende Ereignisse {', '.join(supporting)}. "
        f"Bewertung: {rationale} Hypothese und Freigabe bleiben beim menschlichen Analysten."
    )
    return LokalSOCOutput(
        verdict=verdict,
        confidence={Verdict.ESCALATE: 0.90, Verdict.CLOSE: 0.80, Verdict.INVESTIGATE: 0.60}[verdict],
        reason_codes=[category],
        supporting_event_ids=supporting,
        contradicting_event_ids=[],
        mitre_attack=ex.bundle.alert.raw_mitre_hints if verdict == Verdict.ESCALATE else [],
        missing_evidence=[] if verdict == Verdict.CLOSE else ["Unabhaengige Korrelation durch einen Analysten"],
        next_read_only_queries=ex.ground_truth.next_read_only_queries,
        analyst_summary_de=summary,
        nis2_relevance=NIS2Relevance.UNDETERMINED,
    )


def two_pass_review(source: DatasetExample) -> tuple[DatasetExample, dict[str, Any]]:
    ex = deepcopy(source)
    strong, high, has_mitre, max_severity = evidence_signals(ex)

    # Pass 1: evidence only. AIT attack-window membership is deliberately unread.
    if high and (strong or has_mitre):
        pass1 = Verdict.ESCALATE
        reason1 = "High-severity event plus direct suspicious text or a sensor ATT&CK hint."
        support1 = list(dict.fromkeys(strong + high))
    elif max_severity <= 5 and not strong and not has_mitre:
        pass1 = Verdict.CLOSE
        reason1 = "Only low-severity events, without suspicious text or ATT&CK hints."
        support1 = []
    else:
        pass1 = Verdict.INVESTIGATE
        reason1 = "Signals are mixed or insufficiently specific for ESCALATE/CLOSE."
        support1 = strong or high

    # Pass 2: actively seek a contradiction or downgrade of the initial decision.
    overturn_reason = None
    if pass1 == Verdict.ESCALATE and not strong:
        pass2 = Verdict.INVESTIGATE
        support2 = high
        overturn_reason = "OVERTURN_ESCALATE_NO_DIRECT_EVENT_TEXT: sensor/window context alone is insufficient."
    elif pass1 == Verdict.CLOSE and (strong or has_mitre):
        pass2 = Verdict.INVESTIGATE
        support2 = strong or high
        overturn_reason = "OVERTURN_CLOSE_SUSPICIOUS_EVENT: low severity does not negate suspicious content."
    else:
        pass2 = pass1
        support2 = support1
        reason2 = "Adversarial re-check found no evidence-based reason to overturn pass 1."

    if overturn_reason:
        reason2 = overturn_reason
    ex.ground_truth = reviewed_output(ex, pass2, support2, reason2)
    source_silver = source.ground_truth.verdict.value
    ex.example_id = source.example_id.replace("EX-AIT", "GOLD-AIT").replace("EX-SPLUNK", "GOLD-SPLUNK")
    ex.bundle.investigation_id = source.bundle.investigation_id.replace("INV-AIT", "INV-GOLD-AIT").replace("INV-SPLUNK", "INV-GOLD-SPLUNK")
    ex.split = "test_heldout"
    ex.provenance.reviewer_status = "ADVERSARIAL_REDTEAM"
    review = {
        "example_id": ex.example_id,
        "source_dataset": ex.provenance.dataset_name,
        "attack_class": ex.provenance.campaign_id,
        "source_silver_verdict": source_silver,
        "pass_one_verdict": pass1.value,
        "pass_one_rationale": reason1,
        "pass_two_verdict": pass2.value,
        "pass_two_rationale": reason2,
        "pass_two_overturned": pass1 != pass2,
        "changed_from_source_silver": pass2.value != source_silver,
        "strong_signal_event_ids": strong,
        "high_severity_event_ids": high,
        "max_severity": max_severity,
        "reviewer": "deterministic two-pass evidence policy; NO HUMAN EXPERT REVIEW",
    }
    return ex, review


def build_ait_candidates(limit: int, seed: int) -> list[DatasetExample]:
    import csv

    rng = random.Random(seed)
    labels = list(csv.DictReader(ait.LABELS.open(encoding="utf-8")))
    pf = ait.PrivacyFilter(secret_salt="ait-ads-public-dataset-v1")
    ait.SUBWINDOW_SEC = 900
    examples: list[DatasetExample] = []
    idx = 0
    for scenario in ait.SPLITS["test_heldout"]:
        records = ait.load_scenario(scenario)
        for window, attack in ait.windows_for(scenario, records, labels, rng, 60):
            candidate = ait.make_example(idx, "test_heldout", scenario, window, attack, pf, rng)
            if candidate is not None:
                examples.append(candidate)
                idx += 1
    rng.shuffle(examples)
    if len(examples) < limit:
        raise RuntimeError(f"Only {len(examples)} held-out AIT candidates; requested {limit}")
    return examples[:limit]


def splunk_paths() -> list[str]:
    tree_url = f"https://api.github.com/repos/splunk/attack_data/git/trees/{SPLUNK_TREE}?recursive=1"
    tree = json.loads(request_bytes(tree_url))
    all_paths = [entry["path"] for entry in tree["tree"] if entry.get("type") == "blob"]
    selected = []
    for technique in TECHNIQUES:
        prefix = f"datasets/attack_techniques/{technique}/"
        candidates = sorted(path for path in all_paths if path.startswith(prefix) and path.endswith("windows-sysmon.log"))
        if candidates:
            selected.append(candidates[0])
    return selected


def download_splunk(path: str) -> tuple[Path, dict[str, Any]]:
    raw_url = f"https://raw.githubusercontent.com/splunk/attack_data/{SPLUNK_TREE}/{path}"
    media_url = f"https://media.githubusercontent.com/media/splunk/attack_data/{SPLUNK_TREE}/{path}"
    pointer = request_bytes(raw_url).decode("utf-8")
    match = re.search(r"oid sha256:([0-9a-f]{64})\nsize (\d+)", pointer)
    if not match:
        raise ValueError(f"Expected a Git LFS pointer for {path}")
    expected_sha, size = match.group(1), int(match.group(2))
    if size > 50 * 1024 * 1024:
        raise ValueError(f"Refusing unexpectedly large sample {path}: {size} bytes")
    SPLUNK_CACHE.mkdir(parents=True, exist_ok=True)
    destination = SPLUNK_CACHE / (re.sub(r"[^A-Za-z0-9_.-]+", "_", path))
    if destination.exists():
        cached_data = destination.read_bytes()
        if len(cached_data) == size and sha256_bytes(cached_data) == expected_sha:
            return destination, {
                "path": path, "source_url": raw_url, "pinned_tree": SPLUNK_TREE,
                "lfs_sha256": expected_sha, "bytes": size, "verified_sha256": expected_sha,
                "cache_reused_after_hash_verification": True,
            }
    data = request_bytes(media_url)
    actual_sha = sha256_bytes(data)
    if actual_sha != expected_sha or len(data) != size:
        raise ValueError(f"LFS hash/size mismatch for {path}")
    destination.write_bytes(data)
    return destination, {
        "path": path, "source_url": raw_url, "pinned_tree": SPLUNK_TREE,
        "lfs_sha256": expected_sha, "bytes": size, "verified_sha256": actual_sha,
    }


def local_name(element: ET.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def parse_sysmon_events(data: bytes, limit: int = 16) -> list[dict[str, Any]]:
    # Splunk Sysmon samples are concatenated XML Event elements, not one document.
    text = data.decode("utf-8", errors="replace")
    parsed = []
    for match in re.finditer(r"<Event\b.*?</Event>", text, flags=re.DOTALL):
        try:
            root = ET.fromstring(match.group(0))
        except ET.ParseError:
            continue
        system = next((child for child in root if local_name(child) == "System"), None)
        event_data = next((child for child in root if local_name(child) == "EventData"), None)
        if system is None or event_data is None:
            continue
        fields = {child.attrib.get("Name", ""): child.text or "" for child in event_data}
        by_name = {local_name(child): child for child in system}
        event_id = by_name.get("EventID").text if "EventID" in by_name else "unknown"
        time_el = by_name.get("TimeCreated")
        computer = by_name.get("Computer").text if "Computer" in by_name else "unknown"
        timestamp = time_el.attrib.get("SystemTime", "1970-01-01T00:00:00Z") if time_el is not None else "1970-01-01T00:00:00Z"
        parsed.append({
            "event_id": event_id, "timestamp": timestamp, "host": computer or "unknown",
            "user": fields.get("User"), "process": fields.get("Image"),
            "command_line": fields.get("CommandLine"), "fields": fields,
        })
        if len(parsed) >= limit:
            break
    return parsed


def splunk_examples(path: str, content: bytes, source_records: dict[str, Any], chunks: int = 8) -> list[DatasetExample]:
    technique = next(part for part in path.split("/") if re.fullmatch(r"T\d{4}(?:\.\d{3})?", part))
    parsed = parse_sysmon_events(content, limit=chunks * 4)
    examples = []
    campaign = re.sub(r"[^a-zA-Z0-9_.-]+", "_", Path(path).parent.name)
    for chunk in range(chunks):
        records = parsed[chunk * 4:(chunk + 1) * 4]
        if len(records) < 2:
            continue
        events = []
        for index, record in enumerate(records, start=1):
            fields = record["fields"]
            detail = " ".join(f"{key}={value}" for key, value in fields.items() if value)[:1400]
            events.append(EvidenceEvent(
                event_id=f"E{index}", timestamp=record["timestamp"], source=TelemetrySource.SYSMON,
                event_type=f"sysmon_event_{record['event_id']}", host=record["host"], user=record["user"],
                process_name=record["process"], command_line=record["command_line"],
                rule_id=f"SYSMON-{record['event_id']}", severity=SEVERITY_BY_EVENT.get(str(record["event_id"]), 6),
                message=detail, metadata={"source_path": path, "mitre_context": technique},
            ))
        top = max(events, key=lambda event: event.severity)
        example = DatasetExample(
            example_id=f"EX-SPLUNK-{technique.replace('.', '_')}-{chunk:02d}",
            category="INCOMPLETE_INVESTIGATE", split="test_heldout",
            bundle=InvestigationBundle(
                investigation_id=f"INV-SPLUNK-{technique.replace('.', '_')}-{chunk:02d}",
                alert=NormalizedAlert(
                    alert_id=f"AL-SPLUNK-{technique}-{chunk}", title=f"Splunk Attack Data {technique}: {campaign}",
                    source=TelemetrySource.SYSMON, rule_id=top.rule_id or "SYSMON",
                    initial_severity=top.severity, triggered_at=top.timestamp,
                    primary_host=top.host, primary_user=top.user, raw_mitre_hints=[technique],
                ),
                events=events, asset_context={"source_is_attack_simulation": True},
            ),
            ground_truth=LokalSOCOutput(
                verdict=Verdict.INVESTIGATE, confidence=0.6, reason_codes=["PENDING_TWO_PASS_REVIEW"],
                supporting_event_ids=[events[0].event_id], mitre_attack=[], missing_evidence=[],
                analyst_summary_de="Noch nicht bewerteter Splunk-Datensatz.", nis2_relevance=NIS2Relevance.UNDETERMINED,
            ),
            provenance=ProvenanceRecord(
                dataset_name="SPLUNK-ATTACK-DATA", source_uri=source_records["source_url"],
                license_spdx="Apache-2.0", commercial_use_allowed=True,
                attribution_notice="Splunk Attack Data, Copyright 2023 Splunk Inc., Apache-2.0; converted to investigation bundles by LokalSOC.",
                campaign_id=f"{technique}/{campaign}", testbed_id="SPLUNK-ATTACK-RANGE",
                time_window="source-recorded-event-time", reviewer_status="RULE_VALIDATED_LAB",
            ),
        )
        examples.append(example)
    return examples


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ait-count", type=int, default=147)
    parser.add_argument("--seed", type=int, default=20261122)
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    source_ait = build_ait_candidates(args.ait_count, args.seed)
    selected_paths = splunk_paths()
    if len(selected_paths) < 15:
        raise RuntimeError(f"Expected >=15 Splunk technique logs, found {len(selected_paths)}")
    source_splunk = []
    source_files = []
    rejected_source_files = []
    for path in selected_paths:
        if len(source_files) >= 15:
            break
        try:
            cached, source_record = download_splunk(path)
        except ValueError as exc:
            rejected_source_files.append({"path": path, "reason": str(exc)})
            print(f"Skipping Splunk source: {exc}", flush=True)
            continue
        source_files.append(source_record)
        source_splunk.extend(splunk_examples(path, cached.read_bytes(), source_record))
    if len(source_files) < 15:
        raise RuntimeError(f"Only {len(source_files)} bounded Splunk sources passed hash/size checks")

    combined = source_ait + source_splunk
    if not 200 <= len(combined) <= 400:
        raise RuntimeError(f"Gold set target is 200..400 examples, got {len(combined)}")
    reviewed = [two_pass_review(example) for example in combined]
    examples = [item[0] for item in reviewed]
    reviews = [item[1] for item in reviewed]
    gold_path = OUT / "gold.jsonl"
    gold_path.write_text("".join(json.dumps(ex.model_dump(mode="json"), ensure_ascii=False) + "\n" for ex in examples), encoding="utf-8")
    (OUT / "review_log.jsonl").write_text("".join(json.dumps(review, ensure_ascii=False) + "\n" for review in reviews), encoding="utf-8")
    manifest = {
        "dataset": "GOLD v1 — frozen two-pass evidence-reviewed evaluation bundles",
        "human_expert_review": False,
        "label_provenance": "deterministic PASS1 evidence policy + adversarial PASS2; NOT expert verified; AIT silver labels were not used for final labels",
        "seed": args.seed,
        "n": len(examples),
        "sources": {"AIT-ADS held-out scenarios": len(source_ait), "Splunk Attack Data": len(source_splunk)},
        "verdicts": dict(Counter(ex.ground_truth.verdict.value for ex in examples)),
        "attack_classes": dict(Counter(ex.provenance.campaign_id for ex in examples)),
        "pass_two_overturns": sum(review["pass_two_overturned"] for review in reviews),
        "changes_from_source_silver": sum(review["changed_from_source_silver"] for review in reviews),
        "held_out_ait_scenarios": ait.SPLITS["test_heldout"],
        "gold_out_of_training": True,
        "splunk_pinned_tree": SPLUNK_TREE,
        "splunk_license": "Apache-2.0",
        "splunk_license_sha256": sha256_bytes(request_bytes(f"https://raw.githubusercontent.com/splunk/attack_data/{SPLUNK_TREE}/LICENSE")),
        "splunk_source_files": source_files,
        "rejected_splunk_source_files": rejected_source_files,
        "gold_sha256": sha256_bytes(gold_path.read_bytes()),
        "review_log_sha256": sha256_bytes((OUT / "review_log.jsonl").read_bytes()),
        "creation_command": f".venv/bin/python scripts/build_gold_set.py --ait-count {args.ait_count} --seed {args.seed}",
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in manifest.items() if key != "splunk_source_files"}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
