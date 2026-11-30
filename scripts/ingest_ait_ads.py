"""Stream AIT-ADS Wazuh alert files once and write a compact per-alert JSONL cache.

Source: AIT Alert Data Set (Landauer et al.), Zenodo 10.5281/zenodo.8263181, CC-BY-4.0.
The compact cache keeps only fields needed for investigation-bundle construction.
"""

from __future__ import annotations

import argparse
import json
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = PROJECT_ROOT / "data" / "external" / "ait_ads"
OUT_DIR = PROJECT_ROOT / "data" / "interim" / "ait_ads"

SCENARIOS = ["fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson"]


def _ts(s: str) -> float:
    return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").timestamp() if "T" in s else float(s)


def compact_file(scenario: str) -> dict:
    src = RAW_DIR / f"{scenario}_wazuh.json"
    dst = OUT_DIR / f"{scenario}.jsonl"
    n = 0
    with src.open("r", encoding="utf-8", errors="replace") as fin, dst.open("w", encoding="utf-8") as fout:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            rule = d.get("rule", {})
            pre = d.get("predecoder", {})
            data = d.get("data", {}) or {}
            rec = {
                "ts": _ts(d.get("@timestamp", "1970-01-01T00:00:00")),
                "host": pre.get("hostname") or d.get("agent", {}).get("name", "unknown"),
                "agent_ip": d.get("agent", {}).get("ip"),
                "program": pre.get("program_name"),
                "rule_id": str(rule.get("id", "")),
                "level": int(rule.get("level", 0)),
                "desc": rule.get("description", ""),
                "groups": rule.get("groups", []),
                "mitre": (rule.get("mitre") or {}).get("id", []),
                "location": d.get("location", ""),
                "srcip": data.get("srcip"),
                "dstip": data.get("dstip"),
                "srcuser": data.get("srcuser"),
                "dstuser": data.get("dstuser"),
                "url": data.get("url"),
                "full_log": (d.get("full_log") or "")[:600],
                "orig_id": d.get("id"),
            }
            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            n += 1
    return {"scenario": scenario, "alerts": n}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(max_workers=args.workers) as ex:
        for r in ex.map(compact_file, SCENARIOS):
            print(r, flush=True)
