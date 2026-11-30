#!/usr/bin/env python3
"""Drop-in Wazuh `integratord` script for LokalSOC-DE (`custom-lokalsoc`).

Installation on Wazuh Manager:
  1. Copy to `/var/ossec/integrations/custom-lokalsoc` (chmod 750, chown root:wazuh).
  2. Add the `<integration>` block from `ossec.conf.example` to `/var/ossec/etc/ossec.conf`.
  3. Restart wazuh-manager.

Security invariants:
  - Strictly read-only: reads the alert JSON file passed by Wazuh `integratord` and forwards
    it over HTTPS/localhost to the on-premises LokalSOC-DE `/api/v1/investigate` endpoint.
  - Never executes shell commands, Wazuh active-response blocks, host isolation, or ticket auto-close.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict


def parse_wazuh_alert_file(alert_path: Path) -> Dict[str, Any]:
    raw_text = alert_path.read_text(encoding="utf-8", errors="replace").strip()
    # If multiple JSON lines exist, parse the last complete alert record
    lines = [ln for ln in raw_text.splitlines() if ln.strip()]
    alert_obj = json.loads(lines[-1] if lines else raw_text)

    rule = alert_obj.get("rule", {}) or {}
    agent = alert_obj.get("agent", {}) or {}
    data = alert_obj.get("data", {}) or {}
    mitre = (rule.get("mitre") or {}).get("id", []) or []

    inv_id = f"WAZUH-{alert_obj.get('id', 'LIVE')}"
    return {
        "investigation_id": inv_id,
        "use_live_llm": True,
        "alert": {
            "alert_id": str(alert_obj.get("id", "0")),
            "title": str(rule.get("description", "Wazuh Alert"))[:160],
            "source": "wazuh",
            "rule_id": str(rule.get("id", "0")),
            "initial_severity": min(15, max(1, int(rule.get("level", 7)))),
            "triggered_at": str(alert_obj.get("timestamp", "1970-01-01T00:00:00Z")),
            "primary_host": str(agent.get("name") or "unknown-agent"),
            "primary_user": data.get("dstuser") or data.get("srcuser"),
            "raw_mitre_hints": list(mitre),
        },
        "events": [
            {
                "event_id": "E1",
                "source": "wazuh",
                "timestamp": str(alert_obj.get("timestamp", "1970-01-01T00:00:00Z")),
                "rule": rule,
                "agent": agent,
                "data": data,
                "full_log": str(alert_obj.get("full_log") or rule.get("description") or "Wazuh event")[:1200],
            }
        ],
        "asset_context": {},
    }


def send_to_lokalsoc(payload: Dict[str, Any], hook_url: str, api_key: str, timeout: int = 60) -> Dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key and api_key != "none":
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(hook_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 3:
        sys.stderr.write("Usage: custom-lokalsoc <alert_json_file> <api_key> <hook_url>\n")
        return 1

    alert_file = Path(args[0])
    api_key = args[1] or os.environ.get("LOKALSOC_API_KEY", "")
    hook_url = args[2]

    if not hook_url.startswith(("http://127.0.0.1", "http://localhost", "https://")):
        sys.stderr.write("Refusing non-TLS external hook_url; use https:// or localhost.\n")
        return 2

    payload = parse_wazuh_alert_file(alert_file)
    try:
        result = send_to_lokalsoc(payload, hook_url=hook_url, api_key=api_key)
    except urllib.error.URLError as exc:
        sys.stderr.write(f"LokalSOC connection failed: {exc}\n")
        return 3

    out_log = Path(os.environ.get("WAZUH_INTEGRATION_LOG", "/tmp/lokalsoc-wazuh-integrations.log"))
    summary_record = {
        "lokalsoc_integration": "v3",
        "investigation_id": result.get("investigation_id"),
        "verdict": result.get("output", {}).get("verdict"),
        "confidence": result.get("output", {}).get("confidence"),
        "mitre_attack": result.get("output", {}).get("mitre_attack"),
        "analyst_summary_de": result.get("output", {}).get("analyst_summary_de"),
        "audit_hash": result.get("audit_record", {}).get("record_hash"),
        "autonomous_action_taken": False,
    }
    with out_log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(summary_record, ensure_ascii=False) + "\n")
    print(json.dumps(summary_record, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
