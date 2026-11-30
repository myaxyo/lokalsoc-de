"""Unit tests for tamper-evident SHA-256 hash-chained audit logging, read-only SIEM connector, and FastAPI endpoints."""

import sqlite3
from pathlib import Path
from fastapi.testclient import TestClient

from lokalsoc.api import app
from lokalsoc.audit import TamperEvidentAuditLogger
from lokalsoc.normalizer import AlertNormalizer
from lokalsoc.schemas import LokalSOCOutput, NIS2Relevance, ReadOnlyQueryCall, Verdict
from lokalsoc.siem_connector import ReadOnlySIEMConnector


def test_tamper_evident_audit_chain_detects_modification(tmp_path: Path):
    db_file = tmp_path / "test_audit.db"
    logger = TamperEvidentAuditLogger(db_path=db_file)

    bundle = AlertNormalizer.build_bundle(
        investigation_id="INV-AUD-01",
        alert_dict={"title": "Test Alert", "rule_id": "5710", "initial_severity": 10},
        raw_events=[{"event_id": "E1", "source": "wazuh", "message": "Failed SSH login", "host": "host_001"}],
    )
    out = LokalSOCOutput(
        verdict=Verdict.ESCALATE,
        confidence=0.90,
        reason_codes=["AUTH_FAILURE_TO_SUCCESS"],
        supporting_event_ids=["E1"],
        analyst_summary_de="Verdächtige Anmeldung auf host_001 (Evidenz: E1).",
        nis2_relevance=NIS2Relevance.MEDIUM,
    )

    rec1 = logger.log_investigation(bundle, out, {"step": 1})
    rec2 = logger.log_investigation(bundle, out, {"step": 2})
    assert rec2["prev_hash"] == rec1["record_hash"]

    check_ok = logger.verify_chain_integrity()
    assert check_ok["valid"] is True
    assert check_ok["records_checked"] == 2

    # Simulate database tampering: attacker alters verdict of seq_id=1
    with sqlite3.connect(db_file) as conn:
        conn.execute("UPDATE audit_records SET output_json = '{\"tampered\": true}' WHERE seq_id = 1")
        conn.commit()

    check_tampered = logger.verify_chain_integrity()
    assert check_tampered["valid"] is False
    assert "Tampering detected" in check_tampered["error"]


def test_readonly_siem_connector_executes_approved_template():
    conn = ReadOnlySIEMConnector()
    q = ReadOnlyQueryCall(template_id="AUTH_HISTORY_V1", arguments={"user": "user_018", "window": "24h"})
    res = conn.execute_template(q)
    # No SIEM backend is wired: connector must say so, never fake execution.
    assert res["status"] == "NOT_EXECUTED_NO_SIEM_BACKEND"
    assert res["results"] is None
    assert res["mutating_action_performed"] is False
    assert "SELECT" in res["parameterized_query"]


def test_fastapi_endpoints_and_privacy_enforcement():
    client = TestClient(app)

    r_health = client.get("/api/v1/health")
    assert r_health.status_code == 200
    assert r_health.json()["autonomous_remediation_enabled"] is False

    r_tpl = client.get("/api/v1/templates")
    assert r_tpl.status_code == 200
    assert r_tpl.json()["count"] == 8

    # Test investigation endpoint (with use_live_llm=False for fast deterministic unit test)
    payload = {
        "investigation_id": "INV-API-TEST-01",
        "use_live_llm": False,
        "alert": {
            "title": "SSH Brute Force on srv-finanz-01",
            "source": "wazuh",
            "rule_id": "5712",
            "initial_severity": 12,
        },
        "events": [
            {
                "event_id": "E1",
                "source": "wazuh",
                "timestamp": "2026-11-22T12:00:00Z",
                "event_type": "auth_failure",
                "host": "srv-finanz-01",
                "user": "schmidt.anna",
                "src_ip": "185.220.101.99",
                "severity": 12,
                "message": "Multiple failed SSH logins for schmidt.anna from 185.220.101.99",
            }
        ],
    }
    r_inv = client.post("/api/v1/investigate", json=payload)
    assert r_inv.status_code == 200
    data = r_inv.json()
    assert data["output"]["verdict"] == "ESCALATE"
    # Verify PII was scrubbed before triage
    assert "schmidt.anna" not in data["pseudonymized_bundle"]["events"][0]["message"]
    assert data["audit_record"]["record_hash"]
