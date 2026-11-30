"""Tests for Dataset v3 strict Gold disjointness, BSI § 32 BSIG / DFIR-IRIS exporters, and Wazuh integration."""

import importlib.util
import json
from pathlib import Path

from fastapi.testclient import TestClient

from lokalsoc.api import app
from lokalsoc.nis2_reporter import build_bsi_nis2_draft, build_dfir_iris_case_payload
from lokalsoc.normalizer import AlertNormalizer
from lokalsoc.schemas import DatasetExample, LokalSOCOutput, NIS2Relevance, Verdict

ROOT = Path(__file__).resolve().parents[1]


def test_dataset_v3_strictly_disjoint_from_gold_v1():
    gold_manifest = json.loads((ROOT / "data/gold_v1/manifest.json").read_text(encoding="utf-8"))
    v3_manifest = json.loads((ROOT / "data/processed_v3/manifest_v3.json").read_text(encoding="utf-8"))

    gold_ait_scenarios = {f"AIT-SCENARIO-{s.upper()}" for s in gold_manifest["held_out_ait_scenarios"]}
    gold_splunk_paths = {f["path"] for f in gold_manifest["splunk_source_files"]}
    gold_splunk_shas = {f["verified_sha256"] for f in gold_manifest["splunk_source_files"]}
    gold_splunk_parents = {f["path"].split("/")[2].split(".")[0] for f in gold_manifest["splunk_source_files"]}

    v3_splunk_files = v3_manifest["splunk_v3_train_files"] + v3_manifest["splunk_v3_valid_files"]
    assert len(v3_splunk_files) >= 15
    for meta in v3_splunk_files:
        assert meta["path"] not in gold_splunk_paths
        assert meta["verified_sha256"] not in gold_splunk_shas
        assert meta["path"].split("/")[2].split(".")[0] not in gold_splunk_parents

    for split in ("train", "valid"):
        for line in (ROOT / f"data/processed_v3/{split}.jsonl").read_text(encoding="utf-8").splitlines():
            ex = DatasetExample.model_validate_json(line)
            assert ex.provenance.testbed_id not in gold_ait_scenarios
            assert ex.provenance.commercial_use_allowed is True


def test_bsi_nis2_and_dfir_iris_exporters_enforce_human_review(monkeypatch):
    bundle = AlertNormalizer.build_bundle(
        investigation_id="INV-NIS2-01",
        alert_dict={"title": "Ransomware Shadow Copy Deletion", "rule_id": "SYSMON-1", "initial_severity": 14},
        raw_events=[{"event_id": "E1", "source": "sysmon", "host": "host_1", "severity": 14, "message": "vssadmin delete shadows"}],
    )
    out = LokalSOCOutput(
        verdict=Verdict.ESCALATE,
        confidence=0.92,
        reason_codes=["RANSOMWARE_SHADOW_DELETE"],
        supporting_event_ids=["E1"],
        mitre_attack=["T1490"],
        analyst_summary_de="Verifizierte Beobachtung: Schattenkopie-Löschung in E1 erkannt.",
        nis2_relevance=NIS2Relevance.HIGH,
    )
    draft = build_bsi_nis2_draft(bundle, out, {"record_hash": "abc123"})
    assert draft["autonomous_submission"] is False
    assert draft["human_signoff_required"] is True
    assert draft["ciso_review_recommended"] is True
    assert "§ 32" in draft["markdown_de"]
    assert "KEINE automatische BSI-Meldung" in draft["markdown_de"]

    iris = build_dfir_iris_case_payload(bundle, out, {"record_hash": "abc123"})
    assert iris["severity"] == "HIGH"
    assert iris["custom_attributes"]["human_approval_required"] is True

    monkeypatch.setenv("LOKALSOC_API_KEY", "test-export-key")
    client = TestClient(app)
    resp = client.post(
        "/api/v1/export/bsi-nis2",
        headers={"X-API-Key": "test-export-key"},
        json={"bundle": bundle.model_dump(mode="json"), "output": out.model_dump(mode="json")},
    )
    assert resp.status_code == 200
    assert resp.json()["autonomous_submission"] is False


def test_wazuh_custom_integration_script_readonly_and_tls_guard(tmp_path: Path):
    spec = importlib.util.spec_from_file_location(
        "custom_lokalsoc", ROOT / "integrations/wazuh/custom-lokalsoc.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)

    sample_alert = tmp_path / "alert.json"
    sample_alert.write_text(
        json.dumps(
            {
                "id": "173000.99",
                "timestamp": "2026-11-30T08:00:00Z",
                "rule": {"id": "5712", "level": 10, "description": "SSHD brute force", "mitre": {"id": ["T1110"]}},
                "agent": {"name": "srv-erp-01"},
                "data": {"srcip": "198.51.100.22", "dstuser": "admin"},
                "full_log": "Failed password for admin from 198.51.100.22",
            }
        ),
        encoding="utf-8",
    )
    parsed = mod.parse_wazuh_alert_file(sample_alert)
    assert parsed["alert"]["rule_id"] == "5712"
    assert parsed["use_live_llm"] is True
    # Non-TLS external hook URL must be rejected with exit code 2
    rc = mod.main([str(sample_alert), "key", "http://198.51.100.5:8080/api/v1/investigate"])
    assert rc == 2
