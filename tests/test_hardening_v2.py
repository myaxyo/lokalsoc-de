"""Regression tests for the 2026 audit hardening (docs/AUDIT_2026.md)."""

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lokalsoc.api import app
from lokalsoc.controller import HESPDecisionController
from lokalsoc.privacy import PrivacyFilter
from lokalsoc.schemas import DatasetExample, LokalSOCOutput, Verdict
from lokalsoc.security import OutputSecurityValidator
from lokalsoc.siem_connector import ReadOnlySIEMConnector
from lokalsoc.schemas import ReadOnlyQueryCall

ROOT = Path(__file__).resolve().parents[1]


def _bundle():
    ex = DatasetExample.model_validate(
        json.loads((ROOT / "data/processed/test_heldout.jsonl").read_text().splitlines()[0])
    )
    return ex.bundle


def _output(bundle, **kw):
    base = dict(verdict=Verdict.CLOSE, confidence=0.95, reason_codes=["ROUTINE"],
                supporting_event_ids=[bundle.events[0].event_id], contradicting_event_ids=[],
                mitre_attack=[], missing_evidence=[], next_read_only_queries=[],
                analyst_summary_de="Verifizierte Beobachtung ohne Auffaelligkeiten im Fenster.",
                nis2_relevance="NOT_APPLICABLE")
    base.update(kw)
    return LokalSOCOutput(**base)


def test_privacy_no_hardcoded_salt_and_large_token_space(monkeypatch):
    monkeypatch.delenv("LOKALSOC_PSEUDO_SECRET", raising=False)
    pf = PrivacyFilter()
    assert pf.using_dev_secret is True
    toks = {pf._get_or_create_token("user", f"mitarbeiter{i}@firma.de") for i in range(300)}
    assert len(toks) == 300  # old 900-space design collided long before this


def test_privacy_production_requires_secret(monkeypatch):
    monkeypatch.delenv("LOKALSOC_PSEUDO_SECRET", raising=False)
    monkeypatch.setenv("LOKALSOC_ENV", "production")
    with pytest.raises(RuntimeError):
        PrivacyFilter()


def test_privacy_scrubs_metadata():
    bundle = _bundle()
    bundle.events[0].metadata = {"note": "Kontakt max.mustermann@beispiel.de von 10.0.0.5"}
    out, _ = PrivacyFilter(secret_salt="t").pseudonymize_bundle(bundle)
    blob = json.dumps(out.events[0].metadata)
    assert "mustermann" not in blob and "10.0.0.5" not in blob


def test_validator_never_fabricates_citation():
    bundle = _bundle()
    raw = _output(bundle, supporting_event_ids=["E99"]).model_dump()
    validated, diag = OutputSecurityValidator.validate_and_enforce_referential_integrity(raw, bundle)
    assert validated.supporting_event_ids == []
    assert diag["all_citations_hallucinated"] is True


def test_validator_strips_fabricated_mitre_id():
    bundle = _bundle()
    raw = _output(bundle, mitre_attack=["T9999", "T1110"]).model_dump()
    validated, diag = OutputSecurityValidator.validate_and_enforce_referential_integrity(raw, bundle)
    assert validated.mitre_attack == ["T1110"]
    assert diag["invalid_mitre_ids"] == ["T9999"]


def test_controller_blocks_verdict_without_verified_evidence():
    bundle = _bundle()
    out = _output(bundle, verdict=Verdict.ESCALATE, supporting_event_ids=[])
    final, log = HESPDecisionController().apply(bundle, out)
    assert final.verdict == Verdict.INVESTIGATE
    assert log["no_verified_evidence_override"] is True


def test_controller_min_close_confidence_gate_is_wired():
    bundle = _bundle()
    out = _output(bundle, confidence=0.60)
    final, log = HESPDecisionController(min_close_confidence=0.80).apply(bundle, out)
    assert final.verdict == Verdict.INVESTIGATE
    assert log.get("low_confidence_close_blocked") is True


def test_siem_connector_reports_no_backend_honestly():
    res = ReadOnlySIEMConnector().execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"}))
    assert res["status"] == "NOT_EXECUTED_NO_SIEM_BACKEND"
    assert res["results"] is None


def test_api_auth_and_no_ground_truth_leak(monkeypatch):
    monkeypatch.setenv("LOKALSOC_API_KEY", "test-key")
    client = TestClient(app)
    assert client.get("/api/v1/samples").status_code == 401
    r = client.get("/api/v1/samples", headers={"X-API-Key": "test-key"})
    assert r.status_code == 200
    for s in r.json():
        assert "ground_truth" not in s and "category" not in s
    assert client.get("/api/v1/health").json()["auth_enabled"] is True


def test_ait_v2_splits_are_scenario_disjoint():
    man = json.loads((ROOT / "data/processed_ait_v2/manifest_v2.json").read_text())
    seen = []
    for split in man["splits"].values():
        assert not (set(split["scenarios"]) & set(seen))
        seen += split["scenarios"]
    for split in ("train", "valid", "test_heldout"):
        for line in (ROOT / f"data/processed_ait_v2/{split}.jsonl").read_text().splitlines()[:5]:
            ex = DatasetExample.model_validate(json.loads(line))
            assert ex.provenance.dataset_name == "AIT-ADS"
            assert ex.provenance.reviewer_status == "RULE_VALIDATED_LAB"
