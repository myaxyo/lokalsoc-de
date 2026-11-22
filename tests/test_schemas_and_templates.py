"""Unit tests for LokalSOC-DE-7B strict JSON schemas and read-only query templates."""

import pytest
from pydantic import ValidationError

from lokalsoc.schemas import (
    EvidenceEvent,
    InvestigationBundle,
    LokalSOCOutput,
    NIS2Relevance,
    NormalizedAlert,
    ReadOnlyQueryCall,
    TelemetrySource,
    Verdict,
)


def test_exact_master_prompt_output_schema():
    """Verify the exact JSON payload from Section 7 of the specification validates cleanly."""
    payload = {
        "verdict": "ESCALATE",
        "confidence": 0.91,
        "reason_codes": [
            "AUTH_FAILURE_TO_SUCCESS",
            "POST_LOGIN_SHELL",
        ],
        "supporting_event_ids": ["E1", "E2"],
        "contradicting_event_ids": [],
        "mitre_attack": ["T1110", "T1078"],
        "missing_evidence": [
            "MFA authentication result",
            "Recent source IP history",
        ],
        "next_read_only_queries": [
            {
                "template_id": "AUTH_HISTORY_V1",
                "arguments": {
                    "user": "user_018",
                    "window": "24h",
                },
            }
        ],
        "analyst_summary_de": "Mehrere fehlgeschlagene Anmeldungen wurden von einer erfolgreichen Anmeldung gefolgt. Weitere Untersuchungen sind erforderlich.",
        "nis2_relevance": "UNDETERMINED",
    }
    output = LokalSOCOutput.model_validate(payload)
    assert output.verdict == Verdict.ESCALATE
    assert output.confidence == 0.91
    assert output.supporting_event_ids == ["E1", "E2"]
    assert output.mitre_attack == ["T1110", "T1078"]
    assert output.next_read_only_queries[0].template_id == "AUTH_HISTORY_V1"
    assert output.nis2_relevance == NIS2Relevance.UNDETERMINED


def test_reject_unknown_query_template():
    """Unapproved query templates or arbitrary shell templates must be rejected."""
    with pytest.raises(ValidationError) as exc:
        ReadOnlyQueryCall(
            template_id="EXECUTE_SHELL_CMD_V1",
            arguments={"cmd": "whoami"},
        )
    assert "Unauthorized query template_id" in str(exc.value)


def test_reject_injection_in_query_arguments():
    """Shell or SQL injection metacharacters inside query template arguments must be blocked."""
    with pytest.raises(ValidationError):
        ReadOnlyQueryCall(
            template_id="AUTH_HISTORY_V1",
            arguments={"user": "user_018; rm -rf /", "window": "24h"},
        )

    with pytest.raises(ValidationError):
        ReadOnlyQueryCall(
            template_id="AUTH_HISTORY_V1",
            arguments={"user": "user_018", "window": "999y"},
        )


def test_reject_invalid_event_id_or_mitre_id():
    """Invalid Event IDs or fabricated MITRE ATT&CK formats must fail validation."""
    with pytest.raises(ValidationError):
        LokalSOCOutput(
            verdict=Verdict.ESCALATE,
            confidence=0.8,
            reason_codes=["SUSPICIOUS_LOGIN"],
            supporting_event_ids=["EVT_FAKE_99"],
            mitre_attack=["T1110"],
            analyst_summary_de="Verdächtige Anmeldung auf dem Zielsystem erkannt.",
        )

    with pytest.raises(ValidationError):
        LokalSOCOutput(
            verdict=Verdict.ESCALATE,
            confidence=0.8,
            reason_codes=["SUSPICIOUS_LOGIN"],
            supporting_event_ids=["E1"],
            mitre_attack=["MITRE-99999"],
            analyst_summary_de="Verdächtige Anmeldung auf dem Zielsystem erkannt.",
        )
