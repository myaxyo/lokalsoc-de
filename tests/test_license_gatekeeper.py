"""Unit tests for the dataset license gatekeeper and provenance validation."""

import pytest
from pydantic import ValidationError

from lokalsoc.schemas import (
    DatasetExample,
    EvidenceEvent,
    InvestigationBundle,
    LokalSOCOutput,
    NormalizedAlert,
    ProvenanceRecord,
    TelemetrySource,
    Verdict,
)


def _sample_bundle_and_gt():
    bundle = InvestigationBundle(
        investigation_id="INV-001",
        alert=NormalizedAlert(
            alert_id="AL-001",
            title="SSH Brute Force Followed by Login",
            source=TelemetrySource.WAZUH,
            rule_id="5712",
            initial_severity=10,
            triggered_at="2026-03-10T10:00:00Z",
            primary_host="host_001",
            primary_user="user_018",
        ),
        events=[
            EvidenceEvent(
                event_id="E1",
                timestamp="2026-03-10T09:59:50Z",
                source=TelemetrySource.WAZUH,
                event_type="auth_failure",
                host="host_001",
                user="user_018",
                src_ip="198.51.100.44",
                message="6 failed SSH logins for user_018",
            ),
            EvidenceEvent(
                event_id="E2",
                timestamp="2026-03-10T10:00:00Z",
                source=TelemetrySource.WAZUH,
                event_type="auth_success",
                host="host_001",
                user="user_018",
                src_ip="198.51.100.44",
                message="Accepted password for user_018",
            ),
        ],
    )
    gt = LokalSOCOutput(
        verdict=Verdict.ESCALATE,
        confidence=0.91,
        reason_codes=["AUTH_FAILURE_TO_SUCCESS"],
        supporting_event_ids=["E1", "E2"],
        mitre_attack=["T1110", "T1078"],
        analyst_summary_de="Mehrere fehlgeschlagene SSH-Anmeldungen gefolgt von erfolgreichem Login.",
    )
    return bundle, gt


def test_block_ait_lds_cc_by_nc_sa_from_commercial_training():
    """AIT Log Data Set V2.1 (CC-BY-NC-SA-4.0) must be blocked from commercial training."""
    with pytest.raises(ValidationError) as exc:
        ProvenanceRecord(
            dataset_name="AIT-LDS-V2.1",
            source_uri="https://zenodo.org/records/19483937",
            license_spdx="CC-BY-NC-SA-4.0",
            commercial_use_allowed=True,  # Illegal claim!
            attribution_notice="Landauer et al., AIT Log Data Set V2.1",
            campaign_id="CAMP-1",
            testbed_id="TB-1",
            time_window="2026-Q1",
            reviewer_status="EXPERT_VERIFIED",
        )
    assert "License violation" in str(exc.value)

    # Even if commercial_use_allowed=False, attempting to put it in split='train' must fail
    prov_nc = ProvenanceRecord(
        dataset_name="AIT-LDS-V2.1",
        source_uri="https://zenodo.org/records/19483937",
        license_spdx="CC-BY-NC-SA-4.0",
        commercial_use_allowed=False,
        attribution_notice="Landauer et al., AIT Log Data Set V2.1",
        campaign_id="CAMP-1",
        testbed_id="TB-1",
        time_window="2026-Q1",
        reviewer_status="EXPERT_VERIFIED",
    )
    bundle, gt = _sample_bundle_and_gt()
    with pytest.raises(ValidationError) as exc2:
        DatasetExample(
            example_id="EX-NC-01",
            category="MALICIOUS_ESCALATE",
            split="train",
            bundle=bundle,
            ground_truth=gt,
            provenance=prov_nc,
        )
    assert "cannot be placed in 'train' split" in str(exc2.value)


def test_allow_cc_by_4_and_sigma_drl_with_attribution():
    """AIT-ADS (CC-BY-4.0), CAM-LDS (CC-BY-4.0), and Sigma (DRL-1.1 with author attribution) are permitted."""
    bundle, gt = _sample_bundle_and_gt()
    prov = ProvenanceRecord(
        dataset_name="SIGMA-DRL",
        source_uri="https://github.com/SigmaHQ/sigma",
        license_spdx="DRL-1.1",
        commercial_use_allowed=True,
        attribution_notice="Author: Florian Roth (Nextron Systems), License: DRL-1.1",
        campaign_id="CAMP-2026-Q1",
        testbed_id="TB-A",
        time_window="2026-Q1",
        reviewer_status="EXPERT_VERIFIED",
    )
    ex = DatasetExample(
        example_id="EX-OK-01",
        category="MALICIOUS_ESCALATE",
        split="train",
        bundle=bundle,
        ground_truth=gt,
        provenance=prov,
    )
    assert ex.provenance.commercial_use_allowed is True
