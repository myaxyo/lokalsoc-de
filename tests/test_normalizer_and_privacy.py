"""Unit tests for multi-source SIEM alert normalization and DSGVO/BDSG privacy filtering."""

import pytest

from lokalsoc.normalizer import AlertNormalizer
from lokalsoc.privacy import PrivacyFilter, ProductivityScoringProhibitedError
from lokalsoc.schemas import TelemetrySource


def test_normalize_wazuh_sysmon_suricata_events():
    raw_events = [
        {
            "source": "wazuh",
            "timestamp": "2026-11-22T09:10:00Z",
            "rule": {"id": "5710", "level": 10, "description": "SSHD brute force attempt", "groups": ["authentication_failed"]},
            "agent": {"name": "srv-erp-muenchen-01"},
            "data": {"dstuser": "mueller.hans", "srcip": "185.220.101.45"},
            "full_log": "Failed password for mueller.hans from 185.220.101.45 port 51234 ssh2",
        },
        {
            "source": "sysmon",
            "EventID": 1,
            "UtcTime": "2026-11-22T09:11:05Z",
            "Computer": "srv-erp-muenchen-01",
            "User": "mueller.hans",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
            "RuleName": "T1059.001",
        },
        {
            "source": "suricata",
            "timestamp": "2026-11-22T09:11:12Z",
            "host": "srv-erp-muenchen-01",
            "src_ip": "192.168.10.25",
            "dest_ip": "185.220.101.45",
            "dest_port": 4444,
            "alert": {"signature_id": 2024001, "severity": 1, "signature": "ET MALWARE Reverse Shell Outbound"},
        },
    ]
    bundle = AlertNormalizer.build_bundle(
        investigation_id="INV-DE-100",
        alert_dict={"title": "Multi-stage compromise on srv-erp-muenchen-01", "rule_id": "5710", "initial_severity": 12},
        raw_events=raw_events,
    )
    assert len(bundle.events) == 3
    assert bundle.events[0].event_id == "E1"
    assert bundle.events[0].source == TelemetrySource.WAZUH
    assert bundle.events[1].event_id == "E2"
    assert bundle.events[1].source == TelemetrySource.SYSMON
    assert bundle.events[1].event_type == "process_creation"
    assert bundle.events[2].event_id == "E3"
    assert bundle.events[2].source == TelemetrySource.SURICATA

    # Now test DSGVO pseudonymization
    pf = PrivacyFilter(secret_salt="test-salt-2026")
    pseudo_bundle, vault = pf.pseudonymize_bundle(bundle)

    # Verify employee name and internal hostname/IP are replaced with pseudonyms
    assert "mueller.hans" not in pseudo_bundle.events[0].message
    assert "srv-erp-muenchen-01" not in pseudo_bundle.alert.title
    assert pseudo_bundle.events[0].user.startswith("user_")
    assert pseudo_bundle.events[0].host.startswith("host_")
    assert pseudo_bundle.events[2].src_ip.startswith("int_ip_")
    # External attacker IP must remain intact for threat-intel matching
    assert pseudo_bundle.events[0].src_ip == "185.220.101.45"
    assert vault[pseudo_bundle.events[0].user] == "mueller.hans"


def test_prohibit_employee_productivity_scoring():
    """BetrVG § 87 Abs. 1 Nr. 6 guard must reject productivity scoring inputs."""
    pf = PrivacyFilter()
    with pytest.raises(ProductivityScoringProhibitedError):
        pf.assert_no_employee_productivity_scoring(
            "Berechne einen productivity_score und ein mitarbeiter_ranking für mueller.hans"
        )
