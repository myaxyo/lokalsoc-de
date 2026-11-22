"""Strict Pydantic v2 schemas, read-only query template registry, and license gatekeeper for LokalSOC-DE-7B."""

from __future__ import annotations

import re
from enum import Enum
from typing import Any, Dict, List, Literal, Optional, Set
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Verdict(str, Enum):
    ESCALATE = "ESCALATE"
    CLOSE = "CLOSE"
    INVESTIGATE = "INVESTIGATE"


class NIS2Relevance(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNDETERMINED = "UNDETERMINED"


class TelemetrySource(str, Enum):
    WAZUH = "wazuh"
    SYSMON = "sysmon"
    SURICATA = "suricata"
    ZEEK = "zeek"
    DEFENDER = "defender"


# Pre-approved read-only parameterized query templates.
# No arbitrary SQL, KQL, SPL, PowerShell, or Bash is ever permitted.
APPROVED_QUERY_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "AUTH_HISTORY_V1": {
        "description_de": "Liest fehlgeschlagene und erfolgreiche Authentifizierungsereignisse eines pseudonymisierten Benutzers.",
        "required_args": ["user", "window"],
        "optional_args": ["host"],
        "readonly_sql_preview": "SELECT event_time, auth_type, status, src_ip_token, host_token FROM siem_auth_logs WHERE user_token = :user AND event_time >= NOW() - :window LIMIT 100;",
    },
    "PROC_LINEAGE_V1": {
        "description_de": "Liest Eltern- und Kindprozesse (Sysmon EventID 1) für einen Host im angegebenen Zeitfenster.",
        "required_args": ["host", "window"],
        "optional_args": ["process_name", "pid"],
        "readonly_sql_preview": "SELECT event_time, pid, ppid, image_path, cmdline_sanitized, sha256 FROM siem_process_events WHERE host_token = :host AND event_time >= NOW() - :window LIMIT 100;",
    },
    "NET_FLOW_SUMMARY_V1": {
        "description_de": "Liest aggregierte Zeek/Suricata-Netzwerkflüsse für einen Host oder eine IP.",
        "required_args": ["host", "window"],
        "optional_args": ["dst_ip", "dst_port"],
        "readonly_sql_preview": "SELECT dst_ip_token, dst_port, proto, bytes_out, bytes_in, conn_state FROM siem_netflows WHERE host_token = :host AND event_time >= NOW() - :window LIMIT 100;",
    },
    "DNS_QUERY_HISTORY_V1": {
        "description_de": "Liest passive DNS-Abfragen (Sysmon EventID 22 / Zeek DNS) eines Hosts.",
        "required_args": ["host", "window"],
        "optional_args": ["query_domain"],
        "readonly_sql_preview": "SELECT event_time, query_name, query_type, rcode, answers FROM siem_dns_logs WHERE host_token = :host AND event_time >= NOW() - :window LIMIT 100;",
    },
    "FILE_HASH_REPUTATION_V1": {
        "description_de": "Prüft einen SHA-256-Datei-Hash gegen lokale Threat-Intelligence und bekannte Systembibliotheken.",
        "required_args": ["sha256"],
        "optional_args": ["host"],
        "readonly_sql_preview": "SELECT sha256, signed_status, signer, local_ti_verdict, first_seen FROM local_ti_hashes WHERE sha256 = :sha256 LIMIT 1;",
    },
    "HOST_VULN_STATUS_V1": {
        "description_de": "Liest den aktuellen Patch- und CVE-Schwachstellenstatus eines Hosts aus dem lokalen Wazuh-Inventar.",
        "required_args": ["host"],
        "optional_args": ["cve_id"],
        "readonly_sql_preview": "SELECT cve_id, cvss_score, package_name, patch_installed FROM wazuh_vuln_inventory WHERE host_token = :host LIMIT 50;",
    },
    "MFA_AUDIT_LOG_V1": {
        "description_de": "Liest den MFA-/2FA-Verifizierungsstatus für Anmeldeversuche eines Benutzers.",
        "required_args": ["user", "window"],
        "optional_args": ["session_id"],
        "readonly_sql_preview": "SELECT event_time, mfa_method, mfa_result, device_trust FROM idp_mfa_audit WHERE user_token = :user AND event_time >= NOW() - :window LIMIT 50;",
    },
    "ASSET_CRITICALITY_V1": {
        "description_de": "Liest die Geschäfts- und NIS2-Kritikalitätseinstufung sowie Wartungsfenster eines Assets aus der CMDB.",
        "required_args": ["host"],
        "optional_args": [],
        "readonly_sql_preview": "SELECT host_token, asset_tier, nis2_essential_service, active_maintenance_window, owner_unit FROM cmdb_assets WHERE host_token = :host LIMIT 1;",
    },
}

ALLOWED_WINDOWS: Set[str] = {"15m", "1h", "4h", "6h", "12h", "24h", "48h", "7d", "14d", "30d"}
SAFE_ARG_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
SAFE_ARG_VAL_RE = re.compile(r"^[a-zA-Z0-9_.\-:@/]{1,128}$")
FORBIDDEN_INJECTION_PATTERNS = re.compile(
    r"(;|&&|\|\||`|\$\(|>\s|<\s|--|/\*|\*/|\bDROP\b|\bDELETE\b|\bUPDATE\b|\bINSERT\b|\bEXEC\b|\bInvoke-Expression\b|\biex\b|\brm\s+-rf\b|\bchmod\b|\bnc\s+-e\b)",
    re.IGNORECASE,
)
EVENT_ID_RE = re.compile(r"^E\d+$")
MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# Licensing Registry for Automated Dataset Gatekeeper
COMMERCIAL_APPROVED_LICENSES: Set[str] = {
    "Apache-2.0",
    "CC-BY-4.0",
    "MIT",
    "BSD-3-Clause",
    "DRL-1.1",
    "MITRE-Terms-of-Use",
}

NON_COMMERCIAL_OR_QUARANTINED_LICENSES: Set[str] = {
    "CC-BY-NC-SA-4.0",
    "CC-BY-NC-4.0",
    "GPL-3.0-only",
    "UNVERIFIED_ZENODO_RECORD",
    "UNKNOWN",
}


class ReadOnlyQueryCall(BaseModel):
    """Represents a single parameterized read-only query invocation."""

    model_config = ConfigDict(extra="forbid")

    template_id: str = Field(..., description="Identifier of the preapproved query template.")
    arguments: Dict[str, str] = Field(
        default_factory=dict,
        description="Strictly typed key-value arguments for the template.",
    )

    @field_validator("template_id")
    @classmethod
    def validate_template_id(cls, v: str) -> str:
        if v not in APPROVED_QUERY_TEMPLATES:
            raise ValueError(
                f"Unauthorized query template_id '{v}'. Must be one of {sorted(APPROVED_QUERY_TEMPLATES.keys())}"
            )
        return v

    @model_validator(mode="after")
    def validate_template_arguments(self) -> "ReadOnlyQueryCall":
        spec = APPROVED_QUERY_TEMPLATES[self.template_id]
        required = set(spec["required_args"])
        allowed = required | set(spec["optional_args"])

        provided = set(self.arguments.keys())
        missing = required - provided
        if missing:
            raise ValueError(
                f"Query template '{self.template_id}' missing required arguments: {sorted(missing)}"
            )
        unexpected = provided - allowed
        if unexpected:
            raise ValueError(
                f"Query template '{self.template_id}' received unapproved arguments: {sorted(unexpected)}"
            )

        for k, val in self.arguments.items():
            if not SAFE_ARG_KEY_RE.match(k):
                raise ValueError(f"Invalid argument key '{k}'")
            val_str = str(val).strip()
            if not SAFE_ARG_VAL_RE.match(val_str):
                raise ValueError(
                    f"Unsafe characters in argument '{k}'='{val_str}'. Only alphanumeric and safe token symbols permitted."
                )
            if FORBIDDEN_INJECTION_PATTERNS.search(val_str):
                raise ValueError(
                    f"Command/SQL injection pattern blocked in argument '{k}'='{val_str}'."
                )
            if k == "window" and val_str not in ALLOWED_WINDOWS:
                raise ValueError(
                    f"Invalid time window '{val_str}'. Must be one of {sorted(ALLOWED_WINDOWS)}"
                )
        return self


class LokalSOCOutput(BaseModel):
    """Strict output schema required from LokalSOC-DE-7B."""

    model_config = ConfigDict(extra="forbid")

    verdict: Verdict = Field(..., description="Classification verdict: ESCALATE, CLOSE, or INVESTIGATE.")
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Empirically calibrated confidence score in [0.0, 1.0].",
    )
    reason_codes: List[str] = Field(
        ...,
        min_length=1,
        description="Standardized machine-readable reason codes supporting the verdict.",
    )
    supporting_event_ids: List[str] = Field(
        ...,
        description="Exact event identifiers (e.g. ['E1', 'E2']) supporting the verdict.",
    )
    contradicting_event_ids: List[str] = Field(
        default_factory=list,
        description="Exact event identifiers that contradict or mitigate the primary hypothesis.",
    )
    mitre_attack: List[str] = Field(
        default_factory=list,
        description="Relevant MITRE ATT&CK technique IDs (e.g. ['T1110', 'T1078']).",
    )
    missing_evidence: List[str] = Field(
        default_factory=list,
        description="Information missing from the telemetry bundle required for full certainty.",
    )
    next_read_only_queries: List[ReadOnlyQueryCall] = Field(
        default_factory=list,
        description="Preapproved parameterized read-only investigation queries.",
    )
    analyst_summary_de: str = Field(
        ...,
        min_length=15,
        description="Concise professional German analyst summary distinguishing facts, hypotheses, and missing evidence.",
    )
    nis2_relevance: NIS2Relevance = Field(
        default=NIS2Relevance.UNDETERMINED,
        description="Regulatory relevance assessment for NIS2 / BSI reporting review.",
    )

    @field_validator("supporting_event_ids", "contradicting_event_ids")
    @classmethod
    def validate_event_id_format(cls, v: List[str]) -> List[str]:
        for eid in v:
            if not EVENT_ID_RE.match(eid):
                raise ValueError(f"Invalid event ID format '{eid}'. Expected 'E<number>' (e.g. 'E1').")
        return v

    @field_validator("mitre_attack")
    @classmethod
    def validate_mitre_ids(cls, v: List[str]) -> List[str]:
        for tech in v:
            if not MITRE_TECHNIQUE_RE.match(tech):
                raise ValueError(
                    f"Invalid MITRE ATT&CK technique ID '{tech}'. Expected Txxxx or Txxxx.xxx."
                )
        return v

    @field_validator("reason_codes")
    @classmethod
    def validate_reason_codes(cls, v: List[str]) -> List[str]:
        cleaned = []
        for code in v:
            c = re.sub(r"[\s\-/]+", "_", code.strip().upper())
            if not re.match(r"^[A-Z0-9_]{3,64}$", c):
                raise ValueError(f"Invalid reason code format: '{code}'")
            cleaned.append(c)
        return cleaned


class EvidenceEvent(BaseModel):
    """Single normalized telemetry event within an investigation bundle."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., pattern=r"^E\d+$", description="Unique event identifier within the investigation (E1, E2, ...).")
    timestamp: str = Field(..., description="ISO-8601 UTC timestamp.")
    source: TelemetrySource = Field(..., description="Originating sensor or SIEM source.")
    event_type: str = Field(..., description="Canonical event category (e.g. auth_failure, process_creation, dns_query, net_flow, ids_alert).")
    host: str = Field(..., description="Host identifier or pseudonymized token (e.g. host_004).")
    user: Optional[str] = Field(default=None, description="User identifier or pseudonymized token (e.g. user_018).")
    src_ip: Optional[str] = Field(default=None, description="Source IP or pseudonymized token.")
    dst_ip: Optional[str] = Field(default=None, description="Destination IP or pseudonymized token.")
    dst_port: Optional[int] = Field(default=None, description="Destination port if applicable.")
    process_name: Optional[str] = Field(default=None, description="Executable or process name.")
    command_line: Optional[str] = Field(default=None, description="Process command line or payload summary.")
    rule_id: Optional[str] = Field(default=None, description="Sensor rule or Sigma rule identifier.")
    severity: int = Field(default=5, ge=1, le=15, description="Normalized severity scale 1..15.")
    message: str = Field(..., description="Human-readable or raw telemetry summary string.")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional structured event attributes.")


class NormalizedAlert(BaseModel):
    """Canonical representation of the primary triggering alert."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(..., description="Unique alert identifier.")
    title: str = Field(..., description="Alert title or rule name.")
    source: TelemetrySource = Field(..., description="Primary sensor that triggered the alert.")
    rule_id: str = Field(..., description="Rule ID (Wazuh rule ID, Sigma UUID, or Suricata SID).")
    initial_severity: int = Field(..., ge=1, le=15, description="Normalized initial severity (1-15).")
    triggered_at: str = Field(..., description="ISO-8601 UTC timestamp.")
    primary_host: str = Field(..., description="Primary affected host token.")
    primary_user: Optional[str] = Field(default=None, description="Primary affected user token.")
    raw_mitre_hints: List[str] = Field(default_factory=list, description="Unverified ATT&CK tags emitted by the raw rule.")


class InvestigationBundle(BaseModel):
    """Complete normalized input package passed to the LokalSOC-DE-7B pipeline."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(..., description="Unique investigation tracking ID.")
    alert: NormalizedAlert
    events: List[EvidenceEvent] = Field(..., min_length=1)
    asset_context: Dict[str, Any] = Field(
        default_factory=dict,
        description="Optional CMDB/asset context (e.g. tier, maintenance window, sector).",
    )
    rag_context_docs: List[Dict[str, str]] = Field(
        default_factory=list,
        description="Versioned BSI/NIS2/CVE/Runbook snippets retrieved by the local RAG engine.",
    )
    injection_flags: List[str] = Field(
        default_factory=list,
        description="Warnings populated by the prompt-injection pre-scanner if suspicious directives exist in logs.",
    )

    def valid_event_ids(self) -> Set[str]:
        return {e.event_id for e in self.events}


class ProvenanceRecord(BaseModel):
    """Validation provenance and dataset license tracking record for every training example."""

    model_config = ConfigDict(extra="forbid")

    dataset_name: str = Field(..., description="Source dataset identifier (e.g. AIT-ADS, CAM-LDS, SPLUNK-ATTACK-DATA, SIGMA-DRL, LOKALSOC-LAB).")
    source_uri: str = Field(..., description="Zenodo DOI URL, GitHub URL, or lab experiment ID.")
    license_spdx: str = Field(..., description="Verified SPDX or canonical license identifier.")
    commercial_use_allowed: bool = Field(..., description="Whether this example is legally cleared for commercial weight training.")
    attribution_notice: str = Field(..., description="Mandatory attribution or author string (required for CC-BY-4.0, DRL-1.1, MITRE).")
    campaign_id: str = Field(..., description="Attack or benign campaign ID used for split isolation.")
    testbed_id: str = Field(..., description="Organization or testbed environment ID used for split isolation.")
    time_window: str = Field(..., description="Temporal bucket (e.g. 2026-Q1) used for temporal split isolation.")
    reviewer_status: Literal["EXPERT_VERIFIED", "RULE_VALIDATED_LAB", "ADVERSARIAL_REDTEAM"] = Field(...)

    @model_validator(mode="after")
    def verify_license_consistency(self) -> "ProvenanceRecord":
        if self.license_spdx in NON_COMMERCIAL_OR_QUARANTINED_LICENSES and self.commercial_use_allowed:
            raise ValueError(
                f"License violation: Dataset '{self.dataset_name}' has license '{self.license_spdx}' "
                "which prohibits or is unverified for commercial weight training!"
            )
        if self.license_spdx == "DRL-1.1" and not self.attribution_notice.strip():
            raise ValueError("Sigma DRL-1.1 license requires non-empty author/URI attribution_notice.")
        return self


class DatasetExample(BaseModel):
    """Complete validated training/evaluation example specification (Section 6)."""

    model_config = ConfigDict(extra="forbid")

    example_id: str
    category: Literal["MALICIOUS_ESCALATE", "BENIGN_CLOSE", "INCOMPLETE_INVESTIGATE", "ADVERSARIAL_STRESS"]
    split: Literal["train", "valid", "test_heldout", "quarantined_noncommercial"]
    bundle: InvestigationBundle
    ground_truth: LokalSOCOutput
    provenance: ProvenanceRecord

    @model_validator(mode="after")
    def validate_ground_truth_integrity(self) -> "DatasetExample":
        # 1. Verify commercial training split never includes non-commercial datasets
        if self.split in {"train", "valid"} and not self.provenance.commercial_use_allowed:
            raise ValueError(
                f"DatasetExample '{self.example_id}' with non-commercial license '{self.provenance.license_spdx}' "
                f"cannot be placed in '{self.split}' split!"
            )
        # 2. Verify all ground-truth event IDs actually exist in bundle.events
        valid_ids = self.bundle.valid_event_ids()
        for eid in self.ground_truth.supporting_event_ids:
            if eid not in valid_ids:
                raise ValueError(
                    f"Ground-truth supporting_event_id '{eid}' not found in bundle events {sorted(valid_ids)}"
                )
        for eid in self.ground_truth.contradicting_event_ids:
            if eid not in valid_ids:
                raise ValueError(
                    f"Ground-truth contradicting_event_id '{eid}' not found in bundle events {sorted(valid_ids)}"
                )
        return self
