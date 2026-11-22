"""Multi-source SIEM and sensor telemetry normalizer (Wazuh, Sysmon, Suricata, Zeek, Microsoft Defender)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from lokalsoc.schemas import (
    EvidenceEvent,
    InvestigationBundle,
    NormalizedAlert,
    TelemetrySource,
)


class AlertNormalizer:
    """Converts raw logs from Wazuh, Sysmon, Suricata, Zeek, and Defender into canonical EvidenceEvents."""

    @staticmethod
    def normalize_raw_event(raw: Dict[str, Any], index: int) -> EvidenceEvent:
        event_id = raw.get("event_id") or f"E{index}"
        src_str = str(raw.get("source", "wazuh")).lower()
        try:
            source = TelemetrySource(src_str)
        except ValueError:
            source = TelemetrySource.WAZUH

        if source == TelemetrySource.WAZUH and "rule" in raw:
            # Native Wazuh alert JSON structure
            rule = raw.get("rule", {})
            agent = raw.get("agent", {})
            data = raw.get("data", {})
            return EvidenceEvent(
                event_id=event_id,
                timestamp=raw.get("timestamp", "2026-11-22T08:00:00Z"),
                source=TelemetrySource.WAZUH,
                event_type=raw.get("event_type", rule.get("groups", ["wazuh_alert"])[0]),
                host=agent.get("name") or raw.get("host", "unknown_host"),
                user=data.get("dstuser") or data.get("srcuser") or raw.get("user"),
                src_ip=data.get("srcip") or raw.get("src_ip"),
                dst_ip=data.get("dstip") or raw.get("dst_ip"),
                dst_port=int(data["dstport"]) if "dstport" in data and str(data["dstport"]).isdigit() else raw.get("dst_port"),
                process_name=data.get("process_name") or raw.get("process_name"),
                command_line=data.get("command") or raw.get("command_line"),
                rule_id=str(rule.get("id", raw.get("rule_id", "0"))),
                severity=min(15, max(1, int(rule.get("level", raw.get("severity", 5))))),
                message=raw.get("full_log") or rule.get("description") or raw.get("message", "Wazuh event"),
                metadata=raw.get("metadata", {}),
            )

        if source == TelemetrySource.SYSMON and ("EventID" in raw or "sysmon_event_id" in raw):
            sysmon_id = int(raw.get("EventID") or raw.get("sysmon_event_id", 1))
            evt_map = {
                1: "process_creation",
                3: "network_connection",
                10: "process_access",
                11: "file_create",
                13: "registry_value_set",
                22: "dns_query",
            }
            return EvidenceEvent(
                event_id=event_id,
                timestamp=raw.get("UtcTime") or raw.get("timestamp", "2026-11-22T08:00:00Z"),
                source=TelemetrySource.SYSMON,
                event_type=raw.get("event_type") or evt_map.get(sysmon_id, f"sysmon_{sysmon_id}"),
                host=raw.get("Computer") or raw.get("host", "win_host"),
                user=raw.get("User") or raw.get("TargetUserName") or raw.get("user"),
                src_ip=raw.get("SourceIp") or raw.get("src_ip"),
                dst_ip=raw.get("DestinationIp") or raw.get("dst_ip"),
                dst_port=int(raw["DestinationPort"]) if "DestinationPort" in raw else raw.get("dst_port"),
                process_name=raw.get("Image") or raw.get("SourceImage") or raw.get("process_name"),
                command_line=raw.get("CommandLine") or raw.get("command_line"),
                rule_id=raw.get("RuleName") or raw.get("rule_id") or f"SYSMON_{sysmon_id}",
                severity=min(15, max(1, int(raw.get("severity", 7)))),
                message=raw.get("message")
                or f"Sysmon EventID {sysmon_id}: {raw.get('Image', '')} {raw.get('CommandLine', '')}".strip(),
                metadata={"sysmon_event_id": sysmon_id, **raw.get("metadata", {})},
            )

        if source == TelemetrySource.SURICATA and "alert" in raw:
            s_alert = raw.get("alert", {})
            return EvidenceEvent(
                event_id=event_id,
                timestamp=raw.get("timestamp", "2026-11-22T08:00:00Z"),
                source=TelemetrySource.SURICATA,
                event_type=raw.get("event_type", "ids_alert"),
                host=raw.get("host", "sensor_suricata"),
                user=raw.get("user"),
                src_ip=raw.get("src_ip"),
                dst_ip=raw.get("dest_ip") or raw.get("dst_ip"),
                dst_port=raw.get("dest_port") or raw.get("dst_port"),
                rule_id=str(s_alert.get("signature_id", raw.get("rule_id", "2000001"))),
                severity=min(15, max(1, (4 - int(s_alert.get("severity", 2))) * 3 + 2)),
                message=raw.get("message") or f"Suricata Alert: {s_alert.get('signature', 'Network Anomaly')}",
                metadata={"category": s_alert.get("category", ""), **raw.get("metadata", {})},
            )

        # Canonical or Zeek / Defender dictionary fallback
        return EvidenceEvent(
            event_id=event_id,
            timestamp=raw.get("timestamp", "2026-11-22T08:00:00Z"),
            source=source,
            event_type=raw.get("event_type", "telemetry_event"),
            host=raw.get("host", "host_001"),
            user=raw.get("user"),
            src_ip=raw.get("src_ip"),
            dst_ip=raw.get("dst_ip"),
            dst_port=raw.get("dst_port"),
            process_name=raw.get("process_name"),
            command_line=raw.get("command_line"),
            rule_id=str(raw.get("rule_id", "RULE_GENERIC")),
            severity=min(15, max(1, int(raw.get("severity", 5)))),
            message=raw.get("message", "Normalized security event"),
            metadata=raw.get("metadata", {}),
        )

    @classmethod
    def build_bundle(
        cls,
        investigation_id: str,
        alert_dict: Dict[str, Any],
        raw_events: List[Dict[str, Any]],
        asset_context: Optional[Dict[str, Any]] = None,
    ) -> InvestigationBundle:
        events = [cls.normalize_raw_event(ev, idx + 1) for idx, ev in enumerate(raw_events)]
        src_str = str(alert_dict.get("source", events[0].source.value)).lower()
        try:
            source = TelemetrySource(src_str)
        except ValueError:
            source = TelemetrySource.WAZUH

        alert = NormalizedAlert(
            alert_id=str(alert_dict.get("alert_id", f"AL-{investigation_id}")),
            title=str(alert_dict.get("title", events[0].message[:80])),
            source=source,
            rule_id=str(alert_dict.get("rule_id", events[0].rule_id or "RULE_01")),
            initial_severity=min(15, max(1, int(alert_dict.get("initial_severity", events[0].severity)))),
            triggered_at=str(alert_dict.get("triggered_at", events[-1].timestamp)),
            primary_host=str(alert_dict.get("primary_host", events[0].host)),
            primary_user=alert_dict.get("primary_user", events[0].user),
            raw_mitre_hints=list(alert_dict.get("raw_mitre_hints", [])),
        )
        return InvestigationBundle(
            investigation_id=investigation_id,
            alert=alert,
            events=events,
            asset_context=asset_context or {},
        )
