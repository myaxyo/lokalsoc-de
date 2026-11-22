"""System A: Deterministic Rules-Only SIEM Baseline (Wazuh / Sigma static threshold classifier)."""

from __future__ import annotations

from typing import List
from lokalsoc.schemas import (
    InvestigationBundle,
    LokalSOCOutput,
    NIS2Relevance,
    ReadOnlyQueryCall,
    Verdict,
)


class RulesOnlySIEMBaseline:
    """
    System A baseline representing a traditional rules-only SIEM triage policy:
    - Relies purely on static rule severity levels and raw rule MITRE tags.
    - Lacks multi-event contextual correlation (cannot distinguish authorized admin/backup/scanner activity
      from malicious activity if rule severity is high, and misses low-and-slow multi-stage attacks if individual
      rule severities are moderate).
    """

    def predict(self, bundle: InvestigationBundle) -> LokalSOCOutput:
        max_sev = max([bundle.alert.initial_severity] + [e.severity for e in bundle.events])
        eids = [e.event_id for e in bundle.events]
        mitre: List[str] = list(bundle.alert.raw_mitre_hints)

        # Static rule heuristics
        for ev in bundle.events:
            msg_low = (ev.message + " " + (ev.command_line or "")).lower()
            if "failed password" in msg_low or "brute" in msg_low:
                if "T1110" not in mitre:
                    mitre.append("T1110")
            if "powershell" in msg_low:
                if "T1059.001" not in mitre:
                    mitre.append("T1059.001")
            if "vssadmin" in msg_low:
                if "T1490" not in mitre:
                    mitre.append("T1490")

        # Naive static severity threshold rule
        if max_sev >= 11:
            verdict = Verdict.ESCALATE
            conf = 0.85
            reasons = ["STATIC_HIGH_SEVERITY_RULE"]
            nis2 = NIS2Relevance.HIGH if max_sev >= 13 else NIS2Relevance.MEDIUM
            summary = (
                f"Statische SIEM-Regel (Schweregrad {max_sev}) hat ausgelöst. "
                f"Ereignisse {', '.join(eids)} überschreiten den Schwellenwert."
            )
            queries = [
                ReadOnlyQueryCall(
                    template_id="ASSET_CRITICALITY_V1",
                    arguments={"host": bundle.alert.primary_host},
                )
            ]
            missing = ["Manuelle Kontextprüfung durch Analyst erforderlich"]
        elif max_sev <= 7:
            verdict = Verdict.CLOSE
            conf = 0.78
            reasons = ["STATIC_LOW_SEVERITY_RULE"]
            nis2 = NIS2Relevance.NOT_APPLICABLE
            summary = (
                f"Statische SIEM-Regel unterhalb des Eskalationsschwellenwerts (Schweregrad {max_sev}) "
                f"für Ereignisse {', '.join(eids)}."
            )
            queries = []
            missing = []
        else:
            verdict = Verdict.INVESTIGATE
            conf = 0.65
            reasons = ["STATIC_MEDIUM_SEVERITY_RULE"]
            nis2 = NIS2Relevance.UNDETERMINED
            summary = (
                f"Mittlerer SIEM-Schweregrad ({max_sev}) für Ereignisse {', '.join(eids)}. "
                f"Manuelle Sichtung erforderlich."
            )
            queries = [
                ReadOnlyQueryCall(
                    template_id="ASSET_CRITICALITY_V1",
                    arguments={"host": bundle.alert.primary_host},
                )
            ]
            missing = ["Vollständige manuelle Prüfung"]

        return LokalSOCOutput(
            verdict=verdict,
            confidence=conf,
            reason_codes=reasons,
            supporting_event_ids=eids[:2],
            contradicting_event_ids=[],
            mitre_attack=mitre,
            missing_evidence=missing,
            next_read_only_queries=queries,
            analyst_summary_de=summary,
            nis2_relevance=nis2,
        )
