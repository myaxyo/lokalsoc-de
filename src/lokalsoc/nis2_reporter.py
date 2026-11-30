"""Human-reviewed BSI § 32 BSIG (NIS2UmsuCG) & DFIR-IRIS / TheHive case export helpers.

All regulatory drafts carry mandatory human CISO/DSB sign-off banners and never claim
automated NIS2 compliance or submit external reports autonomously.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict

from lokalsoc.schemas import InvestigationBundle, LokalSOCOutput, NIS2Relevance, Verdict


def build_bsi_nis2_draft(
    bundle: InvestigationBundle,
    output: LokalSOCOutput,
    audit_record: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Generates a structured § 32 BSIG (NIS2UmsuCG) 24h/72h/30d human-review draft."""
    detected_dt = datetime.now(timezone.utc)
    early_warning_24h = (detected_dt + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    notification_72h = (detected_dt + timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
    final_report_30d = (detected_dt + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")

    reporting_triggered = (
        output.verdict == Verdict.ESCALATE
        and output.nis2_relevance in {NIS2Relevance.HIGH, NIS2Relevance.MEDIUM}
    )

    markdown_de = (
        f"# ENTWURF — Interne Vorfalldokumentation & § 32 BSIG (NIS2UmsuCG) Prüfbogen\n\n"
        f"> **PFLICHTHINWEIS:** *Dieser Entwurf wurde lokal durch LokalSOC-DE generiert und stellt "
        f"KEINE Rechtsberatung und KEINE automatische BSI-Meldung dar. Jede Meldung an die gemeinsame "
        f"Meldestelle von BSI/BBK erfordert die Prüfung und Freigabe durch CISO / Geschäftsleitung (§ 38 BSIG) "
        f"bzw. Datenschutzbeauftragten (Art. 33 DSGVO).*\n\n"
        f"- **Untersuchungs-ID:** `{bundle.investigation_id}`\n"
        f"- **Primärer Alarm:** `{bundle.alert.alert_id}` — {bundle.alert.title}\n"
        f"- **Sensor / Quelle:** `{bundle.alert.source.value}` (Regel `{bundle.alert.rule_id}`)\n"
        f"- **Betroffenes Asset (pseudonymisiert):** `{bundle.alert.primary_host}`\n"
        f"- **Triage-Urteil:** **`{output.verdict.value}`** (Kalibrierte Konfidenz: `{output.confidence:.2f}`)\n"
        f"- **NIS2-Relevanz-Indikator:** `{output.nis2_relevance.value}`\n"
        f"- **Verifizierte Ereignis-IDs:** {', '.join(output.supporting_event_ids) or 'Keine'}\n"
        f"- **MITRE ATT&CK® Zuordnung:** {', '.join(output.mitre_attack) or 'Keine bestätigte Technik'}\n"
        f"- **Audit-Chain SHA-256:** `{(audit_record or {}).get('record_hash', 'N/A')}`\n\n"
        f"## 1. Sachverhaltszusammenfassung (Deutsch)\n"
        f"{output.analyst_summary_de}\n\n"
        f"## 2. Offene Evidenz & Empfohlene Read-Only-Abfragen\n"
        f"- **Fehlende Evidenz:** {', '.join(output.missing_evidence) or 'Keine'}\n"
        f"- **Freigegebene Abfrage-Templates:** "
        f"{', '.join(q.template_id for q in output.next_read_only_queries) or 'Keine'}\n\n"
        f"## 3. Gesetzliche Prüffristen ab Kenntniserlangung (§ 32 BSIG / Art. 33 DSGVO)\n"
        f"- **§ 32 Abs. 1 Nr. 1 BSIG — 24h-Frühwarnung bis:** `{early_warning_24h}` "
        f"(Verdacht auf rechtswidrige/böswillige Handlung oder grenzüberschreitende Auswirkung)\n"
        f"- **§ 32 Abs. 1 Nr. 2 BSIG — 72h-Vorfallmeldung bis:** `{notification_72h}` "
        f"(Schweregrad, Auswirkungen, Kompromittierungsindikatoren)\n"
        f"- **Art. 33 DSGVO — 72h-Datenschutzmeldung prüfen bis:** `{notification_72h}` "
        f"(falls personenbezogene Daten betroffen sind)\n"
        f"- **§ 32 Abs. 1 Nr. 4 BSIG — 1-Monats-Abschlussbericht bis:** `{final_report_30d}`\n"
    )

    return {
        "draft_type": "BSI_NIS2_PARAGRAPH_32_HUMAN_REVIEW_DRAFT",
        "autonomous_submission": False,
        "human_signoff_required": True,
        "ciso_review_recommended": reporting_triggered,
        "investigation_id": bundle.investigation_id,
        "verdict": output.verdict.value,
        "nis2_relevance": output.nis2_relevance.value,
        "deadlines_utc": {
            "reference_timestamp_utc": detected_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "bsig_32_early_warning_24h": early_warning_24h,
            "bsig_32_incident_report_72h": notification_72h,
            "dsgvo_art33_breach_check_72h": notification_72h,
            "bsig_32_final_report_30d": final_report_30d,
        },
        "markdown_de": markdown_de,
    }


def build_dfir_iris_case_payload(
    bundle: InvestigationBundle,
    output: LokalSOCOutput,
    audit_record: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Formats a read-only case import JSON compatible with DFIR-IRIS / TheHive."""
    severity_map = {
        Verdict.ESCALATE: "HIGH",
        Verdict.INVESTIGATE: "MEDIUM",
        Verdict.CLOSE: "LOW",
    }
    return {
        "case_name": f"[LokalSOC-DE:{output.verdict.value}] {bundle.alert.title[:100]}",
        "case_description": output.analyst_summary_de,
        "case_soc_id": bundle.investigation_id,
        "severity": severity_map[output.verdict],
        "classification": "security-alert-triage",
        "custom_attributes": {
            "lokalsoc_verdict": output.verdict.value,
            "lokalsoc_confidence": output.confidence,
            "reason_codes": output.reason_codes,
            "supporting_event_ids": output.supporting_event_ids,
            "mitre_attack": output.mitre_attack,
            "nis2_relevance": output.nis2_relevance.value,
            "next_read_only_queries": [q.model_dump() for q in output.next_read_only_queries],
            "audit_record_hash": (audit_record or {}).get("record_hash"),
            "human_approval_required": True,
        },
    }
