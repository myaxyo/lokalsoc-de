"""Local Versioned Regulatory, Threat-Intel, and Runbook Retrieval Engine (RAG)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from lokalsoc.schemas import InvestigationBundle


DEFAULT_KNOWLEDGE_BASE: List[Dict[str, str]] = [
    {
        "doc_id": "BSI-DER.2.1",
        "version": "2026.1",
        "category": "BSI_IT_GRUNDSCHUTZ",
        "title": "BSI IT-Grundschutz DER.2.1: Behandlung von Sicherheitsvorfällen",
        "keywords": "ESCALATE incident response ransomware brute force powershell lsass webshell c2",
        "snippet": (
            "Sicherheitsvorfälle müssen nach Schweregrad und Auswirkung klassifiziert werden. "
            "Vor einer Schließung (CLOSE) muss eine dokumentierte Gegenprüfung der Artefakte erfolgen. "
            "Bei Kompromittierungsindikatoren (IoCs) ist eine sofortige Eskalation an Tier-2/CERT erforderlich (Freigabe durch Analysten erforderlich)."
        ),
    },
    {
        "doc_id": "BSI-DER.1",
        "version": "2026.1",
        "category": "BSI_IT_GRUNDSCHUTZ",
        "title": "BSI IT-Grundschutz DER.1 & OPS.1.1.5: Detektion und Protokollierung",
        "keywords": "wazuh sysmon suricata zeek logging authentication dns netflow",
        "snippet": (
            "Systeme zur Angriffserkennung (SzA gemäß § 30 BSIG) müssen Korrelationen über Authentifizierungs-, "
            "Prozess- und Netzwerkgrenzen hinweg vornehmen. Bei unvollständiger Telemetrie (z. B. fehlender MFA-Status "
            "oder fehlende Prozess-Historie) ist der Status INVESTIGATE zu wählen."
        ),
    },
    {
        "doc_id": "NIS2-BSIG-32",
        "version": "2026.2",
        "category": "NIS2_REGULATION",
        "title": "NIS2UmsuCG / § 32 BSIG: Meldepflichten bei erheblichen Sicherheitsvorfällen",
        "keywords": "NIS2 HIGH ransomware domain controller exfiltration critical infrastructure 24h 72h",
        "snippet": (
            "Bei einem erheblichen Sicherheitsvorfall an besonders wichtigen oder wichtigen Einrichtungen gelten gestufte BSI-Meldefristen: "
            "(1) Frühwarnung innerhalb von 24 Stunden, (2) Vorfallmeldung innerhalb von 72 Stunden, "
            "(3) Abschlussbericht innerhalb eines Monats. Regulatorische Einstufungen unterliegen der menschlichen Freigabe."
        ),
    },
    {
        "doc_id": "DSGVO-ART33-BDSG26",
        "version": "2026.1",
        "category": "DSGVO_PRIVACY",
        "title": "DSGVO Art. 32/33 & BDSG § 26 / BetrVG § 87: Datenschutz im SOC",
        "keywords": "privacy pseudonymization user host exfiltration data breach dsgvo betriebsrat",
        "snippet": (
            "Protokolldaten dürfen ausschließlich zur Erkennung und Abwehr von Sicherheitsbedrohungen ausgewertet werden "
            "(keine Verhaltens- oder Leistungskontrolle gemäß BetrVG § 87 Abs. 1 Nr. 6). Bei Verletzung des Schutzes "
            "personenbezogener Daten gilt die 72-Stunden-Meldepflicht nach Art. 33 DSGVO."
        ),
    },
    {
        "doc_id": "RUNBOOK-AUTH-01",
        "version": "3.4",
        "category": "SOC_RUNBOOK",
        "title": "SOC-Runbook DE: Authentifizierungs-Anomalien & Brute-Force (T1110 / T1078)",
        "keywords": "auth_failure auth_success ssh rdp login brute force T1110 T1078 MFA_AUDIT_LOG_V1 AUTH_HISTORY_V1",
        "snippet": (
            "Wenn mehrere fehlgeschlagene Anmeldungen von einer erfolgreichen Anmeldung gefolgt werden (T1110 -> T1078), "
            "prüfen Sie zwingend: (1) Folgeprozesse nach Login (T1059), (2) MFA-Ergebnis via MFA_AUDIT_LOG_V1, "
            "(3) 24h-Anmeldehistorie via AUTH_HISTORY_V1."
        ),
    },
    {
        "doc_id": "RUNBOOK-EDR-02",
        "version": "4.1",
        "category": "SOC_RUNBOOK",
        "title": "SOC-Runbook DE: Verdächtige PowerShell-, LSASS- und Ransomware-Aktivität (T1059.001 / T1003.001 / T1490)",
        "keywords": "powershell -enc base64 lsass vssadmin shadow copy mimicatz T1059 T1003 T1490 T1486 PROC_LINEAGE_V1",
        "snippet": (
            "Kodierte PowerShell-Befehle (-enc / FromBase64String), LSASS-Speicherzugriffe (Sysmon EventID 10) oder "
            "Schattenkopie-Löschungen (vssadmin delete shadows / wbadmin) sind hochkritische Eskalationsindikatoren (ESCALATE, NIS2: HIGH)."
        ),
    },
    {
        "doc_id": "RUNBOOK-BENIGN-03",
        "version": "2.2",
        "category": "SOC_RUNBOOK",
        "title": "SOC-Runbook DE: Verifizierung autorisierter Schwachstellenscans & Wartungsfenster",
        "keywords": "scanner nessus openvas backup veeam maintenance_window authorized CLOSE ASSET_CRITICALITY_V1",
        "snippet": (
            "Ein Alarm darf nur dann als CLOSE klassifiziert werden, wenn die Quell-IP oder der Prozess eindeutig einem "
            "dokumentierten internen Scanner/Backup-Job zugeordnet ist UND ein aktives Wartungsfenster bestätigt wurde."
        ),
    },
    {
        "doc_id": "BSI-ADV-2026-044",
        "version": "2026.11",
        "category": "BSI_ADVISORY",
        "title": "BSI-Warnmeldung: Webshell-Uploads & Schnelle Ausnutzung von Perimeter-Schwachstellen (Ø 8 Tage)",
        "keywords": "webshell apache nginx iis php jsp cmd.aspx exploit CVE T1190 T1505.003 HOST_VULN_STATUS_V1",
        "snippet": (
            "Das BSI warnt vor automatisierter Ausnutzung ungepatchter Web- und VPN-Dienste innerhalb von durchschnittlich 8 Tagen. "
            "Dateierstellungen in Webroot-Verzeichnissen (/var/www, inetpub) mit anschließender Shell-Ausführung erfordern sofortige Eskalation."
        ),
    },
]


class LocalRegulatoryRAGEngine:
    """Offline TF-IDF hybrid retrieval index over versioned BSI, NIS2, DSGVO, CVE, and SOC Runbook documents."""

    def __init__(self, docs: Optional[List[Dict[str, str]]] = None, kb_path: Optional[Path] = None) -> None:
        if kb_path and kb_path.exists():
            self.docs = json.loads(kb_path.read_text(encoding="utf-8"))
        else:
            self.docs = list(docs or DEFAULT_KNOWLEDGE_BASE)

        self._corpus = [
            f"{d['doc_id']} {d['title']} {d.get('keywords', '')} {d['snippet']}" for d in self.docs
        ]
        self._vectorizer = TfidfVectorizer(ngram_range=(1, 2), lowercase=True)
        self._matrix = self._vectorizer.fit_transform(self._corpus)

    def save_kb(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.docs, indent=2, ensure_ascii=False), encoding="utf-8")

    def retrieve_for_bundle(self, bundle: InvestigationBundle, top_k: int = 3) -> List[Dict[str, str]]:
        query_parts = [
            bundle.alert.title,
            bundle.alert.rule_id,
            " ".join(bundle.alert.raw_mitre_hints),
            json.dumps(bundle.asset_context, ensure_ascii=False),
        ]
        for ev in bundle.events:
            query_parts.append(f"{ev.event_type} {ev.process_name or ''} {ev.command_line or ''} {ev.message}")

        query_str = " ".join(query_parts)
        q_vec = self._vectorizer.transform([query_str])
        sims = cosine_similarity(q_vec, self._matrix).flatten()
        top_indices = np.argsort(sims)[::-1][:top_k]

        results: List[Dict[str, str]] = []
        for idx in top_indices:
            doc = self.docs[int(idx)]
            results.append(
                {
                    "doc_id": doc["doc_id"],
                    "version": doc["version"],
                    "category": doc["category"],
                    "title": doc["title"],
                    "snippet": doc["snippet"],
                    "relevance_score": f"{float(sims[int(idx)]):.3f}",
                }
            )
        return results
