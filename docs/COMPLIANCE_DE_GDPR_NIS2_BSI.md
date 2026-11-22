# German Enterprise Compliance Architecture: DSGVO, BDSG, BetrVG, BSI IT-Grundschutz, NIS2 & EU AI Act

> **Disclaimer:** *LokalSOC-DE-7B provides technical controls and structured regulatory documentation assistance based on versioned BSI, NIS2UmsuCG, and DSGVO texts. System outputs do not constitute legal advice or automatic regulatory certification. All regulatory classifications (`nis2_relevance`) and incident notifications require human review by the organization's CISO, Datenschutzbeauftragter (DSB), or legal counsel.*

---

## 1. GDPR / DSGVO & BDSG § 26 (Data Protection & Security Log Processing)

1. **Lawful Basis for Security Telemetry Processing:**
   - Processing of network, authentication, and endpoint telemetry for attack detection and IT security is grounded in **Art. 6 Abs. 1 lit. f DSGVO** (legitimate interest in ensuring network and information security, explicitly recognized in **Recital 49 DSGVO**) and, for statutory critical/important entities, **Art. 6 Abs. 1 lit. c DSGVO** in conjunction with **§ 30 BSIG (NIS2UmsuCG)** (statutory duty to deploy attack detection systems / *Systeme zur Angriffserkennung*, § 30 Abs. 2 Nr. 2 / § 38 BSIG).
   - Employee context is governed by **§ 26 BDSG** (data processing for employment purposes: strictly limited to preventing/detecting security threats, never behavioral surveillance).
2. **Data Minimization & Deterministic Pseudonymization (`src/lokalsoc/privacy.py`):**
   - Before any log record reaches the `LokalSOC-DE-7B` model prompt, `PrivacyFilter` replaces:
     - Employee usernames & emails $\rightarrow$ `user_001`, `user_002` (via salted `HMAC-SHA256` keyed per investigation session or daily rotation key).
     - Internal hostnames $\rightarrow$ `host_001`, `host_002`.
     - Internal RFC1918 IPv4 / ULA IPv6 addresses $\rightarrow$ `int_ip_001`, `int_ip_002` (while preserving subnet equivalence class so lateral movement correlation across `/24` segments remains mathematically intact).
   - External public threat IPs are tagged (`ext_ip_...`) or preserved only against local threat-intel lists. No telemetry leaves the on-premises server.

---

## 2. Works Council Co-Determination (*Betriebsrat / BetrVG § 87 Abs. 1 Nr. 6*)

Under **§ 87 Abs. 1 Nr. 6 BetrVG**, any technical system objectively capable of monitoring employee behavior or performance (*Verhaltens- oder Leistungskontrolle*) triggers mandatory co-determination (*Mitbestimmung*) by the *Betriebsrat* and requires a *Betriebsvereinbarung (BV IT-Sicherheit / SOC-KI)*.

**Technical Enforcements Built into LokalSOC-DE-7B for Betriebsvereinbarung Approval:**
1. **Explicit Prohibition of Employee Productivity or Behavior Scoring:**
   - `src/lokalsoc/privacy.py` and `src/lokalsoc/controller.py` enforce a hard architectural block (`ProductivityScoringProhibitedError`) against any query or prompt requesting employee activity rankings, login hours aggregation for time-tracking, work-rate metrics, or non-security behavioral profiling.
2. **Purpose Limitation via Closed Query Templates (`TemplateRegistry`):**
   - Analysts and the AI can only execute the 8 pre-approved security investigation query templates (`AUTH_HISTORY_V1`, `PROC_LINEAGE_V1`, etc.), each documented with its exact purpose, retention window, and data fields for the *Verzeichnis von Verarbeitungstätigkeiten (VVT, Art. 30 DSGVO)* and *Betriebsvereinbarung* annex.
3. **Four-Eyes Principle & Auditability (`src/lokalsoc/audit.py`):**
   - Re-identification of pseudonymized tokens (`user_018` $\rightarrow$ real AD account) requires an explicit, logged analyst action linked to an `ESCALATE` or active `INVESTIGATE` ticket ID, recorded in the hash-chained audit database.

---

## 3. NIS2 Implementation (*NIS2UmsuCG / BSIG*) & BSI IT-Grundschutz

### 3.1 NIS2 Reporting Timeline Support (`nis2_relevance`)
For *besonders wichtige Einrichtungen* and *wichtige Einrichtungen* under the German NIS2 implementation (*NIS2-Umsetzungs- und Cybersicherheitsstärkungsgesetz — NIS2UmsuCG*):
- **24-Hour Early Warning (*Frühwarnung*, § 32 Abs. 1 Nr. 1 BSIG):** Within 24 hours of becoming aware of a significant incident (*erheblicher Sicherheitsvorfall*), an initial indicator warning must be submitted to the BSI joint reporting portal.
- **72-Hour Incident Notification (*Vorfallmeldung*, § 32 Abs. 1 Nr. 2 BSIG):** Detailed assessment of severity, impact, indicators of compromise (IoCs), and likely root cause.
- **1-Month Final Report (*Abschlussbericht*, § 32 Abs. 1 Nr. 4 BSIG):** Root cause, mitigation measures applied, and cross-border impact.
- **72-Hour DSGVO Art. 33 Breach Notification:** Parallel deadline to the competent *Landesdatenschutzbehörde* if personal data exfiltration/compromise is involved.

`LokalSOC-DE-7B` classifies `nis2_relevance` into:
- `"HIGH"` — Confirmed or high-confidence compromise of critical/essential service assets, ransomware execution, domain privilege escalation, or data exfiltration likely constituting an *erheblicher Sicherheitsvorfall* (triggers human review for 24h BSI early warning).
- `"MEDIUM"` — Suspicious activity on standard corporate assets requiring containment review.
- `"LOW"` — Contained or non-service-impacting event.
- `"NOT_APPLICABLE"` — Confirmed benign (`CLOSE`) activity.
- `"UNDETERMINED"` — Insufficient evidence (`INVESTIGATE`); asset criticality or scope must be queried first (`ASSET_CRITICALITY_V1`).

### 3.2 BSI IT-Grundschutz Bausteine Alignment
The local RAG knowledge base (`data/rag_kb/`) embeds structured guidance mapped to:
- **OPS.1.1.5 Protokollierung:** Secure central logging, time synchronization (NTP), access restriction, and privacy segregation.
- **DER.1 Detektion von sicherheitsrelevanten Ereignissen:** Systematic evaluation of sensor alerts (SzA / Systeme zur Angriffserkennung).
- **DER.2.1 Behandlung von Sicherheitsvorfällen:** Standardized triage, escalation criteria, evidence preservation, and handoff documentation.

---

## 4. EU AI Act (*KI-Verordnung*) Classification & Governance

1. **Risk Classification Analysis:**
   - A defensive cybersecurity alert-triage assistant that analyzes machine telemetry and recommends read-only investigation steps to human SOC analysts **does not fall under Annex III High-Risk AI Systems** *provided that* it is architecturally prevented from evaluating employee work performance, making HR decisions (Annex III Point 4), or autonomously operating critical physical infrastructure safety components (Annex III Point 2).
   - By strictly enforcing pseudonymization, prohibiting employee scoring, and preventing autonomous infrastructure changes, `LokalSOC-DE-7B` remains outside Annex III high-risk employment/safety categories while voluntarily implementing high-assurance engineering controls (Art. 14 human oversight, Art. 12 record-keeping via hash-chained audit logs, Art. 15 accuracy, robustness, and cybersecurity against prompt injection).
