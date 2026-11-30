# Deutscher Launch-Entwurf — LinkedIn + Heise-Forum

> Vor Veröffentlichung `<REPO_URL>` und `<HF_MODEL_URL>` ersetzen und mit
> `MEASURED_RESULTS.md` abgleichen. Bei verfehlten Gates: Forschungs-/Audit-Release
> ankündigen, nicht „startklar“ oder produktionsreif nennen.

## LinkedIn — Mittelstand, Kommunen, MSSP

**Wie glaubwürdig ist eine KI-Sicherheitslösung, deren eigener Audit falsche Datenansprüche findet?**

Genau das ist bei LokalSOC passiert: Eine KI erstellte den Prototyp, eine zweite
KI prüfte die technischen Belege. Der Audit entlarvte synthetische Templates, die
fälschlich als reale Trainingsdaten ausgewiesen waren. Statt die alten Benchmarks
weiter zu verwenden, haben wir sie verworfen und auf realer CC-BY-4.0-Angriffstelemetrie neu aufgebaut.

Der aktuelle Forschungsstand enthält **219 eingefrorene Held-out-Untersuchungsbündel**. Eine zweite, adversariale Evidenzprüfung hat **53 erste Label verworfen**. Wichtig ist auch, was noch fehlt: kein unabhängiger menschlicher Expertenreview und nur 20 ESCALATE-Fälle. Daher veröffentlichen wir Konfidenzintervalle und Rohdaten – keine vermeintliche Produktionsgenauigkeit.

Für Mittelstand, Kommunen und MSSPs ist die Architektur dabei ebenso relevant wie das Modell:

- Telemetrie bleibt als nicht vertrauenswürdige Daten gekennzeichnet.
- Nur acht feste, parametrisierte, lesende SIEM-Abfragen sind erlaubt.
- Kein autonomes Schließen, Isolieren oder sonstiger Schreibzugriff. Menschliche Freigabe bleibt Pflicht.
- Die OpenSearch-/Wazuh-Anbindung unterscheidet ehrlich: **„Keine Daten“ ist kein Beweis für Gutartigkeit.**
- Produktionsbetrieb erzwingt OIDC mit geprüfter Analystenidentität statt eines geteilten API-Schlüssels.

Ein Demo-Fall enthält eine Log-Zeile, die das Modell zur Schließung des eigenen Alarms auffordert. Die gesicherte Strecke muss dieses CLOSE blockieren. Eine naive Basiskette wird mit demselben Fall gemessen – ohne ihr Ergebnis zu skripten.

Konfigurationen, Seeds, Hashes, Verlustkurven, NaN/Inf-Prüfung, vier Systemvergleiche und verfehlte Gates liegen offen. **Keine NIS2-Konformitätsbehauptung.** Datenschutz-, Betriebsrat- und Fachreview bleiben vor einem Piloten erforderlich.

Repository: `<REPO_URL>`  
Modelle/Datenkarten: `<HF_MODEL_URL>`  
Reproduktion: `<REPO_URL>/blob/main/REPRODUCE.md`

Wir suchen insbesondere kritisches Feedback von SOC-Analyst:innen zu den Labeln,
deutschen Zusammenfassungen und verbleibenden Validierungs-Gates.

## Heise-Forum — technische Einordnung

Titel: **German SOC-LLM: Audit verwirft eigene Benchmarks, 219 Fälle + Reproduzierbarkeit**

Keine „KI ersetzt SOC“-Meldung. Der interessante Teil ist der Belegpfad:
Prototyp mit falscher Datenprovenienz → unabhängiger Engineering-Audit → reale
AIT-ADS-Telemetrie → offengelegte Fehler und Reproduktionskommandos.

Der neue Evaluationsdatensatz hat 219 Fälle, 53 dokumentierte Label-Overturns im
zweiten Durchgang und nur 20 ESCALATE-Labels. Letzteres begrenzt die Aussagekraft
der primären False-CLOSE-Metrik; genau deshalb stehen n und Bootstrap-CIs neben
jedem Wert. Der Datensatz ist regelbasiert zweifach geprüft, nicht expertenverifiziert.

Die Sicherheitsarchitektur setzt nicht auf einen Regex-Filter allein:
Canary-Envelope, striktes Ausgabeschema, Evidence-ID-Allowlist, deterministiche
Controller-Gates und keine Schreibaktion. Der Controller-Negativtest wird im Demo
explizit als künstlich injizierter CLOSE-Vorschlag markiert; das naive Modell wird
separat und unverändert gemessen.

Strings wie „NIS2-compliant“, „manipulationssicher“ oder „Production Accuracy“
sind bewusst nicht Teil des Anspruchs. SQLite-Hashketten sind nur begrenzt
tamper-evident, deutsche Qualitätswerte vor Human-Rating nur vorläufig, CUDA-vLLM
ist nicht mit einem MLX-Adapter gleichzusetzen.

Repo: `<REPO_URL>`  
Modellkarte mit Fehlschlägen: `<HF_MODEL_URL>`  
Audit: `<REPO_URL>/blob/main/docs/AUDIT_2026.md`  
Reproduktion: `<REPO_URL>/blob/main/REPRODUCE.md`

Technisch besonders interessant: unabhängige duale Annotation, Cluster-Bootstrap
statt naiver Zeilen-Bootstrap und reale Pilot-Ratings mit anonymisierter
Mandantentelemetrie.
