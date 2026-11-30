# Wazuh + Ollama + LokalSOC-DE Integration (On-Premises, Read-Only)

This folder provides a drop-in **Wazuh `integratord`** connector (`custom-lokalsoc.py`) that forwards medium/high-severity Wazuh alerts (`level >= 7`) to a local **LokalSOC-DE** service for evidence-grounded German Tier-1 triage, **§ 32 BSIG (NIS2)** human-review draft generation, and **DFIR-IRIS / TheHive** case staging.

## Safety Guarantees

- **100% On-Premises:** Zero external cloud calls; runs against your local MLX, Ollama (`lokalsoc-de:4b-v3`), or vLLM endpoint.
- **Strictly Read-Only (`Active Response` Disabled):** `custom-lokalsoc.py` never isolates hosts, blocks IPs, disables accounts, or closes alerts autonomously.
- **DSGVO & BDSG § 26 Privacy:** Employee usernames, emails, hostnames, and internal IPs are HMAC-pseudonymized before LLM inference; zero employee productivity scoring (`BetrVG § 87 Abs. 1 Nr. 6`).

---

## 1. Start LokalSOC-DE with Local Ollama (Linux / Windows / macOS)

```bash
# Import the verified Q8_0 GGUF into Ollama
ollama create lokalsoc-de:4b-v3 -f Modelfile

# Launch the LokalSOC-DE API backed by Ollama's OpenAI-compatible /v1 endpoint
export LOKALSOC_VLLM_URL="http://127.0.0.1:11434/v1"
export LOKALSOC_MODEL_ID="lokalsoc-de:4b-v3"
export LOKALSOC_API_KEY="$(openssl rand -hex 24)"
export LOKALSOC_PSEUDO_SECRET="$(openssl rand -hex 32)"
export LOKALSOC_AUDIT_HMAC_KEY="$(openssl rand -hex 32)"

uvicorn lokalsoc.api:app --host 127.0.0.1 --port 8080
```

*(On Apple Silicon macOS, omit `LOKALSOC_VLLM_URL` to use native 4-bit MLX + LoRA adapter directly.)*

---

## 2. Install the Wazuh `integratord` Script

Copy `custom-lokalsoc.py` to `/var/ossec/integrations/` on the Wazuh Manager with root:wazuh `0750` permissions:

```bash
sudo cp integrations/wazuh/custom-lokalsoc.py /var/ossec/integrations/custom-lokalsoc
sudo chown root:wazuh /var/ossec/integrations/custom-lokalsoc
sudo chmod 750 /var/ossec/integrations/custom-lokalsoc
```

Add the `<integration>` block from `ossec.conf.example` into `/var/ossec/etc/ossec.conf`:

```xml
<ossec_config>
  <integration>
    <name>custom-lokalsoc</name>
    <hook_url>http://127.0.0.1:8080/api/v1/investigate</hook_url>
    <api_key>REPLACE_WITH_LOCAL_API_KEY_OR_BEARER_JWT</api_key>
    <level>7</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```

Restart `wazuh-manager`:

```bash
sudo systemctl restart wazuh-manager
```

Enriched German triage summaries, cited event IDs, MITRE ATT&CK® techniques, read-only follow-up query templates, and § 32 BSIG / DFIR-IRIS review flags are appended as structured JSON lines to `/var/ossec/logs/lokalsoc-triage.jsonl` (re-ingestible into Wazuh / OpenSearch as `lokalsoc_triage.*` fields).
