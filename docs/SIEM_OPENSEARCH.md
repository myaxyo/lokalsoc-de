# Read-only Wazuh indexer / OpenSearch backend

`ReadOnlySIEMConnector.from_env()` is optional. With no
`LOKALSOC_OPENSEARCH_URL`, the API preserves the honest
`NOT_EXECUTED_NO_SIEM_BACKEND` response. With a URL it executes fixed
`POST /<registered-index>/_search` calls only. There is no caller-controlled
index, query DSL, script, redirect, bulk, document write, or administrative API.

## Provision credentials

Create a dedicated OpenSearch role limited to `indices:data/read/search` on the
aliases enumerated in `_TEMPLATE_SEARCH_SPECS` in
`src/lokalsoc/siem_connector.py`. Do not grant `write`, `create_index`, `delete`,
`admin`, `cluster:*`, or active-response permissions. Supply read-only basic-auth
credentials through your secret manager:

```bash
export LOKALSOC_OPENSEARCH_URL=https://wazuh-indexer.internal:9200
export LOKALSOC_OPENSEARCH_USERNAME=lokalsoc_reader
export LOKALSOC_OPENSEARCH_PASSWORD='<from-secret-manager>'
export LOKALSOC_OPENSEARCH_VERIFY_TLS=true
# Prefer your private CA over disabling verification:
export LOKALSOC_OPENSEARCH_CA_BUNDLE=/run/secrets/internal-ca.pem
```

Optional bounds: `LOKALSOC_OPENSEARCH_TIMEOUT_SECONDS` (default 5, <=60),
`LOKALSOC_OPENSEARCH_MAX_RESULTS` (default 100, <=100), and
`LOKALSOC_OPENSEARCH_MAX_RESPONSE_BYTES` (default 2,000,000). Returned fields are
allowlisted per template and deeply bounded before JSON serialization.

The fixed aliases `lokalsoc-auth`, `lokalsoc-process`, `lokalsoc-netflow`,
`lokalsoc-dns`, `lokalsoc-threat-intel`, `lokalsoc-mfa`, and `lokalsoc-cmdb`, plus
`wazuh-states-vulnerabilities`, must be created by the deployment's normalization
pipeline. This repository does not silently map one Wazuh index to semantically
different auth/process/CMDB data.

## Empty and error semantics

A successful empty query returns `status=READ_ONLY_EXECUTED`, `results=[]`, and:

> no data returned — not evidence of benign

Timeout, auth, connection, HTTP, and malformed-response failures return distinct
`SIEM_*` statuses with `results=null`, never an empty success. The API returns
these fields unchanged, and `LOKALSOC_SYSTEM_PROMPT_DE` independently forbids
using a missing/empty SIEM result as the sole basis for CLOSE. Empty is unknown.

## Contract verification

```bash
.venv/bin/pytest -q tests/test_siem_opensearch.py tests/test_oidc_auth.py
```

Tests use `httpx.MockTransport`; they cover all eight mappings, argument binding,
projection/size/response caps, success-empty, 401/403, 5xx, timeout, connection,
invalid JSON/schema, redirects, TLS/environment parsing, and write/index/query
passthrough prevention. A live deployment still needs an integration test with
its own Wazuh role, aliases, TLS chain, and known-good fixture.
