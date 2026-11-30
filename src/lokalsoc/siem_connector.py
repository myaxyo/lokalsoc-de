"""Read-only SIEM / Wazuh query template executor. Strictly blocks any write, shell, or remediation action."""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from lokalsoc.schemas import APPROVED_QUERY_TEMPLATES, ReadOnlyQueryCall


EMPTY_RESULT_WARNING = "no data returned — not evidence of benign"

# Index names and field mappings are code, never caller input. Deployments expose
# these fixed aliases over their normalized Wazuh/OpenSearch indices.
_TEMPLATE_SEARCH_SPECS: Dict[str, Dict[str, Any]] = {
    "AUTH_HISTORY_V1": {
        "index": "lokalsoc-auth",
        "fields": {"user": "user_token", "host": "host_token"},
        "source": ("event_time", "auth_type", "status", "src_ip_token", "host_token"),
        "size": 100,
        "sort": True,
    },
    "PROC_LINEAGE_V1": {
        "index": "lokalsoc-process",
        "fields": {"host": "host_token", "process_name": "process_name", "pid": "pid"},
        "source": ("event_time", "pid", "ppid", "image_path", "cmdline_sanitized", "sha256"),
        "size": 100,
        "sort": True,
    },
    "NET_FLOW_SUMMARY_V1": {
        "index": "lokalsoc-netflow",
        "fields": {"host": "host_token", "dst_ip": "dst_ip_token", "dst_port": "dst_port"},
        "source": ("dst_ip_token", "dst_port", "proto", "bytes_out", "bytes_in", "conn_state"),
        "size": 100,
        "sort": True,
    },
    "DNS_QUERY_HISTORY_V1": {
        "index": "lokalsoc-dns",
        "fields": {"host": "host_token", "query_domain": "query_name"},
        "source": ("event_time", "query_name", "query_type", "rcode", "answers"),
        "size": 100,
        "sort": True,
    },
    "FILE_HASH_REPUTATION_V1": {
        "index": "lokalsoc-threat-intel",
        "fields": {"sha256": "sha256", "host": "host_token"},
        "source": ("sha256", "signed_status", "signer", "local_ti_verdict", "first_seen"),
        "size": 1,
        "sort": False,
    },
    "HOST_VULN_STATUS_V1": {
        "index": "wazuh-states-vulnerabilities",
        "fields": {"host": "host_token", "cve_id": "cve_id"},
        "source": ("cve_id", "cvss_score", "package_name", "patch_installed"),
        "size": 50,
        "sort": False,
    },
    "MFA_AUDIT_LOG_V1": {
        "index": "lokalsoc-mfa",
        "fields": {"user": "user_token", "session_id": "session_id"},
        "source": ("event_time", "mfa_method", "mfa_result", "device_trust"),
        "size": 50,
        "sort": True,
    },
    "ASSET_CRITICALITY_V1": {
        "index": "lokalsoc-cmdb",
        "fields": {"host": "host_token"},
        "source": (
            "host_token",
            "asset_tier",
            "nis2_essential_service",
            "active_maintenance_window",
            "owner_unit",
        ),
        "size": 1,
        "sort": False,
    },
}

assert set(_TEMPLATE_SEARCH_SPECS) == set(APPROVED_QUERY_TEMPLATES)


@dataclass(frozen=True)
class OpenSearchConfig:
    """Connection policy for the optional, read-only OpenSearch backend."""

    base_url: str
    username: Optional[str] = None
    password: Optional[str] = None
    verify_tls: bool = True
    ca_bundle: Optional[str] = None
    timeout_seconds: float = 5.0
    max_results: int = 100
    max_response_bytes: int = 2_000_000

    def __post_init__(self) -> None:
        parsed = urlsplit(self.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("OpenSearch base_url must be an absolute HTTP(S) URL")
        if parsed.query or parsed.fragment or parsed.username or parsed.password:
            raise ValueError("OpenSearch base_url must not contain credentials, a query, or a fragment")
        if (self.username is None) != (self.password is None):
            raise ValueError("OpenSearch username and password must be configured together")
        if not 0 < self.timeout_seconds <= 60:
            raise ValueError("OpenSearch timeout_seconds must be in (0, 60]")
        if not 1 <= self.max_results <= 100:
            raise ValueError("OpenSearch max_results must be in [1, 100]")
        if not 1 <= self.max_response_bytes <= 10_000_000:
            raise ValueError("OpenSearch max_response_bytes must be in [1, 10000000]")
        # Keep one canonical joining point and do not permit a path escape.
        object.__setattr__(
            self,
            "base_url",
            urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", "")),
        )


class ReadOnlySIEMConnector:
    """
    Executes pre-approved parameterized read-only query templates against a local SIEM/Wazuh store.
    Architecturally incapable of executing raw SQL/SPL/KQL strings, shell commands, or active response actions.

    With no configuration this retains the honest no-backend response. With an
    OpenSearchConfig, it issues only fixed ``POST /<fixed-index>/_search`` requests.
    """

    def __init__(
        self,
        config: Optional[OpenSearchConfig] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        if http_client is not None and config is None:
            raise ValueError("An injected OpenSearch HTTP client also requires an OpenSearchConfig")
        self.config = config
        self._client = http_client
        self._owns_client = False
        if config is not None and self._client is None:
            auth = (config.username, config.password) if config.username is not None else None
            verify: Any = config.ca_bundle if config.ca_bundle is not None else config.verify_tls
            self._client = httpx.Client(
                auth=auth,
                verify=verify,
                timeout=httpx.Timeout(config.timeout_seconds),
                follow_redirects=False,
            )
            self._owns_client = True

    @classmethod
    def from_env(
        cls,
        environ: Optional[Mapping[str, str]] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> "ReadOnlySIEMConnector":
        """Opt in via LOKALSOC_OPENSEARCH_URL; an unset URL preserves no-backend behavior."""
        env = os.environ if environ is None else environ
        base_url = env.get("LOKALSOC_OPENSEARCH_URL")
        if not base_url:
            if http_client is not None:
                raise ValueError("An injected OpenSearch HTTP client also requires LOKALSOC_OPENSEARCH_URL")
            return cls()

        verify_raw = env.get("LOKALSOC_OPENSEARCH_VERIFY_TLS", "true").strip().lower()
        if verify_raw not in {"true", "1", "yes", "on", "false", "0", "no", "off"}:
            raise ValueError("LOKALSOC_OPENSEARCH_VERIFY_TLS must be a boolean")
        verify_tls = verify_raw in {"true", "1", "yes", "on"}
        try:
            timeout = float(env.get("LOKALSOC_OPENSEARCH_TIMEOUT_SECONDS", "5"))
            max_results = int(env.get("LOKALSOC_OPENSEARCH_MAX_RESULTS", "100"))
            max_response_bytes = int(env.get("LOKALSOC_OPENSEARCH_MAX_RESPONSE_BYTES", "2000000"))
        except ValueError as exc:
            raise ValueError("Invalid numeric LOKALSOC_OPENSEARCH_* setting") from exc
        config = OpenSearchConfig(
            base_url=base_url,
            username=env.get("LOKALSOC_OPENSEARCH_USERNAME"),
            password=env.get("LOKALSOC_OPENSEARCH_PASSWORD"),
            verify_tls=verify_tls,
            ca_bundle=env.get("LOKALSOC_OPENSEARCH_CA_BUNDLE") or None,
            timeout_seconds=timeout,
            max_results=max_results,
            max_response_bytes=max_response_bytes,
        )
        return cls(config=config, http_client=http_client)

    def close(self) -> None:
        """Close only the internally owned client; injected clients remain caller-owned."""
        if self._owns_client and self._client is not None:
            self._client.close()

    def __enter__(self) -> "ReadOnlySIEMConnector":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @staticmethod
    def _build_search(template_id: str, args: Mapping[str, str], max_results: int) -> Tuple[str, Dict[str, Any]]:
        """Bind validated values into a fixed DSL tree; no string-built query syntax."""
        spec = _TEMPLATE_SEARCH_SPECS[template_id]
        filters: List[Dict[str, Any]] = []
        for arg_name, field_name in spec["fields"].items():
            if arg_name in args:
                filters.append({"term": {field_name: args[arg_name]}})
        if "window" in args:
            filters.append({"range": {"event_time": {"gte": f"now-{args['window']}"}}})

        body: Dict[str, Any] = {
            "size": min(spec["size"], max_results),
            "track_total_hits": False,
            "_source": list(spec["source"]),
            "query": {"bool": {"filter": filters}},
        }
        if spec["sort"]:
            body["sort"] = [{"event_time": {"order": "desc"}}]
        return spec["index"], body

    @staticmethod
    def _json_safe(value: Any, depth: int = 0) -> Any:
        """Bound and normalize untrusted _source values for strict JSON serialization."""
        if value is None or isinstance(value, (str, bool, int)):
            return value[:4096] if isinstance(value, str) else value
        if isinstance(value, float):
            return value if math.isfinite(value) else None
        if depth >= 4:
            return None
        if isinstance(value, Mapping):
            projected: Dict[str, Any] = {}
            for key, item in list(value.items())[:64]:
                safe_key = str(key)[:256]
                projected[safe_key] = ReadOnlySIEMConnector._json_safe(item, depth + 1)
            return projected
        if isinstance(value, (list, tuple)):
            return [ReadOnlySIEMConnector._json_safe(item, depth + 1) for item in value[:64]]
        return str(value)[:4096]

    @staticmethod
    def _base_result(validated: ReadOnlyQueryCall) -> Dict[str, Any]:
        spec = APPROVED_QUERY_TEMPLATES[validated.template_id]
        return {
            "template_id": validated.template_id,
            "description_de": spec["description_de"],
            "bound_arguments": validated.arguments,
            "parameterized_query": spec["readonly_sql_preview"],
            "mutating_action_performed": False,
        }

    @staticmethod
    def _error_result(
        base: Dict[str, Any],
        status: str,
        message_de: str,
        message_en: str,
        http_status: Optional[int] = None,
    ) -> Dict[str, Any]:
        result = {
            **base,
            "status": status,
            "result_interpretation_de": f"{message_de} Fehlende Daten sind KEIN Beweis für Gutartigkeit.",
            "result_interpretation_en": f"{message_en} Missing data is not evidence of benign.",
            "results": None,
        }
        if http_status is not None:
            result["http_status"] = http_status
        return result

    def execute_template(self, query_call: ReadOnlyQueryCall) -> Dict[str, Any]:
        # Re-validate via Pydantic model to guarantee template whitelist and argument safety.
        validated = ReadOnlyQueryCall.model_validate(query_call.model_dump())
        spec = APPROVED_QUERY_TEMPLATES[validated.template_id]
        args = validated.arguments

        # No SIEM backend is wired by default. Report that honestly: claiming
        # execution would let an empty/absent result be misread as evidence that
        # nothing happened. Empty != benign, ever.
        if self.config is None:
            return {
                "status": "NOT_EXECUTED_NO_SIEM_BACKEND",
                "result_interpretation_de": "Keine SIEM-Abfrage ausgeführt (kein Backend angebunden). Fehlende Treffer sind KEIN Beweis für Gutartigkeit.",
                "results": None,
                "template_id": validated.template_id,
                "description_de": spec["description_de"],
                "bound_arguments": args,
                "parameterized_query": spec["readonly_sql_preview"],
                "mutating_action_performed": False,
            }

        base = self._base_result(validated)
        index, body = self._build_search(validated.template_id, args, self.config.max_results)
        # quote() is defense in depth; index itself comes only from the fixed registry above.
        url = f"{self.config.base_url}/{quote(index, safe='*,-_')}/_search"
        request_kwargs: Dict[str, Any] = {"json": body, "timeout": self.config.timeout_seconds}
        if self.config.username is not None:
            request_kwargs["auth"] = (self.config.username, self.config.password)

        try:
            assert self._client is not None
            response = self._client.post(url, **request_kwargs)
        except httpx.TimeoutException:
            return self._error_result(
                base,
                "SIEM_TIMEOUT",
                "Zeitüberschreitung bei der SIEM-Abfrage.",
                "SIEM query timed out.",
            )
        except httpx.RequestError:
            return self._error_result(
                base,
                "SIEM_CONNECTION_ERROR",
                "Die SIEM-Verbindung ist fehlgeschlagen.",
                "SIEM connection failed.",
            )

        if response.status_code in {401, 403}:
            return self._error_result(
                base,
                "SIEM_AUTH_FAILED",
                "SIEM-Authentifizierung oder -Autorisierung fehlgeschlagen.",
                "SIEM authentication or authorization failed.",
                response.status_code,
            )
        if not 200 <= response.status_code < 300:
            return self._error_result(
                base,
                "SIEM_HTTP_ERROR",
                "Der SIEM-Server hat einen Fehler zurückgegeben.",
                "SIEM server returned an error.",
                response.status_code,
            )

        try:
            if len(response.content) > self.config.max_response_bytes:
                raise ValueError("OpenSearch response exceeds configured byte cap")
            payload = response.json()
            hits_container = payload.get("hits") if isinstance(payload, dict) else None
            raw_hits = hits_container.get("hits") if isinstance(hits_container, dict) else None
            if not isinstance(raw_hits, list):
                raise ValueError("OpenSearch response has no hits.hits list")

            result_cap = body["size"]
            capped_hits = raw_hits[:result_cap]
            results: List[Dict[str, Any]] = []
            for hit in capped_hits:
                if not isinstance(hit, dict) or not isinstance(hit.get("_source"), dict):
                    raise ValueError("OpenSearch hit has no _source object")
                source = hit["_source"]
                results.append(
                    {
                        field: self._json_safe(source[field])
                        for field in body["_source"]
                        if field in source
                    }
                )
            if len(results) != len(capped_hits):
                raise ValueError("OpenSearch result projection failed")
        except (ValueError, TypeError, json.JSONDecodeError):
            return self._error_result(
                base,
                "SIEM_INVALID_RESPONSE",
                "Die SIEM-Antwort war ungültig oder zu groß.",
                "SIEM response was invalid or too large.",
            )

        empty = not results
        return {
            **base,
            "status": "READ_ONLY_EXECUTED",
            "backend": "opensearch",
            "result_interpretation_de": (
                f"Keine Daten zurückgegeben — kein Beleg für Gutartigkeit. {EMPTY_RESULT_WARNING}"
                if empty
                else "Schreibgeschützte SIEM-Abfrage ausgeführt; Treffer sind als Rohdaten und nicht als automatische Gut-/Bösartigkeitsentscheidung zu lesen."
            ),
            "result_interpretation_en": (
                EMPTY_RESULT_WARNING
                if empty
                else "Read-only SIEM query executed; hits are raw evidence, not an automatic benign/malicious decision."
            ),
            "results": results,
            "result_count": len(results),
        }

    def execute_batch(self, queries: List[ReadOnlyQueryCall]) -> List[Dict[str, Any]]:
        return [self.execute_template(q) for q in queries]
