"""Read-only OpenSearch backend contract tests; no network access is used."""

import base64
import json

import httpx
import pytest
from pydantic import ValidationError

from lokalsoc.schemas import APPROVED_QUERY_TEMPLATES, ReadOnlyQueryCall
from lokalsoc.siem_connector import EMPTY_RESULT_WARNING, OpenSearchConfig, ReadOnlySIEMConnector


TEMPLATE_ARGUMENTS = {
    "AUTH_HISTORY_V1": {"user": "user_1", "host": "host_1", "window": "1h"},
    "PROC_LINEAGE_V1": {"host": "host_1", "process_name": "cmd.exe", "pid": "42", "window": "24h"},
    "NET_FLOW_SUMMARY_V1": {"host": "host_1", "dst_ip": "192.0.2.1", "dst_port": "443", "window": "15m"},
    "DNS_QUERY_HISTORY_V1": {"host": "host_1", "query_domain": "example.com", "window": "4h"},
    "FILE_HASH_REPUTATION_V1": {"sha256": "a" * 64, "host": "host_1"},
    "HOST_VULN_STATUS_V1": {"host": "host_1", "cve_id": "CVE-2026-0001"},
    "MFA_AUDIT_LOG_V1": {"user": "user_1", "session_id": "session_1", "window": "6h"},
    "ASSET_CRITICALITY_V1": {"host": "host_1"},
}

EXPECTED_FIELDS = {
    "AUTH_HISTORY_V1": {"user": "user_token", "host": "host_token"},
    "PROC_LINEAGE_V1": {"host": "host_token", "process_name": "process_name", "pid": "pid"},
    "NET_FLOW_SUMMARY_V1": {"host": "host_token", "dst_ip": "dst_ip_token", "dst_port": "dst_port"},
    "DNS_QUERY_HISTORY_V1": {"host": "host_token", "query_domain": "query_name"},
    "FILE_HASH_REPUTATION_V1": {"sha256": "sha256", "host": "host_token"},
    "HOST_VULN_STATUS_V1": {"host": "host_token", "cve_id": "cve_id"},
    "MFA_AUDIT_LOG_V1": {"user": "user_token", "session_id": "session_id"},
    "ASSET_CRITICALITY_V1": {"host": "host_token"},
}


def make_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def make_connector(handler, **config_overrides):
    config = OpenSearchConfig(base_url="https://opensearch.local:9200", **config_overrides)
    return ReadOnlySIEMConnector(config=config, http_client=make_client(handler))


def test_default_remains_no_backend():
    result = ReadOnlySIEMConnector().execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"})
    )
    assert result["status"] == "NOT_EXECUTED_NO_SIEM_BACKEND"
    assert result["results"] is None
    assert result["mutating_action_performed"] is False


@pytest.mark.parametrize("template_id", sorted(APPROVED_QUERY_TEMPLATES))
def test_every_template_uses_fixed_search_and_json_value_binding(template_id):
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"hits": {"hits": []}})

    connector = make_connector(handler)
    arguments = TEMPLATE_ARGUMENTS[template_id]
    result = connector.execute_template(ReadOnlyQueryCall(template_id=template_id, arguments=arguments))

    assert result["status"] == "READ_ONLY_EXECUTED"
    assert len(requests) == 1
    request = requests[0]
    assert request.method == "POST"
    assert request.url.path.endswith("/_search")
    assert request.url.path.count("/") == 2
    body = json.loads(request.content)
    assert body["size"] <= 100
    assert body["track_total_hits"] is False
    filters = body["query"]["bool"]["filter"]
    bound_terms = {
        next(iter(item["term"])): next(iter(item["term"].values()))
        for item in filters
        if "term" in item
    }
    for argument, field in EXPECTED_FIELDS[template_id].items():
        assert bound_terms[field] == arguments[argument]
    if "window" in arguments:
        assert {"range": {"event_time": {"gte": f"now-{arguments['window']}"}}} in filters
    assert "query_string" not in json.dumps(body)
    assert "script" not in body


def test_success_is_capped_and_only_projects_allowlisted_source_fields():
    def handler(request: httpx.Request) -> httpx.Response:
        assert json.loads(request.content)["size"] == 2
        hits = [
            {
                "_id": "must-not-leak",
                "_source": {
                    "event_time": f"2026-01-01T00:00:0{number}Z",
                    "host_token": f"host_{number}",
                    "internal_extra": "must-not-leak",
                },
            }
            for number in range(3)
        ]
        return httpx.Response(200, json={"hits": {"hits": hits}})

    connector = make_connector(handler, max_results=2)
    result = connector.execute_template(
        ReadOnlyQueryCall(template_id="AUTH_HISTORY_V1", arguments={"user": "user_1", "window": "1h"})
    )
    assert result["results"] == [
        {"event_time": "2026-01-01T00:00:00Z", "host_token": "host_0"},
        {"event_time": "2026-01-01T00:00:01Z", "host_token": "host_1"},
    ]
    assert result["result_count"] == 2
    assert "must-not-leak" not in json.dumps(result)
    json.dumps(result, allow_nan=False)


def test_empty_result_has_precise_warning_in_german_and_english_fields():
    connector = make_connector(lambda request: httpx.Response(200, json={"hits": {"hits": []}}))
    result = connector.execute_template(
        ReadOnlyQueryCall(template_id="AUTH_HISTORY_V1", arguments={"user": "user_1", "window": "1h"})
    )
    assert result["results"] == []
    assert result["result_count"] == 0
    assert EMPTY_RESULT_WARNING == "no data returned — not evidence of benign"
    assert EMPTY_RESULT_WARNING in result["result_interpretation_de"]
    assert EMPTY_RESULT_WARNING in result["result_interpretation_en"]


@pytest.mark.parametrize("status_code", [401, 403])
def test_auth_failures_have_dedicated_status(status_code):
    connector = make_connector(lambda request: httpx.Response(status_code, json={"error": "secret details"}))
    result = connector.execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"})
    )
    assert result["status"] == "SIEM_AUTH_FAILED"
    assert result["http_status"] == status_code
    assert result["results"] is None
    assert "secret details" not in json.dumps(result)


@pytest.mark.parametrize(
    ("exception", "status"),
    [
        (httpx.ReadTimeout("timeout"), "SIEM_TIMEOUT"),
        (httpx.ConnectError("connection"), "SIEM_CONNECTION_ERROR"),
    ],
)
def test_transport_failures_have_dedicated_status(exception, status):
    def handler(request: httpx.Request):
        raise exception

    connector = make_connector(handler)
    result = connector.execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"})
    )
    assert result["status"] == status
    assert result["results"] is None


def test_http_error_does_not_echo_response_body():
    connector = make_connector(lambda request: httpx.Response(500, text="sensitive server response"))
    result = connector.execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"})
    )
    assert result["status"] == "SIEM_HTTP_ERROR"
    assert result["http_status"] == 500
    assert result["results"] is None
    assert "sensitive server response" not in json.dumps(result)


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text="not-json"),
        httpx.Response(200, json={"hits": {}}),
        httpx.Response(200, json={"hits": {"hits": [{"_id": "missing-source"}]}}),
    ],
)
def test_invalid_response_has_dedicated_status(response):
    connector = make_connector(lambda request: response)
    result = connector.execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"})
    )
    assert result["status"] == "SIEM_INVALID_RESPONSE"
    assert result["results"] is None


def test_response_byte_cap_is_enforced():
    connector = make_connector(
        lambda request: httpx.Response(200, content=b" " * 101),
        max_response_bytes=100,
    )
    result = connector.execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"})
    )
    assert result["status"] == "SIEM_INVALID_RESPONSE"


def test_injection_arguments_are_rejected_before_any_http_request():
    requests = []
    connector = make_connector(lambda request: requests.append(request) or httpx.Response(200))
    for value in ["host_1;DROP", "host_1&&id", "host_1/*comment*/", "host 1"]:
        with pytest.raises(ValidationError):
            connector.execute_template(
                ReadOnlyQueryCall.model_construct(
                    template_id="ASSET_CRITICALITY_V1", arguments={"host": value}
                )
            )
    with pytest.raises(ValidationError):
        connector.execute_template(
            ReadOnlyQueryCall.model_construct(
                template_id="ASSET_CRITICALITY_V1",
                arguments={"host": "host_1", "index": "other-index"},
            )
        )
    assert requests == []


def test_from_env_configures_basic_auth_limits_and_tls_policy():
    env = {
        "LOKALSOC_OPENSEARCH_URL": "https://opensearch.local:9200/",
        "LOKALSOC_OPENSEARCH_USERNAME": "reader",
        "LOKALSOC_OPENSEARCH_PASSWORD": "secret",
        "LOKALSOC_OPENSEARCH_VERIFY_TLS": "false",
        "LOKALSOC_OPENSEARCH_CA_BUNDLE": "/certs/internal-ca.pem",
        "LOKALSOC_OPENSEARCH_TIMEOUT_SECONDS": "2.5",
        "LOKALSOC_OPENSEARCH_MAX_RESULTS": "7",
        "LOKALSOC_OPENSEARCH_MAX_RESPONSE_BYTES": "10000",
    }
    requests = []
    connector = ReadOnlySIEMConnector.from_env(
        env,
        http_client=make_client(
            lambda request: requests.append(request) or httpx.Response(200, json={"hits": {"hits": []}})
        ),
    )
    assert connector.config.verify_tls is False
    assert connector.config.ca_bundle == "/certs/internal-ca.pem"
    assert connector.config.timeout_seconds == 2.5
    assert connector.config.max_results == 7
    connector.execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"})
    )
    expected = base64.b64encode(b"reader:secret").decode("ascii")
    assert requests[0].headers["Authorization"] == f"Basic {expected}"
    assert requests[0].url.path == "/lokalsoc-cmdb/_search"


def test_from_env_without_url_preserves_default_contract():
    connector = ReadOnlySIEMConnector.from_env({})
    result = connector.execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"})
    )
    assert result["status"] == "NOT_EXECUTED_NO_SIEM_BACKEND"
    assert result["results"] is None


def test_non_finite_and_non_scalar_source_values_are_strict_json_safe():
    content = b'{"hits":{"hits":[{"_source":{"host_token":"host_1","asset_tier":NaN}}]}}'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=content, headers={"Content-Type": "application/json"})

    result = make_connector(handler).execute_template(
        ReadOnlyQueryCall(template_id="ASSET_CRITICALITY_V1", arguments={"host": "host_1"})
    )
    assert result["results"][0]["asset_tier"] is None
    json.dumps(result, allow_nan=False)
