"""OIDC/JWKS production authentication tests with local signing keys, never a network."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient

from lokalsoc.api import app
from lokalsoc.auth import _get_oidc_verifier


ISSUER = "https://identity.example.test/realms/soc"
AUDIENCE = "lokalsoc-api"
JWKS_URL = "https://identity.example.test/realms/soc/protocol/openid-connect/certs"
RSA_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA_PUBLIC_KEY = RSA_PRIVATE_KEY.public_key()
EC_PRIVATE_KEY = ec.generate_private_key(ec.SECP256R1())
EC_PUBLIC_KEY = EC_PRIVATE_KEY.public_key()
WRONG_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _token(
    *,
    algorithm="RS256",
    key=None,
    issuer=ISSUER,
    audience=AUDIENCE,
    expires_delta=timedelta(minutes=5),
    extra_claims=None,
):
    now = datetime.now(timezone.utc)
    claims = {
        "sub": "verified-oidc-subject",
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "exp": now + expires_delta,
        "roles": ["analyst"],
    }
    if extra_claims:
        claims.update(extra_claims)
    signing_key = key or (EC_PRIVATE_KEY if algorithm == "ES256" else RSA_PRIVATE_KEY)
    return jwt.encode(claims, signing_key, algorithm=algorithm, headers={"kid": "test-key"})


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def production_oidc(monkeypatch):
    monkeypatch.setenv("LOKALSOC_ENV", "production")
    monkeypatch.setenv("LOKALSOC_OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("LOKALSOC_OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("LOKALSOC_OIDC_JWKS_URL", JWKS_URL)
    monkeypatch.setenv("LOKALSOC_API_KEY", "development-only-key")

    def signing_key_from_jwt(self, token):
        algorithm = jwt.get_unverified_header(token).get("alg")
        return SimpleNamespace(key=EC_PUBLIC_KEY if algorithm == "ES256" else RSA_PUBLIC_KEY)

    monkeypatch.setattr(jwt.PyJWKClient, "get_signing_key_from_jwt", signing_key_from_jwt)
    _get_oidc_verifier.cache_clear()
    yield
    _get_oidc_verifier.cache_clear()


INVESTIGATION_PAYLOAD = {
    "investigation_id": "INV-OIDC-01",
    "use_live_llm": False,
    "human_reviewer": "untrusted-caller-identity",
    "alert": {"title": "SSH Brute Force", "source": "wazuh", "rule_id": "5712", "initial_severity": 12},
    "events": [
        {
            "event_id": "E1",
            "source": "wazuh",
            "timestamp": "2026-11-22T12:00:00Z",
            "event_type": "auth_failure",
            "host": "srv-finanz-01",
            "user": "schmidt.anna",
            "src_ip": "185.220.101.99",
            "severity": 12,
            "message": "Multiple failed SSH logins",
        }
    ],
}


@pytest.mark.parametrize(
    ("algorithm", "claims"),
    [
        ("RS256", {"roles": ["analyst"]}),
        ("ES256", {"scope": "openid profile analyst"}),
        ("RS256", {"realm_access": {"roles": ["soc-reader", "analyst"]}}),
    ],
)
def test_valid_oidc_tokens_accept_rs256_es256_role_and_scope(production_oidc, algorithm, claims):
    token = _token(algorithm=algorithm, extra_claims=claims)
    client = TestClient(app)
    response = client.get("/api/v1/audit", headers=_bearer(token))
    assert response.status_code == 200
    health = client.get("/api/v1/health").json()
    assert health["auth_mode"] == "oidc"
    assert health["auth_enabled"] is True
    assert health["siem_backend_configured"] is False


@pytest.mark.parametrize(
    "token",
    [
        "not-a-jwt",
        _token(key=WRONG_PRIVATE_KEY),
        _token(expires_delta=timedelta(minutes=-5)),
        _token(issuer="https://attacker.example.test"),
        _token(audience="another-api"),
    ],
    ids=["malformed", "invalid-signature", "expired", "wrong-issuer", "wrong-audience"],
)
def test_invalid_oidc_tokens_are_rejected(production_oidc, token):
    response = TestClient(app).get("/api/v1/audit", headers=_bearer(token))
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_hs256_is_rejected_even_with_a_provider_key(production_oidc):
    token = _token(algorithm="HS256", key="a-shared-secret-that-must-not-be-accepted")
    response = TestClient(app).get("/api/v1/audit", headers=_bearer(token))
    assert response.status_code == 401


@pytest.mark.parametrize("endpoint", ["/api/v1/investigate", "/api/v1/audit"])
def test_investigate_and_audit_require_analyst_role_or_scope(production_oidc, endpoint):
    client = TestClient(app)
    token = _token(extra_claims={"roles": ["viewer"], "scope": "openid profile"})
    if endpoint.endswith("investigate"):
        response = client.post(endpoint, json=INVESTIGATION_PAYLOAD, headers=_bearer(token))
    else:
        response = client.get(endpoint, headers=_bearer(token))
    assert response.status_code == 403


def test_authenticated_non_analyst_can_still_read_samples(production_oidc):
    token = _token(extra_claims={"roles": ["viewer"]})
    response = TestClient(app).get("/api/v1/samples", headers=_bearer(token))
    assert response.status_code == 200


def test_production_rejects_shared_key_without_contacting_oidc(production_oidc):
    response = TestClient(app).get("/api/v1/samples", headers={"X-API-Key": "development-only-key"})
    assert response.status_code == 401


def test_production_fails_closed_when_oidc_is_not_configured(monkeypatch):
    monkeypatch.setenv("LOKALSOC_ENV", "production")
    monkeypatch.setenv("LOKALSOC_API_KEY", "must-not-work-in-production")
    for name in ("LOKALSOC_OIDC_ISSUER", "LOKALSOC_OIDC_AUDIENCE", "LOKALSOC_OIDC_JWKS_URL"):
        monkeypatch.delenv(name, raising=False)
    client = TestClient(app)
    response = client.get("/api/v1/samples", headers={"X-API-Key": "must-not-work-in-production"})
    assert response.status_code == 503
    assert client.get("/api/v1/health").json()["auth_mode"] == "misconfigured"


def test_partial_development_oidc_configuration_never_falls_back_to_open_access(monkeypatch):
    monkeypatch.delenv("LOKALSOC_ENV", raising=False)
    monkeypatch.delenv("LOKALSOC_API_KEY", raising=False)
    monkeypatch.setenv("LOKALSOC_OIDC_ISSUER", ISSUER)
    monkeypatch.delenv("LOKALSOC_OIDC_AUDIENCE", raising=False)
    monkeypatch.delenv("LOKALSOC_OIDC_JWKS_URL", raising=False)
    assert TestClient(app).get("/api/v1/samples").status_code == 503


def test_open_development_mode_is_loopback_only(monkeypatch):
    monkeypatch.delenv("LOKALSOC_ENV", raising=False)
    monkeypatch.delenv("LOKALSOC_API_KEY", raising=False)
    for name in ("LOKALSOC_OIDC_ISSUER", "LOKALSOC_OIDC_AUDIENCE", "LOKALSOC_OIDC_JWKS_URL"):
        monkeypatch.delenv(name, raising=False)
    assert TestClient(app, client=("127.0.0.1", 12345)).get("/api/v1/samples").status_code == 200
    assert TestClient(app, client=("::1", 12345)).get("/api/v1/samples").status_code == 200
    assert TestClient(app, client=("203.0.113.9", 12345)).get("/api/v1/samples").status_code == 401


def test_identity_comes_from_verified_subject_not_caller_reviewer(production_oidc):
    response = TestClient(app).post(
        "/api/v1/investigate",
        json=INVESTIGATION_PAYLOAD,
        headers=_bearer(_token(extra_claims={"sub": "jwt-verified-analyst-42"})),
    )
    assert response.status_code == 200
    assert response.json()["audit_record"]["human_reviewer"] == "jwt-verified-analyst-42"


def test_cors_allows_authorization_header_for_oidc_clients():
    response = TestClient(app).options(
        "/api/v1/investigate",
        headers={
            "Origin": "http://127.0.0.1:8080",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    assert response.status_code == 200
    assert "authorization" in response.headers["access-control-allow-headers"].lower()
