"""Small production transport/UI regression tests."""

from pathlib import Path

from lokalsoc.auth import resolve_auth_policy

ROOT = Path(__file__).resolve().parents[1]


def test_production_oidc_jwks_requires_https():
    policy = resolve_auth_policy({
        "LOKALSOC_ENV": "production",
        "LOKALSOC_OIDC_ISSUER": "https://id.example.test",
        "LOKALSOC_OIDC_AUDIENCE": "lokalsoc",
        "LOKALSOC_OIDC_JWKS_URL": "http://id.example.test/jwks.json",
    })
    assert policy.mode == "misconfigured"
    assert "HTTPS" in policy.error


def test_active_dashboard_uses_text_nodes_not_raw_inner_html():
    dashboard = (ROOT / "frontend/index.html").read_text(encoding="utf-8")
    assert "innerHTML" not in dashboard
    assert "gold_sha256" in dashboard
    assert "s.category" not in dashboard
