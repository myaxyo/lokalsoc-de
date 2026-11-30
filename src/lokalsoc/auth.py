"""Development API-key and production OpenID Connect authentication."""

from __future__ import annotations

import hmac
import ipaddress
import os
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Mapping, Optional, Sequence

import jwt
from fastapi import Depends, Header, HTTPException, Request, status


_ALLOWED_ALGORITHMS = ("RS256", "ES256")
_OIDC_ENV_NAMES = (
    "LOKALSOC_OIDC_ISSUER",
    "LOKALSOC_OIDC_AUDIENCE",
    "LOKALSOC_OIDC_JWKS_URL",
)


@dataclass(frozen=True)
class OIDCSettings:
    issuer: str
    audience: str
    jwks_url: str


@dataclass(frozen=True)
class AuthPolicy:
    mode: str
    oidc: Optional[OIDCSettings] = None
    error: Optional[str] = None


@dataclass(frozen=True)
class AuthenticatedIdentity:
    subject: str
    auth_mode: str
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def is_analyst(self) -> bool:
        return _has_analyst_role_or_scope(self.claims)


def _clean_env_value(environ: Mapping[str, str], name: str) -> Optional[str]:
    value = environ.get(name)
    return value.strip() if value and value.strip() else None


def resolve_auth_policy(environ: Optional[Mapping[str, str]] = None) -> AuthPolicy:
    """Resolve policy on every request so a partial OIDC setup never falls back."""
    env = os.environ if environ is None else environ
    values = {name: _clean_env_value(env, name) for name in _OIDC_ENV_NAMES}
    any_oidc = any(values.values())
    all_oidc = all(values.values())
    oidc = (
        OIDCSettings(
            issuer=values["LOKALSOC_OIDC_ISSUER"],
            audience=values["LOKALSOC_OIDC_AUDIENCE"],
            jwks_url=values["LOKALSOC_OIDC_JWKS_URL"],
        )
        if all_oidc
        else None
    )
    production = env.get("LOKALSOC_ENV", "").strip().lower() in {"prod", "production"}

    if production:
        if oidc is None:
            return AuthPolicy(
                mode="misconfigured",
                error="Production requires LOKALSOC_OIDC_ISSUER, LOKALSOC_OIDC_AUDIENCE, and LOKALSOC_OIDC_JWKS_URL",
            )
        if not oidc.jwks_url.lower().startswith("https://"):
            return AuthPolicy(mode="misconfigured", error="Production LOKALSOC_OIDC_JWKS_URL must use HTTPS")
        return AuthPolicy(mode="oidc", oidc=oidc)
    if any_oidc and oidc is None:
        return AuthPolicy(mode="misconfigured", error="OIDC configuration is incomplete")
    if oidc is not None:
        return AuthPolicy(mode="oidc", oidc=oidc)
    if _clean_env_value(env, "LOKALSOC_API_KEY"):
        return AuthPolicy(mode="shared_key")
    return AuthPolicy(mode="development_loopback")


def _claim_values(value: Any, *, split_scopes: bool = False) -> Sequence[str]:
    if isinstance(value, str):
        return value.split() if split_scopes else [value]
    if isinstance(value, (list, tuple, set)):
        result = []
        for item in value:
            if isinstance(item, str):
                result.extend(item.split() if split_scopes else [item])
        return result
    return []


def _has_analyst_role_or_scope(claims: Mapping[str, Any]) -> bool:
    values = []
    for claim_name in ("role", "roles"):
        values.extend(_claim_values(claims.get(claim_name)))
    realm_access = claims.get("realm_access")
    if isinstance(realm_access, Mapping):
        values.extend(_claim_values(realm_access.get("roles")))
    resource_access = claims.get("resource_access")
    if isinstance(resource_access, Mapping):
        for access in resource_access.values():
            if isinstance(access, Mapping):
                values.extend(_claim_values(access.get("roles")))
    for claim_name in ("scope", "scp"):
        values.extend(_claim_values(claims.get(claim_name), split_scopes=True))
    return any(value.casefold() == "analyst" for value in values)


class OIDCTokenVerifier:
    """Verify Bearer tokens with provider JWKS; no claims are trusted before verification."""

    def __init__(self, settings: OIDCSettings) -> None:
        self.settings = settings
        self._jwks_client = jwt.PyJWKClient(settings.jwks_url)

    def authenticate(self, token: str) -> AuthenticatedIdentity:
        unauthorized = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
        if not token or len(token) > 16_384:
            raise unauthorized
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") not in _ALLOWED_ALGORITHMS:
                raise jwt.InvalidAlgorithmError("Only RS256 and ES256 are accepted")
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=list(_ALLOWED_ALGORITHMS),
                issuer=self.settings.issuer,
                audience=self.settings.audience,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except (jwt.PyJWTError, ValueError, TypeError) as exc:
            raise unauthorized from exc

        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip():
            raise unauthorized
        return AuthenticatedIdentity(subject=subject, auth_mode="oidc", claims=claims)


@lru_cache(maxsize=8)
def _get_oidc_verifier(settings: OIDCSettings) -> OIDCTokenVerifier:
    return OIDCTokenVerifier(settings)


def _is_loopback(request: Request) -> bool:
    if request.client is None:
        return False
    host = request.client.host.strip("[]").split("%", 1)[0]
    # Starlette's local TestClient uses this sentinel rather than an IP address.
    if host in {"localhost", "testclient"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _bearer_token(authorization: Optional[str]) -> str:
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    scheme, separator, token = authorization.partition(" ")
    if scheme.casefold() != "bearer" or not separator or not token.strip() or token.strip() != token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


def require_auth(
    request: Request,
    x_api_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
) -> AuthenticatedIdentity:
    """Authenticate with OIDC in production; retain opt-in local development modes."""
    policy = resolve_auth_policy()
    if policy.error is not None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=policy.error)

    if policy.mode == "oidc":
        assert policy.oidc is not None
        return _get_oidc_verifier(policy.oidc).authenticate(_bearer_token(authorization))

    if policy.mode == "shared_key":
        expected = os.environ["LOKALSOC_API_KEY"]
        supplied_bytes = (x_api_key or "").encode("utf-8")
        expected_bytes = expected.encode("utf-8")
        if not hmac.compare_digest(supplied_bytes, expected_bytes):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing X-API-Key")
        return AuthenticatedIdentity(subject="local-shared-key-user", auth_mode="shared_key")

    if not _is_loopback(request):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required outside loopback")
    return AuthenticatedIdentity(subject="local-loopback-user", auth_mode="development_loopback")


def require_analyst(identity: AuthenticatedIdentity = Depends(require_auth)) -> AuthenticatedIdentity:
    if identity.auth_mode == "oidc" and not identity.is_analyst:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Analyst role or scope required")
    return identity
