"""OIDC Authorization Code + PKCE (S256) helpers using PyJWT (RS256 pinned, no 'none')."""

from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any
from urllib.parse import urlencode

import jwt


def generate_pkce_pair() -> tuple[str, str]:
    """Generate (code_verifier, code_challenge_S256) per RFC 7636."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def validate_redirect_uri(redirect_uri: str, allowlist: list[str]) -> bool:
    """Exact allowlist match for OIDC redirect URIs (prevents open redirects)."""
    return redirect_uri.strip() in {u.strip() for u in allowlist if u.strip()}


def build_oidc_authorization_url(
    *,
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_challenge: str,
    scopes: str = "openid profile email groups",
) -> str:
    """Build OIDC authorization URL with PKCE S256, state, and nonce."""
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scopes,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{authorization_endpoint}?{urlencode(params)}"


def verify_oidc_id_token(
    *,
    id_token: str,
    jwks_public_key_pem: str,
    issuer: str,
    audience: str,
    expected_nonce: str,
) -> dict[str, Any]:
    """Strictly verify an OIDC ID token (RS256 pinned, iss/aud/exp/nonce validated)."""
    claims = jwt.decode(
        id_token,
        jwks_public_key_pem,
        algorithms=["RS256"],
        issuer=issuer,
        audience=audience,
        options={"require": ["iss", "aud", "sub", "exp", "iat", "nonce"]},
    )
    if str(claims.get("nonce", "")) != expected_nonce:
        raise jwt.InvalidTokenError("OIDC nonce mismatch")
    return claims


def map_oidc_groups_to_role(groups: list[str], mapping: dict[str, str]) -> str:
    """Map IdP group memberships to internal RBAC role (least privilege: viewer default)."""
    lowered = {g.strip().lower() for g in groups}
    for priority_role in ("admin", "analyst", "viewer"):
        for group_name, mapped_role in mapping.items():
            if mapped_role == priority_role and group_name.strip().lower() in lowered:
                return priority_role
    return "viewer"
