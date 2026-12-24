from fastapi import APIRouter
from app.config import settings
from app.core.security import get_jwks

router = APIRouter(tags=["OIDC Discovery"])


@router.get("/.well-known/openid-configuration")
async def openid_config():
    base = settings.ISSUER_URL.rstrip("/")
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "userinfo_endpoint": f"{base}/auth/me",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "email"],
    }


@router.get("/.well-known/jwks.json")
async def jwks():
    return get_jwks()