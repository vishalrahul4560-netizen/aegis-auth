import base64
import hashlib
import hmac
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from app.config import settings

ph = PasswordHasher()

KEY_DIR = Path(__file__).resolve().parents[2] / "keys"
PRIV_PATH = KEY_DIR / "private.pem"


def _load_or_create_key():
    if settings.RSA_PRIVATE_KEY_PEM:
        pem = settings.RSA_PRIVATE_KEY_PEM.replace("\\n", "\n").encode()
        return serialization.load_pem_private_key(pem, password=None)
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    if PRIV_PATH.exists():
        return serialization.load_pem_private_key(PRIV_PATH.read_bytes(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    PRIV_PATH.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return key


def _make_key_entry(private_key, status: str = "active") -> tuple[str, dict]:
    pub = private_key.public_key()
    pub_der = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    kid = hashlib.sha256(pub_der).hexdigest()[:16]
    return kid, {
        "kid": kid,
        "private_key": private_key,
        "public_key": pub,
        "status": status,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


PRIVATE_KEY = _load_or_create_key()
KEY_ID, _initial_entry = _make_key_entry(PRIVATE_KEY, status="active")
PUBLIC_KEY = _initial_entry["public_key"]

KEY_RING: dict[str, dict] = {KEY_ID: _initial_entry}
ACTIVE_KID: str = KEY_ID


def list_signing_keys() -> list[dict]:
    items = [
        {"kid": v["kid"], "status": v["status"], "created_at": v["created_at"]}
        for v in KEY_RING.values()
    ]
    return list(reversed(items))


def rotate_signing_key() -> dict:
    global ACTIVE_KID, PRIVATE_KEY, PUBLIC_KEY, KEY_ID
    if ACTIVE_KID in KEY_RING and KEY_RING[ACTIVE_KID]["status"] == "active":
        KEY_RING[ACTIVE_KID]["status"] = "verifying"

    new_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new_kid, entry = _make_key_entry(new_priv, status="active")
    KEY_RING[new_kid] = entry
    ACTIVE_KID = new_kid
    PRIVATE_KEY = new_priv
    PUBLIC_KEY = entry["public_key"]
    KEY_ID = new_kid
    return {"kid": new_kid, "status": "active", "created_at": entry["created_at"]}


def revoke_signing_key(kid: str) -> dict:
    if kid not in KEY_RING:
        raise KeyError("Key ID not found")
    KEY_RING[kid]["status"] = "revoked"
    if kid == ACTIVE_KID:
        rotate_signing_key()
    return {"revoked_kid": kid, "active_kid": ACTIVE_KID}


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def generate_opaque_token() -> str:
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    if not (43 <= len(code_verifier) <= 128):
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(expected, code_challenge)


def get_jwks() -> dict:
    keys = []
    for entry in KEY_RING.values():
        if entry["status"] in ("active", "verifying"):
            jwk = json.loads(RSAAlgorithm.to_jwk(entry["public_key"]))
            jwk.update({"use": "sig", "alg": "RS256", "kid": entry["kid"]})
            keys.append(jwk)
    return {"keys": keys}


def create_access_token(
    user_id: str,
    email: str,
    org_id: str | None = None,
    role: str | None = None,
    scope: str = "openid profile email",
    azp: str | None = None,
    extra_claims: dict | None = None,
    expires_minutes: int | None = None,
) -> str:
    now = datetime.now(timezone.utc)
    ttl = expires_minutes if expires_minutes is not None else settings.ACCESS_TOKEN_EXPIRE_MINUTES
    payload = {
        "iss": settings.ISSUER_URL,
        "sub": user_id,
        "email": email,
        "org_id": org_id,
        "role": role,
        "scope": scope,
        "iat": now,
        "exp": now + timedelta(minutes=ttl),
        "jti": str(uuid.uuid4()),
    }
    if azp:
        payload["azp"] = azp
    if extra_claims:
        payload.update(extra_claims)
    active = KEY_RING[ACTIVE_KID]
    return jwt.encode(payload, active["private_key"], algorithm="RS256", headers={"kid": ACTIVE_KID})


def create_id_token(
    user_id: str,
    email: str,
    full_name: str,
    client_id: str,
    nonce: str | None = None,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "iss": settings.ISSUER_URL,
        "sub": user_id,
        "aud": client_id,
        "email": email,
        "name": full_name,
        "iat": now,
        "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    if nonce:
        payload["nonce"] = nonce
    active = KEY_RING[ACTIVE_KID]
    return jwt.encode(payload, active["private_key"], algorithm="RS256", headers={"kid": ACTIVE_KID})


def decode_access_token(token: str) -> dict:
    header = jwt.get_unverified_header(token)
    kid = header.get("kid")
    entry = KEY_RING.get(kid) if kid else KEY_RING.get(ACTIVE_KID)
    if not entry or entry["status"] == "revoked":
        raise jwt.InvalidTokenError("Signing key revoked via Panic Kill-Switch or unknown")
    return jwt.decode(
        token,
        entry["public_key"],
        algorithms=["RS256"],
        issuer=settings.ISSUER_URL,
        options={"verify_aud": False},
    )