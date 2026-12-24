import base64
import hashlib
import secrets
import uuid
import httpx

BASE = "http://127.0.0.1:8000"


def make_pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def test_full_oauth21_pkce_and_reuse_detection():
    with httpx.Client(base_url=BASE, timeout=15) as client:
        # 1. OIDC Discovery & JWKS
        r = client.get("/.well-known/jwks.json")
        assert r.status_code == 200
        assert r.json()["keys"][0]["alg"] == "RS256"

        # 2. Register & Login
        email = f"dev_{uuid.uuid4().hex[:8]}@aegisauth.com"
        r = client.post("/auth/register", json={"email": email, "full_name": "Vishal Tester", "password": "StrongPassword123!"})
        assert r.status_code == 201

        r = client.post("/auth/login", json={"email": email, "password": "StrongPassword123!"})
        assert r.status_code == 200
        tokens = r.json()
        headers = {"Authorization": f"Bearer {tokens['access_token']}"}

        # 3. Refresh Token Rotation + Reuse Attack Detection
        t1 = tokens["refresh_token"]
        r = client.post("/auth/refresh", json={"refresh_token": t1})
        assert r.status_code == 200
        t2 = r.json()["refresh_token"]

        # Replay old t1 -> triggers full family kill
        r = client.post("/auth/refresh", json={"refresh_token": t1})
        assert r.status_code == 401
        assert "reuse detected" in r.json()["detail"].lower()

        # t2 must also be dead now
        r = client.post("/auth/refresh", json={"refresh_token": t2})
        assert r.status_code == 401

        # 4. Register Confidential OAuth Client App
        r = client.post(
            "/oauth/clients",
            headers=headers,
            json={"name": "API Workbench", "redirect_uris": ["http://localhost:5173/callback"], "is_public": False},
        )
        assert r.status_code == 201
        app_info = r.json()
        assert app_info["client_secret"].startswith("aegis_sec_")

        # 5. PKCE S256 Authorization Code Flow
        verifier, challenge = make_pkce()
        r = client.get(
            "/oauth/authorize/validate",
            params={
                "client_id": app_info["client_id"],
                "redirect_uri": "http://localhost:5173/callback",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        assert r.status_code == 200 and r.json()["valid"] is True

        r = client.post(
            "/oauth/authorize/approve",
            headers=headers,
            json={
                "client_id": app_info["client_id"],
                "redirect_uri": "http://localhost:5173/callback",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "xyz123",
                "nonce": "n999",
            },
        )
        assert r.status_code == 200
        auth_code = r.json()["code"]

        # 6. Exchange Code + PKCE Verifier -> Access Token + OIDC ID Token
        r = client.post(
            "/oauth/token",
            json={
                "code": auth_code,
                "redirect_uri": "http://localhost:5173/callback",
                "client_id": app_info["client_id"],
                "client_secret": app_info["client_secret"],
                "code_verifier": verifier,
            },
        )
        assert r.status_code == 200
        oauth_tokens = r.json()
        assert oauth_tokens["id_token"] and oauth_tokens["access_token"]

        # 7. Replay Same Auth Code -> Must Fail
        r = client.post(
            "/oauth/token",
            json={
                "code": auth_code,
                "redirect_uri": "http://localhost:5173/callback",
                "client_id": app_info["client_id"],
                "client_secret": app_info["client_secret"],
                "code_verifier": verifier,
            },
        )
        assert r.status_code == 400

        # 8. Token Introspection (RFC 7662)
        r = client.post("/oauth/introspect", json={"token": oauth_tokens["access_token"]})
        assert r.status_code == 200
        assert r.json()["active"] is True
        assert r.json()["azp"] == app_info["client_id"]