import jwt
from fastapi.testclient import TestClient
from app.main import app


def test_zero_trust_features_e2e():
    with TestClient(app) as client:
        # 1. Guest demo auth
        r = client.post("/auth/demo")
        assert r.status_code == 200
        old_token = r.json()["access_token"]
        old_kid = jwt.get_unverified_header(old_token)["kid"]
        headers = {"Authorization": f"Bearer {old_token}"}

        # 2. Multi-Key JWKS zero-downtime rotation + Panic Kill-Switch
        rot = client.post("/advanced/keys/rotate", headers=headers)
        assert rot.status_code == 200
        jwks = client.get("/.well-known/jwks.json").json()
        assert len(jwks["keys"]) >= 2

        kill = client.post(f"/advanced/keys/{old_kid}/revoke", headers=headers)
        assert kill.status_code == 200
        fresh_token = kill.json()["fresh_access_token"]

        # Token signed by revoked key must fail immediately
        assert client.get("/auth/me", headers={"Authorization": f"Bearer {old_token}"}).status_code == 401
        fresh_headers = {"Authorization": f"Bearer {fresh_token}"}
        assert client.get("/auth/me", headers=fresh_headers).status_code == 200

        # 3. Canary / Honeypot Decoy Token + Breach Trap
        canary = client.post(
            "/advanced/canaries",
            headers=fresh_headers,
            json={"label": "Pytest Decoy Token"},
        )
        assert canary.status_code == 201
        decoy = canary.json()["decoy_token"]

        probe = client.post("/advanced/canaries/probe", json={"token": decoy})
        assert probe.status_code == 200
        assert probe.json()["breach_detected"] is True
        assert probe.json()["triggered_count"] == 1

        # 4. Just-In-Time (JIT) Elevation + Early Revocation
        jit = client.post(
            "/advanced/jit/elevate",
            headers=fresh_headers,
            json={"reason": "Pytest incident response", "duration_minutes": 10},
        )
        assert jit.status_code == 200
        jit_data = jit.json()
        claims = jwt.decode(jit_data["elevated_access_token"], options={"verify_signature": False})
        assert claims["role"] == "super_admin"
        assert claims["jit"] is True

        rev = client.post(f"/advanced/jit/{jit_data['id']}/revoke", headers=fresh_headers)
        assert rev.status_code == 200
        assert rev.json()["status"] == "revoked"