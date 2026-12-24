import uuid
import httpx
import pyotp

BASE = "http://127.0.0.1:8000"


def test_mfa_sessions_impossible_travel_and_audit_chain():
    with httpx.Client(base_url=BASE, timeout=15) as client:
        email = f"sec_{uuid.uuid4().hex[:8]}@aegisauth.com"
        pwd = "UltraSecurePassword123!"

        assert client.post("/auth/register", json={"email": email, "full_name": "Sec Admin", "password": pwd}).status_code == 201

        r = client.post(
            "/auth/login",
            json={"email": email, "password": pwd},
            headers={"X-Geo-City": "Chennai", "X-Geo-Lat": "13.0827", "X-Geo-Lon": "80.2707"},
        )
        assert r.status_code == 200
        assert r.json()["anomaly_detected"] is False
        headers = {"Authorization": f"Bearer {r.json()['access_token']}"}

        r = client.post("/security/mfa/setup", headers=headers)
        assert r.status_code == 200
        secret = r.json()["secret"]
        totp = pyotp.TOTP(secret)

        r = client.post("/security/mfa/verify", headers=headers, json={"code": totp.now()})
        assert r.status_code == 200
        recovery_codes = r.json()["recovery_codes"]
        assert len(recovery_codes) == 8

        r = client.post("/auth/login", json={"email": email, "password": pwd})
        assert r.status_code == 401
        assert r.json()["detail"] == "MFA_REQUIRED"

        r = client.post(
            "/auth/login",
            json={"email": email, "password": pwd, "mfa_code": recovery_codes[0]},
            headers={"X-Geo-City": "London", "X-Geo-Lat": "51.5072", "X-Geo-Lon": "-0.1276"},
        )
        assert r.status_code == 200
        assert r.json()["anomaly_detected"] is True
        london_refresh = r.json()["refresh_token"]

        r = client.post("/auth/login", json={"email": email, "password": pwd, "mfa_code": recovery_codes[0]})
        assert r.status_code == 401

        sessions = client.get("/security/sessions", headers=headers).json()
        assert len(sessions) >= 2
        target_id = sessions[0]["id"]
        assert client.delete(f"/security/sessions/{target_id}", headers=headers).status_code == 200

        assert client.post("/security/sessions/revoke-all", headers=headers).status_code == 200
        assert client.post("/auth/refresh", json={"refresh_token": london_refresh}).status_code == 401

        verify = client.get("/security/audit-logs/verify", headers=headers).json()
        assert verify["valid"] is True
        assert verify["checked_entries"] >= 5

        anomalies = client.get("/security/anomalies", headers=headers).json()
        assert any(a["is_anomaly"] and a["city"] == "London" for a in anomalies)