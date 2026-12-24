# AegisAuth — Self-Hosted OAuth 2.1 & Zero-Trust Identity Provider

*Production-grade authentication, OAuth 2.1 + PKCE, and active breach defense — built to solve operational security gaps missing in standard auth platforms.*

[![Live App](https://img.shields.io/badge/Live_App-Vercel-0969da?style=for-the-badge&logo=vercel&logoColor=white)](https://YOUR-AEGIS-APP.vercel.app)
[![API Docs](https://img.shields.io/badge/Swagger_API-Render-1a7f37?style=for-the-badge&logo=fastapi&logoColor=white)](https://YOUR-AEGIS-API.onrender.com/docs)
[![React](https://img.shields.io/badge/React-TypeScript_Vite-06b6d4?style=for-the-badge&logo=react&logoColor=white)](./frontend)
[![Python](https://img.shields.io/badge/FastAPI-Pytest_Verified-f59e0b?style=for-the-badge&logo=python&logoColor=white)](./backend/tests)

---

### Live 30-Second Walkthrough

<!-- Drag and drop your recorded MP4/screen capture directly into the GitHub README editor to auto-generate the video URL below -->
https://github.com/user-attachments/assets/REPLACE-WITH-YOUR-VIDEO-ID

<details>
<summary>View Static Console & Zero-Trust Lab Screenshots</summary>

![AegisAuth Sign-In & Token Inspector](./screenshot-overview.png)
![AegisAuth Zero-Trust Security Lab](./screenshot-zerotrust.png)

</details>

## Overview

Most off-the-shelf authentication tools handle basic login and JWT issuance, but leave critical operational security gaps in production—permanent 24/7 standing admin roles, disruptive RSA signing key rotations, zero visibility into leaked `.env` secrets, and mutable audit logs that attackers can wipe after a breach.

**AegisAuth** is a self-hosted OAuth 2.1 & OpenID Connect (OIDC) Identity Provider engineered from scratch to close those gaps natively. It pairs asymmetric RS256 token signing and FIDO2 passkeys with **zero-downtime multi-key JWKS rotation + a global Panic Kill-Switch**, **Canary honeypot decoy tokens** for active breach deception, **Just-In-Time (JIT) temporary admin elevation**, and a **SHA-256 hash-chained audit ledger**—all backed by a clean, 1-click guest-accessible developer console.

---

## Core Architecture & Security Guardrails

1. **Multi-Key RS256 Signing Ring & Panic Kill-Switch (`/.well-known/jwks.json`)**  
   Signs access and ID tokens using 2048-bit RSA keys with live `kid` headers. Supports **zero-downtime key rotation** (previous keys stay in grace `verify-only` mode) alongside a 1-click **Panic Kill-Switch** that instantly revokes a compromised `kid` across all downstream services.
2. **OAuth 2.1 Authorization Code Flow with Mandatory PKCE (`S256`)**  
   Enforces SHA-256 PKCE code challenges on every OAuth client and stores short-lived authorization codes in Redis using atomic single-use consumption (`GETDEL`), eliminating authorization code interception and replay attacks.
3. **Refresh Token Rotation & Family-Kill Theft Defense**  
   Issues single-use opaque refresh tokens stored strictly as SHA-256 hashes. If a previously rotated token is ever replayed, AegisAuth detects token theft and immediately revokes the entire session family.
4. **Canary / Honeypot Decoy Credentials (Active Breach Deception)**  
   Generates realistic decoy credentials (`aegis_canary_...`) designed to be planted in `.env` files or repositories. Any external probe immediately trips a silent breach trap, capturing the attacker's IP address and User-Agent into the immutable audit ledger.
5. **Just-In-Time (JIT) Privilege Elevation (Zero Standing Privileges)**  
   Eliminates permanent standing `super_admin` accounts. Operators request time-bound (`5–30 min`) elevated JWTs tied to a mandatory audit reason, with automatic expiration and instant early-revocation controls.
6. **MFA, WebAuthn Passkeys & Geo-Velocity Anomaly Detection**  
   Includes TOTP 2FA with one-time hashed recovery codes, hardware-backed FIDO2 WebAuthn passkeys, and Haversine-based impossible-travel detection (`> 900 km/h` between consecutive sign-ins).
7. **Tamper-Evident SHA-256 Audit Chain & High-Concurrency Hardening**  
   - **Audit Integrity:** Every security event is cryptographically chained (`entry_hash = SHA256(prev_hash + payload)`) with live chain verification to expose any database tampering.
   - **Anti-Hang Architecture:** Async SQLAlchemy connection pooling (`pool_pre_ping`), Argon2id password hashing offloaded via `asyncio.to_thread()`, fail-safe Redis sliding-window rate limiting, and strict HTTP security headers (`HSTS`, `X-Frame-Options: DENY`, `Cache-Control: no-store`).

---

## Threat Model Summary

| Threat Vector | Defense Implemented in AegisAuth |
| :--- | :--- |
| Compromised RSA signing key | Multi-key JWKS ring with instant per-`kid` Panic Kill-Switch |
| Stolen refresh token replay | Single-use rotation; reusing a revoked token kills the entire session family |
| OAuth code interception / replay | Mandatory PKCE (`S256`) + atomic single-use Redis `GETDEL` |
| Silent `.env` or repo credential leak | Canary honeypot decoy tokens with instant attacker IP/UA capture |
| Standing admin account takeover | Time-bound JIT `super_admin` elevation with mandatory audit reason |
| Post-breach audit log tampering | Sequential SHA-256 hash-chained audit ledger with live verifier |
| Credential stuffing & traffic spikes | Sliding-window Redis rate limiter + non-blocking Argon2id thread pool |

---

## Tech Stack

- **Frontend:** React, TypeScript, Vite, Tailwind CSS — deployed on **Vercel**
- **Backend:** Python, FastAPI, SQLAlchemy (Async), PyJWT (`RS256`), Argon2id, `py_webauthn`, PyOTP — deployed on **Render**
- **Data & State:** PostgreSQL (**Neon**) & Redis (**Upstash**)

---

## Local Development Setup

### 1. Backend (FastAPI)
```bash
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Create a `.env` file inside `backend/` with your cloud credentials:
```env
DATABASE_URL=your_neon_postgresql_url
UPSTASH_REDIS_REST_URL=your_upstash_redis_rest_url
UPSTASH_REDIS_REST_TOKEN=your_upstash_redis_token
ISSUER_URL=http://localhost:8000
FRONTEND_ORIGIN=http://localhost:5173
ALLOWED_ORIGINS=http://localhost:5173
```

Start the API server:
```bash
uvicorn app.main:app --reload --port 8000
```

### 2. Frontend (React + Vite)
```bash
cd frontend
npm install
npm run dev
```

Create a `.env` file inside `frontend/` (optional for local; required for production):
```env
VITE_API_URL=http://localhost:8000
```

---

## Automated Verification Tests

End-to-end security suites covering OAuth 2.1 + PKCE replay defense (`test_oauth_flow.py`), TOTP 2FA + geo-velocity + SHA-256 audit chain integrity (`test_security_engine.py`), and Multi-Key Panic Kill-Switch + Canary Breach Trap + JIT Elevation (`test_zero_trust.py`) live in `backend/tests/`.

```bash
cd backend
python -m pytest -v
```