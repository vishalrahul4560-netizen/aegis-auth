import json
import math
import secrets
import uuid
from datetime import datetime, timedelta, timezone
import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, desc, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import PublicKeyCredentialDescriptor
from app.config import settings
from app.core.audit import verify_audit_chain, write_audit_log
from app.core.redis_client import pop_ephemeral, set_ephemeral
from app.core.security import create_access_token, generate_opaque_token, hash_token
from app.db import get_db
from app.models import (
    AuditLog,
    LoginEvent,
    OrgMembership,
    PasskeyCredential,
    RecoveryCode,
    RefreshSession,
    User,
)
from app.routers.auth import get_current_user

router = APIRouter(prefix="/security", tags=["Enterprise Security & IAM"])


def _parse_float(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    earth_radius_km = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (
        math.sin(dphi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    )
    return 2 * earth_radius_km * math.atan2(math.sqrt(a), math.sqrt(1 - a))


class MfaCodeReq(BaseModel):
    code: str = Field(min_length=6, max_length=16)


class PasskeyRegisterCompleteReq(BaseModel):
    credential: dict
    device_name: str = "My Passkey"


class PasskeyLoginBeginReq(BaseModel):
    email: EmailStr


class PasskeyLoginCompleteReq(BaseModel):
    email: EmailStr
    credential: dict


class RoleUpdateReq(BaseModel):
    role: str = Field(pattern="^(owner|admin|developer|member)$")
    permissions: list[str] = []


# ---------------- TOTP 2FA + RECOVERY CODES ----------------

@router.post("/mfa/setup")
async def mfa_setup(current=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    user, _ = current
    secret = pyotp.random_base32()
    user.mfa_secret = secret
    await db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="AegisAuth")
    return {"secret": secret, "otpauth_uri": uri}


@router.post("/mfa/verify")
async def mfa_verify(
    body: MfaCodeReq,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    if not user.mfa_secret or not pyotp.TOTP(user.mfa_secret).verify(body.code.strip(), valid_window=1):
        raise HTTPException(status_code=400, detail="Invalid 6-digit TOTP code")

    user.mfa_enabled = True
    await db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))

    plain_codes = [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(8)]
    for c in plain_codes:
        db.add(RecoveryCode(user_id=user.id, code_hash=hash_token(c)))

    await write_audit_log(
        db,
        event_type="security.mfa_enabled",
        user_id=user.id,
        org_id=uuid.UUID(claims["org_id"]) if claims.get("org_id") else None,
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return {"mfa_enabled": True, "recovery_codes": plain_codes}


@router.post("/mfa/disable")
async def mfa_disable(
    body: MfaCodeReq,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    if not user.mfa_enabled or not user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA is not enabled")
    if not pyotp.TOTP(user.mfa_secret).verify(body.code.strip(), valid_window=1):
        raise HTTPException(status_code=400, detail="Invalid TOTP code")

    user.mfa_enabled = False
    user.mfa_secret = None
    await db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    await write_audit_log(
        db,
        event_type="security.mfa_disabled",
        user_id=user.id,
        org_id=uuid.UUID(claims["org_id"]) if claims.get("org_id") else None,
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return {"mfa_enabled": False}


# ---------------- WEBAUTHN PASSKEYS ----------------

@router.post("/passkeys/register/begin")
async def passkey_register_begin(current=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    user, _ = current
    existing = (await db.scalars(select(PasskeyCredential).where(PasskeyCredential.user_id == user.id))).all()
    opts = generate_registration_options(
        rp_id=settings.RP_ID,
        rp_name="AegisAuth",
        user_id=user.id.bytes,
        user_name=user.email,
        user_display_name=user.full_name,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id)) for c in existing],
    )
    await set_ephemeral(f"webauthn:reg:{user.id}", {"challenge": bytes_to_base64url(opts.challenge)}, ttl_sec=180)
    return json.loads(options_to_json(opts))


@router.post("/passkeys/register/complete")
async def passkey_register_complete(
    body: PasskeyRegisterCompleteReq,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    stored = await pop_ephemeral(f"webauthn:reg:{user.id}")
    if not stored:
        raise HTTPException(status_code=400, detail="Registration challenge expired")

    try:
        verified = verify_registration_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(stored["challenge"]),
            expected_origin=settings.FRONTEND_ORIGIN,
            expected_rp_id=settings.RP_ID,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Passkey verification failed: {exc}")

    cred_id = bytes_to_base64url(verified.credential_id)
    pk = PasskeyCredential(
        user_id=user.id,
        credential_id=cred_id,
        public_key=bytes_to_base64url(verified.credential_public_key),
        sign_count=verified.sign_count,
        device_name=body.device_name[:120],
    )
    db.add(pk)
    await write_audit_log(
        db,
        event_type="security.passkey_registered",
        user_id=user.id,
        org_id=uuid.UUID(claims["org_id"]) if claims.get("org_id") else None,
        ip_address=request.client.host if request.client else None,
        meta={"device_name": pk.device_name},
    )
    await db.commit()
    return {"id": str(pk.id), "device_name": pk.device_name, "credential_id": cred_id}


@router.get("/passkeys")
async def list_passkeys(current=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    user, _ = current
    rows = (await db.scalars(select(PasskeyCredential).where(PasskeyCredential.user_id == user.id))).all()
    return [
        {"id": str(r.id), "device_name": r.device_name, "sign_count": r.sign_count, "created_at": r.created_at}
        for r in rows
    ]


@router.post("/passkeys/login/begin")
async def passkey_login_begin(body: PasskeyLoginBeginReq, db: AsyncSession = Depends(get_db)):
    user = await db.scalar(select(User).where(User.email == body.email.strip().lower()))
    if not user:
        raise HTTPException(status_code=404, detail="No account found for this email")

    creds = (await db.scalars(select(PasskeyCredential).where(PasskeyCredential.user_id == user.id))).all()
    if not creds:
        raise HTTPException(status_code=400, detail="No passkeys registered for this account")

    opts = generate_authentication_options(
        rp_id=settings.RP_ID,
        allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id)) for c in creds],
    )
    await set_ephemeral(f"webauthn:auth:{user.id}", {"challenge": bytes_to_base64url(opts.challenge)}, ttl_sec=180)
    return json.loads(options_to_json(opts))


@router.post("/passkeys/login/complete")
async def passkey_login_complete(
    body: PasskeyLoginCompleteReq,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    user = await db.scalar(select(User).where(User.email == body.email.strip().lower()))
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    stored = await pop_ephemeral(f"webauthn:auth:{user.id}")
    if not stored:
        raise HTTPException(status_code=400, detail="Passkey login challenge expired")

    cred_id = body.credential.get("id")
    pk = await db.scalar(
        select(PasskeyCredential).where(PasskeyCredential.user_id == user.id, PasskeyCredential.credential_id == cred_id)
    )
    if not pk:
        raise HTTPException(status_code=401, detail="Unknown passkey credential")

    try:
        verified = verify_authentication_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(stored["challenge"]),
            expected_origin=settings.FRONTEND_ORIGIN,
            expected_rp_id=settings.RP_ID,
            credential_public_key=base64url_to_bytes(pk.public_key),
            credential_current_sign_count=pk.sign_count,
        )
    except Exception as exc:
        raise HTTPException(status_code=401, detail=f"Passkey authentication failed: {exc}")

    mem = await db.scalar(select(OrgMembership).where(OrgMembership.user_id == user.id))
    ip = request.client.host if request.client else "unknown"
    now = datetime.now(timezone.utc)

    city = request.headers.get("x-geo-city") or "Unknown"
    lat = _parse_float(request.headers.get("x-geo-lat"))
    lon = _parse_float(request.headers.get("x-geo-lon"))

    speed_kmh = 0.0
    is_anomaly = False
    prev_event = None

    if lat is not None and lon is not None:
        prev_event = await db.scalar(
            select(LoginEvent)
            .where(
                LoginEvent.user_id == user.id,
                LoginEvent.is_anomaly.is_(False),
                LoginEvent.lat.is_not(None),
                LoginEvent.lon.is_not(None),
            )
            .order_by(desc(LoginEvent.created_at))
            .limit(1)
        )
        if prev_event:
            dist_km = _haversine_km(prev_event.lat, prev_event.lon, lat, lon)
            if dist_km > 50.0:
                prev_time = prev_event.created_at
                if prev_time.tzinfo is None:
                    prev_time = prev_time.replace(tzinfo=timezone.utc)
                elapsed_hours = max((now - prev_time).total_seconds() / 3600.0, 1.0 / 3600.0)
                speed_kmh = round(dist_km / elapsed_hours, 1)
                if speed_kmh > 900.0:
                    is_anomaly = True

    db.add(
        LoginEvent(
            user_id=user.id,
            city=city,
            lat=lat,
            lon=lon,
            ip_address=ip,
            speed_kmh=speed_kmh,
            is_anomaly=is_anomaly,
        )
    )

    if is_anomaly:
        from_city = prev_event.city if prev_event and prev_event.city else "previous location"
        await write_audit_log(
            db,
            event_type="auth.passkey_impossible_travel_blocked",
            user_id=user.id,
            org_id=mem.org_id if mem else None,
            ip_address=ip,
            meta={
                "device_name": pk.device_name,
                "from_city": from_city,
                "city": city,
                "speed_kmh": speed_kmh,
                "anomaly": True,
            },
        )
        await db.commit()
        raise HTTPException(
            status_code=403,
            detail=f"Impossible travel detected ({from_city} -> {city} at {speed_kmh:,.0f} km/h). Passkey sign-in blocked.",
        )

    pk.sign_count = verified.new_sign_count
    access_token = create_access_token(
        str(user.id), user.email, str(mem.org_id) if mem else None, mem.role if mem else None
    )
    raw_refresh = generate_opaque_token()
    db.add(
        RefreshSession(
            user_id=user.id,
            token_hash=hash_token(raw_refresh),
            ip_address=ip,
            user_agent=request.headers.get("user-agent", "")[:255],
            expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )
    )
    await write_audit_log(
        db,
        event_type="auth.passkey_login_success",
        user_id=user.id,
        org_id=mem.org_id if mem else None,
        ip_address=ip,
        meta={"device_name": pk.device_name, "city": city, "anomaly": False},
    )
    await db.commit()

    is_https = settings.FRONTEND_ORIGIN.startswith("https://")
    response.set_cookie(
        key="aegis_refresh",
        value=raw_refresh,
        httponly=True,
        secure=is_https,
        samesite="none" if is_https else "lax",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
    )
    return {
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "Bearer",
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "anomaly_detected": False,
    }


# ---------------- ACTIVE SESSIONS & REMOTE REVOCATION ----------------

@router.get("/sessions")
async def list_sessions(current=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    user, _ = current
    now = datetime.now(timezone.utc)
    rows = (
        await db.scalars(
            select(RefreshSession)
            .where(RefreshSession.user_id == user.id, RefreshSession.revoked.is_(False), RefreshSession.expires_at > now)
            .order_by(desc(RefreshSession.created_at))
        )
    ).all()
    return [
        {
            "id": str(s.id),
            "family_id": str(s.family_id),
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "created_at": s.created_at,
            "expires_at": s.expires_at,
        }
        for s in rows
    ]


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: uuid.UUID,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    session = await db.get(RefreshSession, session_id)
    if not session or session.user_id != user.id:
        raise HTTPException(status_code=404, detail="Session not found")

    await db.execute(
        update(RefreshSession).where(RefreshSession.family_id == session.family_id).values(revoked=True)
    )
    await write_audit_log(
        db,
        event_type="security.session_revoked",
        user_id=user.id,
        org_id=uuid.UUID(claims["org_id"]) if claims.get("org_id") else None,
        ip_address=request.client.host if request.client else None,
        meta={"session_id": str(session_id)},
    )
    await db.commit()
    return {"revoked": True, "session_id": str(session_id)}


@router.post("/sessions/revoke-all")
async def revoke_all_sessions(
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    await db.execute(update(RefreshSession).where(RefreshSession.user_id == user.id).values(revoked=True))
    await write_audit_log(
        db,
        event_type="security.all_sessions_revoked",
        user_id=user.id,
        org_id=uuid.UUID(claims["org_id"]) if claims.get("org_id") else None,
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return {"revoked_all": True}


# ---------------- AUDIT LOGS, INTEGRITY PROOF & ANOMALIES ----------------

@router.get("/audit-logs")
async def get_audit_logs(current=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    user, claims = current
    org_id = claims.get("org_id")
    query = select(AuditLog).order_by(desc(AuditLog.created_at)).limit(50)
    if org_id:
        query = query.where((AuditLog.org_id == uuid.UUID(org_id)) | (AuditLog.user_id == user.id))
    else:
        query = query.where(AuditLog.user_id == user.id)
    rows = (await db.scalars(query)).all()
    return [
        {
            "id": str(r.id),
            "chain_index": r.chain_index,
            "event_type": r.event_type,
            "ip_address": r.ip_address,
            "meta": r.meta,
            "entry_hash": r.entry_hash,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.get("/audit-logs/verify")
async def verify_logs(current=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    return await verify_audit_chain(db)


@router.get("/anomalies")
async def get_login_anomalies(current=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    user, _ = current
    rows = (
        await db.scalars(
            select(LoginEvent).where(LoginEvent.user_id == user.id).order_by(desc(LoginEvent.created_at)).limit(25)
        )
    ).all()
    return [
        {
            "id": str(r.id),
            "city": r.city,
            "lat": r.lat,
            "lon": r.lon,
            "ip_address": r.ip_address,
            "speed_kmh": r.speed_kmh,
            "is_anomaly": r.is_anomaly,
            "created_at": r.created_at,
        }
        for r in rows
    ]


# ---------------- MULTI-TENANT ORG RBAC ----------------

@router.get("/org/members")
async def list_org_members(current=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    _, claims = current
    org_id = claims.get("org_id")
    if not org_id:
        return []
    rows = (
        await db.execute(
            select(OrgMembership, User)
            .join(User, OrgMembership.user_id == User.id)
            .where(OrgMembership.org_id == uuid.UUID(org_id))
        )
    ).all()
    return [
        {
            "user_id": str(u.id),
            "email": u.email,
            "full_name": u.full_name,
            "role": m.role,
            "permissions": m.permissions,
            "mfa_enabled": u.mfa_enabled,
        }
        for m, u in rows
    ]


@router.patch("/org/members/{member_user_id}/role")
async def update_member_role(
    member_user_id: uuid.UUID,
    body: RoleUpdateReq,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    _, claims = current
    if claims.get("role") not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Only owner or admin can update roles")
    org_id = claims.get("org_id")
    mem = await db.scalar(
        select(OrgMembership).where(
            OrgMembership.org_id == uuid.UUID(org_id),
            OrgMembership.user_id == member_user_id,
        )
    )
    if not mem:
        raise HTTPException(status_code=404, detail="Member not found in organization")

    mem.role = body.role
    mem.permissions = body.permissions
    await db.commit()
    return {"user_id": str(member_user_id), "role": mem.role, "permissions": mem.permissions}