import secrets
import uuid
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.audit import write_audit_log
from app.core.redis_client import check_rate_limit
from app.core.security import (
    create_access_token,
    hash_token,
    list_signing_keys,
    revoke_signing_key,
    rotate_signing_key,
)
from app.db import get_db
from app.models_advanced import CanaryToken, JitElevation
from app.routers.auth import get_current_user

router = APIRouter(prefix="/advanced", tags=["Zero-Trust & Advanced Security"])


class CanaryCreateReq(BaseModel):
    label: str = Field(min_length=2, max_length=120)


class CanaryProbeReq(BaseModel):
    token: str = Field(min_length=10, max_length=256)


class JitElevateReq(BaseModel):
    reason: str = Field(min_length=5, max_length=255)
    duration_minutes: int = Field(default=15, ge=1, le=30)


def _org_uuid(claims: dict) -> uuid.UUID | None:
    return uuid.UUID(claims["org_id"]) if claims.get("org_id") else None


# ── 1. Multi-Key JWKS Rotation & Panic Kill-Switch ───────────────────────────

@router.get("/keys")
async def get_keys(current=Depends(get_current_user)):
    return {"keys": list_signing_keys()}


@router.post("/keys/rotate")
async def rotate_key(
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    new_key = rotate_signing_key()
    await write_audit_log(
        db,
        event_type="security.jwks_key_rotated",
        user_id=user.id,
        org_id=_org_uuid(claims),
        ip_address=request.client.host if request.client else None,
        meta={"new_kid": new_key["kid"]},
    )
    await db.commit()
    return {"rotated": new_key, "keys": list_signing_keys()}


@router.post("/keys/{kid}/revoke")
async def panic_kill_key(
    kid: str,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    try:
        res = revoke_signing_key(kid)
    except KeyError:
        raise HTTPException(status_code=404, detail="Signing key ID not found")

    await write_audit_log(
        db,
        event_type="security.jwks_panic_kill",
        user_id=user.id,
        org_id=_org_uuid(claims),
        ip_address=request.client.host if request.client else None,
        meta={"revoked_kid": kid, "new_active_kid": res["active_kid"]},
    )
    await db.commit()

    fresh_token = create_access_token(
        str(user.id),
        user.email,
        claims.get("org_id"),
        claims.get("role"),
    )
    return {
        "revoked_kid": kid,
        "active_kid": res["active_kid"],
        "fresh_access_token": fresh_token,
        "keys": list_signing_keys(),
    }


# ── 2. Canary / Honeypot Decoy Tokens (Active Breach Deception) ──────────────

@router.post("/canaries", status_code=201)
async def create_canary(
    body: CanaryCreateReq,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    raw_token = f"aegis_canary_{secrets.token_urlsafe(24)}"
    canary = CanaryToken(
        org_id=_org_uuid(claims),
        created_by=user.id,
        label=body.label.strip(),
        token_prefix=raw_token[:20] + "...",
        token_hash=hash_token(raw_token),
    )
    db.add(canary)
    await write_audit_log(
        db,
        event_type="security.canary_created",
        user_id=user.id,
        org_id=_org_uuid(claims),
        ip_address=request.client.host if request.client else None,
        meta={"label": canary.label, "prefix": canary.token_prefix},
    )
    await db.commit()
    return {
        "id": str(canary.id),
        "label": canary.label,
        "decoy_token": raw_token,
        "token_prefix": canary.token_prefix,
        "note": "Plant this decoy in fake .env files or docs. Any use triggers a silent breach alert.",
    }


@router.get("/canaries")
async def list_canaries(
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    org_id = _org_uuid(claims)
    q = select(CanaryToken).order_by(desc(CanaryToken.created_at)).limit(25)
    if org_id:
        q = q.where(CanaryToken.org_id == org_id)
    else:
        q = q.where(CanaryToken.created_by == user.id)
    rows = (await db.scalars(q)).all()
    return [
        {
            "id": str(c.id),
            "label": c.label,
            "token_prefix": c.token_prefix,
            "triggered_count": c.triggered_count,
            "last_attacker_ip": c.last_attacker_ip,
            "last_attacker_ua": c.last_attacker_ua,
            "last_triggered_at": c.last_triggered_at.isoformat() if c.last_triggered_at else None,
            "created_at": c.created_at.isoformat() if c.created_at else None,
        }
        for c in rows
    ]


@router.post("/canaries/probe")
async def probe_canary(
    body: CanaryProbeReq,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    ip = request.client.host if request.client else "unknown"
    if not await check_rate_limit(f"rl:canary:{ip}", limit=30, window_sec=60):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    canary = await db.scalar(
        select(CanaryToken).where(CanaryToken.token_hash == hash_token(body.token.strip()))
    )
    if not canary:
        raise HTTPException(status_code=401, detail="Invalid or unrecognized credential")

    ua = request.headers.get("user-agent", "Unknown Client")[:255]
    canary.triggered_count += 1
    canary.last_attacker_ip = ip
    canary.last_attacker_ua = ua
    canary.last_triggered_at = datetime.now(timezone.utc)

    await write_audit_log(
        db,
        event_type="security.canary_breach_triggered",
        user_id=canary.created_by,
        org_id=canary.org_id,
        ip_address=ip,
        meta={"label": canary.label, "user_agent": ua, "hit_count": canary.triggered_count},
    )
    await db.commit()
    return {
        "breach_detected": True,
        "label": canary.label,
        "captured_ip": ip,
        "captured_ua": ua,
        "triggered_count": canary.triggered_count,
        "message": "Canary honeypot tripped. Attacker metadata locked into SHA-256 audit chain.",
    }


# ── 3. Just-In-Time (JIT) Privilege Elevation (Zero Standing Privileges) ─────

@router.post("/jit/elevate")
async def jit_elevate(
    body: JitElevateReq,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=body.duration_minutes)
    elev = JitElevation(
        user_id=user.id,
        org_id=_org_uuid(claims),
        elevated_role="super_admin",
        reason=body.reason.strip(),
        expires_at=expires_at,
    )
    db.add(elev)
    await db.flush()

    elevated_jwt = create_access_token(
        user_id=str(user.id),
        email=user.email,
        org_id=claims.get("org_id"),
        role="super_admin",
        scope="openid profile email admin:jit",
        extra_claims={
            "jit": True,
            "jit_id": str(elev.id),
            "jit_reason": elev.reason,
        },
        expires_minutes=body.duration_minutes,
    )

    await write_audit_log(
        db,
        event_type="security.jit_elevated",
        user_id=user.id,
        org_id=_org_uuid(claims),
        ip_address=request.client.host if request.client else None,
        meta={
            "jit_id": str(elev.id),
            "reason": elev.reason,
            "duration_minutes": body.duration_minutes,
        },
    )
    await db.commit()

    return {
        "id": str(elev.id),
        "elevated_role": elev.elevated_role,
        "reason": elev.reason,
        "expires_at": expires_at.isoformat(),
        "elevated_access_token": elevated_jwt,
    }


@router.get("/jit/history")
async def jit_history(
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, _ = current
    now = datetime.now(timezone.utc)
    rows = (
        await db.scalars(
            select(JitElevation)
            .where(JitElevation.user_id == user.id)
            .order_by(desc(JitElevation.created_at))
            .limit(15)
        )
    ).all()
    return [
        {
            "id": str(e.id),
            "elevated_role": e.elevated_role,
            "reason": e.reason,
            "expires_at": e.expires_at.isoformat(),
            "revoked": e.revoked,
            "active": (not e.revoked) and (e.expires_at > now),
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in rows
    ]


@router.post("/jit/{elevation_id}/revoke")
async def revoke_jit(
    elevation_id: str,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    elev = await db.get(JitElevation, uuid.UUID(elevation_id))
    if not elev or elev.user_id != user.id:
        raise HTTPException(status_code=404, detail="JIT elevation not found")

    elev.revoked = True
    await write_audit_log(
        db,
        event_type="security.jit_revoked",
        user_id=user.id,
        org_id=_org_uuid(claims),
        ip_address=request.client.host if request.client else None,
        meta={"jit_id": str(elev.id)},
    )
    await db.commit()
    return {"status": "revoked", "id": str(elev.id)}