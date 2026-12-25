import asyncio
import math
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
import jwt
import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import desc, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from app.config import settings
from app.core.audit import record_login_geo, write_audit_log
from app.core.redis_client import check_rate_limit
from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_opaque_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.db import get_db
from app.models import (
    LoginEvent,
    OAuthClient,
    OrgMembership,
    Organization,
    RecoveryCode,
    RefreshSession,
    User,
)
from app.schemas.auth import LoginReq, RefreshReq, RegisterReq, TokenRes, UserRes

router = APIRouter(prefix="/auth", tags=["Authentication"])
bearer_scheme = HTTPBearer()


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base}-{secrets.token_hex(3)}"


def _parse_geo(request: Request) -> tuple[str, float | None, float | None]:
    city = request.headers.get("x-geo-city", "Localhost")
    try:
        lat = float(request.headers["x-geo-lat"]) if "x-geo-lat" in request.headers else None
        lon = float(request.headers["x-geo-lon"]) if "x-geo-lon" in request.headers else None
    except ValueError:
        lat, lon = None, None
    return city, lat, lon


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


def _set_refresh_cookie(response: Response, token: str) -> None:
    is_https = settings.FRONTEND_ORIGIN.startswith("https://")
    response.set_cookie(
        key="aegis_refresh",
        value=token,
        httponly=True,
        secure=is_https,
        samesite="none" if is_https else "lax",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
    )


def _clear_refresh_cookie(response: Response) -> None:
    is_https = settings.FRONTEND_ORIGIN.startswith("https://")
    response.delete_cookie(
        key="aegis_refresh",
        httponly=True,
        secure=is_https,
        samesite="none" if is_https else "lax",
    )


async def _safe_rate_limit(key: str, limit: int, window_sec: int) -> bool:
    try:
        return await asyncio.wait_for(check_rate_limit(key, limit=limit, window_sec=window_sec), timeout=0.6)
    except Exception:
        return True


async def get_current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> tuple[User, dict]:
    try:
        claims = decode_access_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")

    user = await db.get(User, uuid.UUID(claims["sub"]))
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    return user, claims


@router.post("/register", response_model=UserRes, status_code=201)
async def register(body: RegisterReq, request: Request, db: AsyncSession = Depends(get_db)):
    email = body.email.strip().lower()
    existing = await db.scalar(select(User).where(User.email == email))
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered")

    pwd_hash = await asyncio.to_thread(hash_password, body.password)
    user = User(email=email, full_name=body.full_name.strip(), password_hash=pwd_hash)
    org_name = body.org_name.strip() if body.org_name else f"{body.full_name.strip()}'s Workspace"
    org = Organization(name=org_name, slug=_slugify(org_name))
    db.add_all([user, org])
    await db.flush()

    db.add(OrgMembership(user_id=user.id, org_id=org.id, role="owner", permissions=["*"]))
    await write_audit_log(
        db,
        event_type="user.registered",
        user_id=user.id,
        org_id=org.id,
        ip_address=request.client.host if request.client else None,
        meta={"email": email},
    )
    await db.commit()

    return UserRes(
        id=str(user.id),
        email=user.email,
        full_name=user.full_name,
        org_id=str(org.id),
        role="owner",
        mfa_enabled=False,
    )


@router.post("/login", response_model=TokenRes)
async def login(body: LoginReq, request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    if not await _safe_rate_limit(f"rl:login:{ip}", limit=25, window_sec=60):
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again in a minute.")

    email = body.email.strip().lower()
    user = await db.scalar(select(User).where(User.email == email))
    valid_pwd = False
    if user and user.password_hash:
        valid_pwd = await asyncio.to_thread(verify_password, user.password_hash, body.password)

    if not user or not valid_pwd:
        await write_audit_log(db, event_type="auth.login_failed", ip_address=ip, meta={"email": email})
        await db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password")

    used_recovery_code: RecoveryCode | None = None
    if user.mfa_enabled:
        if not body.mfa_code:
            raise HTTPException(status_code=401, detail="MFA_REQUIRED", headers={"X-MFA-Required": "true"})

        code = body.mfa_code.strip().upper()
        totp_ok = bool(user.mfa_secret and pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1))
        if not totp_ok:
            rec = await db.scalar(
                select(RecoveryCode).where(
                    RecoveryCode.user_id == user.id,
                    RecoveryCode.code_hash == hash_token(code),
                    RecoveryCode.used.is_(False),
                )
            )
            if not rec:
                await write_audit_log(db, event_type="auth.mfa_failed", user_id=user.id, ip_address=ip)
                await db.commit()
                raise HTTPException(status_code=401, detail="Invalid MFA or recovery code")
            used_recovery_code = rec

    mem = await db.scalar(select(OrgMembership).where(OrgMembership.user_id == user.id))
    org_id = str(mem.org_id) if mem else None
    role = mem.role if mem else None

    now = datetime.now(timezone.utc)
    city, lat, lon = _parse_geo(request)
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
            event_type="auth.login_impossible_travel_blocked",
            user_id=user.id,
            org_id=mem.org_id if mem else None,
            ip_address=ip,
            meta={
                "from_city": from_city,
                "city": city,
                "speed_kmh": speed_kmh,
                "anomaly": True,
            },
        )
        await db.commit()
        raise HTTPException(
            status_code=403,
            detail=f"Impossible travel detected ({from_city} -> {city} at {speed_kmh:,.0f} km/h). Sign-in blocked.",
        )

    if used_recovery_code:
        used_recovery_code.used = True

    access_token = create_access_token(str(user.id), user.email, org_id, role)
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
        event_type="auth.login_success",
        user_id=user.id,
        org_id=mem.org_id if mem else None,
        ip_address=ip,
        meta={"city": city, "anomaly": False},
    )
    await db.commit()

    _set_refresh_cookie(response, raw_refresh)
    return TokenRes(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        anomaly_detected=False,
    )


@router.post("/demo", response_model=TokenRes)
async def demo_login(request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    demo_email = "demo@aegisauth.com"
    user = await db.scalar(select(User).where(User.email == demo_email))
    ip = request.client.host if request.client else "unknown"

    if not user:
        pwd_hash = await asyncio.to_thread(hash_password, "DemoPassword123!")
        user = User(
            email=demo_email,
            full_name="Demo Engineer",
            password_hash=pwd_hash,
            is_verified=True,
        )
        org = Organization(name="Aegis Demo Org", slug="aegis-demo-org")
        db.add_all([user, org])
        await db.flush()

        db.add(OrgMembership(user_id=user.id, org_id=org.id, role="owner", permissions=["*"]))
        db.add(
            OAuthClient(
                org_id=org.id,
                client_id="aegis_demo_workbench",
                client_secret_hash=None,
                name="API Workbench (Public PKCE)",
                redirect_uris=[f"{settings.FRONTEND_ORIGIN}/callback", "http://localhost:5173/callback"],
                allowed_scopes=["openid", "profile", "email"],
                is_public=True,
            )
        )
        await record_login_geo(db, user.id, org.id, ip, "Chennai", 13.0827, 80.2707)
        await write_audit_log(db, event_type="demo.workspace_seeded", user_id=user.id, org_id=org.id, ip_address=ip)
        await db.flush()

    mem = await db.scalar(select(OrgMembership).where(OrgMembership.user_id == user.id))
    access_token = create_access_token(
        str(user.id), user.email, str(mem.org_id) if mem else None, mem.role if mem else None
    )
    raw_refresh = generate_opaque_token()
    db.add(
        RefreshSession(
            user_id=user.id,
            token_hash=hash_token(raw_refresh),
            ip_address=ip,
            user_agent=request.headers.get("user-agent", "Demo Browser")[:255],
            expires_at=datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )
    )
    await write_audit_log(
        db,
        event_type="auth.demo_login",
        user_id=user.id,
        org_id=mem.org_id if mem else None,
        ip_address=ip,
    )
    await db.commit()

    _set_refresh_cookie(response, raw_refresh)
    return TokenRes(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/refresh", response_model=TokenRes)
async def refresh_tokens(
    request: Request,
    response: Response,
    body: RefreshReq | None = None,
    db: AsyncSession = Depends(get_db),
):
    raw_token = (body.refresh_token if body else None) or request.cookies.get("aegis_refresh")
    if not raw_token:
        raise HTTPException(status_code=401, detail="Refresh token missing")

    session = await db.scalar(select(RefreshSession).where(RefreshSession.token_hash == hash_token(raw_token)))
    if not session:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    ip = request.client.host if request.client else "unknown"
    if session.revoked:
        await db.execute(
            update(RefreshSession)
            .where(RefreshSession.family_id == session.family_id)
            .values(revoked=True)
        )
        await write_audit_log(
            db,
            event_type="security.refresh_token_reuse",
            user_id=session.user_id,
            ip_address=ip,
            meta={"family_id": str(session.family_id)},
        )
        await db.commit()
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=401,
            detail="Refresh token reuse detected. Entire session family revoked for security.",
        )

    if session.expires_at < datetime.now(timezone.utc):
        session.revoked = True
        await db.commit()
        raise HTTPException(status_code=401, detail="Refresh token expired")

    session.revoked = True
    new_raw = generate_opaque_token()
    db.add(
        RefreshSession(
            user_id=session.user_id,
            family_id=session.family_id,
            token_hash=hash_token(new_raw),
            ip_address=ip,
            user_agent=request.headers.get("user-agent", "")[:255],
            expires_at=datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )
    )
    user = await db.get(User, session.user_id)
    mem = await db.scalar(select(OrgMembership).where(OrgMembership.user_id == session.user_id))
    access_token = create_access_token(
        str(user.id), user.email, str(mem.org_id) if mem else None, mem.role if mem else None
    )
    await db.commit()

    _set_refresh_cookie(response, new_raw)
    return TokenRes(
        access_token=access_token,
        refresh_token=new_raw,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    body: RefreshReq | None = None,
    db: AsyncSession = Depends(get_db),
):
    raw_token = (body.refresh_token if body else None) or request.cookies.get("aegis_refresh")
    if raw_token:
        session = await db.scalar(select(RefreshSession).where(RefreshSession.token_hash == hash_token(raw_token)))
        if session:
            await db.execute(
                update(RefreshSession)
                .where(RefreshSession.family_id == session.family_id)
                .values(revoked=True)
            )
            await db.commit()
    _clear_refresh_cookie(response)
    return {"status": "logged_out"}


@router.get("/me", response_model=UserRes)
async def me(current=Depends(get_current_user)):
    user, claims = current
    return UserRes(
        id=str(user.id),
        email=user.email,
        full_name=user.full_name,
        org_id=claims.get("org_id"),
        role=claims.get("role"),
        mfa_enabled=user.mfa_enabled,
    )