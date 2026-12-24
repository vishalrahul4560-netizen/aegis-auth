import secrets
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
import jwt
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from app.config import settings
from app.core.redis_client import consume_auth_code, store_auth_code
from app.core.security import (
    create_access_token,
    create_id_token,
    decode_access_token,
    generate_opaque_token,
    hash_password,
    hash_token,
    verify_password,
    verify_pkce_s256,
)
from app.db import get_db
from app.models import AuditLog, OAuthClient, OrgMembership, RefreshSession, User
from app.routers.auth import get_current_user
from app.schemas.oauth import (
    AuthorizeApproveReq,
    AuthorizeApproveRes,
    ClientCreateReq,
    ClientRes,
    IntrospectReq,
    OAuthTokenRes,
    RevokeReq,
    TokenExchangeReq,
)

router = APIRouter(prefix="/oauth", tags=["OAuth 2.1 Provider"])


@router.post("/clients", response_model=ClientRes, status_code=201)
async def create_client(
    body: ClientCreateReq,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    user, claims = current
    org_id = claims.get("org_id")
    if not org_id:
        raise HTTPException(status_code=400, detail="User has no organization")

    client_id = f"aegis_{secrets.token_hex(12)}"
    raw_secret = None if body.is_public else f"aegis_sec_{secrets.token_urlsafe(32)}"

    client = OAuthClient(
        org_id=uuid.UUID(org_id),
        client_id=client_id,
        client_secret_hash=hash_password(raw_secret) if raw_secret else None,
        name=body.name.strip(),
        redirect_uris=body.redirect_uris,
        allowed_scopes=body.allowed_scopes,
        is_public=body.is_public,
    )
    db.add(client)
    db.add(
        AuditLog(
            user_id=user.id,
            org_id=uuid.UUID(org_id),
            event_type="oauth.client_created",
            ip_address=request.client.host if request.client else None,
            meta={"client_id": client_id, "name": client.name, "is_public": body.is_public},
        )
    )
    await db.commit()

    return ClientRes(
        id=str(client.id),
        client_id=client.client_id,
        client_secret=raw_secret,
        name=client.name,
        redirect_uris=client.redirect_uris,
        allowed_scopes=client.allowed_scopes,
        is_public=client.is_public,
    )


@router.get("/clients", response_model=list[ClientRes])
async def list_clients(current=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    _, claims = current
    org_id = claims.get("org_id")
    if not org_id:
        return []
    rows = (await db.scalars(select(OAuthClient).where(OAuthClient.org_id == uuid.UUID(org_id)))).all()
    return [
        ClientRes(
            id=str(c.id),
            client_id=c.client_id,
            client_secret=None,
            name=c.name,
            redirect_uris=c.redirect_uris,
            allowed_scopes=c.allowed_scopes,
            is_public=c.is_public,
        )
        for c in rows
    ]


@router.get("/authorize/validate")
async def validate_authorize(
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    scope: str = Query("openid profile email"),
    code_challenge: str = Query(..., min_length=43, max_length=128),
    code_challenge_method: str = Query("S256"),
    db: AsyncSession = Depends(get_db),
):
    if code_challenge_method != "S256":
        raise HTTPException(status_code=400, detail="OAuth 2.1 requires PKCE code_challenge_method=S256")

    client = await db.scalar(select(OAuthClient).where(OAuthClient.client_id == client_id))
    if not client:
        raise HTTPException(status_code=404, detail="Unknown OAuth client_id")
    if redirect_uri not in client.redirect_uris:
        raise HTTPException(status_code=400, detail="redirect_uri is not registered for this client")

    requested = scope.split()
    invalid = [s for s in requested if s not in client.allowed_scopes]
    if invalid:
        raise HTTPException(status_code=400, detail=f"Unsupported scopes: {', '.join(invalid)}")

    return {
        "valid": True,
        "client_name": client.name,
        "client_id": client.client_id,
        "redirect_uri": redirect_uri,
        "scopes": requested,
        "is_public": client.is_public,
    }


@router.post("/authorize/approve", response_model=AuthorizeApproveRes)
async def approve_authorize(
    body: AuthorizeApproveReq,
    request: Request,
    current=Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if body.code_challenge_method != "S256":
        raise HTTPException(status_code=400, detail="OAuth 2.1 requires PKCE S256")

    client = await db.scalar(select(OAuthClient).where(OAuthClient.client_id == body.client_id))
    if not client or body.redirect_uri not in client.redirect_uris:
        raise HTTPException(status_code=400, detail="Invalid client_id or redirect_uri")

    requested = body.scope.split()
    if any(s not in client.allowed_scopes for s in requested):
        raise HTTPException(status_code=400, detail="Invalid scope requested")

    user, claims = current
    code = f"ac_{secrets.token_urlsafe(32)}"
    await store_auth_code(
        code,
        {
            "user_id": str(user.id),
            "org_id": claims.get("org_id"),
            "role": claims.get("role"),
            "client_id": client.client_id,
            "redirect_uri": body.redirect_uri,
            "code_challenge": body.code_challenge,
            "scope": " ".join(requested),
            "nonce": body.nonce,
        },
        ttl_sec=120,
    )

    db.add(
        AuditLog(
            user_id=user.id,
            org_id=client.org_id,
            event_type="oauth.code_issued",
            ip_address=request.client.host if request.client else None,
            meta={"client_id": client.client_id, "scope": body.scope},
        )
    )
    await db.commit()

    params = {"code": code}
    if body.state:
        params["state"] = body.state
    sep = "&" if "?" in body.redirect_uri else "?"
    return AuthorizeApproveRes(code=code, redirect_url=f"{body.redirect_uri}{sep}{urlencode(params)}", state=body.state)


@router.post("/token", response_model=OAuthTokenRes)
async def exchange_token(body: TokenExchangeReq, request: Request, db: AsyncSession = Depends(get_db)):
    if body.grant_type != "authorization_code":
        raise HTTPException(status_code=400, detail="Unsupported grant_type")

    data = await consume_auth_code(body.code)
    if not data:
        raise HTTPException(status_code=400, detail="Invalid, expired, or already-used authorization code")

    if data["client_id"] != body.client_id or data["redirect_uri"] != body.redirect_uri:
        raise HTTPException(status_code=400, detail="client_id or redirect_uri mismatch")

    client = await db.scalar(select(OAuthClient).where(OAuthClient.client_id == body.client_id))
    if not client:
        raise HTTPException(status_code=401, detail="Invalid client")

    ip = request.client.host if request.client else None
    if not client.is_public:
        if not body.client_secret or not client.client_secret_hash or not verify_password(client.client_secret_hash, body.client_secret):
            raise HTTPException(status_code=401, detail="Invalid client_secret")

    if not verify_pkce_s256(body.code_verifier, data["code_challenge"]):
        db.add(
            AuditLog(
                user_id=uuid.UUID(data["user_id"]),
                org_id=client.org_id,
                event_type="oauth.pkce_failed",
                ip_address=ip,
                meta={"client_id": client.client_id},
            )
        )
        await db.commit()
        raise HTTPException(status_code=400, detail="PKCE code_verifier verification failed")

    user = await db.get(User, uuid.UUID(data["user_id"]))
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User inactive")

    mem = await db.scalar(select(OrgMembership).where(OrgMembership.user_id == user.id))
    access_token = create_access_token(
        str(user.id),
        user.email,
        str(mem.org_id) if mem else None,
        mem.role if mem else None,
        scope=data["scope"],
        azp=client.client_id,
    )
    id_token = create_id_token(
        str(user.id),
        user.email,
        user.full_name,
        client_id=client.client_id,
        nonce=data.get("nonce"),
    )

    raw_refresh = generate_opaque_token()
    db.add(
        RefreshSession(
            user_id=user.id,
            token_hash=hash_token(raw_refresh),
            ip_address=ip,
            user_agent=request.headers.get("user-agent", "")[:255],
            expires_at=datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )
    )
    db.add(
        AuditLog(
            user_id=user.id,
            org_id=client.org_id,
            event_type="oauth.token_exchanged",
            ip_address=ip,
            meta={"client_id": client.client_id, "scope": data["scope"]},
        )
    )
    await db.commit()

    return OAuthTokenRes(
        access_token=access_token,
        id_token=id_token,
        refresh_token=raw_refresh,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        scope=data["scope"],
    )


@router.post("/introspect")
async def introspect_token(body: IntrospectReq):
    try:
        claims = decode_access_token(body.token)
        return {"active": True, **claims}
    except jwt.PyJWTError:
        return {"active": False}


@router.post("/revoke")
async def revoke_token(body: RevokeReq, request: Request, db: AsyncSession = Depends(get_db)):
    session = await db.scalar(select(RefreshSession).where(RefreshSession.token_hash == hash_token(body.token)))
    if session:
        await db.execute(
            update(RefreshSession)
            .where(RefreshSession.family_id == session.family_id)
            .values(revoked=True)
        )
        db.add(
            AuditLog(
                user_id=session.user_id,
                event_type="oauth.token_revoked",
                ip_address=request.client.host if request.client else None,
                meta={"family_id": str(session.family_id)},
            )
        )
        await db.commit()
    return {"revoked": True}