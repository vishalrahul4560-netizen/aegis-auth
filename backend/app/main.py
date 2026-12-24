import asyncio
import time
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from app.config import settings
from app.core.redis_client import check_rate_limit
from app.db import Base, engine
import app.models  # noqa: F401
import app.models_advanced  # noqa: F401
from app.routers import advanced, auth, jwks, oauth, security


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.execute(text("ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS chain_index INTEGER"))
        await conn.execute(text("ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS prev_hash VARCHAR(64)"))
        await conn.execute(text("ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS entry_hash VARCHAR(64)"))
    yield
    await engine.dispose()


app = FastAPI(title="AegisAuth — OAuth 2.1 & OIDC Identity Provider", lifespan=lifespan)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    start = time.perf_counter()
    if request.method != "OPTIONS" and request.url.path not in ("/health", "/.well-known/jwks.json"):
        ip = request.client.host if request.client else "unknown"
        try:
            allowed = await asyncio.wait_for(
                check_rate_limit(f"rl:global:{ip}", limit=120, window_sec=60),
                timeout=0.6,
            )
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests. Slow down and retry shortly."},
                )
        except Exception:
            pass  # Fail-open on Redis timeout/hiccup so app doesn't hang

    response = await call_next(request)
    response.headers["X-Process-Time-Ms"] = f"{(time.perf_counter() - start) * 1000:.1f}"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    if request.url.path.startswith(("/auth", "/oauth", "/security", "/advanced")):
        response.headers["Cache-Control"] = "no-store"
    return response


origins = [o.strip() for o in settings.ALLOWED_ORIGINS.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(jwks.router)
app.include_router(auth.router)
app.include_router(oauth.router)
app.include_router(security.router)
app.include_router(advanced.router)


@app.get("/health")
async def health():
    return {"status": "ok", "service": "aegis-auth"}