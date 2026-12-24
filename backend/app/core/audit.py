import hashlib
import json
import math
import uuid
from datetime import datetime, timezone
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models import AuditLog, LoginEvent


def _compute_entry_hash(
    chain_index: int,
    prev_hash: str,
    event_type: str,
    user_id: uuid.UUID | None,
    org_id: uuid.UUID | None,
    ip_address: str | None,
    meta: dict,
) -> str:
    payload = json.dumps(
        {
            "idx": chain_index,
            "prev": prev_hash,
            "event": event_type,
            "user": str(user_id) if user_id else "",
            "org": str(org_id) if org_id else "",
            "ip": ip_address or "",
            "meta": meta or {},
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


async def write_audit_log(
    db: AsyncSession,
    event_type: str,
    user_id: uuid.UUID | None = None,
    org_id: uuid.UUID | None = None,
    ip_address: str | None = None,
    meta: dict | None = None,
) -> AuditLog:
    latest = await db.scalar(
        select(AuditLog)
        .where(AuditLog.chain_index.is_not(None))
        .order_by(desc(AuditLog.chain_index))
        .limit(1)
    )
    prev_hash = latest.entry_hash if latest and latest.entry_hash else "GENESIS"
    chain_index = (latest.chain_index + 1) if latest and latest.chain_index else 1
    meta_dict = meta or {}
    entry_hash = _compute_entry_hash(chain_index, prev_hash, event_type, user_id, org_id, ip_address, meta_dict)

    log = AuditLog(
        user_id=user_id,
        org_id=org_id,
        event_type=event_type,
        ip_address=ip_address,
        meta=meta_dict,
        chain_index=chain_index,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(log)
    await db.flush()
    return log


async def verify_audit_chain(db: AsyncSession) -> dict:
    rows = (
        await db.scalars(
            select(AuditLog)
            .where(AuditLog.chain_index.is_not(None))
            .order_by(AuditLog.chain_index.asc())
        )
    ).all()

    expected_prev = "GENESIS"
    for row in rows:
        recomputed = _compute_entry_hash(
            row.chain_index,
            expected_prev,
            row.event_type,
            row.user_id,
            row.org_id,
            row.ip_address,
            row.meta or {},
        )
        if row.prev_hash != expected_prev or row.entry_hash != recomputed:
            return {
                "valid": False,
                "checked_entries": len(rows),
                "broken_at_index": row.chain_index,
            }
        expected_prev = row.entry_hash

    return {"valid": True, "checked_entries": len(rows), "broken_at_index": None}


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


async def record_login_geo(
    db: AsyncSession,
    user_id: uuid.UUID,
    org_id: uuid.UUID | None,
    ip_address: str | None,
    city: str,
    lat: float | None,
    lon: float | None,
) -> LoginEvent:
    prev = await db.scalar(
        select(LoginEvent)
        .where(LoginEvent.user_id == user_id, LoginEvent.lat.is_not(None))
        .order_by(desc(LoginEvent.created_at))
        .limit(1)
    )

    is_anomaly = False
    speed_kmh = None
    distance_km = 0.0

    if prev and lat is not None and lon is not None and prev.lat is not None and prev.lon is not None:
        distance_km = haversine_km(prev.lat, prev.lon, lat, lon)
        elapsed_hr = max((datetime.now(timezone.utc) - prev.created_at).total_seconds() / 3600.0, 1.0 / 60.0)
        speed_kmh = round(distance_km / elapsed_hr, 1)
        if distance_km > 100.0 and speed_kmh > 900.0:
            is_anomaly = True

    event = LoginEvent(
        user_id=user_id,
        ip_address=ip_address,
        city=city,
        lat=lat,
        lon=lon,
        speed_kmh=speed_kmh,
        is_anomaly=is_anomaly,
    )
    db.add(event)

    if is_anomaly:
        await write_audit_log(
            db,
            event_type="security.impossible_travel",
            user_id=user_id,
            org_id=org_id,
            ip_address=ip_address,
            meta={
                "from_city": prev.city,
                "to_city": city,
                "distance_km": round(distance_km, 1),
                "speed_kmh": speed_kmh,
            },
        )
    return event