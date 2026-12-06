from __future__ import annotations

from datetime import datetime, timedelta, timezone

IST_TZ = timezone(timedelta(hours=5, minutes=30), name="IST")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_ist(dt: datetime | None) -> datetime | None:
    utc_dt = ensure_utc(dt)
    if utc_dt is None:
        return None
    return utc_dt.astimezone(IST_TZ)


def format_ist(dt: datetime | None) -> str:
    ist_dt = to_ist(dt)
    if ist_dt is None:
        return "N/A"
    return ist_dt.strftime("%d %b %Y, %I:%M:%S %p IST")


def format_iso_ist(iso_str: str | None) -> str:
    if not iso_str:
        return "N/A"
    try:
        clean = iso_str.strip()
        if clean.endswith("Z"):
            clean = clean[:-1] + "+00:00"
        dt = datetime.fromisoformat(clean)
        return format_ist(dt)
    except ValueError:
        return iso_str
