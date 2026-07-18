"""Liveness and readiness probes.

* ``/health/live``  — process is up. Never touches dependencies, so orchestrators
  do not restart the pod just because Postgres is briefly unavailable.
* ``/health/ready`` — the app can serve traffic: database and Redis both reachable.
  Returns 503 with a per-dependency breakdown when something is down.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import get_redis
from app.db.session import get_db

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", summary="Liveness probe")
async def live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready", summary="Readiness probe")
async def ready(
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> dict[str, object]:
    checks: dict[str, str] = {}

    try:
        await session.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception:  # noqa: BLE001 - report as unhealthy, do not crash the probe
        checks["database"] = "error"

    try:
        pong = await get_redis().ping()
        checks["redis"] = "ok" if pong else "error"
    except Exception:  # noqa: BLE001
        checks["redis"] = "error"

    healthy = all(state == "ok" for state in checks.values())
    if not healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return {"status": "ok" if healthy else "unavailable", "checks": checks}
