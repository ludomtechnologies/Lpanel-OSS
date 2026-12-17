from time import time
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Query, Response

from lpanel.routers.admin.pagination import BeforeId
from lpanel.routers.dependencies import Db
from lpanel.services.monitoring import metrics, uptime

router = APIRouter(prefix="/monitoring")
Month = Annotated[str, Query(pattern=r"^[1-9][0-9]{3}-(?:0[1-9]|1[0-2])$")]
IncidentCursor = Annotated[int, Query(ge=1, le=2**63 - 1)]
Device = Annotated[str, Query(min_length=1, max_length=255)]


@router.get("/servers")
def list_servers(db: Db) -> list[metrics.ServerView]:
    return metrics.list_servers(db, int(time()))


@router.get("/servers/{server}")
def metric_history(
    server: Annotated[str, Path(min_length=1, max_length=128)],
    db: Db,
    window: metrics.Window = "1h",
    metric: Annotated[str | None, Query(min_length=1, max_length=320)] = None,
) -> metrics.MetricHistory:
    history = metrics.history(db, server, window, metric, int(time()))
    if history is None:
        raise HTTPException(404, "Monitoring server not found.")
    return history


@router.get("/servers/{server}/samples")
def dashboard_samples(
    server: Annotated[str, Path(min_length=1, max_length=128)],
    db: Db,
    response: Response,
    window: metrics.DashboardWindow = "live",
    after: Annotated[int | None, Query(ge=0, le=2**53 - 1)] = None,
    network: Device | None = None,
    disk: Device | None = None,
    breakdown: bool = False,
) -> metrics.DashboardSamples:
    samples = metrics.dashboard_samples(
        db, server, window, int(time()), after, network, disk, breakdown=breakdown
    )
    if samples is None:
        raise HTTPException(404, "Monitoring server not found.")
    response.headers["Cache-Control"] = "no-store"
    return samples


@router.get("/uptime")
def uptime_report(
    db: Db,
    month: Month | None = None,
    before_id: BeforeId | None = None,
) -> uptime.UptimeReport:
    return uptime.report(db, month, before_id, int(time()))


@router.get("/uptime/{target}/incidents")
def incident_log(
    target: Annotated[str, Path(max_length=32)],
    db: Db,
    before: IncidentCursor | None = None,
) -> uptime.IncidentPage:
    incidents = uptime.incidents(db, target, before)
    if incidents is None:
        raise HTTPException(404, "Availability target not found.")
    return incidents
