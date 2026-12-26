from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query

from .. import timeline_repository
from ..services import timeline
from ..timeline_models import (
    AnomalyReport,
    ClockSkewRequest,
    ClockSkewResult,
    ParseOptions,
    TimelineEvent,
    TimelineFilters,
    TimelineParseReport,
)
from .cases import ActorHeader, CaseDatabase, StorageRoot, require_case


router = APIRouter(prefix="/api/cases/{case_id}", tags=["Timeline"])


@router.post("/parse-timeline")
def parse_timeline(
    case_id: UUID,
    database: CaseDatabase,
    storage_root: StorageRoot,
    options: ParseOptions | None = None,
    x_actor: ActorHeader = None,
) -> TimelineParseReport:
    with database.connect() as connection:
        case = require_case(connection, case_id)
    try:
        return timeline.parse_case(
            database, storage_root, case_id, options or ParseOptions(),
            (x_actor or "").strip() or case.investigator_name,
        )
    except timeline.SkewOutOfRange as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/timeline")
def list_timeline(
    case_id: UUID, database: CaseDatabase, filters: Annotated[TimelineFilters, Query()]
) -> list[TimelineEvent]:
    with database.connect() as connection, connection:
        connection.execute("BEGIN")
        require_case(connection, case_id)
        return timeline_repository.list_events(connection, case_id, filters)


@router.post("/clock-skew")
def update_clock_skew(
    case_id: UUID, database: CaseDatabase, change: ClockSkewRequest
) -> ClockSkewResult:
    with database.connect() as connection:
        require_case(connection, case_id)
    try:
        return timeline.update_skew(database, case_id, change)
    except timeline.SkewOutOfRange as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/time-anomalies")
def time_anomalies(case_id: UUID, database: CaseDatabase) -> AnomalyReport:
    with database.connect() as connection, connection:
        connection.execute("BEGIN")
        require_case(connection, case_id)
        return timeline_repository.anomaly_report(connection, case_id)
