import sqlite3
from pathlib import Path
from typing import Annotated, BinaryIO
from uuid import UUID

from fastapi import APIRouter, Depends, File, Header, HTTPException, Request, UploadFile

from .. import repository
from ..database import Database
from ..schemas import AuditLog, Case, CaseCreate, EvidenceFile, VerificationReport
from ..services import evidence


router = APIRouter(prefix="/api/cases", tags=["Cases"])


def get_database(request: Request) -> Database:
    return request.app.state.database


def get_storage_root(request: Request) -> Path:
    return request.app.state.storage_root


CaseDatabase = Annotated[Database, Depends(get_database)]
StorageRoot = Annotated[Path, Depends(get_storage_root)]
ActorHeader = Annotated[
    str | None,
    Header(max_length=200, description="Audit actor. Defaults to the case investigator."),
]


def require_case(connection: sqlite3.Connection, case_id: UUID) -> Case:
    case = repository.find_case(connection, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.post("", status_code=201)
def create_case(data: CaseCreate, database: CaseDatabase) -> Case:
    with database.write() as connection:
        return repository.create_case(connection, data)


@router.get("")
def list_cases(database: CaseDatabase) -> list[Case]:
    with database.connect() as connection:
        return repository.list_cases(connection)


@router.post("/{case_id}/upload", status_code=201)
def upload_files(
    case_id: UUID,
    database: CaseDatabase,
    storage_root: StorageRoot,
    files: Annotated[list[UploadFile], File(min_length=1)],
    x_actor: ActorHeader = None,
) -> list[EvidenceFile]:
    with database.connect() as connection:
        case = require_case(connection, case_id)

    sources: list[tuple[str, BinaryIO]] = []
    for upload in files:
        if not upload.filename or not upload.filename.strip():
            raise HTTPException(status_code=422, detail="Every evidence file needs a filename")
        sources.append((upload.filename, upload.file))

    return evidence.ingest(
        database, storage_root, case_id, sources, (x_actor or "").strip() or case.investigator_name
    )


@router.get("/{case_id}/evidence")
def list_evidence(case_id: UUID, database: CaseDatabase) -> list[EvidenceFile]:
    with database.connect() as connection:
        require_case(connection, case_id)
        return repository.list_evidence(connection, case_id)


@router.post("/{case_id}/verify-integrity")
def verify_integrity(
    case_id: UUID,
    database: CaseDatabase,
    storage_root: StorageRoot,
    x_actor: ActorHeader = None,
) -> VerificationReport:
    with database.connect() as connection:
        case = require_case(connection, case_id)
    return evidence.verify(
        database, storage_root, case_id, (x_actor or "").strip() or case.investigator_name
    )


@router.get("/{case_id}/audit-logs")
def list_audit_logs(case_id: UUID, database: CaseDatabase) -> list[AuditLog]:
    with database.connect() as connection:
        require_case(connection, case_id)
        return repository.list_audit(connection, case_id)
