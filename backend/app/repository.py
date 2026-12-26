import json
import sqlite3
from typing import Any
from uuid import UUID, uuid4

from .database import utc_now
from .schemas import AuditAction, AuditLog, Case, CaseCreate, EvidenceFile, IntegrityStatus


def record_audit(
    connection: sqlite3.Connection,
    case_id: UUID,
    action: AuditAction,
    actor: str,
    details: dict[str, Any],
    timestamp: str,
) -> None:
    connection.execute(
        """
        INSERT INTO audit_logs (id, case_id, action, details, actor, timestamp_utc)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (str(uuid4()), str(case_id), action, json.dumps(details), actor, timestamp),
    )


def record_snapshot_integrity_failure(
    connection: sqlite3.Connection, evidence: EvidenceFile, actor: str, issue: str
) -> None:
    updated = connection.execute(
        """
        UPDATE evidence_files SET integrity_status = ?
        WHERE id = ? AND case_id = ? AND integrity_status <> ?
        """,
        (IntegrityStatus.TAMPERED, str(evidence.id), str(evidence.case_id), IntegrityStatus.TAMPERED),
    )
    if updated.rowcount:
        record_audit(
            connection, evidence.case_id, AuditAction.INTEGRITY_CHECK_FAILED, actor,
            {"evidence_file_id": str(evidence.id), "issue": issue, "check": "analysis_snapshot"},
            utc_now(),
        )


def create_case(connection: sqlite3.Connection, data: CaseCreate) -> Case:
    case_id = uuid4()
    timestamp = utc_now()
    connection.execute(
        """
        INSERT INTO cases (id, name, investigator_name, description, created_at_utc)
        VALUES (?, ?, ?, ?, ?)
        """,
        (str(case_id), data.name, data.investigator_name, data.description, timestamp),
    )
    record_audit(
        connection, case_id, AuditAction.CASE_CREATED, data.investigator_name,
        {"name": data.name}, timestamp,
    )
    return Case(id=case_id, created_at_utc=timestamp, **data.model_dump())


def find_case(connection: sqlite3.Connection, case_id: UUID) -> Case | None:
    row = connection.execute("SELECT * FROM cases WHERE id = ?", (str(case_id),)).fetchone()
    return Case.model_validate(dict(row)) if row is not None else None


def list_cases(connection: sqlite3.Connection) -> list[Case]:
    rows = connection.execute("SELECT * FROM cases ORDER BY created_at_utc, rowid")
    return [Case.model_validate(dict(row)) for row in rows]


def insert_evidence(connection: sqlite3.Connection, evidence: EvidenceFile) -> None:
    connection.execute(
        """
        INSERT INTO evidence_files (
            id, case_id, original_filename, stored_path, file_type,
            file_size_bytes, sha256_hash, uploaded_at_utc, integrity_status
        ) VALUES (
            :id, :case_id, :original_filename, :stored_path, :file_type,
            :file_size_bytes, :sha256_hash, :uploaded_at_utc, :integrity_status
        )
        """,
        evidence.model_dump(mode="json"),
    )


def list_evidence(connection: sqlite3.Connection, case_id: UUID) -> list[EvidenceFile]:
    rows = connection.execute(
        """
        SELECT * FROM evidence_files
        WHERE case_id = ?
        ORDER BY uploaded_at_utc, rowid
        """,
        (str(case_id),),
    )
    return [EvidenceFile.model_validate(dict(row)) for row in rows]


def list_audit(connection: sqlite3.Connection, case_id: UUID) -> list[AuditLog]:
    rows = connection.execute(
        """
        SELECT * FROM audit_logs
        WHERE case_id = ?
        ORDER BY timestamp_utc, rowid
        """,
        (str(case_id),),
    )
    logs = []
    for row in rows:
        record = dict(row)
        record["details"] = json.loads(record["details"])
        logs.append(AuditLog.model_validate(record))
    return logs
