from contextlib import ExitStack
from pathlib import Path
from typing import BinaryIO
from uuid import UUID, uuid4

from .. import repository
from ..database import Database, utc_now
from ..schemas import (
    AuditAction,
    EvidenceFile,
    FileVerification,
    IntegrityStatus,
    VerificationIssue,
    VerificationReport,
)
from . import storage


def ingest(
    database: Database,
    storage_root: Path,
    case_id: UUID,
    files: list[tuple[str, BinaryIO]],
    actor: str,
) -> list[EvidenceFile]:
    case_directory = storage_root / str(case_id)
    case_directory.mkdir(mode=0o700, exist_ok=True)
    if case_directory.is_symlink():
        raise OSError("Case storage directory is a symbolic link")

    with ExitStack() as rollback:
        uploaded = []
        for filename, source in files:
            evidence_id = uuid4()
            relative_path = storage.relative_path(case_id, evidence_id)
            digest, size = storage.save_file(source, storage_root / relative_path, rollback)
            uploaded.append(
                EvidenceFile(
                    id=evidence_id,
                    case_id=case_id,
                    original_filename=filename,
                    stored_path=relative_path.as_posix(),
                    file_type=storage.classify_file(filename),
                    file_size_bytes=size,
                    sha256_hash=digest,
                    uploaded_at_utc=utc_now(),
                    integrity_status=IntegrityStatus.VERIFIED,
                )
            )

        with database.write() as connection:
            timestamp = utc_now()
            for evidence in uploaded:
                repository.insert_evidence(connection, evidence)
                repository.record_audit(
                    connection, case_id, AuditAction.FILE_UPLOADED, actor,
                    evidence.model_dump(mode="json"), timestamp,
                )
        rollback.pop_all()

    return uploaded


def verify_file(storage_root: Path, evidence: EvidenceFile) -> FileVerification:
    path = storage.relative_path(evidence.case_id, evidence.id)
    digest = None
    issue = None
    if evidence.stored_path != path.as_posix():
        issue = VerificationIssue.INVALID_STORAGE_PATH
    else:
        try:
            digest = storage.hash_file(storage_root / path)
        except FileNotFoundError:
            issue = VerificationIssue.FILE_MISSING
        except OSError:
            issue = VerificationIssue.FILE_UNREADABLE
        else:
            if digest != evidence.sha256_hash:
                issue = VerificationIssue.HASH_MISMATCH

    return FileVerification(
        evidence_id=evidence.id,
        original_filename=evidence.original_filename,
        expected_sha256=evidence.sha256_hash,
        actual_sha256=digest,
        integrity_status=IntegrityStatus.TAMPERED if issue else IntegrityStatus.VERIFIED,
        issue=issue,
    )


def verify(
    database: Database, storage_root: Path, case_id: UUID, actor: str
) -> VerificationReport:
    # Serialize verification with other database writers so its audited file set and
    # status updates describe the same case snapshot. WAL keeps API reads available.
    with database.write() as connection:
        evidence = repository.list_evidence(connection, case_id)
        results = [verify_file(storage_root, item) for item in evidence]
        connection.executemany(
            "UPDATE evidence_files SET integrity_status = ? WHERE id = ?",
            [(result.integrity_status, str(result.evidence_id)) for result in results],
        )

        timestamp = utc_now()
        tampered = sum(result.integrity_status == IntegrityStatus.TAMPERED for result in results)
        report = VerificationReport(
            case_id=case_id,
            checked_at_utc=timestamp,
            total_files=len(results),
            verified_files=len(results) - tampered,
            tampered_files=tampered,
            files=results,
        )
        if tampered:
            action = AuditAction.INTEGRITY_CHECK_FAILED
        elif results:
            action = AuditAction.INTEGRITY_CHECK_PASSED
        else:
            action = AuditAction.INTEGRITY_CHECK_SKIPPED
        repository.record_audit(
            connection, case_id, action, actor, report.model_dump(mode="json"), timestamp
        )

    return report
