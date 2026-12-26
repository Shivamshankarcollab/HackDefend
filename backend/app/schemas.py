from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, StringConstraints, computed_field


ShortText = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)
]
Description = Annotated[str, StringConstraints(max_length=10_000)]


class FileType(StrEnum):
    APK = "apk"
    SQLITE_DB = "sqlite_db"
    LOGCAT = "logcat"
    PCAP = "pcap"
    CSV = "csv"
    JSON = "json"
    OTHER = "other"


class IntegrityStatus(StrEnum):
    VERIFIED = "VERIFIED"
    TAMPERED = "TAMPERED"


class EvidenceTrust(BaseModel):
    evidence_integrity_status: IntegrityStatus

    @computed_field
    @property
    def trusted(self) -> bool:
        return self.evidence_integrity_status == IntegrityStatus.VERIFIED


class VerificationIssue(StrEnum):
    HASH_MISMATCH = "HASH_MISMATCH"
    FILE_MISSING = "FILE_MISSING"
    FILE_UNREADABLE = "FILE_UNREADABLE"
    INVALID_STORAGE_PATH = "INVALID_STORAGE_PATH"


class AuditAction(StrEnum):
    SQLITE_CARVING_COMPLETED = "SQLITE_CARVING_COMPLETED"
    APK_ANALYSIS_COMPLETED = "APK_ANALYSIS_COMPLETED"
    TIMELINE_PARSED = "TIMELINE_PARSED"
    CLOCK_SKEW_UPDATED = "CLOCK_SKEW_UPDATED"
    CASE_CREATED = "CASE_CREATED"
    FILE_UPLOADED = "FILE_UPLOADED"
    INTEGRITY_CHECK_PASSED = "INTEGRITY_CHECK_PASSED"
    INTEGRITY_CHECK_FAILED = "INTEGRITY_CHECK_FAILED"
    INTEGRITY_CHECK_SKIPPED = "INTEGRITY_CHECK_SKIPPED"


class CaseCreate(BaseModel):
    name: ShortText
    investigator_name: ShortText
    description: Description = ""


class Case(CaseCreate):
    id: UUID
    created_at_utc: datetime


class EvidenceFile(BaseModel):
    id: UUID
    case_id: UUID
    original_filename: str
    stored_path: str
    file_type: FileType
    file_size_bytes: int
    sha256_hash: str
    uploaded_at_utc: datetime
    integrity_status: IntegrityStatus


class FileVerification(BaseModel):
    evidence_id: UUID
    original_filename: str
    expected_sha256: str
    actual_sha256: str | None
    integrity_status: IntegrityStatus
    issue: VerificationIssue | None


class VerificationReport(BaseModel):
    case_id: UUID
    checked_at_utc: datetime
    total_files: int
    verified_files: int
    tampered_files: int
    files: list[FileVerification]


class AuditLog(BaseModel):
    id: UUID
    case_id: UUID
    action: AuditAction
    details: dict[str, Any]
    actor: str
    timestamp_utc: datetime
