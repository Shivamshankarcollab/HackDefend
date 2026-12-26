from pathlib import Path

from ..schemas import EvidenceFile, IntegrityStatus
from . import storage


class ArtifactError(Exception):
    pass


def copy_verified_evidence(storage_root: Path, evidence: EvidenceFile, snapshot: Path) -> None:
    expected_path = storage.relative_path(evidence.case_id, evidence.id)
    if evidence.stored_path != expected_path.as_posix():
        raise ArtifactError("INVALID_STORAGE_PATH")
    if evidence.integrity_status != IntegrityStatus.VERIFIED:
        raise ArtifactError("EVIDENCE_TAMPERED")
    try:
        with storage.open_evidence(storage_root / expected_path) as source, snapshot.open("wb") as copy:
            digest, size = storage.hash_stream(source, copy)
    except FileNotFoundError as exc:
        raise ArtifactError("FILE_MISSING") from exc
    except OSError as exc:
        raise ArtifactError("FILE_UNREADABLE_OR_SNAPSHOT_FAILED") from exc
    if digest != evidence.sha256_hash or size != evidence.file_size_bytes:
        raise ArtifactError("HASH_OR_SIZE_MISMATCH")
