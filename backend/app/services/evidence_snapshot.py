from contextlib import ExitStack
from pathlib import Path

from ..schemas import EvidenceFile, IntegrityStatus
from . import storage


class ArtifactError(Exception):
    pass


class SnapshotIntegrityError(ArtifactError):
    pass


def copy_verified_evidence(storage_root: Path, evidence: EvidenceFile, snapshot: Path) -> None:
    expected_path = storage.relative_path(evidence.case_id, evidence.id)
    if evidence.stored_path != expected_path.as_posix():
        raise SnapshotIntegrityError("INVALID_STORAGE_PATH")
    if evidence.integrity_status != IntegrityStatus.VERIFIED:
        raise SnapshotIntegrityError("EVIDENCE_TAMPERED")

    with ExitStack() as sources:
        try:
            source = sources.enter_context(storage.open_evidence(storage_root / expected_path))
        except FileNotFoundError as exc:
            raise SnapshotIntegrityError("FILE_MISSING") from exc
        except OSError as exc:
            raise SnapshotIntegrityError("FILE_UNREADABLE") from exc
        try:
            with snapshot.open("wb") as destination:
                digest, size = storage.hash_stream(source, destination)
        except OSError as exc:
            raise ArtifactError("FILE_UNREADABLE_OR_SNAPSHOT_FAILED") from exc
    if digest != evidence.sha256_hash or size != evidence.file_size_bytes:
        raise SnapshotIntegrityError("HASH_OR_SIZE_MISMATCH")
