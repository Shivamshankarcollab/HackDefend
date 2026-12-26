import hashlib
import logging
import os
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import BinaryIO
from uuid import UUID

from ..schemas import FileType


CHUNK_SIZE = 1024 * 1024
LOGGER = logging.getLogger(__name__)

FILE_TYPES = {
    ".apk": FileType.APK,
    ".db": FileType.SQLITE_DB,
    ".sqlite": FileType.SQLITE_DB,
    ".sqlite3": FileType.SQLITE_DB,
    ".logcat": FileType.LOGCAT,
    ".pcap": FileType.PCAP,
    ".pcapng": FileType.PCAP,
    ".cap": FileType.PCAP,
    ".csv": FileType.CSV,
    ".json": FileType.JSON,
    ".jsonl": FileType.JSON,
    ".ndjson": FileType.JSON,
}


def classify_file(filename: str) -> FileType:
    basename = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if basename in {"logcat", "logcat.txt", "logcat.log"}:
        return FileType.LOGCAT
    return FILE_TYPES.get(Path(basename).suffix, FileType.OTHER)


def relative_path(case_id: UUID, evidence_id: UUID) -> Path:
    return Path(str(case_id), str(evidence_id))


def hash_stream(source: BinaryIO, destination: BinaryIO | None = None) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while chunk := source.read(CHUNK_SIZE):
        if destination is not None:
            destination.write(chunk)
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def remove_failed_upload(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        LOGGER.exception("Could not remove uncommitted evidence file %s", path)


def save_file(source: BinaryIO, path: Path, rollback: ExitStack) -> tuple[str, int]:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, 0o600)
    rollback.callback(remove_failed_upload, path)
    with os.fdopen(descriptor, "wb") as destination:
        digest, size = hash_stream(source, destination)
        destination.flush()
        path.chmod(0o400)
        os.fsync(destination.fileno())
    return digest, size


@contextmanager
def open_evidence(path: Path) -> Iterator[BinaryIO]:
    if path.parent.is_symlink() or path.is_symlink():
        raise OSError("Evidence path is a symbolic link")
    flags = os.O_RDONLY
    for flag in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, flag, 0)
    descriptor = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("Evidence is not a regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            yield source
    finally:
        os.close(descriptor)


def hash_file(path: Path) -> str:
    with open_evidence(path) as source:
        digest, _ = hash_stream(source)
    return digest
