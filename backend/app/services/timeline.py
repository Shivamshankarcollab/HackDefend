import csv
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from datetime import datetime, tzinfo
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID, uuid5
from zoneinfo import ZoneInfo

from .. import repository, timeline_repository
from ..database import Database, utc_now
from ..schemas import AuditAction, EvidenceFile, IntegrityStatus
from ..timeline_models import (
    ArtifactParseResult,
    ClockSkewRequest,
    ClockSkewResult,
    ParseOptions,
    SourceType,
    TimelineEvent,
    TimelineParseReport,
    uses_phone_clock,
)
from . import timeline_parsers
from .evidence_snapshot import ArtifactError, SnapshotIntegrityError, copy_verified_evidence
from .time_normalizer import (
    LOGCAT_TIMESTAMP,
    Anomaly,
    adjusted_views,
    normalize_timestamp,
)
from .timeline_parsers import ParsedRecord


class SkewOutOfRange(ValueError):
    pass


def artifact_records(evidence: EvidenceFile, snapshot: Path) -> Iterator[ParsedRecord]:
    try:
        yield from timeline_parsers.parse_artifact(evidence, snapshot)
    except timeline_parsers.UnsupportedArtifact as exc:
        raise ArtifactError(str(exc)) from exc
    except (csv.Error, ValueError, OSError, sqlite3.Error, RecursionError) as exc:
        raise ArtifactError("MALFORMED_OR_UNREADABLE_ARTIFACT") from exc


def clock_views(value: datetime | None, offset: int) -> tuple[str | None, str | None]:
    try:
        return adjusted_views(value, offset)
    except (OverflowError, ValueError) as exc:
        raise SkewOutOfRange("Clock skew takes an event outside the supported calendar") from exc


def normalize_record(
    entry: ParsedRecord,
    evidence: EvidenceFile,
    year: int,
    source_timezone: tzinfo,
    offset: int,
) -> TimelineEvent:
    result = normalize_timestamp(
        entry.raw_timestamp, fallback_year=year, source_timezone=source_timezone,
        numeric_hint=entry.numeric_hint,
    )
    flags = list(result.anomaly_flags)
    if result.utc is not None and result.utc > evidence.uploaded_at_utc:
        flags.append(Anomaly.FUTURE_TIMESTAMP)
    if entry.created_at is not None and entry.modified_at is not None:
        created = normalize_timestamp(entry.created_at, fallback_year=year, source_timezone=source_timezone)
        modified = normalize_timestamp(entry.modified_at, fallback_year=year, source_timezone=source_timezone)
        if modified.utc is not None and created.utc is not None and modified.utc < created.utc:
            flags.append(Anomaly.TIME_STOMPING)
    adjusted_utc, adjusted_ist = clock_views(result.utc, offset if uses_phone_clock(entry.source_type) else 0)
    return TimelineEvent(
        id=uuid5(evidence.id, entry.locator),
        case_id=evidence.case_id,
        evidence_file_id=evidence.id,
        evidence_integrity_status=evidence.integrity_status,
        source_type=entry.source_type,
        event_type=entry.event_type,
        actor=entry.actor,
        target=entry.target,
        summary=entry.summary,
        raw_timestamp=result.raw_timestamp,
        detected_format=result.detected_format,
        utc_timestamp_iso=result.utc_timestamp_iso,
        ist_timestamp_iso=result.ist_timestamp_iso,
        adjusted_utc_timestamp_iso=adjusted_utc,
        adjusted_ist_timestamp_iso=adjusted_ist,
        anomaly_flags=flags,
        raw_payload=entry.raw_payload,
        source_locator=entry.source_locator,
    )


def parse_one_artifact(
    connection: sqlite3.Connection,
    storage_root: Path,
    snapshot: Path,
    evidence: EvidenceFile,
    options: ParseOptions,
    source_timezone: tzinfo,
    offset: int,
    actor: str,
) -> tuple[ArtifactParseResult, int]:
    file = ArtifactParseResult(
        evidence_file_id=evidence.id, filename=evidence.original_filename, status="SKIPPED",
        evidence_integrity_status=evidence.integrity_status,
    )
    if not timeline_parsers.supports(evidence):
        file.issue = "UNSUPPORTED_FILE_TYPE"
        return file, 0
    connection.execute("SAVEPOINT timeline_artifact")
    try:
        copy_verified_evidence(storage_root, evidence, snapshot)
        year = options.fallback_year or evidence.uploaded_at_utc.astimezone(source_timezone).year
        previous_month = None
        count = anomalous = flags = 0
        with closing(artifact_records(evidence, snapshot)) as records:
            for entry in records:
                if entry.source_type == SourceType.LOGCAT and entry.raw_timestamp:
                    stamp = LOGCAT_TIMESTAMP.fullmatch(entry.raw_timestamp)
                    if stamp:
                        month = int(stamp["month"])
                        if previous_month == 12 and month == 1:
                            year += 1
                        previous_month = month
                event = normalize_record(entry, evidence, year, source_timezone, offset)
                try:
                    timeline_repository.upsert_event(connection, event)
                except UnicodeError as exc:
                    raise ArtifactError("INVALID_ARTIFACT_TEXT") from exc
                count += 1
                anomalous += bool(event.anomaly_flags)
                flags += len(event.anomaly_flags)
        gaps, additional_events = timeline_repository.flag_stream_gaps(connection, evidence.id)
        file.status = "PARSED"
        file.events = count
        file.anomalous_events = anomalous + additional_events
        return file, flags + gaps
    except ArtifactError as exc:
        connection.execute("ROLLBACK TO timeline_artifact")
        file.issue = str(exc)
        if isinstance(exc, SnapshotIntegrityError):
            repository.record_snapshot_integrity_failure(connection, evidence, actor, file.issue)
            file.evidence_integrity_status = IntegrityStatus.TAMPERED
        return file, 0
    finally:
        connection.execute("RELEASE timeline_artifact")
        snapshot.unlink(missing_ok=True)


def parse_case(
    database: Database, storage_root: Path, case_id: UUID, options: ParseOptions, actor: str
) -> TimelineParseReport:
    source_timezone = ZoneInfo(options.naive_timezone)
    with TemporaryDirectory(prefix="forensics-timeline-") as temp, database.write() as connection:
        snapshot = Path(temp) / "artifact"
        settings = connection.execute(
            "SELECT clock_skew_offset_seconds FROM case_time_settings WHERE case_id = ?",
            (str(case_id),),
        ).fetchone()
        offset = settings["clock_skew_offset_seconds"] if settings else 0
        files = []
        anomalies = 0
        for evidence in repository.list_evidence(connection, case_id):
            result, flag_count = parse_one_artifact(
                connection, storage_root, snapshot, evidence, options, source_timezone, offset, actor
            )
            files.append(result)
            anomalies += flag_count
        report = TimelineParseReport(
            case_id=case_id,
            parsed_events=sum(result.events for result in files),
            anomalous_events=sum(result.anomalous_events for result in files),
            anomalies=anomalies,
            files=files,
        )
        repository.record_audit(
            connection, case_id, AuditAction.TIMELINE_PARSED, actor,
            {
                **report.model_dump(mode="json"),
                "parse_options": options.model_dump(mode="json"),
                "clock_skew_offset_seconds": offset,
            },
            utc_now(),
        )
    return report


def update_skew(
    database: Database, case_id: UUID, change: ClockSkewRequest
) -> ClockSkewResult:
    offset = change.clock_skew_offset_seconds
    with database.write() as connection:
        previous = connection.execute(
            "SELECT clock_skew_offset_seconds, anchor_note FROM case_time_settings WHERE case_id = ?",
            (str(case_id),),
        ).fetchone()
        previous_offset = previous["clock_skew_offset_seconds"] if previous else 0
        rows = connection.execute(
            "SELECT id, utc_timestamp_iso, source_type, raw_payload FROM timeline_events WHERE case_id = ?",
            (str(case_id),),
        )
        adjusted = 0
        for row in rows:
            timestamp = row["utc_timestamp_iso"]
            time = datetime.fromisoformat(timestamp) if timestamp else None
            event_offset = offset if timeline_repository.stored_event_uses_phone_clock(row) else 0
            utc, ist = clock_views(time, event_offset)
            connection.execute(
                """
                UPDATE timeline_events
                SET adjusted_utc_timestamp_iso = ?, adjusted_ist_timestamp_iso = ?
                WHERE id = ?
                """,
                (utc, ist, row["id"]),
            )
            adjusted += utc is not None

        timestamp = utc_now()
        connection.execute(
            """
            INSERT INTO case_time_settings (
                case_id, clock_skew_offset_seconds, anchor_note, updated_by, updated_at_utc
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(case_id) DO UPDATE SET
                clock_skew_offset_seconds = excluded.clock_skew_offset_seconds,
                anchor_note = excluded.anchor_note,
                updated_by = excluded.updated_by,
                updated_at_utc = excluded.updated_at_utc
            """,
            (str(case_id), offset, change.anchor_note, change.actor, timestamp),
        )
        result = ClockSkewResult(
            case_id=case_id,
            clock_skew_offset_seconds=offset,
            anchor_note=change.anchor_note,
            updated_by=change.actor,
            updated_at_utc=timestamp,
            adjusted_events=adjusted,
        )
        repository.record_audit(
            connection, case_id, AuditAction.CLOCK_SKEW_UPDATED, change.actor,
            {
                **result.model_dump(mode="json"),
                "previous_clock_skew_offset_seconds": previous_offset,
                "previous_anchor_note": previous["anchor_note"] if previous else None,
            },
            timestamp,
        )
    return result
