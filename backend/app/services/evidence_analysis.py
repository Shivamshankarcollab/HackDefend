import json
import sqlite3
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TypeVar
from uuid import UUID, uuid5

from .. import module3_repository, repository, timeline_repository
from ..database import Database, utc_now
from ..module3_models import (
    ApkAnalysisReport,
    CarvingReport,
    EvidenceAnalysisResult,
    RecoveredArtifact,
)
from ..schemas import AuditAction, EvidenceFile, FileType, IntegrityStatus
from ..timeline_models import SourceType, TimelineEvent, uses_phone_clock
from . import apk_analyzer, sqlite_carver
from .evidence_snapshot import ArtifactError, SnapshotIntegrityError, copy_verified_evidence
from .time_normalizer import Anomaly, TimestampFormat, adjusted_views, iso_views


Result = TypeVar("Result")


def analyze_evidence(
    database: Database, root: Path, case_id: UUID, file_type: FileType,
    analyze: Callable[[Path, EvidenceFile], Result], actor: str,
) -> tuple[list[Result], list[EvidenceAnalysisResult]]:
    with database.connect() as connection:
        evidence = repository.list_evidence(connection, case_id)
    outputs = []
    files = []
    with TemporaryDirectory(prefix="forensics-artifact-") as temporary:
        snapshot = Path(temporary) / "artifact"
        for item in evidence:
            if item.file_type != file_type:
                continue
            result = EvidenceAnalysisResult(
                evidence_file_id=item.id, filename=item.original_filename, status="SKIPPED",
                evidence_integrity_status=item.integrity_status,
            )
            try:
                copy_verified_evidence(root, item, snapshot)
                outputs.append(analyze(snapshot, item))
            except ArtifactError as exc:
                result.issue = str(exc)
                if isinstance(exc, SnapshotIntegrityError):
                    with database.write() as connection:
                        repository.record_snapshot_integrity_failure(connection, item, actor, result.issue)
                    result.evidence_integrity_status = IntegrityStatus.TAMPERED
            else:
                result.status = "COMPLETED"
            finally:
                snapshot.unlink(missing_ok=True)
            files.append(result)
    return outputs, files


def recover_file(path: Path, evidence: EvidenceFile) -> list[RecoveredArtifact]:
    try:
        findings = sqlite_carver.carve_database(path)
    except (ValueError, OSError, sqlite3.Error) as exc:
        raise ArtifactError("INVALID_OR_UNREADABLE_SQLITE") from exc
    timestamp = utc_now()
    return [
        RecoveredArtifact(
            id=uuid5(evidence.id, f"sqlite-carve:{find.offset}:{find.text}"),
            case_id=evidence.case_id,
            evidence_file_id=evidence.id,
            evidence_integrity_status=evidence.integrity_status,
            source_table_hint=find.table,
            carved_text=find.text,
            extracted_timestamps=list(find.timestamps),
            extracted_iocs=list(find.iocs),
            byte_offset=find.offset,
            confidence=find.confidence,
            recovered_at_utc=timestamp,
        )
        for find in findings
    ]


def add_carved_events(
    connection: sqlite3.Connection, artifact: RecoveredArtifact, offset: int
) -> int:
    if artifact.confidence < sqlite_carver.HIGH_CONFIDENCE:
        return 0
    inserted = 0
    event_offset = offset if uses_phone_clock(SourceType.SQLITE_CARVED, artifact.source_table_hint) else 0
    for timestamp in artifact.extracted_timestamps:
        event_id = uuid5(artifact.id, timestamp.raw_timestamp)
        if connection.execute("SELECT 1 FROM timeline_events WHERE id = ?", (str(event_id),)).fetchone():
            continue
        time = datetime.fromisoformat(timestamp.utc_timestamp_iso)
        utc, ist = iso_views(time)
        try:
            adjusted_utc, adjusted_ist = adjusted_views(time, event_offset)
        except OverflowError:
            adjusted_utc, adjusted_ist = None, None
        timeline_repository.upsert_event(connection, TimelineEvent(
            id=event_id,
            case_id=artifact.case_id,
            evidence_file_id=artifact.evidence_file_id,
            evidence_integrity_status=artifact.evidence_integrity_status,
            source_type=SourceType.SQLITE_CARVED,
            event_type="DELETED_RECORD_RECOVERED",
            actor="",
            target=artifact.source_table_hint or "",
            summary=artifact.carved_text,
            raw_timestamp=timestamp.raw_timestamp,
            detected_format=TimestampFormat(timestamp.detected_format),
            utc_timestamp_iso=utc,
            ist_timestamp_iso=ist,
            adjusted_utc_timestamp_iso=adjusted_utc,
            adjusted_ist_timestamp_iso=adjusted_ist,
            anomaly_flags=[Anomaly.DELETED_RECOVERED],
            raw_payload=json.dumps(
                artifact.model_dump(mode="json", exclude={"trusted", "evidence_integrity_status"})
            ),
            source_locator=(
                f"{artifact.source_table_hint}:offset:{artifact.byte_offset}"
                if artifact.source_table_hint
                else f"offset:{artifact.byte_offset}"
            ),
        ))
        inserted += 1
    return inserted


def carve_case(database: Database, root: Path, case_id: UUID, actor: str) -> CarvingReport:
    groups, files = analyze_evidence(database, root, case_id, FileType.SQLITE_DB, recover_file, actor)
    findings = [artifact for group in groups for artifact in group]
    counts = {group[0].evidence_file_id: len(group) for group in groups if group}
    for file in files:
        file.findings = counts.get(file.evidence_file_id, 0)

    with database.write() as connection:
        settings = connection.execute(
            "SELECT clock_skew_offset_seconds FROM case_time_settings WHERE case_id = ?",
            (str(case_id),),
        ).fetchone()
        offset = settings["clock_skew_offset_seconds"] if settings else 0
        events = 0
        for artifact in findings:
            module3_repository.save_recovered(connection, artifact)
            events += add_carved_events(connection, artifact, offset)
        ids = {artifact.id for artifact in findings}
        stored = [
            artifact for artifact in module3_repository.list_recovered(connection, case_id)
            if artifact.id in ids
        ]
        report = CarvingReport(
            case_id=case_id, recovered_count=len(stored), timeline_events_added=events,
            files=files, recovered_items=stored,
        )
        repository.record_audit(
            connection, case_id, AuditAction.SQLITE_CARVING_COMPLETED, actor,
            report.model_dump(mode="json", exclude={"recovered_items"}), utc_now(),
        )
    return report


def analyze_case_apks(database: Database, root: Path, case_id: UUID, actor: str) -> ApkAnalysisReport:
    fresh, files = analyze_evidence(database, root, case_id, FileType.APK, apk_analyzer.analyze_apk, actor)
    counts = {item.evidence_file_id: len(item.extracted_iocs) + len(item.deobfuscated_iocs) for item in fresh}
    for file in files:
        file.findings = counts.get(file.evidence_file_id, 0)

    with database.write() as connection:
        for analysis in fresh:
            module3_repository.save_apk(connection, analysis)
        stored = module3_repository.list_apks(connection, case_id)
        attribution = apk_analyzer.attribution(case_id, stored)
        report = ApkAnalysisReport(
            case_id=case_id, analyzed_count=len(fresh), files=files, analyses=stored,
            attribution=attribution,
        )
        repository.record_audit(
            connection, case_id, AuditAction.APK_ANALYSIS_COMPLETED, actor,
            {
                "analyzed_count": report.analyzed_count,
                "files": [file.model_dump(mode="json") for file in files],
                "attribution_links": len(attribution.links),
                "risk_scores": {str(item.evidence_file_id): item.risk_score for item in fresh},
            },
            utc_now(),
        )
    return report
