import json
import sqlite3
from datetime import datetime, timedelta
from uuid import UUID

from .services.time_normalizer import Anomaly, utc_iso
from .timeline_models import AnomalyReport, SourceType, TimelineEvent, TimelineFilters, uses_phone_clock


def upsert_event(connection: sqlite3.Connection, event: TimelineEvent) -> None:
    fields = event.model_dump(mode="json")
    fields["anomaly_flags"] = json.dumps(fields["anomaly_flags"])
    connection.execute(
        """
        INSERT INTO timeline_events (
            id, case_id, evidence_file_id, source_type, event_type, actor, target,
            summary, raw_timestamp, detected_format, utc_timestamp_iso, ist_timestamp_iso,
            adjusted_utc_timestamp_iso, adjusted_ist_timestamp_iso, anomaly_flags, raw_payload,
            source_locator
        ) VALUES (
            :id, :case_id, :evidence_file_id, :source_type, :event_type, :actor, :target,
            :summary, :raw_timestamp, :detected_format, :utc_timestamp_iso, :ist_timestamp_iso,
            :adjusted_utc_timestamp_iso, :adjusted_ist_timestamp_iso, :anomaly_flags, :raw_payload,
            :source_locator
        )
        ON CONFLICT(id) DO UPDATE SET
            detected_format = excluded.detected_format,
            utc_timestamp_iso = excluded.utc_timestamp_iso,
            ist_timestamp_iso = excluded.ist_timestamp_iso,
            adjusted_utc_timestamp_iso = excluded.adjusted_utc_timestamp_iso,
            adjusted_ist_timestamp_iso = excluded.adjusted_ist_timestamp_iso,
            anomaly_flags = excluded.anomaly_flags,
            source_locator = excluded.source_locator
        """,
        fields,
    )


def flag_stream_gaps(connection: sqlite3.Connection, evidence_id: UUID) -> tuple[int, int]:
    rows = connection.execute(
        """
        SELECT id, source_type, utc_timestamp_iso, anomaly_flags
        FROM timeline_events
        WHERE evidence_file_id = ? AND utc_timestamp_iso IS NOT NULL
            AND source_type IN ('logcat', 'dns_log', 'network_log')
        ORDER BY source_type, utc_timestamp_iso, id
        """,
        (str(evidence_id),),
    )
    added_flags = newly_flagged_events = 0
    previous_source = previous_time = None
    for row in rows:
        timestamp = datetime.fromisoformat(row["utc_timestamp_iso"])
        if (
            row["source_type"] == previous_source
            and previous_time is not None
            and timestamp - previous_time > timedelta(hours=2)
        ):
            flags = json.loads(row["anomaly_flags"])
            newly_flagged_events += not flags
            flags.append(Anomaly.LOG_GAP_DETECTED)
            connection.execute(
                "UPDATE timeline_events SET anomaly_flags = ? WHERE id = ?",
                (json.dumps(flags), row["id"]),
            )
            added_flags += 1
        previous_source, previous_time = row["source_type"], timestamp
    return added_flags, newly_flagged_events


def stored_event_uses_phone_clock(row: sqlite3.Row) -> bool:
    source_type = row["source_type"]
    if source_type != SourceType.SQLITE_CARVED:
        return uses_phone_clock(source_type)
    try:
        payload = json.loads(row["raw_payload"])
    except json.JSONDecodeError:
        return False
    hint = payload.get("source_table_hint") if isinstance(payload, dict) else None
    return isinstance(hint, str) and uses_phone_clock(source_type, hint)


def clear_external_adjustments(connection: sqlite3.Connection) -> None:
    rows = connection.execute(
        """
        SELECT id, source_type, raw_payload FROM timeline_events
        WHERE adjusted_utc_timestamp_iso IS NOT NULL OR adjusted_ist_timestamp_iso IS NOT NULL
        """
    )
    connection.executemany(
        """
        UPDATE timeline_events
        SET adjusted_utc_timestamp_iso = NULL, adjusted_ist_timestamp_iso = NULL
        WHERE id = ?
        """,
        [(row["id"],) for row in rows if not stored_event_uses_phone_clock(row)],
    )


def list_events(
    connection: sqlite3.Connection, case_id: UUID, filters: TimelineFilters
) -> list[TimelineEvent]:
    time_column = (
        "COALESCE(adjusted_utc_timestamp_iso, utc_timestamp_iso)"
        if filters.use_adjusted else "utc_timestamp_iso"
    )
    conditions = ["timeline_events.case_id = ?"]
    parameters = [str(case_id)]
    if filters.source_type:
        conditions.append("source_type = ?")
        parameters.append(filters.source_type)
    if filters.anomaly_only:
        conditions.append("json_array_length(anomaly_flags) > 0")
    if filters.search:
        connection.create_function("casefold", 1, str.casefold, deterministic=True)
        conditions.append(
            "(instr(casefold(summary), ?) > 0 OR instr(casefold(actor), ?) > 0 "
            "OR instr(casefold(target), ?) > 0)"
        )
        parameters.extend([filters.search.casefold()] * 3)
    if filters.start_utc is not None:
        conditions.append(f"{time_column} >= ?")
        parameters.append(utc_iso(filters.start_utc))
    if filters.end_utc is not None:
        conditions.append(f"{time_column} <= ?")
        parameters.append(utc_iso(filters.end_utc))

    rows = connection.execute(
        f"""
        SELECT timeline_events.*, evidence_files.integrity_status AS evidence_integrity_status
        FROM timeline_events
        JOIN evidence_files ON evidence_files.id = timeline_events.evidence_file_id
        WHERE {' AND '.join(conditions)}
        ORDER BY {time_column} IS NULL, {time_column}, timeline_events.id
        """,
        parameters,
    )
    events = []
    for row in rows:
        event = dict(row)
        event["anomaly_flags"] = json.loads(event["anomaly_flags"])
        events.append(TimelineEvent.model_validate(event))
    return events


def anomaly_report(connection: sqlite3.Connection, case_id: UUID) -> AnomalyReport:
    sources = connection.execute(
        """
        SELECT source_type, count(*) AS events,
            count(*) FILTER (WHERE json_array_length(anomaly_flags) > 0) AS flagged,
            count(*) FILTER (WHERE evidence_files.integrity_status = 'TAMPERED') AS untrusted
        FROM timeline_events
        JOIN evidence_files ON evidence_files.id = timeline_events.evidence_file_id
        WHERE timeline_events.case_id = ? GROUP BY source_type
        """,
        (str(case_id),),
    ).fetchall()
    flags = connection.execute(
        """
        SELECT flag.value, count(*) AS occurrences
        FROM timeline_events, json_each(timeline_events.anomaly_flags) AS flag
        WHERE case_id = ? GROUP BY flag.value ORDER BY flag.value
        """,
        (str(case_id),),
    )
    by_flag = {Anomaly(row["value"]): row["occurrences"] for row in flags}
    return AnomalyReport(
        case_id=case_id,
        total_events=sum(row["events"] for row in sources),
        untrusted_events=sum(row["untrusted"] for row in sources),
        anomalous_events=sum(row["flagged"] for row in sources),
        anomalies=sum(by_flag.values()),
        by_flag=by_flag,
        by_source={SourceType(row["source_type"]): row["flagged"] for row in sources if row["flagged"]},
    )
