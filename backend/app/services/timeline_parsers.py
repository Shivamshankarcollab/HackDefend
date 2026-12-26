import base64
import csv
import json
import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..schemas import EvidenceFile, FileType
from ..timeline_models import SourceType
from .time_normalizer import LOGCAT_TIMESTAMP, TimestampFormat


SOURCE_NAMES = {source.value for source in SourceType}

TIMESTAMP_KEYS = (
    "timestamp", "timestamp_ms", "unix_ms", "timestamp_sec", "unix_sec",
    "webkit_us", "timestamp_webkit_us", "datetime", "date", "time", "event_time",
    "created_at", "modified_at", "mtime",
)
NUMERIC_HINTS = {
    "timestamp_ms": TimestampFormat.UNIX_MS,
    "unix_ms": TimestampFormat.UNIX_MS,
    "timestamp_sec": TimestampFormat.UNIX_SEC,
    "unix_sec": TimestampFormat.UNIX_SEC,
    "webkit_us": TimestampFormat.WEBKIT_US,
    "timestamp_webkit_us": TimestampFormat.WEBKIT_US,
}
SQLITE_SOURCES = {
    "sms": SourceType.SMS,
    "calls": SourceType.CALL_LOG,
    "visits": SourceType.BROWSER,
    "urls": SourceType.BROWSER,
    "history": SourceType.BROWSER,
}
LOGCAT_PREFIX = re.compile(
    r"[0-9]{1,2}-[0-9]{1,2}[ \t]+[0-9]{1,2}:[0-9]{1,2}:[0-9]{1,2}(?:\.[0-9]+)?"
)
THREADTIME = re.compile(
    r"^\s*(?:\S+\s+)?[0-9]+\s+[0-9]+\s+[VDIWEFAS]\s+"
    r"(?P<tag>[^:]+):\s*(?P<message>.*)"
)
BRIEF = re.compile(r"^\s*[VDIWEFAS]/(?P<tag>[^(:]+)(?:\([^)]*\))?:\s*(?P<message>.*)")
COMPONENT = re.compile(r"(?:\bcmp=|^Displayed\s+)([^\s}]+)")


class UnsupportedArtifact(ValueError):
    pass


class JsonNumber(str):
    """A JSON number token, kept as text to preserve its spelling and precision."""


def encode_payload(value: Any) -> str:
    if isinstance(value, JsonNumber):
        return str(value)
    if isinstance(value, dict):
        return "{" + ",".join(
            f"{json.dumps(key)}:{encode_payload(item)}" for key, item in value.items()
        ) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(encode_payload, value)) + "]"
    if isinstance(value, bytes):
        return json.dumps({"base64": base64.b64encode(value).decode("ascii")})
    if isinstance(value, float) and (value != value or abs(value) == float("inf")):
        return json.dumps(str(value))
    return json.dumps(value, ensure_ascii=True)


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("JSON objects must have distinct keys")
    return record


def reject_json_constant(value: str) -> Any:
    raise ValueError(f"Invalid JSON constant {value}")


JSON_DECODER = json.JSONDecoder(
    parse_int=JsonNumber,
    parse_float=JsonNumber,
    parse_constant=reject_json_constant,
    object_pairs_hook=unique_json_object,
)


@dataclass(frozen=True)
class ParsedRecord:
    locator: str
    source_type: SourceType
    event_type: str
    actor: str
    target: str
    summary: str
    raw_timestamp: str | None
    raw_payload: str
    source_locator: str = ""
    numeric_hint: TimestampFormat | None = None
    created_at: str | None = None
    modified_at: str | None = None


def basename(evidence: EvidenceFile) -> str:
    return evidence.original_filename.replace("\\", "/").rsplit("/", 1)[-1].lower()


def supports(evidence: EvidenceFile) -> bool:
    return evidence.file_type in {FileType.SQLITE_DB, FileType.CSV, FileType.JSON, FileType.LOGCAT} or (
        evidence.file_type == FileType.OTHER and Path(basename(evidence)).suffix in {".txt", ".log"}
    )


def raw_value(value: Any) -> str:
    return value if isinstance(value, str) else encode_payload(value)


def first_text(row: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if value is not None and value != "":
            return raw_value(value)
    return ""


def infer_source(
    row: dict[str, Any], filename: str, default: SourceType
) -> SourceType:
    explicit = first_text(row, "source_type").lower()
    if explicit in SOURCE_NAMES:
        return SourceType(explicit)
    if "dns" in filename or any(key in row for key in ("qname", "dns_query", "domain")):
        return SourceType.DNS_LOG
    if "network" in filename or any(key in row for key in ("src_ip", "dst_ip", "dest_ip")):
        return SourceType.NETWORK_LOG
    if "filesystem" in filename or {"modified_at", "created_at"}.issubset(row):
        return SourceType.FILESYSTEM
    return default


def record_from_row(
    row: dict[str, Any],
    locator: str,
    source: SourceType,
    filename: str,
    *,
    table: str | None = None,
    browser_url: str = "",
    source_locator: str = "",
) -> ParsedRecord:
    fields = {key.strip().casefold(): value for key, value in row.items()}
    if table is None:
        source = infer_source(fields, filename, source)

    hints = NUMERIC_HINTS
    keys = TIMESTAMP_KEYS
    if table in {"sms", "calls"}:
        keys = ("date", "timestamp_ms", *TIMESTAMP_KEYS)
        hints = {**hints, "date": TimestampFormat.UNIX_MS}
    elif table in {"urls", "visits", "history"}:
        keys = ("visit_time", "last_visit_time", *TIMESTAMP_KEYS)
        hints = {
            **hints,
            "visit_time": TimestampFormat.WEBKIT_US,
            "last_visit_time": TimestampFormat.WEBKIT_US,
        }
    elif source == SourceType.FILESYSTEM:
        keys = ("modified_at", "mtime", *TIMESTAMP_KEYS)

    present = [key for key in keys if key in fields]
    selected = next(
        (key for key in present if fields[key] is not None and fields[key] != ""),
        present[0] if present else None,
    )
    timestamp = raw_value(fields[selected]) if selected is not None else None
    actor = first_text(fields, "actor", "src_ip", "source_ip", "client_ip", "sender", "user")
    target = first_text(
        fields, "target", "address", "number", "url", "qname", "dns_query", "query",
        "domain", "path", "file_path", "dst_ip", "dest_ip", "filename",
    )
    summary = first_text(fields, "summary", "body", "message", "title", "description")
    event_type = first_text(fields, "event_type").upper()

    if source == SourceType.SMS:
        direction = first_text(fields, "type", "direction").lower()
        if direction in {"1", "inbound", "incoming", "received"}:
            event_type = "SMS_RECEIVED"
            actor, target = actor or target, "device"
        elif direction in {"2", "outbound", "outgoing", "sent"}:
            event_type = "SMS_SENT"
            actor = actor or "device"
        else:
            event_type = event_type or "SMS_MESSAGE"
    elif source == SourceType.CALL_LOG:
        direction = first_text(fields, "type", "direction").lower()
        event_type = {
            "1": "CALL_INCOMING", "incoming": "CALL_INCOMING",
            "2": "CALL_OUTGOING", "outgoing": "CALL_OUTGOING",
            "3": "CALL_MISSED", "missed": "CALL_MISSED",
        }.get(direction, event_type or "CALL")
        if event_type in {"CALL_INCOMING", "CALL_MISSED"}:
            actor, target = actor or target, "device"
        elif event_type == "CALL_OUTGOING":
            actor = actor or "device"
    elif source == SourceType.BROWSER:
        event_type = event_type or "BROWSER_VISIT"
        target = browser_url or target
    elif source == SourceType.DNS_LOG:
        event_type = event_type or "DNS_QUERY"
    elif source == SourceType.NETWORK_LOG:
        event_type = event_type or "NETWORK_EVENT"
    elif source == SourceType.FILESYSTEM:
        event_type = event_type or (
            "FILE_MODIFIED" if selected in {"modified_at", "mtime"} else "FILE_METADATA"
        )

    event_type = event_type or "LOG_EVENT"
    summary = summary or " ".join(part for part in (event_type, target) if part)
    return ParsedRecord(
        locator, source, event_type, actor, target, summary, timestamp, encode_payload(row),
        source_locator or locator,
        hints.get(selected) if selected else None,
        first_text(fields, "created_at") or None,
        first_text(fields, "modified_at") or None,
    )


def sqlite_records(path: Path, filename: str) -> Iterator[ParsedRecord]:
    uri = f"{path.as_uri()}?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA trusted_schema = OFF")
        tables = {
            row["name"].casefold()
            for row in connection.execute("PRAGMA main.table_list")
            if row["type"] == "table"
        }
        supported = tables.intersection(SQLITE_SOURCES)
        if not supported:
            raise UnsupportedArtifact("NO_SUPPORTED_SQLITE_TABLES")
        columns = {
            table: {row["name"].casefold() for row in connection.execute(f"PRAGMA table_info({table})")}
            for table in SQLITE_SOURCES
            if table in supported
        }
        use_visits = "visit_time" in columns.get("visits", set())
        link_urls = (
            use_visits
            and "url" in columns["visits"]
            and {"id", "url"}.issubset(columns.get("urls", set()))
        )
        table_sql = {
            row["name"].casefold(): (row["sql"] or "")
            for row in connection.execute("SELECT name, sql FROM sqlite_schema WHERE type = 'table'")
        }
        for table, source in SQLITE_SOURCES.items():
            if table not in supported or (table == "urls" and use_visits):
                continue
            has_rowid = "without rowid" not in table_sql.get(table, "").casefold()
            cursor = connection.execute(
                f'SELECT rowid, * FROM "{table}"' if has_rowid else f'SELECT * FROM "{table}"'
            )
            column_names = [column[0] for column in cursor.description[1 if has_rowid else 0:]]
            for index, raw_row in enumerate(cursor):
                if has_rowid:
                    row_dict = dict(zip(column_names, raw_row[1:]))
                    source_locator = f"{table}:rowid:{raw_row[0]}"
                else:
                    row_dict = dict(zip(column_names, raw_row))
                    source_locator = f"{table}:row:{index + 1}"
                browser_url = ""
                if table == "visits" and link_urls:
                    linked = connection.execute(
                        "SELECT url FROM urls WHERE id = ? LIMIT 1", (row_dict["url"],)
                    ).fetchone()
                    if linked and linked["url"] is not None:
                        browser_url = raw_value(linked["url"])
                yield record_from_row(
                    row_dict, f"{table}:{index}", source, filename,
                    table=table, browser_url=browser_url, source_locator=source_locator,
                )


def csv_records(path: Path, filename: str) -> Iterator[ParsedRecord]:
    with path.open(encoding="utf-8-sig", newline="") as data:
        reader = csv.reader(data, strict=True)
        headers = next(reader, [])
        if not headers or len({header.strip().casefold() for header in headers}) != len(headers):
            raise ValueError("CSV needs distinct column names")
        for index, values in enumerate(reader):
            if not values:
                continue
            if len(values) != len(headers):
                raise ValueError("CSV row has the wrong number of columns")
            yield record_from_row(
                dict(zip(headers, values)), str(index), SourceType.GENERIC_CSV, filename,
                source_locator=f"line:{reader.line_num}",
            )


def json_rows(path: Path, filename: str) -> Iterator[tuple[str, Any]]:
    with path.open(encoding="utf-8-sig") as data:
        if Path(filename).suffix in {".jsonl", ".ndjson"}:
            for line_number, line in enumerate(data, start=1):
                if line.strip():
                    yield f"line:{line_number}", JSON_DECODER.decode(line)
            return
        document = JSON_DECODER.decode(data.read())
        if isinstance(document, list):
            for index, item in enumerate(document):
                yield f"record:{index + 1}", item
        elif isinstance(document, dict):
            for key in ("events", "records", "logs", "entries", "items", "data"):
                if isinstance(document.get(key), list):
                    for index, item in enumerate(document[key]):
                        yield f"record:{index + 1}", item
                    return
            yield "record:1", document
        else:
            raise ValueError("JSON logs need an object or an array of objects")


def json_records(path: Path, filename: str) -> Iterator[ParsedRecord]:
    for index, (source_locator, row) in enumerate(json_rows(path, filename)):
        if not isinstance(row, dict):
            raise ValueError("JSON log rows must be objects")
        yield record_from_row(
            row, str(index), SourceType.GENERIC_JSON, filename, source_locator=source_locator
        )


def logcat_records(path: Path, *, explicitly_logcat: bool) -> Iterator[ParsedRecord]:
    with path.open(encoding="utf-8-sig", newline="") as data:
        if not explicitly_logcat:
            if not any(LOGCAT_TIMESTAMP.match(line) for line in data):
                raise UnsupportedArtifact("NO_LOGCAT_TIMESTAMPS_FOUND")
            data.seek(0)

        for line_number, line in enumerate(data, start=1):
            index = line_number - 1
            content = line.rstrip("\r\n")
            if not content.strip() or content.startswith("---------"):
                continue
            timestamp = LOGCAT_PREFIX.match(content)
            remainder = content[timestamp.end():] if timestamp else content
            header = THREADTIME.match(remainder) or BRIEF.match(remainder)
            tag = header["tag"].strip() if header else ""
            message = header["message"] if header else remainder.strip()
            event_type = "LOGCAT_MESSAGE"
            target = ""
            if tag in {"ActivityTaskManager", "ActivityManager"} and message.startswith(
                ("START", "Displayed ")
            ):
                event_type = "APP_LAUNCH"
                component = COMPONENT.search(message)
                target = component[1] if component else ""
            yield ParsedRecord(
                str(index), SourceType.LOGCAT, event_type, tag, target, message,
                timestamp[0] if timestamp else None, encode_payload(line),
                source_locator=f"line:{line_number}",
            )


def parse_artifact(evidence: EvidenceFile, path: Path) -> Iterator[ParsedRecord]:
    filename = basename(evidence)
    if evidence.file_type == FileType.SQLITE_DB:
        return sqlite_records(path, filename)
    if evidence.file_type == FileType.CSV:
        return csv_records(path, filename)
    if evidence.file_type == FileType.JSON:
        return json_records(path, filename)
    return logcat_records(path, explicitly_logcat=evidence.file_type == FileType.LOGCAT)
