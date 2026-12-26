import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    investigator_name TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_files (
    id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id),
    original_filename TEXT NOT NULL,
    stored_path TEXT NOT NULL UNIQUE,
    file_type TEXT NOT NULL CHECK (
        file_type IN ('apk', 'sqlite_db', 'logcat', 'pcap', 'csv', 'json', 'other')
    ),
    file_size_bytes INTEGER NOT NULL CHECK (file_size_bytes >= 0),
    sha256_hash TEXT NOT NULL CHECK (length(sha256_hash) = 64),
    uploaded_at_utc TEXT NOT NULL,
    integrity_status TEXT NOT NULL DEFAULT 'VERIFIED'
        CHECK (integrity_status IN ('VERIFIED', 'TAMPERED'))
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id),
    action TEXT NOT NULL,
    details TEXT NOT NULL,
    actor TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id),
    evidence_file_id TEXT NOT NULL REFERENCES evidence_files(id),
    source_type TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    target TEXT NOT NULL,
    summary TEXT NOT NULL,
    raw_timestamp TEXT,
    detected_format TEXT NOT NULL,
    utc_timestamp_iso TEXT,
    ist_timestamp_iso TEXT,
    adjusted_utc_timestamp_iso TEXT,
    adjusted_ist_timestamp_iso TEXT,
    anomaly_flags TEXT NOT NULL,
    raw_payload TEXT NOT NULL,
    source_locator TEXT
);

CREATE TABLE IF NOT EXISTS case_time_settings (
    case_id TEXT PRIMARY KEY NOT NULL REFERENCES cases(id),
    clock_skew_offset_seconds INTEGER NOT NULL DEFAULT 0,
    anchor_note TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovered_artifacts (
    id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id),
    evidence_file_id TEXT NOT NULL REFERENCES evidence_files(id),
    source_table_hint TEXT,
    carved_text TEXT NOT NULL,
    extracted_timestamps_json TEXT NOT NULL,
    extracted_iocs_json TEXT NOT NULL,
    byte_offset INTEGER NOT NULL CHECK (byte_offset >= 0),
    confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    recovered_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS apk_analyses (
    id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id),
    evidence_file_id TEXT NOT NULL UNIQUE REFERENCES evidence_files(id),
    package_name TEXT,
    app_name TEXT,
    version_name TEXT,
    min_sdk INTEGER,
    target_sdk INTEGER,
    cert_sha256 TEXT,
    cert_issuer TEXT,
    cert_subject TEXT,
    certificates_json TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    high_risk_permissions_json TEXT NOT NULL,
    exported_components_json TEXT NOT NULL,
    extracted_iocs_json TEXT NOT NULL,
    deobfuscated_iocs_json TEXT NOT NULL,
    bundled_iocs_json TEXT NOT NULL DEFAULT '[]',
    bundled_deobfuscated_iocs_json TEXT NOT NULL DEFAULT '[]',
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_breakdown_json TEXT NOT NULL,
    warnings_json TEXT NOT NULL,
    analyzed_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS recovered_case_evidence
    ON recovered_artifacts (case_id, evidence_file_id, byte_offset);
CREATE INDEX IF NOT EXISTS apk_case_evidence
    ON apk_analyses (case_id, evidence_file_id);

CREATE INDEX IF NOT EXISTS timeline_case_time
    ON timeline_events (case_id, utc_timestamp_iso, id);
CREATE INDEX IF NOT EXISTS timeline_evidence_stream_time
    ON timeline_events (evidence_file_id, source_type, utc_timestamp_iso, id);

CREATE INDEX IF NOT EXISTS evidence_case_time
    ON evidence_files (case_id, uploaded_at_utc);
CREATE INDEX IF NOT EXISTS audit_case_time
    ON audit_logs (case_id, timestamp_utc);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path

    def initialize(self) -> None:
        try:
            self.path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            pass
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(f"BEGIN IMMEDIATE;\n{SCHEMA}\nCOMMIT;")
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(timeline_events)")
            }
            if "source_locator" not in columns:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    connection.execute("ALTER TABLE timeline_events ADD COLUMN source_locator TEXT")
                    connection.execute("COMMIT")
                except Exception:
                    connection.execute("ROLLBACK")
                    raise
            apk_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(apk_analyses)")
            }
            missing_apk_columns = [
                column for column in ("bundled_iocs_json", "bundled_deobfuscated_iocs_json")
                if column not in apk_columns
            ]
            if missing_apk_columns:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    for column in missing_apk_columns:
                        connection.execute(
                            f"ALTER TABLE apk_analyses ADD COLUMN {column} TEXT NOT NULL DEFAULT '[]'"
                        )
                    connection.execute("COMMIT")
                except Exception:
                    connection.execute("ROLLBACK")
                    raise

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA synchronous = FULL")
            yield connection
        finally:
            connection.close()

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        with self.connect() as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
