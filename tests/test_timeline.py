import sqlite3
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.timeline_models import SourceType, uses_phone_clock


TIMELINE_FILES = ("sms_calls.db", "dns_logs.csv", "logcat.txt", "filesystem_meta.json")


def set_skew(client, case_path, offset):
    response = client.post(case_path + "/clock-skew", json={
        "clock_skew_offset_seconds": offset, "anchor_note": "Fixture clock", "actor": "Test runner",
    })
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize("set_before_parse", [False, True])
def test_phone_clock_skew(client, case_path, upload_samples, set_before_parse):
    upload_samples(*TIMELINE_FILES)
    if set_before_parse:
        assert set_skew(client, case_path, -300)["adjusted_events"] == 0
    parsed = client.post(case_path + "/parse-timeline", json={"fallback_year": 2025}).json()
    assert parsed["parsed_events"] == 13
    if not set_before_parse:
        assert set_skew(client, case_path, -300)["adjusted_events"] == 8

    events = client.get(case_path + "/timeline", params={"use_adjusted": True}).json()
    assert {event["source_type"] for event in events if event["adjusted_utc_timestamp_iso"]} == {
        "sms", "call_log", "logcat",
    }
    for event in events:
        original = datetime.fromisoformat(event["utc_timestamp_iso"])
        if event["source_type"] in {"dns_log", "filesystem"}:
            assert event["adjusted_utc_timestamp_iso"] is None
            assert event["adjusted_ist_timestamp_iso"] is None
        else:
            corrected = original - timedelta(minutes=5)
            assert datetime.fromisoformat(event["adjusted_utc_timestamp_iso"]) == corrected
            assert datetime.fromisoformat(event["adjusted_ist_timestamp_iso"]) == corrected

    dns_event = next(item for item in events if item["source_type"] == "dns_log")
    bounds = {"start_utc": dns_event["utc_timestamp_iso"], "end_utc": dns_event["utc_timestamp_iso"]}
    assert client.get(case_path + "/timeline", params={
        "source_type": "dns_log", "use_adjusted": True, **bounds,
    }).json() == [dns_event]

    assert client.post(case_path + "/carve-deleted").json()["timeline_events_added"] == 2
    carved = client.get(case_path + "/timeline", params={"source_type": "sqlite_carved"}).json()
    assert len(carved) == 2 and all(event["adjusted_utc_timestamp_iso"] for event in carved)
    assert set_skew(client, case_path, -120)["adjusted_events"] == 10
    assert set_skew(client, case_path, 0)["adjusted_events"] == 0
    original_events = {event["id"]: event for event in events}
    for event in client.get(case_path + "/timeline").json():
        assert event["adjusted_utc_timestamp_iso"] is None
        if event["id"] in original_events:
            original = original_events[event["id"]]
            assert event["raw_timestamp"] == original["raw_timestamp"]
            assert event["utc_timestamp_iso"] == original["utc_timestamp_iso"]


@pytest.mark.parametrize("source, hint, eligible", [
    (SourceType.SQLITE_CARVED, "SMS", True),
    (SourceType.SQLITE_CARVED, None, False),
    (SourceType.SQLITE_CARVED, "dns", False),
    (SourceType.NETWORK_LOG, None, False),
    (SourceType.GENERIC_JSON, None, False),
    (SourceType.BROWSER, None, True),
])
def test_phone_clock_provenance_policy(source, hint, eligible):
    assert uses_phone_clock(source, hint) == eligible


def test_startup_clears_preexisting_external_adjustments(client, case_path, upload_samples, tmp_path):
    upload_samples("dns_logs.csv", "sms_calls.db")
    assert client.post(case_path + "/parse-timeline").status_code == 200
    assert set_skew(client, case_path, -300)["adjusted_events"] == 4
    with sqlite3.connect(tmp_path / "forensics.db") as connection:
        connection.execute("""
            UPDATE timeline_events
            SET adjusted_utc_timestamp_iso = utc_timestamp_iso,
                adjusted_ist_timestamp_iso = ist_timestamp_iso
            WHERE source_type = 'dns_log'
        """)
    with TestClient(app) as restarted:
        results = restarted.get(case_path + "/timeline", params={"use_adjusted": True}).json()
    assert all(item["adjusted_utc_timestamp_iso"] is None for item in results if item["source_type"] == "dns_log")
    assert all(item["adjusted_utc_timestamp_iso"] for item in results if item["source_type"] == "sms")


def test_source_locator_saved_and_returned(client, case_path, upload_samples, tmp_path):
    upload_samples(*TIMELINE_FILES)
    jsonl = (
        '\n'
        '{"timestamp": "2025-07-16T08:30:00Z", "summary": "first"}\n'
        '\n'
        '{"timestamp": "2025-07-16T08:31:00Z", "summary": "second"}\n'
    )
    client.post(case_path + "/upload", files={"files": ("events.jsonl", jsonl.encode(), "application/octet-stream")})
    assert client.post(case_path + "/parse-timeline", json={"fallback_year": 2025}).json()["parsed_events"] == 15
    assert client.post(case_path + "/carve-deleted").json()["timeline_events_added"] == 2

    events = client.get(case_path + "/timeline").json()
    by_source = {}
    for event in events:
        by_source.setdefault(event["source_type"], []).append(event["source_locator"])
    assert by_source["sms"] == ["sms:rowid:1", "sms:rowid:2"]
    assert by_source["call_log"] == ["calls:rowid:1", "calls:rowid:2"]
    assert by_source["dns_log"] == ["line:2", "line:3", "line:4"]
    assert by_source["logcat"] == ["line:2", "line:3", "line:4", "line:5"]
    assert by_source["filesystem"] == ["record:2", "record:1"]
    assert by_source["generic_json"] == ["line:2", "line:4"]
    assert all(locator and locator.startswith("sms:offset:") for locator in by_source["sqlite_carved"])
    filesystem_targets = {event["source_locator"]: event["target"] for event in events if event["source_type"] == "filesystem"}
    assert filesystem_targets == {
        "record:1": "/storage/emulated/0/Download/invoice.pdf",
        "record:2": "/data/user/0/com.example.store/files/state.json",
    }

    ids_before = {event["id"] for event in events}
    assert client.post(case_path + "/parse-timeline", json={"fallback_year": 2025}).status_code == 200
    assert {event["id"] for event in client.get(case_path + "/timeline").json()} == ids_before

    with sqlite3.connect(tmp_path / "forensics.db") as connection:
        rows = connection.execute("SELECT source_locator FROM timeline_events").fetchall()
    assert len(rows) == 17 and all(row[0] for row in rows)


def test_source_locator_migration_from_legacy_schema(monkeypatch, tmp_path):
    legacy_db = tmp_path / "forensics.db"
    monkeypatch.setenv("FORENSICS_DATA_DIR", str(tmp_path))
    with sqlite3.connect(legacy_db) as connection:
        connection.execute(
            """
            CREATE TABLE timeline_events (
                id TEXT PRIMARY KEY NOT NULL,
                case_id TEXT NOT NULL,
                evidence_file_id TEXT NOT NULL,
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
                raw_payload TEXT NOT NULL
            )
            """
        )
    with TestClient(app) as client:
        assert client.get("/api/cases").status_code == 200
    with sqlite3.connect(legacy_db) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(timeline_events)")}
    assert "source_locator" in columns
