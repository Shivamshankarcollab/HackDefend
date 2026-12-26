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
