import json
from zipfile import ZipFile


ALL_SAMPLES = (
    "sms_calls.db",
    "dns_logs.csv",
    "logcat.txt",
    "filesystem_meta.json",
    "FakeBank_Update.apk",
    "System_Helper.apk",
)


def test_attack_story_full_synthetic_case(client, case_path, upload_samples):
    upload_samples(*ALL_SAMPLES)
    assert client.post(case_path + "/parse-timeline", json={"fallback_year": 2025}).json()["parsed_events"] == 13
    assert client.post(case_path + "/clock-skew", json={
        "clock_skew_offset_seconds": -300,
        "anchor_note": "Matched against DNS server log",
        "actor": "Test runner",
    }).status_code == 200
    assert client.post(case_path + "/carve-deleted").json()["timeline_events_added"] == 2
    assert client.post(case_path + "/analyze-apks").json()["analyzed_count"] == 2

    response = client.get(case_path + "/attack-story")
    assert response.status_code == 200, response.text
    story = response.json()
    assert story["trusted"] is True
    assert story["matched_packages"] == ["test.forensics.bankupdate"]
    assert story["matched_domains"] == ["sync-update.demo-lab.example"]

    steps = {step["stage"]: step for step in story["steps"]}
    assert steps["sms_link"]["status"] == "recorded"
    assert steps["sms_link"]["source_file"] == "sms_calls.db"
    assert steps["sms_link"]["source_locator"] == "sms:rowid:1"
    assert steps["sms_link"]["matched_domain"] == "sync-update.demo-lab.example"
    assert steps["sms_link"]["timestamp_utc"] == "2025-07-16T08:00:00.000000Z"

    assert steps["dns_lookup"]["status"] == "recorded"
    assert steps["dns_lookup"]["source_file"] == "dns_logs.csv"
    assert steps["dns_lookup"]["source_locator"] == "line:3"
    assert steps["dns_lookup"]["matched_domain"] == "sync-update.demo-lab.example"

    assert steps["app_install"]["status"] == "recorded"
    assert steps["app_install"]["source_file"] == "logcat.txt"
    assert steps["app_install"]["source_locator"] == "line:2"
    assert steps["app_install"]["matched_package"] == "test.forensics.bankupdate"

    assert steps["app_launch"]["status"] == "recorded"
    assert steps["app_launch"]["source_file"] == "logcat.txt"
    assert steps["app_launch"]["source_locator"] == "line:3"
    assert steps["app_launch"]["matched_package"] == "test.forensics.bankupdate"

    assert steps["apk_permissions"]["status"] == "recorded"
    assert steps["apk_permissions"]["source_file"] == "FakeBank_Update.apk"
    assert steps["apk_permissions"]["source_locator"] == "AndroidManifest.xml"
    assert steps["apk_permissions"]["matched_package"] == "test.forensics.bankupdate"

    assert steps["later_otp"]["status"] == "recorded"
    assert steps["later_otp"]["source_file"] == "sms_calls.db"
    assert steps["later_otp"]["source_locator"].startswith("sms:offset:")

    assert steps["data_transmission"]["status"] == "not confirmed"
    assert steps["data_transmission"]["source_file"] is None
    assert steps["data_transmission"]["source_locator"] is None

    print("\nATTACK STORY:")
    print(json.dumps(story, indent=2))


def test_attack_story_marks_tampered_evidence_untrusted(client, case_path, upload_samples, tmp_path):
    evidence = upload_samples(*ALL_SAMPLES)
    db_file = next(item for item in evidence if item["original_filename"] == "sms_calls.db")
    assert client.post(case_path + "/parse-timeline", json={"fallback_year": 2025}).status_code == 200
    assert client.post(case_path + "/carve-deleted").status_code == 200
    assert client.post(case_path + "/analyze-apks").status_code == 200

    db_path = tmp_path / "storage" / db_file["stored_path"]
    db_path.chmod(0o600)
    db_path.write_bytes(db_path.read_bytes() + b"\x00")
    assert client.post(case_path + "/verify-integrity").json()["tampered_files"] == 1

    story = client.get(case_path + "/attack-story").json()
    assert story["trusted"] is False
    steps = {step["stage"]: step for step in story["steps"]}
    assert steps["sms_link"]["trusted"] is False
    assert steps["later_otp"]["trusted"] is False
    assert steps["dns_lookup"]["trusted"] is True


def test_attack_story_empty_case_is_all_not_confirmed(client, case_path):
    story = client.get(case_path + "/attack-story").json()
    assert len(story["steps"]) == 7
    assert all(step["status"] == "not confirmed" for step in story["steps"])
    assert story["matched_packages"] == []
    assert story["matched_domains"] == []
    assert story["trusted"] is True


def test_attack_story_ignores_bundled_data_domains(client, case_path, tmp_path):
    manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.test.bundledonly">
    <application android:label="BundledOnly"/>
</manifest>
"""
    apk_path = tmp_path / "bundled.apk"
    with ZipFile(apk_path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
        archive.writestr("assets/list.json", b'["bundled-only.example.org"]')
    dns = b"timestamp,qname\n2025-07-16T08:04:00Z,bundled-only.example.org\n"
    client.post(case_path + "/upload", files=[
        ("files", ("bundled.apk", apk_path.read_bytes(), "application/octet-stream")),
        ("files", ("dns_logs.csv", dns, "text/csv")),
    ])
    assert client.post(case_path + "/parse-timeline").status_code == 200
    assert client.post(case_path + "/analyze-apks").status_code == 200

    story = client.get(case_path + "/attack-story").json()
    steps = {step["stage"]: step for step in story["steps"]}
    assert steps["dns_lookup"]["status"] == "not confirmed"
