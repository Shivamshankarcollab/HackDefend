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
    assert story["bundled_matched_domains"] == []

    # Timeline steps are strictly chronological and exclude static app facts.
    stages_in_order = [step["stage"] for step in story["steps"]]
    assert stages_in_order == [
        "sms_link",
        "app_install",
        "dns_lookup",
        "app_launch",
        "later_otp",
        "data_transmission",
    ]
    assert "apk_permissions" not in stages_in_order
    timed = [step["timestamp_utc"] for step in story["steps"] if step["timestamp_utc"]]
    assert timed == sorted(timed)

    steps = {step["stage"]: step for step in story["steps"]}
    assert steps["sms_link"]["status"] == "recorded"
    assert steps["sms_link"]["source_file"] == "sms_calls.db"
    assert steps["sms_link"]["source_locator"] == "sms:rowid:1"
    assert steps["sms_link"]["matched_domain"] == "sync-update.demo-lab.example"
    assert steps["sms_link"]["address_origin"] == "code or manifest"
    assert steps["sms_link"]["raw_payload"] is not None

    assert steps["app_install"]["status"] == "recorded"
    assert steps["app_install"]["source_file"] == "logcat.txt"
    assert steps["app_install"]["source_locator"] == "line:2"
    assert steps["app_install"]["match_basis"] == "package name only"

    assert steps["dns_lookup"]["status"] == "recorded"
    assert steps["dns_lookup"]["source_file"] == "dns_logs.csv"
    assert steps["dns_lookup"]["source_locator"] == "line:3"

    assert steps["app_launch"]["status"] == "recorded"
    assert steps["app_launch"]["match_basis"] == "package name only"

    assert steps["later_otp"]["status"] == "recovered"
    assert steps["later_otp"]["source_file"] == "sms_calls.db"
    assert steps["later_otp"]["source_locator"].startswith("sms:offset:")

    assert steps["data_transmission"]["status"] == "not confirmed"
    assert steps["data_transmission"]["source_file"] is None

    # App facts are in a separate section.
    bank_fact = next(f for f in story["app_facts"] if f["package_name"] == "test.forensics.bankupdate")
    assert bank_fact["source_file"] == "FakeBank_Update.apk"
    assert bank_fact["source_locator"] == "AndroidManifest.xml"
    assert bank_fact["match_basis"] == "package name only"
    assert "android.permission.READ_SMS" in bank_fact["permissions"]
    assert bank_fact["trusted"] is True

    print("\nATTACK STORY:")
    print(json.dumps(story, indent=2))


def test_attack_story_package_name_and_hash_match(client, case_path, sample_dump):
    apk_bytes = (sample_dump / "FakeBank_Update.apk").read_bytes()
    upload = client.post(case_path + "/upload", files=[
        ("files", ("FakeBank_Update.apk", apk_bytes, "application/octet-stream")),
    ]).json()
    apk_hash = upload[0]["sha256_hash"]
    logcat = (
        "--------- beginning of main\n"
        f"07-16 08:05:00.000  1102  1140 I PackageManager: "
        f"Installed test.forensics.bankupdate sha256={apk_hash}\n"
    ).encode("utf-8")
    client.post(case_path + "/upload", files=[
        ("files", ("logcat.txt", logcat, "text/plain")),
    ])
    assert client.post(case_path + "/parse-timeline", json={"fallback_year": 2025}).status_code == 200
    assert client.post(case_path + "/analyze-apks").status_code == 200

    story = client.get(case_path + "/attack-story").json()
    install = next(step for step in story["steps"] if step["stage"] == "app_install")
    assert install["match_basis"] == "package name and hash"
    fact = story["app_facts"][0]
    assert fact["match_basis"] == "package name and hash"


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
    assert steps["later_otp"]["status"] == "recovered"
    assert steps["later_otp"]["trusted"] is False
    assert steps["dns_lookup"]["trusted"] is True


def test_attack_story_empty_case_is_all_not_confirmed(client, case_path):
    story = client.get(case_path + "/attack-story").json()
    assert len(story["steps"]) == 6
    assert story["app_facts"] == []
    assert all(step["status"] == "not confirmed" for step in story["steps"])
    assert story["matched_packages"] == []
    assert story["matched_domains"] == []
    assert story["trusted"] is True


def test_attack_story_shows_bundled_data_match_without_raising_risk(client, case_path, tmp_path):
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
    analyzed = client.post(case_path + "/analyze-apks").json()
    assert analyzed["analyses"][0]["risk_score"] == 0

    story = client.get(case_path + "/attack-story").json()
    assert story["bundled_matched_domains"] == ["bundled-only.example.org"]
    assert story["matched_domains"] == []
    dns_step = next(step for step in story["steps"] if step["stage"] == "dns_lookup")
    assert dns_step["status"] == "recorded"
    assert dns_step["address_origin"] == "found in bundled data"
    assert "found in bundled data" in dns_step["details"]
    assert story["app_facts"][0]["bundled_matched_domains"] == ["bundled-only.example.org"]
    assert story["app_facts"][0]["risk_score"] == 0
