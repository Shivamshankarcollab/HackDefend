import hashlib


def test_api_title(client):
    assert client.get("/openapi.json").json()["info"]["title"] == "HackDefend"
    assert "<title>HackDefend - Swagger UI</title>" in client.get("/docs").text


def test_upload_and_verification(client, case_path, upload_samples, sample_dump, tmp_path):
    assert client.get("/api/cases").json()[0]["id"] == case_path.rsplit("/", 1)[-1]
    files = upload_samples("sms_calls.db", "sms_calls.db")
    digest = hashlib.sha256((sample_dump / "sms_calls.db").read_bytes()).hexdigest()
    assert len({item["stored_path"] for item in files}) == 2
    assert {item["sha256_hash"] for item in files} == {digest}
    assert client.get(case_path + "/evidence").json() == files
    assert client.post(case_path + "/verify-integrity").json()["verified_files"] == 2

    (tmp_path / "storage" / files[1]["stored_path"]).unlink()
    report = client.post(case_path + "/verify-integrity").json()
    assert report["tampered_files"] == 1
    assert report["files"][1]["issue"] == "FILE_MISSING"
    entries = client.get(case_path + "/audit-logs").json()
    assert [entry["action"] for entry in entries] == [
        "CASE_CREATED", "FILE_UPLOADED", "FILE_UPLOADED", "INTEGRITY_CHECK_PASSED",
        "INTEGRITY_CHECK_FAILED",
    ]
