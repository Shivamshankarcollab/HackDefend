import pytest


def alter_evidence(tmp_path, evidence):
    path = tmp_path / "storage" / evidence["stored_path"]
    path.chmod(0o600)
    original = path.read_bytes()
    path.write_bytes(original + b"\x00")
    return path, original


@pytest.mark.parametrize("verification_path", ["explicit", "snapshot"])
def test_all_derived_results_follow_evidence_integrity(
    client, case_path, upload_samples, tmp_path, verification_path
):
    database, bank, helper = upload_samples("sms_calls.db", "FakeBank_Update.apk", "System_Helper.apk")
    assert client.post(case_path + "/parse-timeline").json()["parsed_events"] == 4
    assert client.post(case_path + "/carve-deleted").json()["recovered_count"] == 2
    assert client.post(case_path + "/analyze-apks").json()["analyzed_count"] == 2

    db_path, db_bytes = alter_evidence(tmp_path, database)
    bank_path, bank_bytes = alter_evidence(tmp_path, bank)
    if verification_path == "explicit":
        assert client.post(case_path + "/verify-integrity").json()["tampered_files"] == 2
    else:
        parse = client.post(case_path + "/parse-timeline").json()
        assert parse["files"][0]["issue"] == "HASH_OR_SIZE_MISMATCH"
        assert parse["files"][0]["trusted"] is False
        analysis = client.post(case_path + "/analyze-apks").json()
        assert analysis["analyzed_count"] == 1
        failed = next(file for file in analysis["files"] if file["evidence_file_id"] == bank["id"])
        assert failed["issue"] == "HASH_OR_SIZE_MISMATCH"
        assert failed["trusted"] is False

    for suffix, count in (("/timeline", 6), ("/recovered", 2)):
        rows = client.get(case_path + suffix).json()
        assert len(rows) == count
        assert all(row["trusted"] is False and row["evidence_integrity_status"] == "TAMPERED" for row in rows)
    anomalies = client.get(case_path + "/time-anomalies").json()
    assert anomalies["trusted"] is False
    assert anomalies["untrusted_events"] == 6

    apks = {row["evidence_file_id"]: row for row in client.get(case_path + "/apks").json()}
    assert apks[bank["id"]]["trusted"] is False
    assert apks[bank["id"]]["evidence_integrity_status"] == "TAMPERED"
    assert apks[helper["id"]]["trusted"] is True
    graph = client.get(case_path + "/apk-attribution").json()
    assert {node["evidence_file_id"]: node["trusted"] for node in graph["nodes"]} == {
        bank["id"]: False, helper["id"]: True,
    }
    assert graph["links"][0]["trusted"] is False
    assert graph["clusters"][0]["trusted"] is False

    db_path.write_bytes(db_bytes)
    bank_path.write_bytes(bank_bytes)
    assert client.get(case_path + "/time-anomalies").json()["trusted"] is False
    assert client.post(case_path + "/verify-integrity").json()["verified_files"] == 3
    assert client.get(case_path + "/time-anomalies").json()["trusted"] is True
    assert client.get(case_path + "/apk-attribution").json()["links"][0]["trusted"] is True
