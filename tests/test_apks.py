from pathlib import Path

import pytest


REAL_APK_DIR = Path(__file__).resolve().parents[1] / "sample_data" / "real_apks"
REAL_APKS = sorted(path for path in REAL_APK_DIR.rglob("*") if path.is_file() and path.suffix.lower() == ".apk")


def test_generated_apk_analysis(client, case_path, upload_samples):
    upload_samples("FakeBank_Update.apk", "System_Helper.apk")
    result = client.post(case_path + "/analyze-apks")
    assert result.status_code == 200, result.text
    data = result.json()
    assert data["analyzed_count"] == 2
    apks = client.get(case_path + "/apks").json()
    assert len(apks) == 2
    for apk in apks:
        assert apk["warnings"] == ["MANIFEST_TEXT_XML_FALLBACK"]
        print(f'Synthetic {apk["app_name"]}: warnings={apk["warnings"]}')
        assert apk["risk_score"] == min(100, sum(reason["points"] for reason in apk["risk_breakdown"]))
        assert apk["trusted"] is True
    assert any(indicator["encoding_type"] == "base64" for apk in apks for indicator in apk["deobfuscated_iocs"])
    attribution = client.get(case_path + "/apk-attribution").json()
    assert len(attribution["clusters"]) == 1
    link, = attribution["links"]
    assert link["shared_cert_sha256"]
    assert link["shared_iocs"]
    assert link["trusted"] is True


def test_truncated_apk_is_reported(client, case_path, sample_dump):
    truncated = (sample_dump / "FakeBank_Update.apk").read_bytes()[:8]
    upload = client.post(case_path + "/upload", files={
        "files": ("FakeBank_Update.apk", truncated, "application/octet-stream"),
    })
    assert upload.status_code == 201
    report = client.post(case_path + "/analyze-apks").json()
    assert report["analyzed_count"] == 0
    failure, = report["files"]
    assert failure["status"] == "SKIPPED"
    assert failure["issue"] == "INVALID_OR_UNREADABLE_APK_ZIP"
    print(f'Synthetic truncated APK: {failure["issue"]}')


@pytest.mark.parametrize(
    "apk_path",
    REAL_APKS or [pytest.param(None, marks=pytest.mark.skip(reason="No APK files in sample_data/real_apks/"))],
    ids=lambda path: path.name if path is not None else "no-real-apks",
)
def test_real_apk_analysis(client, case_path, apk_path):
    with apk_path.open("rb") as stream:
        upload = client.post(case_path + "/upload", files={"files": (apk_path.name, stream, "application/octet-stream")})
    assert upload.status_code == 201, upload.text
    response = client.post(case_path + "/analyze-apks")
    assert response.status_code == 200, response.text
    report = response.json()
    file, = report["files"]
    if file["status"] != "COMPLETED":
        print(f"{apk_path.name}: failed ({file['issue']}); fallback usage unavailable")
        pytest.fail(file["issue"])
    analysis, = report["analyses"]
    fallbacks = [warning for warning in analysis["warnings"] if "FALLBACK" in warning]
    print(f"{apk_path.name}: analyzed; fallback={'yes' if fallbacks else 'no'}; warnings={analysis['warnings']}")
    assert analysis["package_name"]
