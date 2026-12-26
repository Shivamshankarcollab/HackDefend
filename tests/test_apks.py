import base64
from pathlib import Path
from zipfile import ZipFile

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


def test_manifest_addresses_are_scanned(client, case_path, tmp_path):
    encoded = base64.b64encode(b"http://manifest-b64.evil-ops.net/beacon").decode()
    manifest = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.example.app" android:versionName="1.2.3.4" android:versionCode="4">
    <application android:label="Manifest Scan Test">
        <meta-data android:name="endpoint" android:value="https://manifest-meta.evil-ops.net/api"/>
        <meta-data android:name="encoded" android:value="{encoded}"/>
        <activity android:name="org.example.app.MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW"/>
                <data android:scheme="https" android:host="*.manifest-host.evil-ops.net"/>
            </intent-filter>
        </activity>
    </application>
</manifest>
"""
    apk_path = tmp_path / "manifest_iocs.apk"
    with ZipFile(apk_path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
    with apk_path.open("rb") as stream:
        upload = client.post(case_path + "/upload", files={"files": (apk_path.name, stream, "application/octet-stream")})
    assert upload.status_code == 201, upload.text
    report = client.post(case_path + "/analyze-apks").json()
    analysis, = report["analyses"]
    plain_values = {(item["ioc_type"], item["value"]) for item in analysis["extracted_iocs"]}
    decoded_values = {(item["ioc_type"], item["decoded_value"]) for item in analysis["deobfuscated_iocs"]}
    assert ("url", "https://manifest-meta.evil-ops.net/api") in plain_values
    assert ("domain", "manifest-meta.evil-ops.net") in plain_values
    assert ("domain", "manifest-host.evil-ops.net") in plain_values
    assert ("domain", "org.example.app") not in plain_values
    assert ("ip", "1.2.3.4") not in plain_values
    assert ("url", "http://manifest-b64.evil-ops.net/beacon") in decoded_values
    assert all(item["source_file"] == "AndroidManifest.xml" for item in analysis["extracted_iocs"])
    assert all(item["source_file"] == "AndroidManifest.xml" for item in analysis["deobfuscated_iocs"])
    assert all("C2" not in reason["reason"] and "contacted" not in reason["reason"].lower()
               for reason in analysis["risk_breakdown"])


def test_binary_media_skipped_and_bundled_addresses_isolated(client, case_path, tmp_path):
    def make_apk(filename: str, package: str):
        manifest = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">
    <application android:label="{package}"/>
</manifest>
"""
        encoded = base64.b64encode(b"https://bundled-b64.example.org/list").decode()
        path = tmp_path / filename
        with ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
            archive.writestr("res/icon.png", b"\x89PNG\r\n\x1a\nrnl.rc http://image-noise.example.org/a")
            archive.writestr("res/photo.webp", b"RIFFxxxxWEBP c.id x.wa")
            archive.writestr("assets/sound.mp3", b"ID3 fake.de audio.net")
            archive.writestr("assets/rules.json", f'{{"domains": ["shared-rule.example.org"], "b64": "{encoded}"}}'.encode())
        return path

    apk_a = make_apk("app_a.apk", "org.test.appa")
    apk_b = make_apk("app_b.apk", "org.test.appb")
    files = []
    for path in (apk_a, apk_b):
        files.append(("files", (path.name, path.read_bytes(), "application/octet-stream")))
    upload = client.post(case_path + "/upload", files=files)
    assert upload.status_code == 201, upload.text
    report = client.post(case_path + "/analyze-apks").json()
    assert report["analyzed_count"] == 2
    for analysis in report["analyses"]:
        assert analysis["extracted_iocs"] == []
        assert analysis["deobfuscated_iocs"] == []
        assert analysis["risk_score"] == 0
        bundled = {(item["ioc_type"], item["value"], item["source_file"]) for item in analysis["bundled_iocs"]}
        assert ("domain", "shared-rule.example.org", "assets/rules.json") in bundled
        assert not any("image-noise" in item["value"] or item["value"] in {"rnl.rc", "c.id", "x.wa", "fake.de", "audio.net"}
                       for item in analysis["bundled_iocs"])
        bundled_dec = {(item["decoded_value"], item["source_file"]) for item in analysis["bundled_deobfuscated_iocs"]}
        assert ("https://bundled-b64.example.org/list", "assets/rules.json") in bundled_dec
    attribution = client.get(case_path + "/apk-attribution").json()
    assert attribution["links"] == []
    assert attribution["clusters"] == []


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
    code_domains = sorted({
        item["value"] for item in analysis["extracted_iocs"] if item["ioc_type"] == "domain"
    } | {
        item["decoded_value"] for item in analysis["deobfuscated_iocs"] if item["ioc_type"] == "domain"
    })
    bundled_domains = sorted({
        item["value"] for item in analysis["bundled_iocs"] if item["ioc_type"] == "domain"
    } | {
        item["decoded_value"] for item in analysis["bundled_deobfuscated_iocs"] if item["ioc_type"] == "domain"
    })
    all_domains = sorted(set(code_domains) | set(bundled_domains))
    certs = [cert["sha256"] for cert in analysis["certificates"]]
    assert all(item["source_file"] for item in analysis["extracted_iocs"] + analysis["bundled_iocs"])
    assert all(item["source_file"] for item in analysis["deobfuscated_iocs"] + analysis["bundled_deobfuscated_iocs"])
    print(
        f"{apk_path.name}: analyzed; fallback={'yes' if fallbacks else 'no'}; "
        f"package={analysis['package_name']}; "
        f"permissions={len(analysis['permissions'])}; "
        f"cert_sha256={certs}; "
        f"code_manifest_domains={len(code_domains)} {code_domains}; "
        f"bundled_domains={len(bundled_domains)}; "
        f"total_unique_domains={len(all_domains)}; "
        f"risk_score={analysis['risk_score']}; "
        f"warnings={analysis['warnings']}"
    )
    assert analysis["package_name"]
    assert not fallbacks, f"Fallback parser used for {apk_path.name}: {fallbacks}"
