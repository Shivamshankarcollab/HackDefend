import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from streamlit.testing.v1 import AppTest

from app.main import app


FRONTEND_APP = Path(__file__).resolve().parents[1] / "frontend" / "app.py"
REAL_APK_DIR = Path(__file__).resolve().parents[1] / "sample_data" / "real_apks"
PAGES = ["Attack Story", "Create Case & Upload", "Timeline", "APK Findings", "Link Graph"]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def collect_visible_text(at: AppTest) -> str:
    parts: list[str] = []
    for attr in ("markdown", "success", "error", "warning", "info", "caption", "text", "code", "title", "header", "subheader"):
        for item in getattr(at, attr, ()):
            parts.append(str(getattr(item, "value", item)))
    return "\n".join(parts)


def assert_clean_page(at: AppTest) -> str:
    assert not at.exception, [str(e.value) for e in at.exception]
    text = collect_visible_text(at)
    assert "DeltaGenerator" not in text, f"DeltaGenerator leaked into UI: {text[:500]}"
    return text


@pytest.fixture
def live_api_url(monkeypatch, tmp_path):
    monkeypatch.setenv("FORENSICS_DATA_DIR", str(tmp_path))
    port = free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            if httpx.get(f"{url}/api/cases", timeout=1.0).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=5)
        raise RuntimeError("Test uvicorn server did not start in time")
    yield url
    server.should_exit = True
    thread.join(timeout=5)


def test_all_pages_and_action_buttons(monkeypatch, live_api_url, sample_dump):
    monkeypatch.setenv("HACKDEFEND_API_URL", live_api_url)
    created = httpx.post(f"{live_api_url}/api/cases", json={
        "name": "UI Smoke Case",
        "investigator_name": "UI Tester",
    }).json()
    case_id = created["id"]
    files = [
        ("files", (name, (sample_dump / name).read_bytes(), "application/octet-stream"))
        for name in ("sms_calls.db", "dns_logs.csv", "logcat.txt", "filesystem_meta.json", "FakeBank_Update.apk", "System_Helper.apk")
    ]
    assert httpx.post(f"{live_api_url}/api/cases/{case_id}/upload", files=files).status_code == 201

    at = AppTest.from_file(str(FRONTEND_APP), default_timeout=30)
    at.run()
    assert_clean_page(at)

    # Navigate to Create Case & Upload and click every action button.
    at.sidebar.radio[0].set_value("Create Case & Upload").run()
    assert_clean_page(at)
    for label in ("Parse timeline", "Recover deleted SQLite rows", "Analyze APKs", "Verify file hashes", "Apply clock skew"):
        button = next(b for b in at.button if b.label == label)
        button.click().run()
        text = assert_clean_page(at)
        assert label != "Parse timeline" or "Parsed 13 events" in text

    # Open every remaining page and verify clean rendering.
    for page in PAGES:
        at.sidebar.radio[0].set_value(page).run()
        text = assert_clean_page(at)
        if page == "Attack Story":
            assert "sms_calls.db" in text
            assert "App facts" in text
        elif page == "APK Findings":
            assert "test.forensics.bankupdate" in text


def test_apk_only_case_timeline_message(monkeypatch, live_api_url, sample_dump):
    monkeypatch.setenv("HACKDEFEND_API_URL", live_api_url)
    real_apks = sorted(REAL_APK_DIR.glob("*.apk"))
    apk_path = real_apks[0] if real_apks else (sample_dump / "FakeBank_Update.apk")

    created = httpx.post(f"{live_api_url}/api/cases", json={
        "name": "APK Only Case",
        "investigator_name": "UI Tester",
    }).json()
    case_id = created["id"]
    assert httpx.post(
        f"{live_api_url}/api/cases/{case_id}/upload",
        files=[("files", (apk_path.name, apk_path.read_bytes(), "application/octet-stream"))],
    ).status_code == 201

    at = AppTest.from_file(str(FRONTEND_APP), default_timeout=30)
    at.run()
    at.sidebar.radio[0].set_value("Create Case & Upload").run()
    assert_clean_page(at)

    next(b for b in at.button if b.label == "Parse timeline").click().run()
    text = assert_clean_page(at)
    assert "only APK files" in text
    assert "Analyze APKs" in text

    next(b for b in at.button if b.label == "Analyze APKs").click().run()
    assert_clean_page(at)

    at.sidebar.radio[0].set_value("APK Findings").run()
    findings_text = assert_clean_page(at)
    assert "Risk score" in findings_text
    if apk_path.name == "com.dosse.speedtest_9.apk":
        assert "com.dosse.speedtest" in findings_text
