from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from sample_data.generate_sample_dump import main as generate_sample_dump


@pytest.fixture(scope="session")
def sample_dump(tmp_path_factory) -> Path:
    output = tmp_path_factory.mktemp("sample-dump")
    generate_sample_dump(output)
    return output


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("FORENSICS_DATA_DIR", str(tmp_path))
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def case_path(client):
    response = client.post("/api/cases", json={"name": "Test case", "investigator_name": "Test runner"})
    assert response.status_code == 201, response.text
    return "/api/cases/" + response.json()["id"]


@pytest.fixture
def upload_samples(client, case_path, sample_dump):
    def upload(*names: str):
        with_files = [
            ("files", (name, (sample_dump / name).read_bytes(), "application/octet-stream"))
            for name in names
        ]
        response = client.post(case_path + "/upload", files=with_files)
        assert response.status_code == 201, response.text
        return response.json()

    return upload
