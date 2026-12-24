import os
import time
from pathlib import Path

import pytest
from blackice_api import app
from fastapi.testclient import TestClient


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("BLACKICE_HOME", str(tmp_path))
    return TestClient(app)


def test_upload_to_report(client: TestClient, injector: Path) -> None:
    flags = {"ghidra": False, "capa": False, "floss": False}
    reply = client.post(
        "/api/samples", params=flags, files={"file": ("..\\..\\evil.exe", injector.read_bytes())}
    )
    assert reply.status_code == 202 and reply.json()["name"] == "evil.exe"
    for _ in range(200):
        job = client.get(f"/api/jobs/{reply.json()['id']}").json()
        if job["done"]:
            break
        time.sleep(0.05)
    assert job["done"] and not job["error"]
    sha = job["sha256"]
    assert client.get(f"/api/samples/{sha}").json()["summary"]["high"] >= 1
    assert "rule blackice_" in client.get(f"/api/samples/{sha}/yara").text
    assert client.get(f"/api/samples/{sha}/report").text.startswith("<!doctype html>")
    assert client.get(f"/api/samples/{sha}/report?format=md").text.startswith("# Analysis")

    run = Path(os.environ["BLACKICE_HOME"]) / "runs" / sha
    assert client.get(f"/api/samples/{sha}/capture").status_code == 404
    run.mkdir(parents=True)
    (run / "capture.pcapng").write_bytes(b"packets")
    assert client.get(f"/api/samples/{sha}/capture").content == b"packets"

    assert client.delete(f"/api/samples/{sha}").status_code == 204
    assert not run.exists()


def test_rejects_other_files_and_origins(client: TestClient) -> None:
    assert client.post("/api/samples", files={"file": ("a.txt", b"hello")}).status_code == 415
    reply = client.delete("/api/samples/" + "0" * 64, headers={"origin": "https://evil.example"})
    assert reply.status_code == 403
    assert client.get("/api/samples", headers={"host": "evil.example"}).status_code == 400


def test_research_endpoints(client: TestClient) -> None:
    code = b"void f(char *a) { char b[4]; strcpy(b, a); }"
    found = client.post("/api/research/source", files=[("files", ("x.c", code))]).json()
    assert found[0]["evidence"][0]["location"] == "x.c:1"
    export = b'[HKEY\\Services\\A]\n"ImagePath"="C:\\\\Program Files\\\\a b\\\\s.exe"\n'
    reply = client.post("/api/research/services", files={"file": ("s.reg", export)})
    assert reply.json()[0]["id"] == "service.unquoted.A"
