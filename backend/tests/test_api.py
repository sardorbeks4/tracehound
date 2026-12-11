import pytest
from fastapi.testclient import TestClient

from tracehound.api import create_app
from tracehound.service import Tracehound


@pytest.fixture
def client():
    return TestClient(create_app(Tracehound()))


def test_health_and_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"


def test_replay_and_investigate(client):
    scenarios = client.get("/api/scenarios").json()
    assert {s["id"] for s in scenarios} >= {"ssh-bruteforce-chain", "web-exploit-chain"}
    r = client.post("/api/scenarios/ssh-bruteforce-chain/replay")
    assert r.status_code == 200 and r.json()["missing_rules"] == []
    (incident,) = client.get("/api/incidents").json()
    detail = client.get(f"/api/incidents/{incident['id']}").json()
    assert len(detail["alerts"]) == 5
    assert detail["timeline"][0]["rules"]
    triage = client.post(f"/api/incidents/{incident['id']}/triage").json()
    assert triage["generated_by"] == "template"
    assert client.get("/api/incidents").json()[0]["triage"]["summary"] == triage["summary"]
    assert len(client.get("/api/alerts").json()) == 5
    assert client.get("/api/events", params={"source": "auth", "limit": 5}).status_code == 200


def test_ingest_upload(client):
    log = "".join(
        f"2026-12-01T09:00:{i:02d}+00:00 h1 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
        for i in range(12)
    )
    r = client.post("/api/ingest", files={"file": ("auth.log", log)})
    assert r.status_code == 200 and r.json() == {"source": "auth", "parsed": 12, "new": 12}
    assert [a["rule_id"] for a in client.get("/api/alerts").json()] == ["TH-001"]
    web = '192.0.2.1 - - [01/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"\n'
    r = client.post("/api/ingest", files={"file": ("a.log", web)}, data={"source": "web", "host": "web01"})
    assert r.status_code == 200


@pytest.mark.parametrize(
    "files,data,status",
    [
        ({"file": ("x.txt", "hello")}, {}, 400),
        ({"file": ("x.bin", b"\xff\xfe\x00")}, {}, 400),
        ({"file": ("x.log", "x")}, {"source": "nope"}, 422),
        ({"file": ("x.log", "x")}, {"host": "bad host!"}, 422),
    ],
)
def test_ingest_rejects_bad_input(client, files, data, status):
    assert client.post("/api/ingest", files=files, data=data).status_code == status


def test_ingest_size_limit(client, monkeypatch):
    monkeypatch.setattr("tracehound.api.MAX_UPLOAD_BYTES", 10)
    app = create_app(Tracehound())
    r = TestClient(app).post("/api/ingest", files={"file": ("big.log", "x" * 100)})
    assert r.status_code == 413


def test_not_found(client):
    assert client.post("/api/scenarios/nope/replay").status_code == 404
    assert client.get("/api/incidents/INC-missing").status_code == 404
    assert client.post("/api/incidents/INC-missing/triage").status_code == 404


def test_reset_and_coverage(client):
    client.post("/api/scenarios/web-exploit-chain/replay")
    assert len(client.get("/api/coverage").json()) >= 15
    client.post("/api/reset")
    assert client.get("/api/incidents").json() == []
