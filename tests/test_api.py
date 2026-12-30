import io
import json
import re
import sqlite3
import time

import jsonschema
import pytest
from conftest import FakeHttp, advisory
from forge import SECRET, Forge

from hubtrack import web
from hubtrack.internal import Internal
from hubtrack.openapi import document
from hubtrack.scanner import scan
from hubtrack.store import Store

V1 = "/api/v1"


def network():
    return FakeHttp({"requests": {"2.22.0": ["idna<3"], "2.33.0": ["idna"]}, "idna": {"2.8": [], "3.7": []}},
                    [advisory("GHSA-1", "idna", [{"introduced": "0"}, {"fixed": "3.7"}], aliases=["CVE-2024-3651"], published="2024-04-11T00:00:00Z")])


@pytest.fixture
def make(tmp_path, monkeypatch):
    for key in ("HUBTRACK_API_TOKEN", "HUBTRACK_INTERNAL", "HUBTRACK_GITLAB_SELF_HOSTED_URL", "HUBTRACK_GITLAB_SELF_HOSTED_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(web, "Http", lambda path: network())
    return lambda **options: web.create_app(tmp_path, **options).test_client()


def wait(client, response):
    assert response.status_code == 202, response.json
    for _ in range(200):
        job = client.get(f"{V1}/jobs/{response.json['job']}").json
        if job["status"] != "running":
            return job
        time.sleep(0.02)
    raise AssertionError("scan did not finish")


def upload(client, text=b"requests==2.22.0\n", **fields):
    return client.post(f"{V1}/projects", data={"files": (io.BytesIO(text), "requirements.txt"), **fields})


@pytest.mark.parametrize("path,content,want", [
    ("package-lock.json", {"name": "shop-web", "packages": {"node_modules/a": {"version": "1.0.0"}}}, "shop-web"),
    ("package-lock.json", {"packages": {"node_modules/a": {"version": "1.0.0"}}}, "package-lock"),
    ("bom.json", {"bomFormat": "CycloneDX", "metadata": {"component": {"name": "ShopApi"}}, "components": [{"purl": "pkg:nuget/A@1.0.0"}]}, "ShopApi"),
    ("folder/package-lock.json", {"name": "shop-web", "packages": {"node_modules/a": {"version": "1.0.0"}}}, "folder"),
])
def test_loose_file_uses_the_name_inside_it(make, path, content, want):
    client = make()
    job = wait(client, client.post(f"{V1}/projects", data={"files": (io.BytesIO(json.dumps(content).encode()), path)}))
    assert job["status"] == "done" and client.get(f"{V1}/projects").json["projects"][0]["name"] == want


def test_guards(make):
    client = make()
    assert client.get(f"{V1}/projects").status_code == 200
    assert client.get(f"{V1}/projects", headers={"Host": "evil.example"}).status_code == 403
    for headers in ({"Origin": "https://evil.example"}, {"Origin": "null"}, {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}):
        assert client.post(f"{V1}/projects/sample", headers=headers).status_code == 403
    assert "script-src 'self'" in client.get("/").headers["Content-Security-Policy"]
    assert client.get("/static/../web.py").status_code == 404
    assert client.post(f"{V1}/projects", data={"files": (io.BytesIO(b"x"), "photo.png")}).status_code == 400
    assert client.get("/favicon.ico").mimetype == "image/png"


def test_token(make):
    client = make(token="s" * 24)
    assert client.get(f"{V1}/projects").status_code == 401
    assert client.get(f"{V1}/projects", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get(f"{V1}/projects", headers={"Authorization": "Bearer " + "s" * 24}).status_code == 200
    assert client.get("/docs").status_code == client.get("/openapi.json").status_code == client.get("/").status_code == 200


def test_network_mode_refuses_to_start_without_a_token(monkeypatch, capsys):
    from hubtrack.__main__ import main
    monkeypatch.setenv("HUBTRACK_API_TOKEN", "short")
    monkeypatch.setattr("sys.argv", ["hubtrack", "serve", "--host", "0.0.0.0"])
    assert main() == 2
    assert "HUBTRACK_API_TOKEN" in capsys.readouterr().err


def test_every_route_is_documented(make):
    client = make()
    real = {(m, re.sub(r"<(?:\w+:)?(\w+)>", "{}", r.rule[len(V1):])) for r in client.application.url_map.iter_rules()
            if r.rule.startswith(V1) for m in r.methods - {"HEAD", "OPTIONS"}}
    spec = client.get("/openapi.json").json
    written = {(m.upper(), re.sub(r"{\w+}", "{}", p)) for p, item in spec["paths"].items() for m in item if m != "parameters"}
    assert real == written


def check(response, path, method, status):
    """The answer has the shape promised in the documentation."""
    spec = json.loads(json.dumps(document(False)))

    def convert(node):  # OpenAPI 3.0 `nullable` in JSON Schema terms
        if isinstance(node, list):
            return [convert(n) for n in node]
        if not isinstance(node, dict):
            return node
        node = {k: convert(v) for k, v in node.items()}
        return {"anyOf": [{k: v for k, v in node.items() if k != "nullable"}, {"type": "null"}]} if node.get("nullable") is True else node

    assert response.status_code == int(status), response.json
    schema = spec["paths"][path][method]["responses"][status]["content"]["application/json"]["schema"]
    jsonschema.validate(response.json, {**convert(schema), "components": convert(spec["components"])})
    return response.json


def test_answers_match_the_documentation(make):
    client = make()
    started = upload(client, name="Shop", python="3.12")
    check(started, "/projects", "post", "202")
    assert wait(client, started)["project"] == 1
    check(client.get(f"{V1}/jobs/{started.json['job']}"), "/jobs/{job}", "get", "200")
    check(client.get(f"{V1}/projects"), "/projects", "get", "200")
    project = check(client.get(f"{V1}/projects/1"), "/projects/{id}", "get", "200")
    assert project["name"] == "Shop" and "files" not in project
    check(client.get(f"{V1}/settings"), "/settings", "get", "200")
    check(client.get(f"{V1}/projects/99"), "/projects/{id}", "get", "404")
    queue = check(client.get(f"{V1}/projects/1/queue"), "/projects/{id}/queue", "get", "200")
    assert [i["name"] for i in queue["items"]] == ["idna"] and queue["items"][0]["vulnerabilities"] == ["CVE-2024-3651"]
    check(client.get(f"{V1}/projects/1/strategies"), "/projects/{id}/strategies", "get", "200")
    assert client.put(f"{V1}/projects/1/plan", json={"ids": [queue["items"][0]["id"]]}).status_code == 204
    assert client.get(f"{V1}/projects/1/export/plan.md").status_code == 200


def test_queue_filters(make):
    client = make()
    wait(client, upload(client))
    total = lambda q: client.get(f"{V1}/projects/1/queue?{q}").json["total"]  # noqa: E731
    assert (total("year=2024"), total("year=2026"), total("ai=true"), total("level=high")) == (1, 0, 0, 1)
    for bad in ("by=x", "level=HIGH", "year=x"):
        assert client.get(f"{V1}/projects/1/queue?{bad}").status_code == 400


def test_scan_into_an_existing_project(make):
    client = make()
    wait(client, upload(client, name="Shop"))
    assert wait(client, upload(client, b"requests==2.33.0\n", project="1"))["project"] == 1
    assert len(client.get(f"{V1}/projects").json["projects"]) == 1
    assert upload(client, project="7").status_code == 404


def test_repository_import_and_rescan(make, tmp_path):
    client, forge = make(), Forge()
    body = {"provider": "gitlab", "server": forge.url, "repository": "team/private", "token": SECRET}
    assert wait(client, client.post(f"{V1}/projects/repository", json=body))["status"] == "done"
    project = client.get(f"{V1}/projects/1").json
    assert project["name"] == "private" and project["source"]["server"] == forge.url
    # The token is in no answer and in no file on disk.
    assert SECRET not in json.dumps(project)
    assert all(SECRET.encode() not in p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    # Without a token the private repository cannot be refreshed: keeps the old files and says so.
    assert wait(client, client.post(f"{V1}/projects/1/rescan"))["status"] == "done"
    assert "could not be refreshed" in client.get(f"{V1}/projects/1").json["scan"]["warnings"][0]
    failed = wait(client, client.post(f"{V1}/projects/repository", json={**body, "token": "wrong"}))
    assert failed["status"] == "error" and "rejected" in failed["message"]
    forge.shutdown()


def test_rescan_gets_the_new_version_of_the_repository(make):
    client, forge = make(), Forge()
    wait(client, client.post(f"{V1}/projects/repository", json={"provider": "gitlab", "server": forge.url, "repository": "team/public"}))
    forge.files = {"requirements.txt": "requests==2.33.0\n"}
    wait(client, client.post(f"{V1}/projects/1/rescan"))
    assert "requests@2.33.0" in json.dumps(client.get(f"{V1}/projects/1").json["scan"]["nodes"])
    forge.shutdown()


def test_network_mode_only_reaches_configured_servers(make, monkeypatch):
    client, forge = make(local_only=False, token=""), Forge()
    body = {"provider": "gitlab", "server": forge.url, "repository": "team/private"}
    assert client.post(f"{V1}/projects/repository", json=body).status_code == 403
    assert not forge.seen
    monkeypatch.setenv("HUBTRACK_GITLAB_SELF_HOSTED_URL", forge.url)
    monkeypatch.setenv("HUBTRACK_GITLAB_SELF_HOSTED_TOKEN", SECRET)
    assert wait(client, client.post(f"{V1}/projects/repository", json=body))["status"] == "done"
    assert SECRET not in client.get(f"{V1}/settings").text
    forge.shutdown()


# ------------------------------------------------------------------ internal packages
class Spy(FakeHttp):
    def __init__(self, *args):
        super().__init__(*args)
        self.sent = []

    def get_json(self, url, **options):
        self.sent.append(url)
        return super().get_json(url, **options)

    def post_json(self, url, payload):
        self.sent.append(json.dumps(payload))
        return super().post_json(url, payload)


def test_patterns():
    match = Internal(["acme-*", "@acme/*", "com.acme:*"])
    assert match("PyPI", "Acme_Billing") and match("npm", "@acme/ui") and match("Maven", "com.acme:core")
    assert not match("PyPI", "requests") and not match("npm", "acmeish")


def test_internal_names_are_never_sent():
    http = Spy({"requests": {"2.22.0": ["idna<3", "acme-hooks"]}, "idna": {"2.8": []}})
    files = {"requirements.txt": b"requests==2.22.0\nacme-billing==1.4\nAcme.Core\n",
             "web/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"@acme/ui": "1.0.0"}}, "node_modules/@acme/ui": {"version": "1.0.0"}}}).encode()}
    data = scan(files, http, "3.12", internal=["acme-*", "@acme/*"])
    assert http.sent and not [s for s in http.sent if "acme" in s.lower()]
    nodes = {n["name"].lower(): n for n in data["nodes"]}
    assert nodes["acme-billing"]["internal"] and nodes["acme-billing"]["version"] == "1.4" and nodes["@acme/ui"]["internal"]
    assert not nodes["requests"]["internal"] and "idna" in nodes
    assert data["summary"]["internal"] >= 3 and any("not looked up" in w for w in data["warnings"])


def test_internal_setting(make):
    client = make()
    assert client.put(f"{V1}/settings", json={"internal": ["requests"]}).json["internal"] == ["requests"]
    wait(client, upload(client))
    assert client.get(f"{V1}/projects/1").json["scan"]["summary"]["internal"] == 1
    for bad in (["*"], [""], "acme", [1]):
        assert client.put(f"{V1}/settings", json={"internal": bad}).status_code == 400


def test_old_database_still_opens(tmp_path):
    db = sqlite3.connect(tmp_path / "old.db")
    db.executescript("CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT, python TEXT, created REAL, plan TEXT);"
                     "CREATE TABLE scans (id INTEGER PRIMARY KEY, project INTEGER, created REAL, summary TEXT, data BLOB, files BLOB);"
                     "INSERT INTO projects VALUES (1, 'old', NULL, 1, '[]'); INSERT INTO scans VALUES (1, 1, 1, '{}', x'', x'');")
    db.commit(); db.close()
    assert Store(tmp_path / "old.db").projects()[0]["source"] is None
