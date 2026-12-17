import json
import threading
import urllib.error
import urllib.request

import pytest

from wavelength import config, http_api


@pytest.fixture()
def server(seeded, db_path):
    srv = http_api.make_server(str(db_path), port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def get(url, headers=None, data=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read()), r.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read()), e.headers


def test_health(server):
    status, body, _ = get(server + "/health")
    assert status == 200 and body["ok"] and body["version"] == config.VERSION and body["entities"] == 3


def test_who(server):
    _, body, _ = get(server + "/api/v1/who/carol-ml?platform=github")
    assert body["found"] and body["reciprocity"]["state"]
    assert get(server + "/api/v1/who/nobody")[1]["found"] is False


def test_other_routes(server):
    assert get(server + "/api/v1/repo/acme-labs/widget/playbook")[1]["max_open_prs"] == 2
    for p in ("owed", "radar", "pulse"):
        assert "items" in get(f"{server}/api/v1/{p}?limit=5")[1]
    assert get(server + "/nope")[0] == 404


def test_draft_dm(server):
    body = json.dumps({"handle": "bob-builds", "platform": "github", "repo": "acme-labs/widget",
                       "pr_number": 7, "pr_title": "Fix widget", "context": "ci"}).encode()
    status, out, _ = get(server + "/api/v1/draft-dm", {"Content-Type": "application/json"}, body)
    assert status == 200 and set(out) >= {"platform", "recipient", "draft", "deep_link", "beeper_uri",
                                          "reciprocity_warning"}
    assert get(server + "/api/v1/draft-dm", data=b"[1]")[0] == 400


def test_cors_localhost_only(server):
    _, _, h = get(server + "/health", {"Origin": "http://localhost:3000"})
    assert h["Access-Control-Allow-Origin"] == "http://localhost:3000"
    status, _, _ = get(server + "/health", {"Origin": "https://evil.example"})
    assert status == 403


def test_foreign_host_rejected(server):
    assert get(server + "/health", {"Host": "evil.example"})[0] == 403


def test_refuses_public_bind(db_path):
    with pytest.raises(ValueError):
        http_api.make_server(str(db_path), host="0.0.0.0")


def test_draft_dm_resolves_cross_platform_handle(server):
    body = json.dumps({"handle": "carol-ml", "platform": "x", "repo": "acme-labs/widget", "pr_number": 7}).encode()
    status, out, _ = get(server + "/api/v1/draft-dm", {"Content-Type": "application/json"}, body)
    assert status == 200
    assert out["platform"] == "x"
    assert out["recipient"] == "carol_ml"
    assert out["deep_link"] == "https://x.com/carol_ml"
    assert "Carol ML" in out["draft"]
