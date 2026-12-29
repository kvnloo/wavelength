import json
import threading
import urllib.error
import urllib.request

import pytest

from wavelength import config, http_api, service
from wavelength.model_router import CircuitBreaker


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


def test_policy_health_reports_outcomes_reply_debt_and_breakers(server, seeded):
    repo = "acme-labs/widget"
    status, report, headers = get(server + "/api/health")
    assert status == 503 and report["last_outcome_at"] is None
    assert headers["Cache-Control"] == "no-store"
    assert report["reply_debt"]["open_total"] > 0
    service.audit_policy_stage1b(seeded, repo, {"AGENTS.md": "AI contributions are allowed."})
    assert get(server + "/api/policy?repo=ACME-LABS%2FWIDGET")[1]["fresh"]
    assert get(server + "/api/reply-debt?repo=ACME-LABS%2FWIDGET")[1]["open_total"] > 0
    breaker = CircuitBreaker(seeded, "public-model")
    breaker.failure("infra_auth")
    breaker.failure("infra_auth")
    status, report, _ = get(server + "/api/health")
    assert status == 503 and report["outcome_fresh"]
    assert report["policy_coverage"]["fresh_verified"] == 1
    assert report["open_breakers"][0]["lane_name"] == "public-model"


def test_health_ready_only_after_an_outcome(db_path, conn):
    srv = http_api.make_server(str(db_path), port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        service.audit_policy_stage1b(conn, "example-org/sample-lib", {"AGENTS.md": "AI contributions are allowed."})
        assert get(f"http://127.0.0.1:{srv.server_port}/api/health")[0] == 200
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join()


def test_http_queue_digest_and_local_decision(server, seeded):
    repo = "example-org/sample-lib"
    service.audit_policy_stage1b(seeded, repo, {"AGENTS.md": "AI contributions are allowed."})
    action = service.propose_queued_action(
        seeded, repo, action_kind="review", head_sha="head-1", primary_action="Check the example",
        alternative_action="Save for later", why_beats_alternative="The fixture is ready.",
        user_evidence={"prior_work": "examples"}, target_evidence={"verification": "public fixture"},
    )
    assert get(server + "/api/queue?repo=example-org%2Fsample-lib")[1]["items"][0]["status"] == "proposed"
    assert get(server + "/api/digest")[1]["items"][0]["id"] == action["id"]
    url = server + "/api/queue/decide"
    payload = json.dumps({"action_id": action["id"], "status": "approved", "head_sha": "head-1"}).encode()
    headers = {"Content-Type": "application/json"}
    assert get(url, headers | {"Origin": "https://example.com"}, payload)[0] == 403
    assert get(url, data=payload)[0] == 415
    assert get(url, headers, b"{}")[0] == 400
    status, decided, _ = get(url, headers, payload)
    assert status == 200 and decided["status"] == "approved"
    assert get(server + "/api/digest")[1] == {"items": []}
    assert seeded.execute("SELECT count(*) FROM action_attempts").fetchone()[0] == 0


def test_decision_rejects_unknown_fields(server):
    payload = json.dumps({"action_id": 1, "status": "rejected", "extra": True}).encode()
    assert get(server + "/api/queue/decide", {"Content-Type": "application/json"}, payload)[0] == 400
