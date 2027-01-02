"""The four branches as one: every MCP tool, the queue decision route, and pause / feedback writes."""

import json
import threading
import urllib.error
import urllib.request

import pytest

from wavelength import graph, guardrails, http_api, mcp_server, service
from wavelength.db import connect

DOCS = {"CONTRIBUTING.md": "# Contributing\nPull requests are welcome."}
ALL_TOOLS = {
    "wavelength_who", "wavelength_search", "wavelength_path", "wavelength_owed", "wavelength_radar",
    "wavelength_pulse", "wavelength_playbook", "wavelength_repo_collaborators", "wavelength_draft_dm_context",
    "wavelength_add_proof", "wavelength_check_policy", "wavelength_record_interaction",
    "wavelength_add_by_handle", "wavelength_pause_project", "wavelength_doctor", "wavelength_policy_status",
    "wavelength_reply_debt", "wavelength_daily_digest", "wavelength_preflight_action",
}


@pytest.fixture()
def server(seeded, db_path):
    srv = http_api.make_server(str(db_path), port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def call(url, body=None, content_type="application/json"):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": content_type} if data else {})
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def bob(conn):
    return graph.resolve(conn, "bob-builds")


def test_every_tool_from_every_branch_is_registered_and_callable(seeded, db_path):
    assert set(mcp_server.TOOLS) == set(mcp_server.HANDLERS) == ALL_TOOLS
    for name in ("wavelength_doctor", "wavelength_daily_digest", "wavelength_reply_debt"):
        reply = mcp_server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}}},
            str(db_path),
        )
        assert not reply["result"].get("isError"), reply


def test_queue_decide_over_http_writes_the_database(server, conn):
    service.audit_policy_stage1b(conn, "acme-labs/widget", DOCS)
    action = service.propose_queued_action(
        conn, "acme-labs/widget", action_kind="reply_debt", primary_action="Answer the review",
        alternative_action="Open a new PR", why_beats_alternative="A reply is owed", head_sha="abc123",
        user_evidence={"a": "b"}, target_evidence={"c": "d"},
    )
    assert call(server + "/api/queue?status=proposed")[1]["items"][0]["id"] == action["id"]
    decision = {"action_id": action["id"], "status": "approved"}
    assert call(server + "/api/queue/decide", {**decision, "head_sha": "moved"})[0] == 400
    assert call(server + "/api/queue/decide", {**decision, "head_sha": "abc123"})[0] == 200
    assert conn.execute("SELECT status FROM action_queue").fetchone()[0] == "approved"


def test_pause_and_resume_a_person(server, conn):
    eid = bob(conn)
    body = {"node_id": f"person:{eid}", "project_tag": "acme-labs/widget"}
    status, result = call(server + "/api/v1/pause-project", body)
    assert status == 200 and result["paused"] and result["project_pauses"]
    assert conn.execute("SELECT project_tag FROM project_pauses WHERE entity_id=?", (eid,)).fetchone()[0] == (
        "acme-labs-widget")
    assert call(server + f"/api/v1/pauses?node_id=person:{eid}")[1]["project_pauses"]
    draft = call(server + "/api/v1/draft-dm", {"handle": f"#{eid}", "repo": "acme-labs/widget"})[1]
    assert draft["reciprocity_warning"].startswith("project paused")
    assert call(server + "/api/v1/pause-project", {**body, "resume": True})[0] == 200
    assert conn.execute("SELECT count(*) FROM project_pauses").fetchone()[0] == 0


def test_repo_pause_blocks_admission_and_resume_keeps_a_hard_stop(server, conn, db_path):
    body = {"node_id": "repo:acme-labs/widget"}
    assert call(server + "/api/v1/pause-project", body)[1]["repo_paused"]
    with_pause = guardrails.evaluate_admission(conn, "acme-labs/widget", action_kind="reply_debt")
    assert with_pause.decision_code == "project_paused"

    guardrails.set_repo_guard_state(conn, "acme-labs/widget", "hard_stop", reason="asked to stop")
    assert call(server + "/api/v1/pause-project", {**body, "resume": True})[0] == 200
    fresh = connect(db_path)
    try:
        decision = guardrails.evaluate_admission(fresh, "acme-labs/widget", action_kind="reply_debt")
    finally:
        fresh.close()
    assert decision.decision_code == "hard_stop"


@pytest.mark.parametrize("body", [
    {"node_id": "person:999999", "project_tag": "x"},
    {"node_id": "person:1"},
    {"node_id": "opp:goal:1", "project_tag": "x"},
    {"node_id": "person:1", "project_tag": "x", "extra": 1},
])
def test_bad_pause_requests_write_nothing(server, conn, body):
    assert call(server + "/api/v1/pause-project", body)[0] == 400
    assert conn.execute("SELECT count(*) FROM project_pauses").fetchone()[0] == 0


def test_writes_require_json_so_other_origins_must_preflight(server):
    for path in ("/api/v1/pause-project", "/api/v1/feedback", "/api/queue/decide"):
        assert call(server + path, {}, content_type="text/plain")[0] == 415


def test_feedback_is_validated_and_appended_privately(server, db_path):
    event = {"node_id": "person:1", "tag": "Not now", "action": "add", "ts": "2027-01-02T00:00:00.000Z"}
    assert call(server + "/api/v1/feedback", event)[0] == 200
    assert call(server + "/api/v1/feedback", {**event, "tag": "anything"})[0] == 400
    log = db_path.with_name("feedback.jsonl")
    assert [json.loads(line) for line in log.read_text().splitlines()] == [event]
    assert log.stat().st_mode & 0o777 == 0o600


def test_live_atlas_stays_uncapped(server):
    assert call(server + "/api/v1/atlas?limit=0")[1]["counts"]["total"] > 0
    assert call(server + "/api/v1/repo/acme-labs/widget/playbook")[1]["repo_policy"]["blocked"] is False
