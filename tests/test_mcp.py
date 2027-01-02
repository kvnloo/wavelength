import io
import json

from wavelength import mcp_server, service

NAMES = {
    "wavelength_who", "wavelength_search", "wavelength_path", "wavelength_owed", "wavelength_radar",
    "wavelength_pulse", "wavelength_playbook", "wavelength_draft_dm_context", "wavelength_add_proof",
    "wavelength_check_policy", "wavelength_record_interaction", "wavelength_add_by_handle",
    "wavelength_pause_project", "wavelength_repo_collaborators",
    "wavelength_doctor", "wavelength_policy_status", "wavelength_reply_debt", "wavelength_daily_digest",
    "wavelength_preflight_action",
}


def rpc(db, method, params=None, rid=1):
    return mcp_server.handle_message({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}, str(db))


def call(db, name, args):
    res = rpc(db, "tools/call", {"name": name, "arguments": args})["result"]
    return json.loads(res["content"][0]["text"]), res.get("isError", False)


def test_initialize_and_list(db_path):
    assert rpc(db_path, "initialize")["result"]["serverInfo"]["name"] == "wavelength"
    assert {t["name"] for t in rpc(db_path, "tools/list")["result"]["tools"]} == NAMES


def test_notification_has_no_reply(db_path):
    assert mcp_server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_tools(seeded, db_path):
    who, err = call(db_path, "wavelength_who", {"handle": "carol-ml"})
    assert who["found"] and not err
    path, _ = call(db_path, "wavelength_path", {"src": "alice-dev", "dst": "carol-ml"})
    assert path["found"]
    out, _ = call(db_path, "wavelength_add_proof", {"handle": "carol-ml", "other_platform": "bluesky",
                                                    "other_handle": "carol.bsky.social", "proof": "REL_ME_RECIPROCAL"})
    assert out["ok"]
    draft, _ = call(db_path, "wavelength_draft_dm_context", {"handle": "bob-builds", "repo": "acme-labs/widget"})
    assert draft["draft"] and "sent" not in draft
    for n in ("wavelength_owed", "wavelength_radar", "wavelength_pulse"):
        assert "items" in call(db_path, n, {})[0]


def test_proof_is_mandatory_over_mcp(seeded, db_path):
    res = rpc(db_path, "tools/call", {"name": "wavelength_add_proof", "arguments": {
        "handle": "carol-ml", "other_platform": "x", "other_handle": "zed", "proof": ""}})["result"]
    assert res["isError"] and "proof" in res["content"][0]["text"]


def test_errors(db_path):
    assert rpc(db_path, "nope")["error"]["code"] == -32601
    assert rpc(db_path, "tools/call", {"name": "bogus"})["error"]["code"] == -32602


def test_stdio_loop(db_path):
    lines = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}), "not json",
             json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})]
    out = io.StringIO()
    mcp_server.serve(io.StringIO("\n".join(lines) + "\n"), out, str(db_path))
    replies = [json.loads(x) for x in out.getvalue().splitlines()]
    assert replies[1]["error"]["code"] == -32700 and len(replies[2]["result"]["tools"]) == len(NAMES)


def test_pipeline_mcp_uses_the_same_admission(conn, db_path):
    repo = "example-org/sample-lib"
    args = {"repo": repo.upper(), "action_kind": "autonomous_pr", "head_sha": "head-1", "open_prs": 0}
    payload, err = call(db_path, "wavelength_preflight_action", args)
    assert not err and payload["decision_code"] == "policy_missing"
    service.audit_policy_stage1b(conn, repo, {"CONTRIBUTING.md": "Autonomous PRs are allowed."})
    assert call(db_path, "wavelength_policy_status", {"repo": repo.upper()})[0]["fresh"]
    assert call(db_path, "wavelength_preflight_action", args)[0]["allowed"]
    assert call(db_path, "wavelength_doctor", {})[0]["outcome_fresh"]
    assert call(db_path, "wavelength_reply_debt", {"repo": repo})[0]["open_total"] == 0
    assert call(db_path, "wavelength_daily_digest", {})[0] == {"items": []}
