import json

import pytest

from wavelength import cli


@pytest.fixture()
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("WAVELENGTH_DATA_DIR", str(tmp_path))
    return tmp_path


def run(capsys, *args):
    code = cli.main(list(args))
    return code, capsys.readouterr().out


def test_full_flow(env, capsys):
    assert run(capsys, "init", "--demo")[0] == 0
    code, out = run(capsys, "who", "carol-ml")
    assert code == 0 and json.loads(out)["found"]
    assert json.loads(run(capsys, "path", "alice-dev", "carol-ml")[1])[0]["hops"] == 2
    assert json.loads(run(capsys, "search", "widget")[1]) is not None
    assert json.loads(run(capsys, "stats")[1])["entities"] == 3
    out = run(capsys, "draft", "bob-builds", "--repo", "acme-labs/widget")[1]
    assert json.loads(out)["draft"]
    assert json.loads(run(capsys, "export-commons")[1])["schema"] == "wavelength-commons/1"
    assert json.loads(run(capsys, "playbook", "acme-labs/widget", "--preflight-title", "Fix")[1])["found"]


def test_needs_init(env, capsys):
    assert cli.main(["who", "x"]) == 2


def test_export_import_files(env, capsys, tmp_path):
    run(capsys, "init", "--demo")
    bundle = tmp_path / "b.json"
    run(capsys, "export-commons", "--out", str(bundle))
    code, out = run(capsys, "--db", str(tmp_path / "second.db"), "init")
    assert code == 0
    code, out = run(capsys, "--db", str(tmp_path / "second.db"), "import-commons", str(bundle))
    assert code == 0 and json.loads(out)["proof_links"] == 2


def test_policy_and_guard_cli(env, capsys, tmp_path, monkeypatch):
    repo = "example-org/sample-lib"
    run(capsys, "init")
    code, out = run(capsys, "doctor")
    assert code == 0 and not json.loads(out)["outcome_fresh"]
    assert run(capsys, "policy", "audit-stage1a", repo.upper(), "CONTRIBUTING.md", "source")[0] == 0
    opts = ("--head-sha", "head-1", "--title", "Adjust example", "--body", "## Testing")
    code, out = run(capsys, "preflight", repo, *opts)
    assert code == 1 and json.loads(out)["admission"]["decision_code"] == "policy_unverified"
    docs = tmp_path / "policy.json"
    docs.write_text(json.dumps({
        "CONTRIBUTING.md": "AI contributions are allowed.\nAutonomous PRs are allowed.\nAt most 1 open PRs.\n",
    }))
    assert run(capsys, "policy", "audit-stage1b", repo, str(docs))[0] == 0
    assert json.loads(run(capsys, "policy", "show", repo)[1])["fresh"]
    code, out = run(capsys, "preflight", repo, *opts, "--open-prs", "1")
    assert code == 1 and json.loads(out)["admission"]["error_class"] == "forge_acceptance"
    assert run(capsys, "preflight", repo, *opts, "--open-prs", "0")[0] == 0

    class Forge:
        def get_json(self, path, params):
            assert path == "/search/issues"
            assert params["q"] == f"repo:{repo} is:pr is:open author:alice-dev"
            return {"incomplete_results": False, "total_count": 0}

    monkeypatch.setattr(cli, "GitHubClient", Forge)
    assert run(capsys, "preflight", repo, *opts, "--live-open-prs", "--pr-author", "alice-dev")[0] == 0
    assert run(capsys, "guard", "pause", repo, "--scope-key", "lesson:1")[0] == 0
    code, out = run(capsys, "preflight", repo, *opts, "--open-prs", "0", "--artifact-key", "lesson:1")
    assert code == 1 and json.loads(out)["admission"]["decision_code"] == "project_paused"
    assert run(capsys, "guard", "clear", repo, "--scope-key", "lesson:1")[0] == 0


def test_proposal_decision_and_derived_import_cli(env, capsys, tmp_path):
    repo = "example-org/sample-lib"
    run(capsys, "init")
    docs = tmp_path / "policy.json"
    docs.write_text(json.dumps({"AGENTS.md": "AI contributions are allowed."}))
    run(capsys, "policy", "audit-stage1b", repo, str(docs))
    proposal = tmp_path / "proposal.json"
    proposal.write_text(json.dumps({
        "action_kind": "review", "head_sha": "head-1", "primary_action": "Check the public example",
        "alternative_action": "Save for later", "why_beats_alternative": "The example has a documented test.",
        "user_evidence": {"prior_work": "sample project"}, "target_evidence": {"verification": "test documented"},
    }))
    code, out = run(capsys, "queue", "propose", repo, str(proposal))
    assert code == 0
    action_id = str(json.loads(out)["id"])
    assert len(json.loads(run(capsys, "queue", "digest")[1])["items"]) == 1
    assert run(capsys, "queue", "defer", action_id)[0] == 0
    assert run(capsys, "queue", "approve", action_id, "--head-sha", "head-1", "--open-prs", "0")[0] == 0
    assert json.loads(run(capsys, "queue", "list", "--status", "approved")[1])["items"][0]["status"] == "approved"
    signals = tmp_path / "signals.json"
    signals.write_text(json.dumps([{
        "entity_key": "alice-dev", "source_ref": "record:1", "relation_type": "follow",
        "consented": True, "observed_at": "2026-01-01T00:00:00Z",
    }]))
    assert json.loads(run(capsys, "z0id-import", str(signals))[1])["imported"] == 1


def test_human_prose_preflight(env, capsys, tmp_path):
    repo = "example-org/sample-lib"
    run(capsys, "init")
    docs = tmp_path / "policy.json"
    docs.write_text(json.dumps({"AGENTS.md": "Autonomous PRs are allowed.\nHuman-written prose is required."}))
    assert run(capsys, "policy", "audit-stage1b", repo, str(docs))[0] == 0
    code, out = run(capsys, "preflight", repo, "--head-sha", "head", "--title", "a \u2014 b")
    result = json.loads(out)
    assert code == 1 and result["allowed"] is False
    assert result["admission"]["decision_code"] == "human_prose_lint"
    assert "em-dash" in result["admission"]["wait_reason"]
    assert run(capsys, "preflight", repo, "--head-sha", "head", "--title", "Fix a bug")[0] == 0
