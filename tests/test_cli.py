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
