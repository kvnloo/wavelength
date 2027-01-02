import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("zero_leak_check", ROOT / "scripts" / "zero_leak_check.py")
zl = importlib.util.module_from_spec(spec)
sys.modules["zero_leak_check"] = zl
spec.loader.exec_module(zl)


def test_repo_is_clean():
    assert zl.scan_tree(ROOT) == []


def test_scanner_catches_generic_leaks():
    samples = [
        "config = /Users/alice/private.db",
        "data = /home/bob/secrets",
        "mount = /mnt/vault/backup",
        "token = ghp_" + "a" * 36,
        "key = github_pat_" + "b" * 32,
        "aws = AKIA" + "0" * 16,
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ]
    for text in samples:
        assert zl.scan_text(text, "sample"), text


def test_scanner_supports_external_blocklist(tmp_path):
    bl = tmp_path / "private_blocklist.txt"
    bl.write_text("# personal terms\nacme_secret_codename\n", encoding="utf-8")
    patterns = zl.load_patterns(bl)
    assert zl.scan_text("leaked ACME_SECRET_CODENAME here", "sample", patterns)
    assert zl.scan_text("completely clean public doc", "sample", patterns) == []


def test_scanner_allows_clean_code():
    assert zl.scan_text("GET /users/{login}/following", "api") == []
    assert zl.scan_text("https://github.com/example/wavelength", "doc") == []


def test_scanner_catches_tailscale_anthropic_and_telegram_leaks():
    samples = [
        "host = 100.64.12.34",
        "peer = 100.127.255.1",
        "url = https://box-01.tail1234.ts.net/api",
        "key = sk-ant-" + "a" * 30,
        "bot = 123456789:AA" + "B" * 33,
    ]
    for text in samples:
        assert zl.scan_text(text, "sample"), text
    # Non-CGNAT 100.x IPv4 should not false-positive
    assert zl.scan_text("ip = 100.63.1.1", "sample") == []
    assert zl.scan_text("ip = 100.128.1.1", "sample") == []


def test_deploy_up_sh_handles_empty_db_args_under_bash_nounset():
    import re
    up_sh = (ROOT / "deploy" / "up.sh").read_text(encoding="utf-8")
    # Every DB_ARGS expansion must be guarded with ${DB_ARGS[...]+...} for macOS Bash 3.2 set -u.
    assert re.search(r'(?<!\+)"\$\{DB_ARGS\[@\]\}"', up_sh) is None
    assert re.search(r'(?<!\+)\$\{DB_ARGS\[\*\]\}', up_sh) is None
    assert '${DB_ARGS[@]+"${DB_ARGS[@]}"}' in up_sh


def test_scanner_rejects_maintainer_handle_under_atlas(tmp_path):
    (tmp_path / "atlas").mkdir()
    (tmp_path / "atlas" / "adapter.js").write_text("if (/@kvnloo\\b/i.test(t.name)) continue;\n", encoding="utf-8")
    (tmp_path / "atlas" / "package.json").write_text('"github:kvnloo/radial-atlas#e166a44"\n', encoding="utf-8")
    (tmp_path / "README.md").write_text("https://github.com/kvnloo/wavelength\n", encoding="utf-8")
    assert zl.scan_tree(tmp_path) == ["atlas/adapter.js:1: atlas-personal-handle"]
