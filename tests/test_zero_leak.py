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
