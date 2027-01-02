import json
import os
import stat
import threading
import urllib.error
import urllib.request

from wavelength import atlas, cli, db, graph, http_api


def _fetch(url: str, headers: dict[str, str] | None = None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), exc.headers


def test_export_atlas_demo_populates_all_four_surfaces(seeded):
    doc = atlas.export_atlas(seeded)
    assert doc["version"] == 1
    assert doc["counts"]["total"] == len(doc["items"])
    # Demo seed populates repos, people, creators (carol-ml has youtube), and opportunities (owed + warm)
    assert doc["counts"]["repos"] >= 2
    assert doc["counts"]["people"] >= 2
    assert doc["counts"]["creators"] >= 1
    assert doc["counts"]["opportunities"] >= 2

    ids = set()
    valid_groups = {"repos", "people", "creators", "opportunities"}
    for item in doc["items"]:
        assert item["id"] not in ids
        ids.add(item["id"])
        assert item["name"]
        assert len(item["path"]) == 3
        assert item["path"][0][0] in valid_groups
        for seg in item["path"]:
            assert len(seg) == 2 and all(isinstance(x, str) and x for x in seg)
        for metric in ("warmth", "velocity", "degree", "priority"):
            assert isinstance(item["m"][metric], (int, float))
        for rel in item["related"]:
            assert rel != item["id"]
    # Related IDs must all resolve to exported items
    for item in doc["items"]:
        for rel in item["related"]:
            assert rel in ids


def test_export_atlas_empty_db(db_path):
    db.init_db(db_path)
    with db.connect(db_path) as conn:
        doc = atlas.export_atlas(conn)
    assert doc["items"] == []
    assert doc["counts"]["total"] == 0


def test_export_atlas_redacts_email_and_phone_and_skips_email_identities(db_path):
    db.init_db(db_path)
    with db.connect(db_path) as conn:
        eid = graph.get_or_create(
            conn,
            "github",
            "alice-dev",
            "GH_API_PROFILE",
            name="Alice Dev",
            bio="Reach me at alice@example.com or +1 555-234-5678",
        )
        graph.add_identity(conn, eid, "email", "alice@example.com", "LOCAL_NOTE", 0.5)
        doc = atlas.export_atlas(conn)

    raw = json.dumps(doc)
    assert "alice@example.com" not in raw
    assert "555-234-5678" not in raw
    assert doc["items"][0]["platforms"] == ["github"]


def test_cli_export_atlas_writes_0600_file(seeded, db_path, tmp_path):
    out_file = tmp_path / "atlas" / "data" / "atlas.json"
    rc = cli.main(["--db", str(db_path), "export-atlas", "--out", str(out_file)])
    assert rc == 0
    assert out_file.is_file()
    mode = stat.S_IMODE(os.stat(out_file).st_mode)
    assert mode == 0o600
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["counts"]["total"] >= 6


def test_http_atlas_api_and_static_serving_and_traversal_guard(seeded, db_path, tmp_path):
    atlas_dir = tmp_path / "dist"
    atlas_dir.mkdir()
    (atlas_dir / "index.html").write_text("<!doctype html><title>Wavelength</title>", encoding="utf-8")
    (atlas_dir / "adapter.js").write_text("export default { id: 'wavelength-atlas' };", encoding="utf-8")
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET", encoding="utf-8")

    srv = http_api.make_server(str(db_path), port=0, atlas_dir=atlas_dir)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        # API route works
        code, body, _ = _fetch(base + "/api/v1/atlas?limit=50")
        assert code == 200
        payload = json.loads(body)
        assert payload["counts"]["total"] >= 6

        # Root serves index.html with HTML content type
        code, body, headers = _fetch(base + "/")
        assert code == 200
        assert b"<title>Wavelength</title>" in body
        assert "text/html" in headers["Content-Type"]

        # JS module served with javascript content type
        code, body, headers = _fetch(base + "/adapter.js")
        assert code == 200
        assert "javascript" in headers["Content-Type"]

        # /data/atlas.json serves live SQLite payload
        code, body, headers = _fetch(base + "/data/atlas.json")
        assert code == 200
        assert "no-store" in headers.get("Cache-Control", "")
        assert json.loads(body)["counts"]["total"] == payload["counts"]["total"]

        # Negative controls: path traversal & encoded traversal rejected
        code, body, _ = _fetch(base + "/../secret.txt")
        assert code == 403 and b"TOP-SECRET" not in body

        code, body, _ = _fetch(base + "/%2e%2e/secret.txt")
        assert code == 403 and b"TOP-SECRET" not in body

        # Negative control: foreign host still rejected on static routes
        code, _, _ = _fetch(base + "/", {"Host": "evil.example"})
        assert code == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_export_atlas_scrubs_pii_from_handoffs_non_email_handles_proofs_and_repos(db_path):
    db.init_db(db_path)
    with db.connect(db_path) as conn:
        eid = graph.get_or_create(
            conn,
            "github",
            "bob-dev",
            "Verified via bob.private@example.com",
            name="Bob bob.private@example.com +1 555-333-4444",
            bio="Maintainer",
        )
        graph.add_identity(conn, eid, "signal", "+1-555-888-9999", "Phone match +1 555-888-9999", 0.9)
        graph.add_identity(conn, eid, "phone", "+1-555-777-6666", "Direct phone", 0.8)
        graph.add_identity(
            conn,
            eid,
            "x",
            "bob.alt@example.com",
            "Email proof bob.alt@example.com",
            0.7,
            url="https://x.com/bob.alt@example.com",
        )
        graph.add_owed(
            conn,
            who="Bob bob.owed@example.com",
            thread_url="https://github.com/org/repo/issues/1",
            repo="org/bob.repo@example.com",
            entity_id=eid,
            note="Call +1 555-111-2222 or email bob.note@example.com",
        )
        conn.execute(
            "INSERT INTO dev_goals (title, repo, handle, status, created_at) VALUES (?, ?, ?, 'open', ?)",
            ("Ship fix for carol.goal@example.com", "org/goal.secret@example.com", "bob-dev", db.utcnow()),
        )
        conn.commit()
        doc = atlas.export_atlas(conn)

    raw = json.dumps(doc)
    for leaked in (
        "bob.private@example.com",
        "bob.private%40example.com",
        "bob.alt@example.com",
        "bob.alt%40example.com",
        "bob.owed@example.com",
        "bob.owed%40example.com",
        "bob.repo@example.com",
        "bob.repo%40example.com",
        "bob.note@example.com",
        "carol.goal@example.com",
        "carol.goal%40example.com",
        "goal.secret@example.com",
        "goal.secret%40example.com",
        "555-333-4444",
        "555-888-9999",
        "555-777-6666",
        "555-111-2222",
    ):
        assert leaked not in raw, f"PII leaked into atlas export: {leaked}"
    # Related IDs must still all resolve cleanly
    ids = {it["id"] for it in doc["items"]}
    for it in doc["items"]:
        for rel in it["related"]:
            assert rel in ids, f"dangling related id {rel}"


def test_export_atlas_caches_reciprocity_once_per_entity(seeded, monkeypatch):
    calls = 0
    orig = graph.check_reciprocity

    def counting(conn, eid):
        nonlocal calls
        calls += 1
        return orig(conn, eid)

    monkeypatch.setattr(graph, "check_reciprocity", counting)
    entity_count = seeded.execute("SELECT COUNT(*) FROM entities WHERE kind != 'repo'").fetchone()[0]
    atlas.export_atlas(seeded)
    assert calls == entity_count


def test_export_atlas_flags_owner_and_never_suggests_a_warm_check_in(seeded, monkeypatch):
    monkeypatch.delenv("WAVELENGTH_OWNER", raising=False)
    warm = [i["id"] for i in atlas.export_atlas(seeded)["items"] if i["id"].startswith("opp:warm:")]
    eid = int(warm[0].rsplit(":", 1)[1])
    with seeded:
        seeded.execute("INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('owner_entity_id', ?)", (str(eid),))
    items = atlas.export_atlas(seeded)["items"]
    assert [i["id"].rsplit(":", 1)[1] for i in items if i.get("is_owner")] == [str(eid)]
    assert f"opp:warm:{eid}" not in {i["id"] for i in items}
