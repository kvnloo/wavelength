import json

import pytest

from wavelength import commons, graph
from wavelength.db import connect, init_db


def test_export_is_public_only(seeded):
    graph.add_identity(seeded, graph.resolve(seeded, "bob-builds"), "linkedin", "bob-in", "CSV_IMPORT", 0.5)
    text = json.dumps(commons.export_commons(seeded))
    assert "bob-in" not in text and "CSV_IMPORT" not in text
    for banned in ("touches", "owed", "reciprocity", "requested changes", "thanked in thread"):
        assert banned not in text
    assert "carol_ml" in text


def test_roundtrip_caps_and_does_not_reexport(seeded, tmp_path):
    bundle = commons.export_commons(seeded)
    other = tmp_path / "other.db"
    init_db(other)
    c2 = connect(other)
    stats = commons.import_commons(c2, bundle)
    assert stats["proof_links"] == 2 and stats["playbooks"] == 1
    assert graph.who(c2, "carol-ml")["found"]
    assert all(i["confidence"] <= 0.6 for i in graph.who(c2, "carol-ml")["identities"] if i["platform"] != "github")
    assert commons.export_commons(c2)["proof_links"] == []
    c2.close()


def test_import_rejects_bad_input(conn):
    with pytest.raises(ValueError):
        commons.import_commons(conn, {"schema": "nope"})
    bad = {"schema": commons.SCHEMA, "proof_links": [
        {"github": "a b", "platform": "x", "handle": "h", "proof": "REL_ME_RECIPROCAL"},
        {"github": "ok-dev", "platform": "x", "handle": "h", "proof": "MADE_UP"}]}
    assert commons.import_commons(conn, bad)["rejected"] == 2
