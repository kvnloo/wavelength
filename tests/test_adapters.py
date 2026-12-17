import json

from wavelength import graph
from wavelength.adapters import archives, beeper, feeds, relme
from wavelength.adapters.github import GitHubClient, decode_contents, ingest_profile

ATOM = b"""<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:yt="http://www.youtube.com/xml/schemas/2015">
<title>Carol ML</title><author><name>Carol ML</name><uri>https://www.youtube.com/channel/UCdemo0carol0ml0000000</uri></author>
<entry><title>t1</title><link href="https://www.youtube.com/watch?v=1"/>
<summary>code at https://github.com/carol-ml/tensors</summary></entry></feed>"""


def test_github_profile_social_accounts(conn):
    payload = {"data": {"user": {"login": "carol-ml", "name": "Carol", "bio": "", "url": "https://github.com/carol-ml",
                                 "socialAccounts": {"nodes": [{"provider": "TWITTER", "displayName": "c",
                                                               "url": "https://x.com/carol_ml"}]}}}}
    client = GitHubClient(token="t", transport=lambda *a: (200, {}, json.dumps(payload).encode()))
    eid = ingest_profile(conn, client, "carol-ml")
    proofs = {i["platform"]: i["proof"] for i in graph.identities_of(conn, eid)}
    assert proofs["x"] == graph.PROOF_GH_SOCIAL


def test_decode_contents():
    import base64

    assert decode_contents({"content": base64.b64encode(b"hi").decode(), "encoding": "base64"}) == "hi"


def test_feed_parsing_and_ingest(conn):
    assert feeds.parse_feed(ATOM)["entries"]
    assert "carol-ml" in feeds.github_profiles_in("see https://github.com/carol-ml")
    feeds.ingest_feed(conn, "https://example.com/feed.xml", fetch=lambda u: ATOM)


def test_relme_requires_reciprocity(conn):
    pages = {
        "https://carol.example/": '<a rel="me" href="https://github.com/carol-ml">gh</a>',
        "https://github.com/carol-ml": '<a rel="me" href="https://carol.example/">site</a>',
    }
    out = relme.ingest_relme(conn, "https://carol.example/", fetch=lambda u: pages.get(u, ""))
    assert out["verified"] == ["https://github.com/carol-ml"]
    one_way = {"https://dan.example/": '<a rel="me" href="https://github.com/dan-dev">gh</a>'}
    out = relme.ingest_relme(conn, "https://dan.example/", fetch=lambda u: one_way.get(u, ""))
    assert out["verified"] == [] and out["rejected"]


def test_linkedin_drops_email(conn, tmp_path):
    f = tmp_path / "Connections.csv"
    f.write_text("First Name,Last Name,URL,Email Address,Company,Position,Connected On\n"
                 "Erin,Example,https://www.linkedin.com/in/erin-example,erin@example.com,Acme,Eng,01 Jan 2025\n")
    archives.import_linkedin_connections(conn, f)
    dump = "".join(str(tuple(r)) for t in ("entities", "identities") for r in conn.execute(f"SELECT * FROM {t}"))
    assert "erin@example.com" not in dump and "erin-example" in dump


def test_jsonl_skips_dms(conn, tmp_path):
    f = tmp_path / "a.jsonl"
    f.write_text(json.dumps({"handle": "frank_x", "name": "Frank"}) + "\n"
                 + json.dumps({"handle": "gina_x", "type": "dm", "text": "secret message"}) + "\n")
    stats = archives.import_jsonl(conn, f, "x")
    assert graph.find_entity(conn, "x", "frank_x") is not None
    assert graph.find_entity(conn, "x", "gina_x") is None
    assert "secret message" not in "".join(str(tuple(r)) for r in conn.execute("SELECT * FROM entities"))
    assert stats


def test_beeper_is_draft_only():
    assert not [n for n in dir(beeper) if "send" in n.lower() and callable(getattr(beeper, n))]
    assert beeper.beeper_uri("x", "carol_ml", "hi").startswith("beeper://")
    assert "carol_ml" in beeper.deep_link("x", "carol_ml", "hi")
