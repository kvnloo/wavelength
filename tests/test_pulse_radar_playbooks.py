from datetime import datetime, timezone

from wavelength import playbooks, pulse, radar
from wavelength.adapters.github import GitHubClient

CONTRIB = """# Contributing
Please keep at most 2 open PRs at a time.
- Run the tests before you push.
Do not submit AI-generated boilerplate.
"""


def test_pulse_ranks_active_first(seeded):
    items = pulse.pulse_items(seeded)
    assert items[0]["handle"] == "bob-builds"
    assert items[0]["label"] in {"hot", "active", "warming", "quiet"}


def test_goal_dag(conn):
    g = pulse.add_goal(conn, "ship it", repo="acme-labs/widget")
    pulse.link_commits(conn, "acme-labs/widget", "a1", "b2", g)
    assert pulse.goal_dag(conn, g)


def test_fork_deltas(conn):
    pulse.record_forks(conn, "acme-labs/widget", [{"fork_repo": "alice-dev/widget", "stars": 1}],
                       "2026-01-01T00:00:00Z")
    pulse.record_forks(conn, "acme-labs/widget", [{"fork_repo": "alice-dev/widget", "stars": 5}],
                       "2026-01-02T00:00:00Z")
    assert pulse.fork_deltas(conn, "acme-labs/widget")


def test_radar_noise_and_score():
    assert radar.is_noise({"fork": True})
    assert radar.is_noise({"archived": True})
    assert radar.is_noise({"name": "ok", "fork": False, "archived": False}) is None
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh = {"stargazers_count": 50, "created_at": stamp, "pushed_at": stamp}
    assert radar.score_repo(fresh, now) > 0


def test_radar_discover_with_fake_transport(conn):
    import json

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    repos = [{"full_name": "acme-labs/newtool", "name": "newtool", "html_url": "https://github.com/acme-labs/newtool",
              "description": "demo", "stargazers_count": 10, "fork": False, "archived": False,
              "created_at": now, "pushed_at": now, "owner": {"login": "acme-labs"}}]
    client = GitHubClient(token="t", transport=lambda *a: (200, {"etag": "e1"}, json.dumps(repos).encode()))
    found = radar.scan(conn, client, ["acme-labs"])
    assert found and radar.radar_items(conn)[0]["repo"] == "acme-labs/newtool"


def test_parse_contributing():
    parsed = playbooks.parse_contributing(CONTRIB)
    assert parsed["max_open_prs"] == 2 and parsed["rules"]


def test_playbook_roundtrip_and_preflight(seeded):
    pb = playbooks.get_playbook(seeded, "acme-labs/widget")
    assert pb["found"] and pb["max_open_prs"] == 2
    assert playbooks.get_playbook(seeded, "acme-labs/none")["found"] is False
    assert not playbooks.preflight_pr(seeded, "acme-labs/widget", "Fix", "body", open_prs=2)["ok"]
    assert playbooks.preflight_pr(seeded, "acme-labs/widget", "Fix", "## Testing\n## Motivation", open_prs=0)["ok"]
    assert not playbooks.preflight_pr(seeded, "acme-labs/widget", "", "")["ok"]
