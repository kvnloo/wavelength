"""Draft-only messaging helpers. Nothing in this module can send a message.

It builds a short draft, a deep link into the target app, and a ``beeper://`` handoff URI.
Optionally it can search chats through the Beeper Desktop local API (read-only). You review
and press send yourself.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from typing import Any

from ..urls import profile_url

MAX_DRAFT = 600


def build_draft(name: str, repo: str = "", pr_number: int | str | None = None, pr_title: str = "",
                context: str = "", sender: str = "") -> str:
    """A short, specific, value-first note. Nothing is invented: only what you pass in."""
    ref = f"{repo}#{pr_number}" if repo and pr_number else repo
    first = f"Hi {name}," if name else "Hi,"
    if ref and pr_title:
        opener = f"I came across {ref} ({pr_title})."
    elif ref:
        opener = f"I came across {ref}."
    else:
        opener = "I came across your work."
    parts = [first, opener, context.strip(), "No need to reply if the timing is off."]
    if sender:
        parts.append(f"- {sender}")
    return " ".join(p for p in parts if p)[:MAX_DRAFT]


def deep_link(platform: str, recipient: str, draft: str = "", subject: str = "") -> str:
    """Link that opens the recipient in the right app. Compose links need numeric X ids."""
    q = urllib.parse.quote
    if platform == "email" or "@" in recipient and platform not in {"mastodon", "bluesky"}:
        return f"mailto:{recipient}?subject={q(subject or 'Hello')}&body={q(draft)}"
    if platform == "x":
        if recipient.isdigit():
            return f"https://x.com/messages/compose?recipient_id={recipient}&text={q(draft)}"
        return profile_url("x", recipient)
    if platform in {"linkedin", "bluesky", "mastodon", "github"}:
        return profile_url(platform, recipient)
    return ""


def beeper_uri(platform: str, recipient: str, draft: str = "") -> str:
    """Best-effort handoff URI for Beeper Desktop. Behaviour depends on your Beeper version."""
    q = urllib.parse.quote
    return f"beeper://chat?network={q(platform)}&recipient={q(recipient)}&draft={q(draft)}"


def search_chats(query: str, base: str = "", token: str = "") -> list[dict[str, Any]]:
    """Read-only chat search against the Beeper Desktop local API. Returns ``[]`` if unreachable."""
    base = (base or os.environ.get("BEEPER_API_URL", "http://localhost:23373")).rstrip("/")
    if not base.startswith(("http://localhost", "http://127.0.0.1")):
        raise ValueError("Beeper API must be local")
    token = token or os.environ.get("BEEPER_ACCESS_TOKEN", "")
    req = urllib.request.Request(f"{base}/v1/chats/search?query={urllib.parse.quote(query)}",
                                 headers={"Authorization": f"Bearer {token}"} if token else {})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:  # noqa: S310
            data = json.loads(resp.read())
    except (OSError, ValueError):
        return []
    return data.get("items", []) if isinstance(data, dict) else []
