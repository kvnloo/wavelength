"""Profile URL helpers shared by adapters."""

from __future__ import annotations

import re
from urllib.parse import quote, urlparse

_RESERVED = {
    "", "about", "explore", "features", "home", "i", "intent", "login", "marketplace",
    "notifications", "orgs", "pricing", "search", "settings", "share", "sponsors", "topics",
    "hashtag", "messages", "compose", "in", "profile", "channel", "watch",
}
_HANDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


def host_of(url: str) -> str:
    host = (urlparse(url if "//" in url else "//" + url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def norm_url(url: str) -> str:
    """Comparison key: no scheme, www, query, fragment or trailing slash."""
    p = urlparse(url.strip() if "//" in url else "//" + url.strip())
    host = (p.hostname or "").lower()
    host = host[4:] if host.startswith("www.") else host
    if host == "twitter.com":
        host = "x.com"
    return (host + p.path.rstrip("/")).lower()


def classify_url(url: str) -> tuple[str, str] | None:
    """Map a profile URL to ``(platform, handle)`` or ``None`` if unrecognised."""
    host = host_of(url)
    parts = [x for x in urlparse(url if "//" in url else "//" + url).path.split("/") if x]
    if not host or not parts and host not in {"github.com"}:
        return None
    if host == "github.com":
        if len(parts) == 1 and parts[0].lower() not in _RESERVED and _HANDLE.match(parts[0]):
            return "github", parts[0].lower()
    elif host in {"x.com", "twitter.com"}:
        if len(parts) == 1 and parts[0].lower() not in _RESERVED and _HANDLE.match(parts[0]):
            return "x", parts[0].lower()
    elif host == "linkedin.com":
        if len(parts) >= 2 and parts[0] == "in":
            return "linkedin", parts[1].lower()
    elif host in {"youtube.com", "m.youtube.com"}:
        if parts and parts[0].startswith("@"):
            return "youtube", parts[0][1:].lower()
        if len(parts) >= 2 and parts[0] == "channel":
            return "youtube", parts[1]
    elif host == "bsky.app":
        if len(parts) >= 2 and parts[0] == "profile":
            return "bluesky", parts[1].lower()
    elif parts and parts[0].startswith("@") and len(parts[0]) > 1:
        return "mastodon", f"{parts[0][1:].lower()}@{host}"
    return None


def profile_url(platform: str, handle: str) -> str:
    h = quote(handle.lstrip("@"), safe="@._-")
    if platform == "github":
        return f"https://github.com/{h}"
    if platform == "x":
        return f"https://x.com/{h}"
    if platform == "linkedin":
        return f"https://www.linkedin.com/in/{h}/"
    if platform == "bluesky":
        return f"https://bsky.app/profile/{h}"
    if platform == "youtube":
        return f"https://www.youtube.com/channel/{h}" if h.startswith("UC") else f"https://www.youtube.com/@{h}"
    if platform == "mastodon" and "@" in h:
        user, _, host = h.partition("@")
        return f"https://{host}/@{user}"
    return ""
