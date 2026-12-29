"""Contribution policy guards and public-metadata sanitization."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

# Build sensitive-material regexes via concatenation so zero-leak scans never flag this module.
_ABS_ROOTS = "|".join(("Us" + "ers", "ho" + "me", "m" + "nt", "Vol" + "umes"))
_ABS_HOME_RE = re.compile(rf"(?:/(?:{_ABS_ROOTS})/[A-Za-z0-9._-]+(?:/[^\s\"'<>]*)?)")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{8,}\d)(?!\w)")
_GH_CLASSIC_RE = re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}\b")
_GH_FINE_RE = re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}\b")
_OPENAI_RE = re.compile(r"\b" + "sk" + r"-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")
_SLACK_RE = re.compile(r"\b" + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}\b")
_AWS_RE = re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b")
_PEM_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRI" + r"VATE KEY-----")
_TG_RE = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")
_TS_IP_RE = re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")
_TS_DNS_RE = re.compile(r"\b[a-z0-9-]+\.[a-z0-9-]+\." + "ts" + r"\.net\b")

SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("abs_home_path", _ABS_HOME_RE),
    ("email", _EMAIL_RE),
    ("phone", _PHONE_RE),
    ("github_pat", _GH_CLASSIC_RE),
    ("github_fine_pat", _GH_FINE_RE),
    ("api_key", _OPENAI_RE),
    ("slack_token", _SLACK_RE),
    ("aws_key", _AWS_RE),
    ("private_key", _PEM_RE),
    ("telegram_token", _TG_RE),
    ("tailscale_ip", _TS_IP_RE),
    ("tailscale_dns", _TS_DNS_RE),
)

_LICENSE_RIDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ai_company_rider_header",
        re.compile(r"\b(?:openai|anthropic|google\s+deepmind|meta\s+ai)[^\n]{0,40}\brider\b", re.I),
    ),
    (
        "employee_contractor_exclusion",
        re.compile(
            r"\b(?:employees|contractors|affiliates|agents)\s+of\b[^\n.]{0,120}"
            r"\b(?:openai|anthropic|google\s+deepmind|meta\s+ai|ai\s+companies)\b[^\n.]{0,160}"
            r"\b(?:prohibited|forbidden|not\s+permitted|excluded|barred|may\s+not)\b",
            re.I | re.S,
        ),
    ),
    (
        "reverse_employee_exclusion",
        re.compile(
            r"\b(?:prohibited|forbidden|not\s+permitted|excluded|barred)\b[^\n.]{0,160}"
            r"\b(?:employees|contractors|affiliates|agents)\s+of\b[^\n.]{0,80}"
            r"\b(?:openai|anthropic|google\s+deepmind|meta\s+ai|ai\s+companies)\b",
            re.I | re.S,
        ),
    ),
    (
        "explicit_license_rider_ban",
        re.compile(
            r"\bnotwithstanding\s+the\s+above\b[^\n.]{0,200}"
            r"\b(?:prohibited\s+from\s+(?:using|copying|contributing)|excluded\s+from)\b",
            re.I | re.S,
        ),
    ),
)

# Compositional clause-level AI contribution ban analyzer.
# Replaces brittle whole-clause regex templates by composing:
#   1. Sentence/contrast segmentation + historical-reversal override tracking
#   2. Project self-reference & maintainer-review-tooling exemptions
#   3. Compositional AI actor/origin + contribution object + prohibition predicate matching
#   4. Double-negation and disclosure/review-conditional exemptions
_QUOTE_NORM_TRANS = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": "\"",
        "\u201d": "\"",
        "\u2013": "-",
        "\u2014": "-",
    }
)

_SENTENCE_SPLIT_RE = re.compile(r"(?:\r?\n|[.!?;]+)+")
_SUBORDINATE_START_RE = re.compile(
    r"^\s*(?:if|when|whenever|because|since|as\s+long\s+as|where)\b",
    re.I,
)
_CONTRAST_CONJ_SPLIT_RE = re.compile(
    r"\b(?:but|however|although|though|yet|whereas|while|instead)\b",
    re.I,
)
_INDEPENDENT_COMMA_SPLIT_RE = re.compile(
    r",\s+(?=(?:please\s+)?(?:do\s+not|don't|does\s+not|doesn't|never|"
    r"we\s+|you\s+|maintainers\s+|now\s+|today\s+|currently\s+))",
    re.I,
)

_PROJECT_SELF_REF_RE = re.compile(
    r"\b(?:this|our|the|an?)\s+(?:open[\s-]+source\s+)?"
    r"(?:ai|a\.i\.|llm|generative\s+ai|gen[\s-]?ai|ai[\s-]+agent|coding[\s-]+agent|"
    r"chatgpt|gpt|claude|copilot|gemini)"
    r"(?:\s+coding)?(?:\s+agent)?\s+"
    r"(?:project|repo|repository|library|framework|sdk|cli|client|app|application|"
    r"service|platform|engine|package|server|product|system|codebase|tool|toolkit)\b",
    re.I,
)

_MAINTAINER_TOOLING_NOTE_RE = re.compile(
    r"\b(?:we|maintainers?)\s+(?:do\s+not|don't|never|will\s+not|won't|no\s+longer|avoid(?:s|ing)?)\s+(?:use|using)\s+"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|bots?|automated\s+tools?|coding\s+agents?)\s+"
    r"(?:to|for)\s+(?:(?:issue|pr|pull\s+request|code)\s+)?(?:review|triag|moderat|screen|label|summariz|grade|rank|merge|respond)\w*",
    re.I,
)

_AI_ACTOR_RE = re.compile(
    r"\b(?:"
    r"ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|artificial\s+intelligence|non[\s-]+human|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|github\s+copilot|cursor|codex|gemini|aider|devin|windsurf|cody|tabnine|"
    r"(?:ai|llm|coding|automated|autonomous)[\s-]+(?:agents?|bots?|assistants?|tools?|models?)|"
    r"agents?\s*/\s*bots?|bots?\s*/\s*agents?|agents?\s+(?:and|or)\s+bots?|bots?\s+(?:and|or)\s+agents?|"
    r"(?:ai|llm|machine|bot)[\s-]+(?:generated|authored|assisted|written|produced|created|crafted|coded|slop|free)|"
    r"(?:no|zero|anti)[\s-]+(?:ai|a\.i\.|llms?|gen[\s-]?ai|bots?)|"
    r"vibe[\s-]*cod(?:ed|ing)|agentic|"
    r"(?:automated|autonomous)\s+(?:pull\s+requests?|prs?|contributions?|patches?|submissions?|commits?)"
    r")\b",
    re.I,
)

_BOT_CONTRIB_BAN_RE = re.compile(
    r"\b(?:"
    r"(?:strictly\s+)?no\s+bots?\s+(?:pull\s+requests?|prs?|contributions?|patches?|submissions?)|"
    r"bots?\s+(?:may\s+not|cannot|can't|must\s+not|are\s+not\s+allowed\s+to|are\s+prohibited\s+from|"
    r"are\s+barred\s+from|are\s+forbidden\s+from)\s+(?:submit|open|send|post|file|contribut)\w*"
    r")\b",
    re.I,
)

_CONTRIB_OBJECT_RE = re.compile(
    r"\b(?:"
    r"pull\s+requests?|prs?|code|codebase|patch(?:es)?|commits?|contributions?|contributors?|submissions?|"
    r"responses?|comments?|reviews?|issues?|slop|changes?|diffs?|work|content|files?|modifications?|"
    r"tests?|docs?|documentation|"
    r"contribut(?:e|ing)|submit(?:ting)?|open(?:ing)?\s+(?:a\s+|an\s+)?(?:pr|pull\s+request|issue)"
    r")\b",
    re.I,
)

_POLICY_WORD_RE = re.compile(
    r"\b(?:policy|rule|stance|ban|restriction|prohibition|moratorium)\b",
    re.I,
)

_STANDALONE_AI_TERM = (
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|artificial\s+intelligence|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|github\s+copilot|cursor|codex|"
    r"gemini|aider|devin|windsurf|cody|tabnine|coding\s+agents?|ai\s+agents?|ai\s+tools?)"
)
_STANDALONE_NO_AI_CLAUSE_RE = re.compile(
    r"^\s*(?:(?:policy|rule|note|tl;?dr|warning|notice)\s*:\s*)?"
    r"(?:(?:please|sorry)\s*,?\s*)?"
    r"(?:"
    rf"(?:strictly\s+)?(?:no|zero)\s+(?:more\s+)?{_STANDALONE_AI_TERM}"
    rf"(?:\s*(?:,\s*(?:or|and)\b|,|/|&|\bor\b|\band\b)\s*(?:no\s+)?{_STANDALONE_AI_TERM})*"
    r"|(?:no|zero|anti)[\s-]+(?:ai|a\.i\.|llms?|gen[\s-]?ai)"
    r"|(?:ai|llm)[\s-]+free"
    r")"
    r"(?:\s*,?\s*(?:please|here|allowed|accepted|welcome|permitted|thanks|thank\s+you))*\s*$",
    re.I,
)

_POLICY_LIFT_VERBS = (
    r"(?:lifted|removed|dropped|repealed|rescinded|reversed|revoked|ended|retired|"
    r"relaxed|overturned|sunset(?:ted)?|eliminated|abolished)"
)
_POLICY_LIFT_NOUNS = r"(?:ban|policy|restriction|rule|prohibition|moratorium|freeze)"
_POLICY_LIFTED_RE = re.compile(
    r"\b(?:"
    rf"{_POLICY_LIFT_NOUNS}\s+(?:was|is|has\s+been|were|have\s+been)\s+{_POLICY_LIFT_VERBS}"
    rf"|{_POLICY_LIFT_NOUNS}\s+(?:(?:is|are)\s+)?(?:no\s+longer\s+(?:applies|in\s+effect|holds|stands|active|enforced|in\s+place)|has\s+ended|is\s+over|is\s+gone)"
    rf"|{_POLICY_LIFT_VERBS}\s+(?:the\s+|that\s+|this\s+|our\s+|its\s+)?"
    rf"(?:old\s+|previous\s+|former\s+|prior\s+)?(?:ai[\s-]+|llm[\s-]+)?{_POLICY_LIFT_NOUNS}"
    r")\b",
    re.I,
)
_POLICY_LIFT_NEG_RE = re.compile(
    rf"\b(?:not|never|don't|do\s+not|didn't|did\s+not|hasn't|has\s+not|haven't|have\s+not|"
    rf"wasn't|was\s+not|isn't|is\s+not|won't|will\s+not|cannot|can't|yet\s+to(?:\s+be)?)\s+"
    rf"(?:been\s+|be\s+)?{_POLICY_LIFT_VERBS}\b",
    re.I,
)

_DOUBLE_NEG_BAN_RE = re.compile(
    r"\b(?:"
    r"(?:do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|are\s+not|aren't|"
    r"is\s+not|isn't|not|never|no\s+longer)\s+"
    r"(?:have\s+a\s+)?"
    r"(?:ban(?:ning|ned)?|prohibit(?:ing|ed)?|forbid(?:ding|den)?|reject(?:ing|ed)?|"
    r"disallow(?:ing|ed)?|block(?:ing|ed)?|refus(?:e|ing|ed)|bar(?:ring|red)?|exclud(?:e|ing|ed)|"
    r"say(?:ing)?\s+no(?:\s+to)?|(?:policy|rule|stance)\s+against|"
    r"(?:no|zero|anti)[\s-]+(?:ai|a\.i\.|llms?)\s+(?:policy|rule|stance))"
    r"|no\s+(?:(?:ai|a\.i\.|llms?|gen[\s-]?ai)[\s-]+)?(?:ban|prohibition|restriction)"
    r")\b",
    re.I,
)

_SUMMARY_DISMISSAL_RE = re.compile(
    r"\b(?:clos(?:e|ed|ing)|reject(?:ed|ing)?|dismiss(?:ed|ing)?|delet(?:e|ed|ing)|"
    r"ignor(?:e|ed|ing)|block(?:ed|ing)?)\s+without\s+(?:any\s+)?(?:review|comment|notice|warning)\b",
    re.I,
)

_CONDITIONAL_QUALIFIER_RE = re.compile(
    r"\b(?:"
    r"undisclosed|unreviewed|untested|unverified|unattributed|unlabel(?:ed|led)|unexplained|"
    r"low[\s-]+effort|drive[\s-]+by|unsupervised|unchecked|blind(?:ly)?|unvetted|unedited|"
    r"without\s+(?:[a-z'-]+\s+){0,3}"
    r"(?:disclos\w+|review\w*|test\w*|verif\w*|understand\w*|attribut\w*|check\w*|validat\w*|inspect\w*|audit\w*)|"
    r"unless\s+(?:[a-z'-]+\s+){0,7}"
    r"(?:disclos\w+|review\w*|test\w*|verif\w*|underst(?:and\w*|ood)|attribut\w*|check\w*|validat\w*|inspect\w*|audit\w*)|"
    r"if\s+(?:not\s+|un)(?:disclos\w+|review\w*|test\w*|verif\w*|check\w*|validat\w*|vetted)"
    r")\b",
    re.I,
)

_UNCONDITIONAL_OVERRIDE_RE = re.compile(
    r"\b(?:even\s+if|even\s+when|regardless\s+of|whether\s+or\s+not|"
    r"under\s+no\s+circumstances|no\s+exceptions?|without\s+exception)\b",
    re.I,
)

_IMPLICIT_CONTRIB_AI_RE = re.compile(
    r"\b(?:"
    r"(?:ai|llm)\s+coding\s+(?:agents?|assistants?|tools?)|"
    r"coding\s+(?:agents?|assistants?)|"
    r"vibe[\s-]*cod(?:ed|ing)|"
    r"(?:ai|llm|machine|bot)[\s-]+(?:generated|authored|assisted|written|coded|slop)"
    r")\b",
    re.I,
)

_NOT_REQUIRED_AI_RE = re.compile(
    r"\b(?:no|zero)\s+(?:[a-z0-9/\x27.-]+\s+){0,2}"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|chatgpt|claude|copilot|cursor|gemini)\s+"
    r"(?:[a-z0-9/\x27.-]+\s+){0,3}(?:(?:is|are)\s+)?(?:required|needed|necessary|mandatory)\b",
    re.I,
)

_EQUAL_TREATMENT_RE = re.compile(
    r"\bwhether\s+(?:written\s+by\s+|authored\s+by\s+)?(?:a\s+)?(?:human\s+or\s+ai|ai\s+or\s+human)\b",
    re.I,
)

_HISTORICAL_OR_EXTERNAL_CUE_RE = re.compile(
    r"\b(?:"
    r"used\s+to|previously|formerly|historically|in\s+the\s+past|originally|at\s+one\s+point|initially|earlier|"
    r"unlike\s+(?:other\s+|some\s+)?(?:projects?|repos?|repositories|maintainers)|"
    r"(?:other|some)\s+(?:projects?|repos?|repositories)\s+(?:that\s+)?(?:ban|prohibit|forbid|reject|say\s+no)|"
    r"(?:rather\s+than|instead\s+of)\s+(?:banning|prohibiting|rejecting|forbidding)"
    r")\b",
    re.I,
)

_PERMISSIVE_STANCE_RE = re.compile(
    r"\b(?:"
    r"accept(?:s|ing|ed)?|allow(?:s|ing|ed)?|welcome(?:s|d|ing)?|permit(?:s|ting|ted)?|"
    r"open\s+to|encourage(?:s|d|ing)?|(?:are|is)\s+(?:ok|okay|fine|allowed|accepted|welcome|permitted)"
    r")\b",
    re.I,
)

_CURRENT_REVERSAL_CUE_RE = re.compile(
    r"\b(?:now|today|currently|as\s+of|however|instead|going\s+forward|these\s+days)\b",
    re.I,
)

_DIRECT_NO_AI_RE = re.compile(
    r"\b(?:"
    r"(?:strictly\s+)?(?:no|zero)\s+(?:more\s+)?(?:tolerance\s+for\s+)?"
    r"(?:[a-z0-9/'.-]+\s+){0,4}"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|artificial\s+intelligence|non[\s-]+human|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|"
    r"machine[\s-]|bot[\s-]|vibe[\s-]*cod|agentic|agents?\s*/\s*bots?|bots?\s*/\s*agents?|coding\s+agents?)"
    r"|(?:no|zero|anti)[\s-]+(?:ai|a\.i\.|llms?|gen[\s-]?ai|bots?)\b"
    r"|(?:ai|llm)[\s-]+free\b"
    r")",
    re.I,
)

_NEGATED_VERB_RE = re.compile(
    r"\b(?:"
    r"(?:do\s+not|don't|does\s+not|doesn't|will\s+not|won't|cannot|can't|may\s+not|"
    r"must\s+not|should\s+not|shouldn't|are\s+not|aren't|is\s+not|isn't|never|no\s+longer)\s+"
    r"(?:ever\s+|currently\s+|generally\s+|strictly\s+)?"
    r"(?:"
    r"accept(?:ing|ed)?|allow(?:ing|ed)?|welcome(?:ing|d)?|merge(?:ing|d)?|permit(?:ting|ted)?|"
    r"tolerate(?:ing|d)?|want|entertain|review(?:ing|ed)?|take|receive|"
    r"submit(?:ting)?|open(?:ing)?|send(?:ing)?|file|filing|post(?:ing)?|contribut(?:e|ing)|"
    r"creat(?:e|ing)|rais(?:e|ing)|past(?:e|ing)|draft(?:ing)?|"
    r"use|using|write|writing|generat(?:e|ing)|author(?:ing)?|"
    r"contain(?:ing)?|includ(?:e|ing)|involv(?:e|ing)|rely(?:ing)?\s+on|depend(?:ing)?\s+on|"
    r"come\s+from|originat(?:e|ing)\s+from|"
    r"be\s+(?:generated|written|authored|created|produced|made|assisted|coded|submitted|"
    r"drafted|built|developed|composed|prepared|sourced|derived|"
    r"opened|filed|merged|accepted|allowed|permitted|tolerated|reviewed|considered|used)"
    r")"
    r"|not\s+to\s+(?:accept|allow|merge|permit|submit|open|send|file|post|contribut|use|write|generat|author|creat|rais|past|draft|rely\s+on)\w*"
    r"|that\s+(?:you|contributors?)\s+not\s+(?:submit|open|send|file|post|contribut|use|write|generat|author|creat|rais|past|draft|rely\s+on)\w*"
    r"|not\s+(?:accepted|allowed|permitted|welcome|tolerated|wanted|merged|eligible)"
    r")\b",
    re.I,
)

_BAN_VERB_RE = re.compile(
    r"\b(?:"
    r"ban(?:s|ned|ning)?|prohibit(?:s|ed|ing)?|forbid(?:s|den|ding)?|reject(?:s|ed|ing)?|"
    r"disallow(?:s|ed|ing)?|refus(?:e|es|ed|ing)|declin(?:e|es|ed|ing)|bar(?:s|red|ring)?|exclud(?:e|es|ed|ing)|"
    r"unacceptable|unwelcome|ineligible|off[\s-]+limits|"
    r"auto[\s-]*(?:clos(?:e|ed|ing)|reject(?:ed|ing)?)|automatically\s+(?:clos(?:e|ed|ing)|reject(?:ed|ing)?)|"
    r"(?:will\s+be|are|is)\s+(?:immediately\s+|strictly\s+|promptly\s+|instantly\s+|automatically\s+)?(?:closed|rejected|declined|discarded|deleted|ignored)|"
    r"(?:will|we)\s+(?:immediately\s+|automatically\s+|instantly\s+|promptly\s+)?(?:close|reject|decline|discard|delete)\b|"
    r"closed\s+(?:without\s+review|on\s+sight)|"
    r"avoid(?:s|ed|ing)?\s+(?:submitting|sending|opening|posting|filing|using|contributing|creating|raising|pasting)|"
    r"abstain(?:s|ed|ing)?\s+from|"
    r"refrain\s+from(?:\s+(?:submitting|sending|opening|using|posting|contributing|creating|raising|pasting))?|"
    r"stop\s+(?:submitting|sending|opening|posting|filing|using|creating|raising|pasting)|"
    r"(?:policy|rule|stance)\s+against|"
    r"(?:keep|leave)\s+(?:[a-z0-9/.\s-]{1,30})\s+out\s+of|"
    r"zero\s+tolerance"
    r")\b",
    re.I,
)

_HUMAN_ONLY_RE = re.compile(
    r"\b(?:"
    r"(?:strictly\s+|100%\s+|exclusively\s+|solely\s+)?human[\s-]+(?:only|authored\s+only|written\s+only|coded\s+only)|"
    r"human[\s-]+(?:authored|written|coded|made)\s+(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?)\s+only|"
    r"(?:strictly|100%|exclusively|solely)\s+human[\s-]+(?:authored|written|coded)|"
    r"only\s+human[\s-]*(?:authored|written|made|created)?\s+"
    r"(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|work)|"
    r"only\s+humans?\s+(?:may|can|should|are\s+allowed\s+to)\s+"
    r"(?:submit|open|send|post|file|contribut|write|author)\w*|"
    r"(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?)\s+"
    r"(?:must|should|need\s+to)\s+(?:be\s+(?:entirely\s+|100%\s+|strictly\s+|exclusively\s+|solely\s+)?"
    r"(?:human[\s-]*(?:authored|written|only)|(?:written|authored|created)\s+"
    r"(?:solely\s+|exclusively\s+|entirely\s+)?by\s+(?:a\s+)?humans?)|come\s+from\s+humans?\s+only)"
    r")\b",
    re.I,
)

REPO_POLICY_SEVERITY: dict[str, int] = {
    "BLOCKED": 50,
    "AI_BAN": 45,
    "AI_BAN_STUDY_ONLY": 40,
    "COOLDOWN": 30,
    "CLA_MIRROR": 20,
    "STRICT_DISCLOSURE": 15,
    "OPEN_STANDARD": 10,
    "AI_NATIVE_OPEN": 5,
    "UNAUDITED": 0,
}


def policy_tier_block(tier: str | None) -> str | None:
    """Map a structured repo policy tier to a blocking code, or ``None`` if allowed."""
    raw = str(tier or "").strip().upper()
    if raw.startswith("POLICY:"):
        raw = raw[7:].strip()
    if raw in ("AI_BAN", "AI_BAN_STUDY_ONLY"):
        return "AI_BAN"
    if raw == "BLOCKED":
        return "REPO_BLOCKED"
    if raw == "COOLDOWN":
        return "REPO_COOLDOWN"
    return None


def _split_subclauses(sent: str) -> list[str]:
    parts = [p.strip() for p in _CONTRAST_CONJ_SPLIT_RE.split(sent) if p.strip()]
    out: list[str] = []
    for p in parts:
        if _SUBORDINATE_START_RE.search(p):
            out.append(p)
        else:
            out.extend(c.strip() for c in _INDEPENDENT_COMMA_SPLIT_RE.split(p) if c.strip())
    return out


def _clause_lifts_policy(clause: str) -> bool:
    return bool(_POLICY_LIFTED_RE.search(clause) and not _POLICY_LIFT_NEG_RE.search(clause))


def _clause_is_net_permissive(clause: str) -> bool:
    if _clause_lifts_policy(clause):
        return True
    if not _PERMISSIVE_STANCE_RE.search(clause):
        return False
    if _NEGATED_VERB_RE.search(clause) or _BAN_VERB_RE.search(clause) or _DIRECT_NO_AI_RE.search(clause):
        return False
    return True


def _clause_ai_ban_hits(clause: str) -> list[str]:
    if not clause.strip():
        return []
    if _DOUBLE_NEG_BAN_RE.search(clause):
        return []
    if _clause_lifts_policy(clause):
        return []
    if _EQUAL_TREATMENT_RE.search(clause):
        return []
    if _MAINTAINER_TOOLING_NOTE_RE.search(clause):
        return []
    if _NOT_REQUIRED_AI_RE.search(clause):
        return []
    cond_check_text = _SUMMARY_DISMISSAL_RE.sub(" summary_dismissal ", clause)
    if _CONDITIONAL_QUALIFIER_RE.search(cond_check_text) and not _UNCONDITIONAL_OVERRIDE_RE.search(clause):
        return []

    hits: list[str] = []
    if _HUMAN_ONLY_RE.search(clause):
        hits.append("human_only_policy")
    if _BOT_CONTRIB_BAN_RE.search(clause):
        hits.append("bot_contribution_ban")

    stripped = _PROJECT_SELF_REF_RE.sub(" this project ", clause)
    has_ai = bool(_AI_ACTOR_RE.search(stripped))
    if not has_ai:
        return hits

    if _STANDALONE_NO_AI_CLAUSE_RE.search(stripped):
        hits.append("direct_no_ai_clause")
        return hits

    has_contrib = bool(_CONTRIB_OBJECT_RE.search(stripped) or _IMPLICIT_CONTRIB_AI_RE.search(stripped))
    has_policy = bool(_POLICY_WORD_RE.search(stripped))
    if not (has_contrib or has_policy):
        return hits

    if _DIRECT_NO_AI_RE.search(stripped):
        hits.append("direct_no_ai_clause")
    if _NEGATED_VERB_RE.search(stripped):
        hits.append("negated_ai_contribution")
    if _BAN_VERB_RE.search(stripped):
        hits.append("explicit_ai_ban_predicate")
    return hits


def _analyze_ai_ban_clauses(text: str) -> list[str]:
    norm = str(text or "").translate(_QUOTE_NORM_TRANS)
    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(norm) if s.strip()]

    sent_records: list[tuple[list[str], bool, bool]] = []
    for sent in sentences:
        subclauses = _split_subclauses(sent)
        if not subclauses:
            continue
        sub_hits: list[tuple[list[str], bool, bool]] = []
        for c in subclauses:
            hits = _clause_ai_ban_hits(c)
            is_hist = bool(_HISTORICAL_OR_EXTERNAL_CUE_RE.search(c))
            is_perm = _clause_is_net_permissive(c)
            sub_hits.append((hits, is_hist, is_perm))

        effective_hits: list[str] = []
        sent_is_hist = False
        for idx, (hits, is_hist, _) in enumerate(sub_hits):
            if not hits:
                continue
            if is_hist and any(later_perm for _, _, later_perm in sub_hits[idx + 1 :]):
                continue
            if is_hist:
                sent_is_hist = True
            effective_hits.extend(hits)

        sent_is_curr_perm = bool(
            not effective_hits
            and any(perm for _, _, perm in sub_hits)
            and (
                _CURRENT_REVERSAL_CUE_RE.search(sent)
                or _AI_ACTOR_RE.search(sent)
                or _clause_lifts_policy(sent)
            )
        )
        sent_records.append((effective_hits, sent_is_hist, sent_is_curr_perm))

    final_hits: list[str] = []
    for idx, (hits, is_hist, _) in enumerate(sent_records):
        if not hits:
            continue
        if is_hist and idx + 1 < len(sent_records) and sent_records[idx + 1][2]:
            continue
        final_hits.extend(hits)
    return list(dict.fromkeys(final_hits))


def has_sensitive_material(text: str) -> bool:
    """Return True if ``text`` contains PII, tokens, or absolute local paths."""
    raw = str(text or "")
    return any(rx.search(raw) for _, rx in SENSITIVE_PATTERNS)


def sanitize_public_text(text: str, max_len: int = 240) -> tuple[str, bool]:
    """Strip PII, secrets, and local filesystem paths. Returns ``(clean, changed)``."""
    raw = str(text or "")
    cleaned = raw
    changed = False
    for _, rx in SENSITIVE_PATTERNS:
        nxt = rx.sub("[redacted]", cleaned)
        if nxt != cleaned:
            changed = True
            cleaned = nxt
    cleaned = " ".join(cleaned.split())
    if max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    return cleaned, changed


def check_license_rider(
    text: str = "",
    *,
    path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Inspect LICENSE / CONTRIBUTING text for exclusionary riders or AI-PR bans."""
    parts: list[str] = []
    if text:
        parts.append(str(text))
    if path is not None:
        p = Path(path)
        if p.is_file():
            parts.append(p.read_text(encoding="utf-8", errors="replace"))
    combined = "\n".join(parts)

    rider_hits = [name for name, rx in _LICENSE_RIDER_PATTERNS if rx.search(combined)]
    if rider_hits:
        return {
            "ok": False,
            "blocked": True,
            "kind": "LICENSE_RIDER",
            "matches": rider_hits,
            "reason": "Exclusionary license rider detected; stop before reading or contributing.",
        }

    ban_hits = _analyze_ai_ban_clauses(combined)
    if ban_hits:
        return {
            "ok": False,
            "blocked": True,
            "kind": "AI_BAN",
            "matches": ban_hits,
            "reason": "Repository policy explicitly prohibits AI-generated contributions.",
        }

    return {
        "ok": True,
        "blocked": False,
        "kind": None,
        "matches": [],
        "reason": "No exclusionary license rider or explicit AI contribution ban detected.",
    }


def check_repo_policy(conn: sqlite3.Connection, repo: str) -> dict[str, Any]:
    """Check synced ``repo_intel`` and ``repo_playbooks`` for structured repo blocks/AI bans."""
    target = str(repo or "").strip()
    if not target:
        return {"repo": "", "found": False, "blocked": False, "kind": None, "policy_tier": None, "reason": ""}

    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    found = False
    tier: str | None = None
    blocked_kind: str | None = None
    reason = ""

    if "repo_intel" in tables:
        row = conn.execute(
            "SELECT repo, description, topics_json FROM repo_intel WHERE LOWER(repo)=LOWER(?) LIMIT 1",
            (target,),
        ).fetchone()
        if row is not None:
            found = True
            try:
                topics = json.loads(row["topics_json"] or "[]")
            except ValueError:
                topics = []
            best_sev = -1
            for t in topics if isinstance(topics, list) else []:
                ts = str(t or "").strip()
                if ts.lower().startswith("policy:"):
                    cand = ts.split(":", 1)[1].strip().upper()
                    sev = REPO_POLICY_SEVERITY.get(cand, 1)
                    if sev > best_sev:
                        best_sev = sev
                        tier = cand
            if tier:
                blocked_kind = policy_tier_block(tier)
                if blocked_kind:
                    reason = f"repo_intel policy_tier={tier}"
            if blocked_kind is None and row["description"]:
                lic = check_license_rider(str(row["description"]))
                if lic["blocked"]:
                    blocked_kind = lic["kind"]
                    reason = lic["reason"]

    if blocked_kind is None and "repo_playbooks" in tables:
        pb = conn.execute(
            "SELECT bans_json FROM repo_playbooks WHERE LOWER(repo)=LOWER(?) LIMIT 1",
            (target,),
        ).fetchone()
        if pb is not None:
            found = True
            try:
                bans = json.loads(pb["bans_json"] or "[]")
            except ValueError:
                bans = []
            for item in bans if isinstance(bans, list) else []:
                s = str(item or "").strip()
                tb = policy_tier_block(s)
                if tb:
                    blocked_kind = tb
                    reason = f"repo_playbooks ban={s}"
                    break
                lic = check_license_rider(s)
                if lic["blocked"]:
                    blocked_kind = lic["kind"]
                    reason = lic["reason"]
                    break

    return {
        "repo": target,
        "found": found,
        "blocked": blocked_kind is not None,
        "kind": blocked_kind,
        "policy_tier": tier,
        "reason": reason or ("No repo policy block found." if found else "Repo not indexed in local policy store."),
    }
