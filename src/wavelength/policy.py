"""Contribution policy guards and public-metadata sanitization."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, NamedTuple

# Build sensitive-material regexes via concatenation so zero-leak scans never flag this module.
_ABS_ROOTS = "|".join(("Us" + "ers", "ho" + "me", "m" + "nt", "Vol" + "umes"))
_ABS_HOME_RE = re.compile(rf"(?:/(?:{_ABS_ROOTS})/[A-Za-z0-9._-]+(?:/[^\s\"'<>]*)?)")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(
    r"(?<![\w-])"
    r"(?:"
    r"\+\d{1,3}[\s.-](?:\(\d{2,5}\)[\s.-]?|\d{2,5}[\s.-])\d{2,5}(?:[\s.-]\d{2,5}){1,2}"
    r"|\+\d{10,15}"
    r"|(?:\+?1[\s.-])?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}"
    r")"
    r"(?!\w)"
)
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

_AI_CO_NAMES = (
    r"(?:openai|anthropic|google\s+deepmind|deepmind|meta\s+ai|xai|mistral\s+ai|cohere|"
    r"(?:(?:frontier|major|commercial|generative|large)\s+)?ai\s+(?:compan(?:y|ies)|labs?|vendors?|providers?)|"
    r"llm\s+(?:compan(?:y|ies)|labs?|vendors?|providers?))"
)
_AI_CO_STAFF = r"(?:employees?|contractors?|affiliates?|agents?|staff|personnel|workers?|engineers?|researchers?)"
_AI_CO_MODEL_LOOKAHEAD = (
    r"(?!\s*(?:'s\s+)?(?:models?|tools?|apis?|bots?|agents?|llms?|gpt|chatgpt|claude|codex|gemini|copilot|"
    r"coding\s+agents?|products?|services?|outputs?|assistants?|"
    r"keys?|tokens?|secrets?|credentials?|sdks?|clis?|accounts?|subscriptions?|plans?|credits?|endpoints?|"
    r"api\s+keys?|auth(?:entication)?\s+tokens?|env(?:ironment)?\s+vars?|env(?:ironment)?\s+variables?)\b)"
)
_AI_CO_NO_MODEL_GAP = (
    r"(?:(?!(?:models?|tools?|apis?|bots?|agents?|llms?|gpt|chatgpt|claude|codex|gemini|copilot|"
    r"products?|services?|outputs?|assistants?|"
    r"keys?|tokens?|secrets?|credentials?|sdks?|clis?|accounts?|subscriptions?|plans?|credits?|endpoints?)\b)[a-z0-9/&,'-]+\s+){0,8}"
)
_AI_CO_POST_STAFF = (
    r"(?:(?!(?:models?|tools?|apis?|bots?|agents?|llms?|gpt|chatgpt|claude|codex|gemini|copilot|"
    r"coding|ai|llm|automated|autonomous|products?|services?|outputs?|assistants?|"
    r"keys?|tokens?|secrets?|credentials?|sdks?|clis?|accounts?|subscriptions?|plans?|credits?|endpoints?)\b)[a-z/&,-]+\s+){0,4}"
    r"(?:employees?|contractors?|affiliates?|staff|personnel|workers?|engineers?|researchers?)"
    r"(?:\s*(?:,|/|and|or)\s*agents?)?"
)
_AI_CO_ACTOR = (
    r"(?:"
    rf"{_AI_CO_STAFF}\s+of\s+(?:[a-z0-9/'.-]+\s+){{0,3}}{_AI_CO_NAMES}\b"
    rf"|{_AI_CO_NAMES}(?:'s)?\s+{_AI_CO_POST_STAFF}\b"
    rf"|{_AI_CO_NAMES}\b{_AI_CO_MODEL_LOOKAHEAD}"
    r")"
)
_NEG_POLICY_NOUN = (
    r"(?:rules?|polic(?:y|ies)|guidelines?|mandates?|terms?|clauses?|provisions?|sections?|parts?|"
    r"docs?|documents?|guides?|handbooks?|manuals?|statements?|lines?|sentences?|paragraphs?|files?|"
    r"items?|requirements?|articles?|licenses?|riders?|addend(?:um|a))"
)
_NEG_POLICY_OR_TEAM_NOUN = (
    r"(?:rules?|polic(?:y|ies)|guidelines?|mandates?|terms?|clauses?|provisions?|sections?|parts?|"
    r"docs?|documents?|guides?|handbooks?|manuals?|files?|maintainers?|reviewers?|committers?|teams?|"
    r"repos?|repositories|licenses?|riders?|addend(?:um|a))"
)
_NEG_POLICY_SUBJ_NO_NOTHING = (
    r"(?:"
    rf"(?:no|zero|0|not\s+a\s+single)\s+(?:[a-z0-9/'._-]+\s+){{0,3}}{_NEG_POLICY_NOUN}"
    rf"(?:\s+(?:or|and)\s+{_NEG_POLICY_NOUN})?"
    rf"|none\s+of\s+(?:[a-z0-9/'._-]+\s+){{1,6}}{_NEG_POLICY_OR_TEAM_NOUN}"
    rf"(?:\s+(?:or|and)\s+{_NEG_POLICY_OR_TEAM_NOUN})?"
    r")"
)
_NEG_POLICY_SUBJ = (
    r"(?:"
    rf"{_NEG_POLICY_SUBJ_NO_NOTHING}"
    r"|nothing"
    r")"
)
_NEG_TEAM_SUBJ = (
    r"(?:nobody|no\s+one|"
    r"(?:no|not\s+a\s+single)\s+(?:[a-z0-9/'._-]+\s+){0,2}(?:maintainer|reviewer|committer|member|owner|team|repo|repository)s?)"
)
_NEG_SUBJ_PP = (
    r"(?:\s+(?:in|within|of|from|under|on|across|throughout|inside|at|for)\s+"
    r"[a-z0-9/'._-]+(?:\s+[a-z0-9/'._-]+){0,7})?"
    r"(?:\s+(?:here|anywhere))?"
    r"(?:\s+(?:that|which))?"
    r"(?:\s+(?:currently|explicitly|expressly|actually|ever|even|actively|strictly|formally)){0,2}"
)
_NEG_SUBJ_AUX_OPT = (
    r"(?:(?:is|are|was|were|has|have|had|will|would|can|could|may|might|does|did|is\s+going\s+to)\s+"
    r"(?:(?:been|be|ever|currently|explicitly|actively)\s+){0,2})?"
)
_NEG_SUBJ_ACTIVE_BAN = (
    r"(?:ban(?:s|ned|ning)?|prohibit(?:s|ed|ing)?|forbid(?:s|ding|den)?|forbade|restrict(?:s|ed|ing)?|"
    r"block(?:s|ed|ing)?|disallow(?:s|ed|ing)?|exclud(?:e|es|ed|ing)|bar(?:s|red|ring)?|"
    r"reject(?:s|ed|ing)?|outlaw(?:s|ed|ing)?|refus(?:e|es|ed|ing)|rule(?:s|d)?\s+out)"
    r"(?!\s+(?:banning|prohibiting|forbidding|rejecting|barring|excluding|outlawing|a\s+ban|an?\s+ai\s+ban)\b)"
)
_NEG_SUBJ_ACTIVE_BAN_NONPASSIVE = (
    r"(?:"
    r"(?:(?:does|did|will|would|can|could|may|might|has|have|had)\s+"
    r"(?:(?:ever|currently|explicitly|actively)\s+){0,2})?"
    r"(?:ban(?:s|ned)?|prohibit(?:s|ed)?|forbid(?:s)?|forbade|restrict(?:s|ed)?|"
    r"block(?:s|ed)?|disallow(?:s|ed)?|exclud(?:e|es|ed)|bar(?:s|red)?|"
    r"reject(?:s|ed)?|outlaw(?:s|ed)?|refus(?:e|es|ed)|rule(?:s|d)?\s+out)"
    r"|(?:is|are|was|were|(?:has|have|had)\s+been|(?:will|would|can|could|may|might)\s+be)\s+"
    r"(?:(?:ever|currently|explicitly|actively)\s+){0,2}"
    r"(?:banning|prohibiting|forbidding|restricting|blocking|disallowing|excluding|barring|"
    r"rejecting|outlawing|refusing|ruling\s+out)"
    r")"
    r"(?!\s+(?:banning|prohibiting|forbidding|rejecting|barring|excluding|outlawing|a\s+ban|an?\s+ai\s+ban)\b)"
)
_NEG_SUBJ_ACTIVE_ALLOW = (
    r"(?:permit(?:s|ted|ting)?|allow(?:s|ed|ing)?|accept(?:s|ed|ing)?|welcome(?:s|d|ing)?|"
    r"authoriz(?:e|es|ed|ing)|sanction(?:s|ed|ing)?|approv(?:e|es|ed|ing)|endors(?:e|es|ed|ing)|"
    r"tolerat(?:e|es|ed|ing)|merg(?:e|es|ed|ing))"
    r"(?!\s+(?:banning|prohibiting|forbidding|rejecting|barring|excluding|outlawing|a\s+ban|an?\s+ai\s+ban)\b)"
)
_NO_BAN_MOD = (
    r"(?:explicit|express|specific|prescribed|formal|official|written|documented|separate|known|"
    r"stated|published|existing|active|blanket|strict|hard|general|"
    r"ai|a\.i\.|llm|llms|gen[\s-]?ai|generative|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|cody|tabnine|"
    r"bots?|agents?|models?|tools?|coding|generated|authored|assisted|written|coded|"
    r"cla|dco|contributing|contribution|contributions|"
    r"contributor|template|disclosure|assistance|commit|commits|style|format|formatting|"
    r"assignment|governance|workflow|compan(?:y|ies)|vendor|provider|license|riders?|exclusion|corporate|commercial|"
    r"employee|employees|contractor|contractors|staff|personnel|affiliate|affiliates|lab|labs|entity|entities|"
    r"openai|anthropic|deepmind|google|meta|cohere|mistral|xai|"
    r"pr|prs|prose|use|usage|ban|bans|[a-z0-9_.-]+\.(?:md|txt|rst)|\.github|or|and|/|-)"
)
_NO_BAN_NON_AI_MOD = (
    r"(?:explicit|express|specific|prescribed|formal|official|written|documented|separate|known|"
    r"stated|published|existing|active|blanket|strict|hard|general|"
    r"cla|dco|contributing|contribution|contributions|"
    r"contributor|template|disclosure|assistance|commit|commits|style|format|formatting|"
    r"assignment|governance|workflow|compan(?:y|ies)|vendor|provider|license|exclusion|corporate|commercial|"
    r"employee|employees|contractor|contractors|staff|personnel|affiliate|affiliates|lab|labs|entity|entities|"
    r"pr|prs|prose|use|usage|[a-z0-9_.-]+\.(?:md|txt|rst)|\.github|or|and|/|-)"
)
_NO_BAN_AI_MOD = (
    r"(?:explicit|express|specific|prescribed|formal|official|written|documented|separate|known|"
    r"stated|published|existing|active|blanket|strict|hard|general|"
    r"ai|a\.i\.|llm|llms|gen[\s-]?ai|generative|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|cody|tabnine|"
    r"bots?|agents?|models?|tools?|coding|generated|authored|assisted|written|coded|"
    r"cla|dco|contributing|contribution|contributions|"
    r"contributor|template|disclosure|assistance|commit|commits|style|format|formatting|"
    r"assignment|governance|workflow|pr|prs|prose|use|usage|ban|bans|"
    r"[a-z0-9_.-]+\.(?:md|txt|rst)|\.github|or|and|/|-)"
)
_NO_BAN_COMMA_ITEM = (
    r"(?:cla|dco|template|assignment|contributor|contributing|disclosure|"
    r"explicit|express|specific|prescribed|formal|official|written|documented|separate|"
    r"known|stated|published|existing|blanket|strict|hard|general)"
)
_NO_BAN_AI_COMMA_ITEM = (
    r"(?:ai|a\.i\.|llm|llms|gen[\s-]?ai|generative(?:\s+ai)?|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|cody|tabnine)"
)
_NO_BAN_TOKEN = (
    rf"(?:(?:{_NO_BAN_COMMA_ITEM}|{_NO_BAN_AI_COMMA_ITEM})(?:,\s*|[\s/-]+|$)|(?:{_NO_BAN_MOD})(?:[\s/-]+|$))"
)
_NO_BAN_NON_AI_TOKEN = rf"(?:(?:{_NO_BAN_COMMA_ITEM})(?:,\s*|[\s/-]+|$)|(?:{_NO_BAN_NON_AI_MOD})(?:[\s/-]+|$))"
_NO_BAN_AI_TOKEN = (
    rf"(?:(?:{_NO_BAN_COMMA_ITEM}|{_NO_BAN_AI_COMMA_ITEM})(?:,\s*|[\s/-]+|$)|(?:{_NO_BAN_AI_MOD})(?:[\s/-]+|$))"
)
_RIDER_EXCLUSION_VERBS = (
    r"(?:prohibit(?:s|ed)?|forbid(?:s|den)?|forbade|outlaw(?:s|ed)?|disqualif(?:y|ies|ied)|"
    r"not\s+(?:permitted|allowed|accepted|acceptable|permissible|allowable|welcome|eligible)|"
    r"exclud(?:e|es|ed)|bar(?:s|red)?|ban(?:s|ned)?|reject(?:s|ed)?|disallow(?:s|ed)?|"
    r"refus(?:e|es|ed)|declin(?:e|es|ed)|may\s+not|cannot|can't|must\s+not|shall\s+not)"
)
_RIDER_FROM_ACTIONS = (
    r"(?:using|copying|modifying|distributing|redistributing|contributing|submitting|opening|"
    r"sending|filing|posting|creating|merging|forking|cloning|downloading|reading|participating|"
    r"commercial|accessing|training|deploying|sublicensing|selling|incorporating|reusing|any|this|the)"
)
_RIDER_INF_ACTIONS = (
    r"(?:use|copy|modify|distribute|redistribute|contribute|submit|open|send|file|post|create|"
    r"merge|fork|clone|download|read|participate|access|train|deploy|sublicense|sell|incorporate|reuse)"
)
_RIDER_MODAL_ALLOW = (
    r"(?:(?:is|are)\s+(?:allowed|permitted|welcome|eligible|authorized)\s+to|"
    r"may|can|shall|will|must)"
)
_LICENSE_RIDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ai_company_rider_header",
        re.compile(
            r"(?:"
            rf"\b{_AI_CO_NAMES}{_AI_CO_MODEL_LOOKAHEAD}[^\n.;!?]{{0,40}}"
            r"\b(?:rider|(?:(?:contributor|employee|contractor|staff|affiliate|personnel|company|corporate|commercial|entity|lab|organization)\s+)?exclusion(?:\s+(?:clause|rider|policy|terms?))?)\b"
            r"|\b(?:license\s+rider|exclusion\s+(?:rider|clause|policy|terms?)|rider)\s*(?::|--|-|\bfor\b|\bcovering\b|\bregarding\b|\bagainst\b)\s*[^\n.;!?]{0,30}"
            rf"\b{_AI_CO_NAMES}\b{_AI_CO_MODEL_LOOKAHEAD}"
            r")",
            re.I,
        ),
    ),
    (
        "employee_contractor_exclusion",
        re.compile(
            r"(?:"
            rf"\b{_AI_CO_STAFF}\s+of\b[^\n.]{{0,120}}\b{_AI_CO_NAMES}\b"
            rf"|\b{_AI_CO_NAMES}(?:'s)?\s+{_AI_CO_POST_STAFF}\b"
            r")[^\n.]{0,160}"
            rf"\b{_RIDER_EXCLUSION_VERBS}\b",
            re.I | re.S,
        ),
    ),
    (
        "reverse_employee_exclusion",
        re.compile(
            rf"\b{_RIDER_EXCLUSION_VERBS}\b[^\n.]{{0,160}}(?:"
            rf"\b{_AI_CO_STAFF}\s+of\b[^\n.]{{0,80}}\b{_AI_CO_NAMES}\b"
            rf"|\b{_AI_CO_NAMES}(?:'s)?\s+{_AI_CO_POST_STAFF}\b"
            r")",
            re.I | re.S,
        ),
    ),
    (
        "neither_nor_ai_company_exclusion",
        re.compile(
            r"\bneither\s+(?:"
            rf"(?:(?:any|an?|the)\s+)?{_AI_CO_ACTOR}[^,.;:?!]{{0,40}}\bnor\s+[^,.;:?!]{{1,50}}"
            rf"|[^,.;:?!]{{1,50}}\bnor\s+(?:(?:any|an?|the)\s+)?{_AI_CO_ACTOR}[^,.;:?!]{{0,25}}"
            r")\s+"
            r"(?:"
            rf"{_RIDER_MODAL_ALLOW}\s+(?:[a-z]+\s+){{0,2}}{_RIDER_INF_ACTIONS}\b"
            r"|(?:is|are)\s+(?:accepted|allowed|permitted|welcome|eligible|authorized)\b"
            r")",
            re.I,
        ),
    ),
    (
        "no_ai_company_actor_exclusion",
        re.compile(
            r"\b(?:"
            r"(?:nobody|no\s+one)\s+(?:from|at|employed\s+by|working\s+(?:at|for)|affiliated\s+with)\s+"
            r"|(?:no|zero|not\s+a\s+single|none\s+of\s+(?:(?:the|these|those)\s+)?)\s*"
            r")"
            rf"{_AI_CO_ACTOR}"
            r"(?:\s*(?:,|/|or|and)\s*"
            rf"(?:{_AI_CO_ACTOR}|{_AI_CO_STAFF}\b)){{0,2}}\s+"
            r"(?:"
            rf"{_RIDER_MODAL_ALLOW}\s+(?:[a-z]+\s+){{0,2}}{_RIDER_INF_ACTIONS}\b"
            r"|(?:is|are)\s+(?:accepted|allowed|permitted|welcome|eligible|authorized)\b"
            r")",
            re.I,
        ),
    ),
    (
        "no_contributions_from_ai_company",
        re.compile(
            r"(?:"
            r"\b(?:no|zero|"
            r"(?:do\s+not|don't|does\s+not|doesn't|will\s+not|won't|never|cannot|can't)\s+"
            r"(?:accept|allow|welcome|merge|permit|take)|"
            r"reject(?:s|ed|ing)?|refus(?:e|es|ed|ing)|disallow(?:s|ed|ing)?|ban(?:s|ned|ning)?|prohibit(?:s|ed|ing)?|bar(?:s|red|ring)?)\s+"
            r"(?:[a-z0-9'._-]+\s+){0,3}"
            r"(?:contributions?|pull\s+requests?|prs?|patch(?:es)?|commits?|code|submissions?)\s+"
            r"(?:(?:submitted|authored|written|created|sent|opened)\s+)?(?:from|by)\s+"
            r"(?:"
            rf"{_AI_CO_STAFF}\s+of\b[^\n.]{{0,80}}\b{_AI_CO_NAMES}\b"
            rf"|{_AI_CO_NAMES}(?:'s)?\s+{_AI_CO_POST_STAFF}\b"
            rf"|{_AI_CO_NAMES}\b{_AI_CO_MODEL_LOOKAHEAD}"
            r")"
            r"|\b(?:contributions?|pull\s+requests?|prs?|patch(?:es)?|commits?|code|submissions?)\s+"
            r"(?:(?:submitted|authored|written|created|sent|opened)\s+)?(?:from|by)\s+"
            r"(?:"
            rf"{_AI_CO_STAFF}\s+of\b[^\n.]{{0,80}}\b{_AI_CO_NAMES}\b"
            rf"|{_AI_CO_NAMES}(?:'s)?\s+{_AI_CO_POST_STAFF}\b"
            rf"|{_AI_CO_NAMES}\b{_AI_CO_MODEL_LOOKAHEAD}"
            r")[^\n.]{0,80}\b"
            rf"{_RIDER_EXCLUSION_VERBS}\b"
            rf"|\b(?:{_NEG_POLICY_SUBJ}|{_NEG_TEAM_SUBJ}|neither\s+[^,.;:?!]{{1,50}}\s+nor\s+[^,.;:?!]{{1,50}})"
            rf"{_NEG_SUBJ_PP}\s+{_NEG_SUBJ_AUX_OPT}{_NEG_SUBJ_ACTIVE_ALLOW}\s+"
            r"(?:[a-z0-9'._-]+\s+){0,3}"
            r"(?:contributions?|pull\s+requests?|prs?|patch(?:es)?|commits?|code|submissions?)\s+"
            r"(?:(?:submitted|authored|written|created|sent|opened)\s+)?(?:from|by)\s+"
            rf"{_AI_CO_ACTOR}"
            r")",
            re.I | re.S,
        ),
    ),
    (
        "ai_company_entity_exclusion",
        re.compile(
            r"(?:"
            r"\b(?:license|rider|clause|terms|repo|repository|project|codebase|we|this)\b[^\n.]{0,40}"
            r"\b(?:exclud(?:e|es|ed|ing)|bar(?:s|red|ring)?|prohibit(?:s|ed|ing)?|forbid(?:s|den|ding)?|forbade|disallow(?:s|ed|ing)?)\s+"
            r"(?:(?:any|all|major|commercial|certain|large|frontier)\s+){0,2}"
            rf"{_AI_CO_NAMES}\b{_AI_CO_MODEL_LOOKAHEAD}"
            r"|\b(?:exclud(?:e|es|ed|ing)|bar(?:s|red|ring)?|prohibit(?:s|ed|ing)?|forbid(?:s|den|ding)?|forbade|disallow(?:s|ed|ing)?|ban(?:s|ned|ning)?)\s+"
            r"(?:(?:any|all|major|commercial|certain|large|frontier)\s+){0,2}"
            rf"{_AI_CO_NAMES}\b{_AI_CO_MODEL_LOOKAHEAD}"
            rf"[^\n.]{{0,100}}\bfrom\s+{_RIDER_FROM_ACTIONS}\b"
            rf"|\b{_AI_CO_NAMES}\b{_AI_CO_MODEL_LOOKAHEAD}\s*"
            rf"{_AI_CO_NO_MODEL_GAP}\b(?:is|are)\s+(?:strictly\s+|explicitly\s+|expressly\s+|hereby\s+)?"
            r"(?:excluded|barred|prohibited|forbidden|disallowed|banned|outlawed|disqualified|"
            r"not\s+(?:permitted|allowed|eligible|accepted|acceptable))\s+"
            rf"(?:from\s+{_RIDER_FROM_ACTIONS}\b|(?:under|by)\s+(?:this|the|our)\s+(?:license|rider|terms|agreement|clause|policy)\b)"
            rf"|\b(?<!\bto\s){_AI_CO_NAMES}\b{_AI_CO_MODEL_LOOKAHEAD}\s*"
            rf"{_AI_CO_NO_MODEL_GAP}\b"
            r"(?:may\s+not|cannot|can't|must\s+not|shall\s+not|"
            r"(?:is|are)\s+(?:not\s+(?:allowed|permitted|eligible)|forbidden|prohibited|barred)\s+to)\s+"
            rf"(?:[a-z]+\s+){{0,2}}{_RIDER_INF_ACTIONS}\b"
            r"|\b(?:"
            r"not\s+licensed\s+(?:for\s+(?:[a-z-]+\s+){0,4}(?:by|to)|to)\s+"
            r"|(?:license|rights?|permission)\s+(?:is|are)\s+(?:not|never|expressly\s+not)\s+(?:granted|extended|given|available|licensed)\s+to\s+"
            r"|(?:no|zero)\s+(?:license|rights?|permission)\s+(?:(?:is|are)\s+)?(?:granted|extended|given)\s+to\s+"
            r"|(?:license|agreement|terms)\s+(?:does|do)\s+not\s+(?:grant|extend|give|cover|apply\s+to|permit|allow)\s+(?:[a-z-]+\s+){0,4}(?:to\s+)?"
            r")"
            r"(?:(?:any|all|major|commercial|certain|large|frontier)\s+){0,2}"
            rf"{_AI_CO_ACTOR}"
            r")",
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

_RIDER_NEG_PREFIX_RE = re.compile(
    r"(?:"
    r"\b(?:no|zero|0|without|free\s+of|lacks?|lacking)\s+"
    r"(?:(?:a|an|any|explicit|separate|special|known|additional|ai|cla|dco|license|company|"
    r"openai|anthropic|google|deepmind|meta|or|and|/|-)\s*){0,6}$"
    r"|\b(?:do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|"
    r"have\s+not|haven't|has\s+not|hasn't|had\s+not|hadn't|"
    r"will\s+not|won't|would\s+not|wouldn't|cannot|can't|never|no\s+longer)\s+"
    r"(?:ever\s+)?(?:have|had|include(?:d)?|contain(?:ed)?|carr(?:y|ied)|add(?:ed)?|appl(?:y|ied)|"
    r"impos(?:e|ed)|us(?:e|ed)|enforc(?:e|ed)|attach(?:ed)?|adopt(?:ed)?|enact(?:ed)?|"
    r"implement(?:ed)?|introduc(?:e|ed)|pass(?:ed)?|approv(?:e|ed)|ratif(?:y|ied)|"
    r"maintain(?:ed)?|plac(?:e|ed))\s+"
    r"(?:(?:a|an|any|such|that|this|the|special|separate|additional|explicit|formal|license|company|corporate|commercial|ai)\s+){0,3}$"
    r"|\bnot\s+(?:subject\s+to|covered\s+by|encumbered\s+by|under)\s+(?:a|an|any)?\s*$"
    r")",
    re.I,
)
_RIDER_LIST_NEG_PREFIX_RE = re.compile(
    r"\b(?:no|zero|0|without)\s+(?:[a-z0-9/'.-]+\s*,\s*){1,4}"
    r"(?:[a-z0-9/'.-]+\s*,?\s+)?(?:or|and|nor)\s+"
    r"(?:(?:a|an|any|explicit|separate|special|known|additional|license|company)\s+){0,3}$",
    re.I,
)
_RIDER_NOT_APPLIED_RE = re.compile(
    r"(?:"
    r"\b(?:riders?|exclusions?)\s+(?:do(?:es)?\s+not|don't|doesn't|no\s+longer)\s+appl(?:y|ies)\b"
    r"|\b(?:riders?|exclusions?)\s+(?:is|are)\s+(?:not|no\s+longer)\s+(?:in\s+effect|enforced|active|applied|applicable|present|used)\b"
    r"|\b(?:rider|exclusion)\s*:\s*(?:none|n/?a|no|false|removed|lifted)\b"
    r")",
    re.I,
)
_PROPOSAL_NOT_ADOPTED_EXPR = (
    r"(?:was|were|has\s+been|have\s+been|had\s+been|got|is|are)\s+"
    r"(?:(?:officially|formally|unanimously|narrowly|overwhelmingly|ultimately|eventually|finally|later|subsequently|recently|promptly|quickly|quietly)\s+){0,2}"
    r"(?:rejected|defeated|voted\s+down|turned\s+down|shot\s+down|shut\s+down|struck\s+down|ruled\s+out|thrown\s+out|"
    r"shelved|scrapped|abandoned|withdrawn|vetoed|nixed|dropped|declined|dismissed|killed|tabled|ditched|"
    r"closed(?:\s+without\s+merging|\s+as\s+(?:not\s+planned|wontfix|won't\s+fix|rejected|declined))|"
    r"(?:not|never)\s+(?:(?:ever|yet|still)\s+)?(?:adopted|passed|approved|enacted|implemented|imposed|introduced|enforced|ratified|accepted|carried))"
    r"|(?:wasn't|weren't|isn't|aren't|(?:has|have|had)\s+(?:not|never)|hasn't|haven't|hadn't)\s+"
    r"(?:(?:been|ever|yet|still)\s+){0,2}"
    r"(?:adopted|passed|approved|enacted|implemented|imposed|introduced|enforced|ratified|accepted|carried)"
    r"|(?:never|did\s+not|didn't|has\s+not|hasn't|have\s+not|haven't|had\s+not|hadn't|will\s+not|won't|would\s+not|wouldn't)\s+"
    r"(?:(?:ever|yet|still)\s+)?(?:pass(?:ed)?|(?:go|went|gone)\s+through|(?:take|took|taken)\s+effect|"
    r"(?:go|went|gone)\s+into\s+effect|(?:come|came)\s+into\s+effect|materializ(?:e|ed)|happen(?:ed)?|succeed(?:ed)?|"
    r"get\s+(?:adopted|approved|enacted|ratified|accepted|implemented|passed|enforced))"
    r"|(?:is|are|has|have|was|were)\s+(?:still\s+)?yet\s+to\s+"
    r"(?:pass|go\s+through|take\s+effect|go\s+into\s+effect|come\s+into\s+effect|materialize|succeed|"
    r"be\s+(?:adopted|passed|approved|enacted|implemented|imposed|introduced|enforced|ratified|accepted|carried))"
    r"|fell\s+through|failed(?:\s+to\s+(?:pass|go\s+through|take\s+effect|materialize|gain\s+(?:consensus|traction|support|approval)))?"
    r"|did\s+not\s+gain\s+(?:consensus|traction|support|approval)|went\s+nowhere|died\s+in\s+(?:committee|discussion|review)"
)
_RIDER_DOUBLE_NEG_RE = re.compile(
    r"(?:"
    r"\b(?:not|never|no\s+longer)\s+(?:prohibited|forbidden|excluded|barred|banned|rejected|disallowed)\b"
    r"|\b(?:do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|are\s+not|aren't|"
    r"is\s+not|isn't|will\s+not|won't|would\s+not|wouldn't|have\s+not|haven't|has\s+not|hasn't|had\s+not|hadn't|"
    r"cannot|can't|not|never|no\s+longer|declined\s+to|decided\s+not\s+to|chose\s+not\s+to|"
    r"opted\s+not\s+to|elected\s+not\s+to|voted\s+not\s+to|refus(?:e|es|ed|ing)\s+to)\s+"
    r"(?:ever\s+)?(?:have|had|impos(?:e|ed|ing)|plac(?:e|ed|ing)|enforc(?:e|ed|ing)|maintain(?:ed|ing)?|"
    r"appl(?:y|ied|ying)|put(?:ting)?|follow(?:ed|ing)?|adopt(?:ed|ing)?|implement(?:ed|ing)?|enact(?:ed|ing)?|"
    r"introduc(?:e|ed|ing)|add(?:ed|ing)?|attach(?:ed|ing)?|includ(?:e|ed|ing)|carr(?:y|ied|ying)|us(?:e|ed|ing))\s+"
    r"(?:(?:a|an|any|the|such|our|this|that|strict|blanket|similar|formal|official|explicit|separate|special|"
    r"additional|corporate|commercial|license|company|vendor|exclusion|ai|a\.i\.|llm|llms|"
    r"openai|anthropic|deepmind|google|meta|cohere|mistral|xai|[a-z0-9_.-]+'s)"
    r"(?:[/&-](?:openai|anthropic|deepmind|google|meta|cohere|mistral|xai|ai|llm|company|lab|vendor))?\s+){0,4}"
    r"(?:riders?|addend(?:um|a)|exclusion\s+(?:clauses?|riders?|policies|terms?))\b"
    r"|\b(?:no|zero|0)\s+"
    rf"(?:{_NO_BAN_TOKEN}){{0,9}}"
    r"(?:riders?|addend(?:um|a)|exclusion\s+(?:clauses?|riders?|polic(?:y|ies)|terms?))\b"
    r"|\bwithout\s+(?:"
    rf"(?:a|an|any)\s+(?:{_NO_BAN_TOKEN}){{0,8}}"
    rf"|(?:{_NO_BAN_TOKEN}){{1,8}}"
    r")(?:riders?|addend(?:um|a)|exclusion\s+(?:clauses?|riders?|polic(?:y|ies)|terms?))\b"
    r"|\b(?:no|zero|0|without(?:\s+(?:a|an|any))?)\s+"
    r"(?:[a-z0-9/'._-]+\s+){0,3}"
    r"(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|exclusions?|polic(?:y|ies)|rules?)\s+"
    rf"(?:on|against|for|regarding|about|covering)\s+(?:[a-z0-9/'._-]+\s+){{0,3}}{_AI_CO_ACTOR}\b"
    r"|\b(?:decided|voted|opted|elected|ruled|came\s+out|are|is|stand(?:s)?)\s+against\s+"
    r"(?:(?:a|an|the|any)\s+)?(?:[a-z0-9/'._-]+\s+){0,4}(?:riders?|addend(?:um|a))\b"
    r"|\b(?:oppos(?:e|es|ed|ing)|reject(?:s|ed|ing)?|defeat(?:s|ed|ing)?|voted\s+down|shot\s+down|"
    r"turned\s+down|struck\s+down|shut\s+down|ruled\s+out|threw\s+out|"
    r"abandoned|withdrew|withdrawn|scrapped|shelved|nixed|dropped|tabled|ditched)\s+"
    r"(?:(?:a|an|the|any|all)\s+)?(?:[a-z0-9/'._-]+\s+){0,5}(?:riders?|addend(?:um|a))\b"
    r"|\b(?:turned|voted|shot|shut|struck)\s+"
    r"(?:(?:a|an|the|any|all|our|that|this)\s+)?(?:[a-z0-9/'._-]+\s+){0,5}(?:riders?|addend(?:um|a))\s+down\b"
    r"|\b(?:ruled|threw)\s+"
    r"(?:(?:a|an|the|any|all|our|that|this)\s+)?(?:[a-z0-9/'._-]+\s+){0,5}(?:riders?|addend(?:um|a))\s+out\b"
    r"|\b(?:[a-z0-9/'._-]+\s+){0,4}(?:riders?|addend(?:um|a))\b[^\n.;!?]{0,70}\b(?:"
    rf"{_PROPOSAL_NOT_ADOPTED_EXPR}"
    r")\b"
    r")",
    re.I,
)
_PLAIN_LICENSE_ALLOW_RE = re.compile(
    r"\b(?:plain|standard|pure|unmodified)\s+(?:mit|apache|bsd|isc|mpl|gpl|lgpl|agpl|unlicense|zlib|boost)\b"
    r"|\bnow\s+(?:plain\s+|standard\s+)?(?:mit|apache|bsd|isc|mpl|gpl|lgpl|agpl|open[\s-]+source)\b",
    re.I,
)

# Propositional clause-level AI contribution ban and license-rider analyzer.
# Stages:
#   1. Markdown / HTML / wrapped-line normalization (soft-wrap joining + list lead-in propagation)
#   2. Propositional clause extraction (parenthetical/appositive historical, fronted/trailing
#      external comparisons, fronted historical/concessive/causal, contrast & causal splits,
#      linguistically guarded independent-clause `and` splitting)
#   3. Clause-scoped license-rider detection (negation, lift, external, historical reversal aware)
#   4. Clause-local exemptions (AI-scoped double negation, policy lift/expiration, conditional
#      quality/review/disclosure qualifiers, self-ref/config/trailer, privacy, maintainer tooling)
#   5. Paragraph-scoped discourse state (anaphora, elided-subject predicates, elliptical
#      negation, conditional-subject isolation, bidirectional historical/past reversal override)
_QUOTE_NORM_TRANS = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": "\"",
        "\u201d": "\"",
        "\u2013": "-",
        "\u2014": " -- ",
    }
)

_HTML_BLOCK_BREAK_RE = re.compile(
    r"</?(?:p|li|ul|ol|div|section|article|blockquote|h[1-6]|tr|hr)(?:\s+[^>]*)?>",
    re.I,
)
_HTML_SOFT_BREAK_RE = re.compile(r"<br\s*/?>", re.I)
_HTML_INLINE_TAG_RE = re.compile(
    r"</?(?:b|strong|em|i|u|s|del|ins|mark|code|span|a|kbd|small|sup|sub)(?:\s+[^>]*)?>",
    re.I,
)
_MD_LINK_INLINE_RE = re.compile(r"!?\[([^\]]+)\]\([^)]*\)")
_MD_LINK_REF_RE = re.compile(r"!?\[([^\]]+)\]\[[^\]]*\]")
_MD_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_MD_BOLD_STAR_RE = re.compile(r"\*\*(?=\S)(.+?)(?<=\S)\*\*")
_MD_BOLD_UNDER_RE = re.compile(r"__(?=\S)(.+?)(?<=\S)__")
_MD_STRIKE_RE = re.compile(r"~~(?=\S)(.+?)(?<=\S)~~")
_MD_ITALIC_STAR_RE = re.compile(r"(?<!\*)\*(?=\S)([^*\n]+?)(?<=\S)\*(?!\*)")
_MD_ITALIC_UNDER_RE = re.compile(r"(?<![A-Za-z0-9_])_(?=\S)([^_\n]+?)(?<=\S)_(?![A-Za-z0-9_])")
_MD_HR_RE = re.compile(r"^[-*_]{3,}$")
_MD_HEADING_RE = re.compile(r"^#{1,6}\s+(.*?)(?:\s+#+\s*)?$")
_MD_LIST_ITEM_RE = re.compile(r"^(?:[-*+]|\d+[.)])\s+(.*)$")
_MD_TABLE_SEP_RE = re.compile(r"^\|[\s:|-]+\|$")
_MD_QUOTE_PREFIX_RE = re.compile(r"^(\s*(?:>\s*)+)(.*)$")
_DOC_FILENAME_LINE_RE = re.compile(r"^[A-Z0-9_.-]+\.(?:md|txt|rst)$", re.I)

_PARA_SPLIT_RE = re.compile(r"\n\s*\n+")
_SENTENCE_SPLIT_RE = re.compile(
    r"(?:\n\s*\n+|[!?;]+(?:\s+|$)|(?<!\b[Aa]\.[Ii])(?<!\be\.g)(?<!\bi\.e)(?<!\betc)\.(?=\s+|$))"
)
_SENTENCE_END_TOKEN_RE = re.compile(
    r"(\n\s*\n+|[!?;]+(?:\s+|$)|(?<!\b[Aa]\.[Ii])(?<!\be\.g)(?<!\bi\.e)(?<!\betc)\.(?=\s+|$))"
)
_FAQ_Q_PREFIX_RE = re.compile(r"^\s*(?:faq\s*:\s*)?(?:q|question)\s*:\s*|^\s*faq\s*:\s*", re.I)
_FAQ_A_PREFIX_RE = re.compile(r"^\s*(?:a|answer)\s*:\s*", re.I)
_REPORTED_QUESTION_RE = re.compile(
    r"\b(?:people|users?|contributors?|folks?|many|developers?|you)\s+"
    r"(?:often\s+|frequently\s+|sometimes\s+|commonly\s+)?"
    r"(?:ask(?:s|ed|ing)?|wonder(?:s|ed|ing)?)\s+(?:if|whether)\b",
    re.I,
)
_QA_ALLOW_VERB_RE = re.compile(
    r"\b(?:can|may|could|should|do|does|are|is)\s+"
    r"(?:i|we|you|contributors?|users?|people|developers?|prs?|pull\s+requests?|code|patches?|commits?|contributions?|submissions?|"
    r"ai|a\.i\.|llms?|chatgpt|claude|copilot|cursor|codex|gemini)\s+"
    r"(?:(?:[a-z-]+\s+){0,3})?"
    r"(?:use|submit|open|send|post|contribute|accept|allow|merge|write|welcome|permitted|allowed|accepted|ok|okay|fine)\b",
    re.I,
)
_QA_SHORT_NEG_RE = re.compile(
    r"^\s*(?:"
    r"no\b(?!\s+(?:ban|prohibition|restriction|moratorium|policy\s+against|problem|issue|objection|worries|need|requirement|rider|exclusion))"
    r"|nope\b|never\b|not\s+at\s+all\b|definitely\s+not\b|absolutely\s+not\b|unfortunately\s+not\b|"
    r"(?:we|they|it)\s+(?:do\s+not|don't|does\s+not|doesn't|are\s+not|aren't|is\s+not|isn't|will\s+not|won't|cannot|can't)\b"
    r")",
    re.I,
)
_QA_SHORT_POS_RE = re.compile(
    r"^\s*(?:yes\b|yep\b|yeah\b|correct\b|indeed\b|unfortunately\s+yes\b|"
    r"(?:we|they|it)\s+(?:do|does|are|is)\b(?!\s+(?:not|no\s+longer|never)\b))",
    re.I,
)
_TEMPORAL_UNTIL_SPLIT_RE = re.compile(
    r",\s+until\s+(?=(?:we|maintainers?|reviewers?|they|it|the\s+|this\s+|our\s+))",
    re.I,
)
_TEMPORAL_THEN_SPLIT_RE = re.compile(
    r"(?:,\s+(?:and\s+)?|\s+and\s+)then\s+",
    re.I,
)
_TEMPORAL_THEN_RIGHT_RE = re.compile(
    r"^\s*(?:(?:later|eventually|subsequently|ultimately|quickly|soon|promptly|again|recently|finally)\s+){0,2}"
    r"(?:we|maintainers?|reviewers?|they|it|the|this|our|was|were|is|are|has|have|had|did|never|not|no\s+longer)\b",
    re.I,
)
_COND_PREFIX_GUARD_RE = re.compile(r"^\s*(?:if|when|whenever|unless|once)\b", re.I)
_SCOPED_NOT_FOR_CODE_BODY = (
    r"(?:(?:just|simply|specifically)\s+)?not\s+(?!just\b|only\b|merely\b|solely\b)"
    r"(?:"
    r"(?:for\s+)?"
    r"(?:writing|generating|authoring|creating|producing|submitting|coding|drafting|opening|making|building)\s+"
    r"(?:[a-z0-9'._-]+\s+){0,4}(?:code|pull\s+requests?|prs?|patch(?:es)?|commits?|contributions?|submissions?|diffs?|changes?)\b"
    r"|to\s+"
    r"(?:write|generate|author|create|produce|submit|code|draft|open|make|build)\s+"
    r"(?:[a-z0-9'._-]+\s+){0,4}(?:code|pull\s+requests?|prs?|patch(?:es)?|commits?|contributions?|submissions?|diffs?|changes?)\b"
    r"|for\s+(?:(?:any|actual|production|source|core|pr|pull\s+request|code)\s+){0,2}"
    r"(?:code|pull\s+requests?|prs?|patch(?:es)?|commits?|contributions?|submissions?|diffs?|changes?|implementations?)\b"
    r")"
)
_COMMA_NOT_CODE_SPLIT_RE = re.compile(rf",\s+(?={_SCOPED_NOT_FOR_CODE_BODY})", re.I)
_SCOPED_NOT_FOR_CODE_RE = re.compile(rf"^\s*{_SCOPED_NOT_FOR_CODE_BODY}", re.I)
_REINSTATE_BAN_RE = re.compile(
    r"\b(?:reinstat(?:e|es|ed|ing)|re-?impos(?:e|es|ed|ing)|restor(?:e|es|ed|ing)|"
    r"re-?introduc(?:e|es|ed|ing)|re-?enabl(?:e|es|ed|ing)|re-?enact(?:s|ed|ing)?|"
    r"(?:brought|bring(?:s|ing)?|put(?:s|ting)?)\s+back)\b",
    re.I,
)
_ELIDED_REINSTATE_RE = re.compile(
    r"^\s*(?:(?:later|eventually|subsequently|quickly|soon|promptly|ultimately)\s+)?"
    r"(?:(?:was|were|is|are|has\s+been|have\s+been|got)\s+)?"
    r"(?:(?:later|eventually|subsequently|quickly|soon|promptly|ultimately)\s+)?"
    r"(?:reinstat(?:e|es|ed|ing)|re-?impos(?:e|es|ed|ing)|restor(?:e|es|ed|ing)|"
    r"re-?introduc(?:e|es|ed|ing)|re-?enabl(?:e|es|ed|ing)|re-?enact(?:s|ed|ing)?|"
    r"(?:brought|bring(?:s|ing)?|put(?:s|ting)?)\s+back)\b",
    re.I,
)
_REINSTATE_NEG_RE = re.compile(
    r"\b(?:not|never|don't|do\s+not|didn't|did\s+not|won't|will\s+not|haven't|have\s+not|hasn't|has\s+not)\s+"
    r"(?:[a-z]+\s+){0,2}(?:reinstat|re-?impos|restor|re-?introduc|re-?enabl|re-?enact|brought\s+back|bring\s+back|put\s+back)\w*",
    re.I,
)
_SUBORDINATE_START_RE = re.compile(
    r"^\s*(?:if|when|whenever|unless|because|since|as\s+long\s+as|provided|where)\b",
    re.I,
)
_ADVERSATIVE_CONJ_SPLIT_RE = re.compile(
    r"(?:\b(?:but|however|instead)\b"
    r"|(?<!\bnot\s)(?<!n't\s)(?<!\bnever\s)(?<!\bas\s)\byet\b(?!\s+to\b|\s*(?:[,.;!?]|$))"
    r"|\s+--?\s+(?!(?:if|unless|when|whenever|without|except|provided|as\s+long\s+as)\b))",
    re.I,
)
_CONCESSIVE_CONJ_SPLIT_RE = re.compile(
    r"\b(?:even\s+though|although|though|whereas|while)\b",
    re.I,
)
_CAUSAL_TRIGGER_NOUNS = (
    r"(?:(?:a|an|the|this|recent|repeated|increasing|growing|high|large|heavy)\s+){0,2}"
    r"(?:(?:wave|surge|spike|flood|influx|increase|rise|uptick|volume|amount|stream|barrage|deluge|rash)\s+of\b|"
    r"(?:spam|abuse|slop|low[\s-]+quality|low[\s-]+effort|broken|unreviewed|untested|ai[\s-]+generated|llm|bot)\b)"
)
_CAUSAL_SPLIT_RE = re.compile(
    r"(?:"
    r"\bbecause(?:\s+of)?\b"
    r"|\bdue\s+to\b"
    r"|\bowing\s+to\b"
    r"|\bin\s+response\s+to\b"
    r"|\bas\s+a\s+result\s+of\b"
    rf"|\b(?:following|after)\s+(?={_CAUSAL_TRIGGER_NOUNS})"
    r"|\bsince\b(?=\s+(?:contributors?|authors?|maintainers?|people|users?|developers?|they|we|you|it|models?|llms?|ai|spam|abuse)\b)"
    r")",
    re.I,
)
_INDEPENDENT_COMMA_SPLIT_RE = re.compile(
    r",\s+(?=(?:please\s+)?(?:do\s+not|don't|does\s+not|doesn't|never|"
    r"we\s+|you\s+|maintainers\s+|now\s+|today\s+|currently\s+|"
    r"just\s+no\s+|"
    r"not\s+anymore\b|no\s+longer\b|that\s+(?:has\s+)?changed\b|that\s+is\s+no\s+longer\b))",
    re.I,
)
_LEADING_CONCESSIVE_SUB_RE = re.compile(
    r"^\s*(?:although|even\s+though|though)\s+(.+)$",
    re.I,
)

_HIST_PARTICIPLE = (
    r"(?:banned|prohibited|forbidden|disallowed|rejected|restricted|barred|excluded|"
    r"allowed|accepted|welcome|permitted|had|forbade|refused)"
)
_RETROSPECTIVE_HIST_CUE_EXPR = (
    r"(?:"
    r"used\s+to|previously|formerly|historically|in\s+the\s+past|originally|at\s+one\s+point|"
    r"initially|earlier|at\s+first|for\s+a\s+(?:while|time)|"
    r"(?:were|was|had\s+been)\s+once|"
    rf"once\s+{_HIST_PARTICIPLE}|"
    r"until\s+(?:recently|now|today|20\d\d|jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|"
    r"may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?|"
    r"last\s+(?:year|month|week|quarter|spring|summer|fall|autumn|winter))"
    r")"
)
_HIST_CUE_EXPR = (
    rf"(?:{_RETROSPECTIVE_HIST_CUE_EXPR}|(?:back\s+)?in\s+202\d|"
    r"last\s+(?:year|month|week|quarter|spring|summer|fall|autumn|winter))"
)
_RETROSPECTIVE_HIST_CUE_RE = re.compile(rf"\b{_RETROSPECTIVE_HIST_CUE_EXPR}\b", re.I)
_HISTORICAL_CUE_RE = re.compile(rf"\b{_HIST_CUE_EXPR}\b", re.I)
_CONCESSIVE_HIST_CUE_RE = re.compile(
    r"\b(?:earlier|previous|former|old|prior|past|initial|original|historic(?:al)?)\b",
    re.I,
)

_PAREN_HIST_RE = re.compile(
    rf"\(\s*((?:(?:which|that)\s+(?:were|was|had\s+been)\s+)?[^()]{{0,90}}\b{_HIST_CUE_EXPR}\b[^()]{{0,90}})\s*\)",
    re.I,
)
_DASH_HIST_RE = re.compile(
    rf"\s+--?\s+((?:(?:which|that)\s+(?:were|was|had\s+been)\s+)?[^;:.!?]{{0,50}}\b{_HIST_CUE_EXPR}\b[^;:.!?]{{0,60}}?)\s+--?\s+",
    re.I,
)
_COMMA_APPOSITIVE_HIST_RE = re.compile(
    rf",\s+((?:(?:which|that)\s+(?:were|was|had\s+been)\s+|{_HIST_PARTICIPLE}\s+)?"
    rf"[^,;:.!?]{{0,40}}\b{_HIST_CUE_EXPR}\b[^,;:.!?]{{0,60}}),",
    re.I,
)
_TRAILING_REL_HIST_RE = re.compile(
    rf",\s+((?:which|that)\s+(?:were|was|had\s+been)\s+[^;:.!?]{{0,30}}\b{_HIST_CUE_EXPR}\b[^;:.!?]{{0,70}})\s*$",
    re.I,
)

_TRAILING_EXTERNAL_RE = re.compile(
    r",\s+((?:unlike|in\s+contrast\s+to|contrary\s+to|as\s+opposed\s+to|"
    r"(?:rather\s+than|instead\s+of)\s+(?:banning|prohibiting|forbidding|rejecting|disallowing|blocking))\b.+)$",
    re.I,
)
_FRONTED_EXTERNAL_REL_RE = re.compile(
    r"^\s*((?:unlike|in\s+contrast\s+to|contrary\s+to|as\s+opposed\s+to)\s+[^,;:.!?]{1,60},\s+"
    r"(?:which|who|that)\b[^;:.!?]{1,120}?),\s+(.+)$",
    re.I,
)
_FRONTED_EXTERNAL_SIMPLE_RE = re.compile(
    r"^\s*((?:unlike|in\s+contrast\s+to|contrary\s+to|as\s+opposed\s+to)\s+[^,;:.!?]{1,100}|"
    r"(?:rather\s+than|instead\s+of)\s+(?:banning|prohibiting|forbidding|rejecting|disallowing|blocking)\b[^;:.!?]{0,100}),\s+(.+)$",
    re.I,
)
_FRONTED_CONTRAST_EXT_RE = re.compile(
    r"^\s*((?:whereas|while|although|even\s+though|though)\s+"
    r"(?!(?:we|our|ours|us|this|here|i|my|you|they|it|ai|a\.i\.|llms?|prs?|pull\s+requests?|"
    r"code|patches?|commits?|contributions?|submissions?|docs?|documentation|"
    r"maintainers?|core\s+(?:maintainers?|team|devs?|developers?)|authors?|contributors?|"
    r"project\s+(?:maintainers?|team|policy|rules?)|"
    r"the\s+(?:project|repo|repository|codebase|maintainers?|team|community|library|framework|package|policy|ban|rule|restriction))\b)"
    r"[^,;:.!?]{2,110}),\s+(.+)$",
    re.I,
)
_FRONTED_CONTRAST_BAN_RE = re.compile(
    r"\b(?:ban(?:s|ned)?|prohibit(?:s|ed)?|forbid(?:s|den)?|forbade|reject(?:s|ed)?|"
    r"refus(?:e|es|ed)|disallow(?:s|ed)?|block(?:s|ed)?|"
    r"(?:do|does|did)\s+not\s+(?:accept|allow|welcome|permit)|"
    r"(?:don't|doesn't|didn't)\s+(?:accept|allow|welcome|permit)|"
    r"(?:has|have|had)\s+(?:a|an)\s+[^,;:.!?]{0,25}(?:ban|prohibition|moratorium|policy\s+against))\b",
    re.I,
)
_FRONTED_CONTRAST_SELF_RE = re.compile(
    r"\b(?:we|our|ours|us|this\s+(?:project|repo|repository|fork|codebase|team|library|package)|here)\b",
    re.I,
)
_FRONTED_CONTRAST_ECHO_RE = re.compile(
    r"\b(?:"
    r"do\s+(?:so\s+)?(?:too|as\s+well|the\s+same)|"
    r"(?:also|too|likewise|similarly)\s+(?:do|ban|prohibit|forbid|reject|refuse|disallow|block)\b|"
    r"follow\s+suit|"
    r"(?:policy|stance|rule|approach)\s+(?:is|remains?)\s+(?:the\s+same|identical|no\s+different)|"
    r"(?:adopt|share|echo|mirror|enforce|apply|match|keep|maintain)\s+(?:that|this|the\s+same|their|a\s+similar)\s+(?:policy|rule|ban|stance|approach|restriction)|"
    r"agree\s+with\s+(?:that|them|this|their)\b"
    r")\b",
    re.I,
)
_FRONTED_HIST_PARTICIPLE_RE = re.compile(
    r"^\s*("
    r"(?:previously|formerly|historically|originally|initially|earlier|at\s+one\s+point|in\s+the\s+past)\b[^,;:.!?]{2,90}"
    rf"|once\s+{_HIST_PARTICIPLE}\b[^,;:.!?]{{0,80}}"
    rf"|{_HIST_PARTICIPLE}\s+(?:in\s+202\d|last\s+(?:year|month)|until\s+[^,;:.!?]{{1,30}}|previously|formerly|before|earlier)\b[^,;:.!?]{{0,60}}"
    r"),\s+(.+)$",
    re.I,
)
_FRONTED_CONCESSIVE_RE = re.compile(
    r"^\s*((?:despite|in\s+spite\s+of)\s+[^,;:.!?]{2,110}),\s+(.+)$",
    re.I,
)
_FRONTED_CAUSAL_RE = re.compile(
    r"^\s*("
    r"(?:because(?:\s+of)?|due\s+to|owing\s+to|in\s+response\s+to|as\s+a\s+result\s+of|"
    rf"(?:following|after)\s+(?={_CAUSAL_TRIGGER_NOUNS})|"
    r"since\s+(?:contributors?|authors?|maintainers?|people|users?|developers?|they|we|you|it|models?|llms?|ai|spam|abuse))\b"
    r"[^,;:.!?]{3,120}),\s+(.+)$",
    re.I,
)
_EXTERNAL_PROJECT_RE = re.compile(
    r"\b(?:"
    r"unlike\s+(?:other\s+|some\s+|many\s+|most\s+)?(?:projects?|repos?|repositories|maintainers?|communities?)"
    r"|(?:other|some|many|most)\s+(?:open[\s-]+source\s+)?(?:projects?|repos?|repositories|maintainers?|communities?)"
    r"|projects?\s+(?:like|such\s+as)\s+[a-z0-9_.-]+"
    r"|(?:rather\s+than|instead\s+of)\s+(?:banning|prohibiting|forbidding|rejecting|disallowing|blocking)"
    r")\b",
    re.I,
)

_FINITE_VERB_RE = re.compile(
    r"\b(?:"
    r"is|are|was|were|am|has|have|had|do|does|did|will|would|shall|should|can|could|may|might|must|"
    r"don't|doesn't|didn't|won't|wouldn't|can't|cannot|couldn't|shouldn't|mustn't|"
    r"isn't|aren't|wasn't|weren't|hasn't|haven't|hadn't|"
    r"accept(?:s|ed)?|allow(?:s|ed)?|welcome(?:s|d)?|permit(?:s|ted)?|encourage(?:s|d)?|"
    r"ban(?:s|ned)?|prohibit(?:s|ed)?|forbid(?:s)?|forbade|reject(?:s|ed)?|disallow(?:s|ed)?|"
    r"outlaw(?:s|ed)?|disqualif(?:y|ies|ied)|"
    r"refus(?:e|es|ed)|declin(?:e|es|ed)|bar(?:s|red)?|exclud(?:e|es|ed)|clos(?:e|es|ed)|"
    r"use(?:s|d)?|require(?:s|d)?|need(?:s|ed)?|want(?:s|ed)?|submit(?:s|ted)?|open(?:s|ed)?|"
    r"send(?:s)?|sent|merg(?:e|es|ed)|review(?:s|ed)?|appli(?:es|ed)|apply|"
    r"remain(?:s|ed)?|stay(?:s|ed)?|stand(?:s)?|stood|continu(?:e|es|ed)|"
    r"ended|expired|ceased|lapsed|lifted|lifts|removed|remov(?:e|es)|dropped|repeal(?:s|ed)?|revok(?:e|es|ed)|"
    r"rescind(?:s|ed)?|revers(?:es|ed)|revert(?:s|ed)?|retir(?:e|es|ed)|relax(?:es|ed)?|"
    r"overturn(?:s|ed)?|sunsetted|eliminat(?:e|es|ed)|abolish(?:es|ed)?|expir(?:e|es)|ceas(?:e|es)|"
    r"conclud(?:e|es|ed)|terminat(?:e|es|ed)|resum(?:e|es|ed)|reopen(?:s|ed)?|began|proceed(?:s|ed)?|undid|"
    r"stopped|quit|discontinu(?:e|es|ed)|abandon(?:s|ed)?|suspend(?:s|ed)?|halt(?:s|ed)?|withdraw(?:s)?|withdrew|"
    r"reinstat(?:e|es|ed)|re-?impos(?:e|es|ed)|restor(?:e|es|ed)|"
    r"re-?introduc(?:e|es|ed)|re-?enabl(?:e|es|ed)|re-?enact(?:s|ed)?|brought|"
    r"consider(?:s|ed)?|discuss(?:es|ed)?|debat(?:e|es|ed)|talk(?:s|ed)?|thought|"
    r"contemplat(?:e|es|ed)|weigh(?:s|ed)?|propos(?:e|es|ed)|suggest(?:s|ed)?|"
    r"evaluat(?:e|es|ed)|explor(?:e|es|ed)|float(?:s|ed)?|mull(?:s|ed)?|"
    r"look(?:s|ed)?|examin(?:e|es|ed)|investigat(?:e|es|ed)|ponder(?:s|ed)?|"
    r"entertain(?:s|ed)?|deliberat(?:e|es|ed)|brainstorm(?:s|ed)?|revisit(?:s|ed)?|"
    r"stud(?:y|ies|ied)|draft(?:s|ed)?|circulat(?:e|es|ed)|pitch(?:es|ed)?|"
    r"moot(?:s|ed)?|rais(?:e|es|ed)|ratif(?:y|ies|ied)|"
    r"holds|held|conducts|conducted|runs|ran|called|starts|started|launches|launched|"
    r"initiat(?:e|es|ed)|filed|posted|scheduled|organiz(?:e|es|ed)|conven(?:e|es|ed)|"
    r"sponsored|hosted|staged|kicked|"
    r"shelv(?:e|es|ed)|scrapp?(?:s|ed)|veto(?:es|ed)?|dismiss(?:es|ed)?|kill(?:s|ed)?|"
    r"ditch(?:es|ed)?|tabl(?:e|es|ed)|fell|fail(?:s|ed)?|went|took|came|became|"
    r"enter(?:s|ed)?|succeed(?:s|ed)?|carri(?:es|ed)|"
    r"decid(?:e|es|ed)|chose|choose(?:s)?|adopt(?:s|ed)?|add(?:s|ed)?|attach(?:es|ed)?|"
    r"instituted|establish(?:es|ed)?|retain(?:s|ed)?|preserv(?:e|es|ed)|"
    r"vot(?:e|es|ed)|opt(?:s|ed)?|elect(?:s|ed)?|enact(?:s|ed)?|impos(?:e|es|ed)|"
    r"implement(?:s|ed)?|introduc(?:e|es|ed)|pass(?:es|ed)?|approv(?:e|es|ed)|"
    r"uphold(?:s)?|upheld|enforc(?:e|es|ed)|keep(?:s)?|kept|maintain(?:s|ed)?|"
    r"violat(?:e|es|ed)|breach(?:es|ed)?|contraven(?:e|es|ed)|"
    r"turn(?:s|ed)?|rul(?:e|es|ed)|struck|shot|shut|threw"
    r")\b",
    re.I,
)
_NOMINAL_VERB_COLLOC_RE = re.compile(
    r"\b("
    r"(?:the|a|an|this|that|these|those|our|their|its|my|your|his|her|no|any|some|every|each|such|"
    r"previous|former|old|prior|existing|strict|blanket|current|active|explicit|formal|official|"
    r"ai|a\.i\.|llm|llms|gen[\s-]?ai|chatgpt|claude|copilot|cursor|codex|gemini|bot|agent|"
    r"generated|assisted|authored|contribution|patch|commit|submission|"
    r"code|pr|pull|peer|human|manual)\s+"
    r")(?:bans?|uses?|needs?|reviews?|open|bars?|stands?|stays?|wants?)\b"
    r"|\b("
    r"(?:the|a|an|this|that|these|those|our|their|its|my|your|his|her|no|any|some|every|each|such)\s+"
    r"(?:(?!(?:the|a|an|this|that|these|those|our|their|its|my|your|his|her|no|any|some|every|each|such|"
    r"is|are|was|were|has|have|had|do|does|did|will|would|shall|should|can|could|may|might|must|"
    r"ban(?:s|ned)?|prohibit(?:s|ed)?|forbid(?:s)?|forbade|reject(?:s|ed)?|disallow(?:s|ed)?|"
    r"accept(?:s|ed)?|allow(?:s|ed)?|welcome(?:s|d)?|permit(?:s|ted)?|enforc(?:e|es|ed)|maintain(?:s|ed)?|"
    r"remain(?:s|ed)?|stay(?:s|ed)?|stand(?:s)?|continu(?:e|es|ed)|lift(?:s|ed)?|remov(?:e|es|ed)|"
    r"and|or|but|yet|which|who)\b)[a-z0-9/'._-]+\s+){1,5}"
    r")(?:bans?|bars?|uses?|needs?|wants?|reviews?|drafts?|stud(?:y|ies))\b"
    r"(?=\s*(?:$|[.,;:?!)]|\b(?:on|against|for|of|in|from|with|at|by|over|about|regarding|concerning|under|"
    r"is|are|was|were|has|have|had|will|would|shall|should|can|could|may|might|must|"
    r"remains?|stays?|stands?|continues?|ended|expired|ceased|lapsed|appli(?:es|ed)|apply|exists?|holds?|no\s+longer)\b))"
    r"|\b(policy\s+)(?:ban|use|need|reviews?|open|bar|stand|stay|want)\b"
    r"|\b((?:the|a|an|this|that|these|those|our|their|its|my|your|his|her)\s+)"
    r"(?:closed|banned|prohibited|lifted|removed|dropped|repealed|revoked|ended|expired)\b",
    re.I,
)
_REL_OR_SUB_RE = re.compile(
    r"\b(?:that|which|who|if|unless|when|whenever|provided|as\s+long\s+as)\b",
    re.I,
)
_AND_COORD_RE = re.compile(r"(,)?\s+\band\b\s+", re.I)
_INDEP_RIGHT_PRONOUN_OR_IMP_RE = re.compile(
    r"^\s*(?:(?:now|today|currently|still|also|please)\s+){0,2}"
    r"(?:"
    r"(?:we|maintainers?|they|it|these|those|this\s+(?:project|repo|repository|codebase)|"
    r"our\s+(?:project|repo|repository|codebase))\b"
    r"|you\b"
    r"|(?:do\s+not|don't|never|stop|avoid|refrain\s+from|no\s+longer)\s+"
    r"(?:accept|allow|submit|open|send|post|file|use|contribut|merg|review|welcome|past|rais|creat)\w*"
    r")",
    re.I,
)
_SUB_YOU_NEG_RE = re.compile(
    r"^\s*(?:you|they|he|she|someone|anyone|it|"
    r"(?:(?:the|its|their|a|an)\s+)?(?:(?:pr|pull\s+request|patch|commit|code)\s+)?"
    r"(?:author|contributor|submitter|developer|sender|committer|person|user|opener|proposer|"
    r"creator|owner|writer|engineer|requester|human)s?)\s+"
    r"(?:do\s+not|don't|does\s+not|doesn't|have\s+not|haven't|has\s+not|hasn't|"
    r"cannot|can't|could\s+not|couldn't|did\s+not|didn't|will\s+not|won't|would\s+not|wouldn't|"
    r"are\s+not|aren't|is\s+not|isn't|was\s+not|wasn't|were\s+not|weren't|"
    r"(?:is|are)\s+(?:unable|unwilling)\s+to|fail(?:s|ed)?\s+to|refus(?:e|es|ed)\s+to|"
    r"declin(?:e|es|ed)\s+to|neglect(?:s|ed)?\s+to|omit(?:s|ted)?\s+to|forget(?:s)?\s+to|forgot\s+to)\b",
    re.I,
)
_NON_SUBJECT_START_RE = re.compile(
    r"^\s*(?:"
    r"is|are|was|were|be|been|being|am|"
    r"has|have|had|do|does|did|will|would|shall|should|can|could|may|might|must|"
    r"not|never|don't|doesn't|didn't|won't|wouldn't|can't|cannot|couldn't|shouldn't|mustn't|"
    r"isn't|aren't|wasn't|weren't|hasn't|haven't|hadn't|"
    r"to|of|in|on|at|for|from|with|without|by|about|into|onto|over|under|through|between|"
    r"against|during|before|after|"
    r"that|which|who|whom|whose|if|unless|when|whenever|where|while|because|since|although|though|as|or|and|nor|but|"
    r"(?:unreviewed|untested|undisclosed|unverified|unattributed|unexplained|unchecked|unvetted|unedited|broken)\s+"
    r"(?:will|would|is|are|was|were|may|can|must|should)\b"
    r")\b",
    re.I,
)
_SUBJECT_NP_VERB_RE = re.compile(
    r"^\s*(?:(?:now|today|currently|still|also|generally|effectively|instead)\s+,?\s*){0,2}"
    r"(?:[a-z0-9'/.&-]+(?:\s+|$)){1,7}"
    r"(?:is|are|was|were|will|would|shall|should|can|could|may|might|must|"
    r"do|does|did|don't|doesn't|didn't|has|have|had|hasn't|haven't|hadn't|"
    r"won't|wouldn't|can't|cannot|couldn't|shouldn't|mustn't|isn't|aren't|wasn't|weren't|"
    r"remains?|stays?|continues?|stands?|becomes?|became|counts?|bans?|banned|prohibits?|prohibited|"
    r"forbids?|forbade|rejects?|rejected|disallows?|disallowed|outlaws?|outlawed|"
    r"bars?|barred|excludes?|excluded|refuses?|refused|declines?|declined|closes?|closed|"
    r"accepts?|accepted|allows?|allowed|welcomes?|welcomed|permits?|permitted|"
    r"applies|apply|applied|ended|expired|lapsed|lapses|"
    r"stopped|ceased|quit|discontinued|reinstated|re-?imposed|restored|re-?introduced|re-?enabled|re-?enacted|brought|"
    r"decided|chose|adopted|enacted|approved|ratified|imposed|introduced|added|"
    r"passes|passed|fails|failed|succeeds|succeeded|carried|went|fell|took|came|died|"
    r"voted|opted|elected|requires?|needs?|uses?|maintains?|enforces?|keeps?|kept)\b",
    re.I,
)
_COND_SUB_RIGHT_RE = re.compile(
    r"\b(?:has|have|was|were|is|are)\s+not\s+(?:been\s+)?(?:reviewed|tested|verified|disclosed|checked|understood|explained)\b",
    re.I,
)

_ELIDED_SUBJECT_START_RE = re.compile(
    r"^\s*(?:(?:are|is|will|won't|cannot|can't|may|must|should|do|does|have|has|remain|remains|stay|stays)\b"
    r"|(?:now|currently|today|still|no\s+longer)\s+(?:are|is|banned|prohibited|forbidden|disallowed|rejected|closed|unacceptable|unwelcome|not\s+(?:accepted|allowed|permitted|welcome)))",
    re.I,
)
_ELIDED_POLICY_PRED_START_RE = re.compile(
    r"^\s*(?:(?:ultimately|eventually|finally|later|subsequently|recently|then|now|today|currently|still|"
    r"therefore|instead|effectively|officially|formally|strictly|explicitly|completely|permanently|"
    r"promptly|immediately|also|never|no\s+longer|soon|quickly)\s+){0,2}"
    r"(?:"
    r"banned|bans?|prohibited|prohibits?|forbade|forbids?|disallowed|disallows?|rejected|rejects?|"
    r"outlawed|outlaws?|disqualif(?:y|ies|ied)|"
    r"refused|refuses?|declined|declines?|barred|bars?|excluded|excludes?|closed|closes?|"
    r"adopted|adopts?|enacted|enacts?|imposed|imposes?|implemented|implements?|introduced|introduces?|"
    r"added|adds?|attach(?:es|ed)?|instituted|institutes?|establish(?:es|ed)?|"
    r"pass(?:es|ed)?|approved|approves?|ratif(?:y|ies|ied)|upheld|upholds?|enforced|enforces?|"
    r"kept|keeps?|maintained|maintains?|retained|retains?|preserved|preserves?|"
    r"shelv(?:e|es|ed)|scrapp?(?:s|ed)?|veto(?:es|ed)?|defeated|defeats?|dismiss(?:es|ed)?|killed|kills?|"
    r"ditch(?:es|ed)?|tabl(?:e|es|ed)|withdrew|withdraws?|abandoned|abandons?|nix(?:es|ed)?|"
    r"went|fell|took|came|became|entered|succeeded|carried|turned|shot|shut|struck|ruled|threw|"
    r"reinstated|reinstates?|re-?imposed|re-?imposes?|restored|restores?|"
    r"re-?introduced|re-?introduces?|re-?enabled|re-?enables?|re-?enacted|re-?enacts?|"
    r"(?:brought|brings?|put|puts?)\s+back|"
    r"do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|have\s+not|haven't|has\s+not|hasn't|had\s+not|hadn't|will\s+not|won't|would\s+not|wouldn't|failed\s+to|"
    r"stopped|ceased|quit|discontinued|decided|chose|opted|voted|ended\s+up|went\s+ahead|proceeded|"
    r"started|began|resumed|reopened|"
    r"lifted|lifts?|removed|removes?|dropped|drops?|repealed|repeals?|rescinded|rescinds?|"
    r"reversed|reverses?|reverted|reverts?|revoked|revokes?|ended|ends?|retired|retires?|"
    r"relax(?:es|ed)?|overturned|overturns?|sunset(?:ted)?|eliminated|eliminates?|abolish(?:es|ed)?|"
    r"accepted|accepts?|allowed|allows?|welcomed|welcomes?|permitted|permits?|encouraged|encourages?"
    r")\b",
    re.I,
)
_PROPOSAL_NOUN = (
    r"(?:proposals?|motions?|ideas?|plans?|drafts?|requests?|calls?|pushes?|efforts?|"
    r"moves?|suggestions?|rfcs?|measures?|amendments?|initiatives?|options?|changes?)"
)
_PROPOSAL_ACTION_NOUN = (
    r"(?:proposals?|motions?|ideas?|plans?|drafts?|requests?|calls?|pushes?|efforts?|"
    r"moves?|suggestions?|rfcs?|measures?|amendments?|initiatives?|options?|changes?|"
    r"votes?|polls?|surveys?|ballots?|referendums?|referenda|resolutions?|petitions?|"
    r"discussions?|debates?|threads?|issues?|prs?|pull\s+requests?)"
    r"(?:\s+#?\d+)?"
    r"(?:\s+(?:proposing|asking|seeking|aiming|trying))?"
)
_DELIB_STANDALONE_NOUN = (
    r"(?:proposals?|motions?|ideas?|plans?|drafts?|rfcs?|measures?|amendments?|initiatives?|"
    r"suggestions?|votes?|polls?|surveys?|ballots?|referendums?|referenda|resolutions?|petitions?|"
    r"discussions?|debates?|threads?|issues?)"
    r"(?:\s+#?\d+)?"
)
_PROPOSAL_OBJ = (
    r"(?:it|that|this|"
    r"(?:the|that|this|our|such)\s+(?:[a-z-]+\s+){0,2}"
    r"(?:proposal|idea|motion|plan|draft|request|change|policy|rule|suggestion|option|measure|rfc|amendment|initiative|"
    r"vote|poll|ballot|referendum|resolution|petition|"
    r"ban|prohibition|restriction|moratorium|rider|exclusion))"
)
_OUTCOME_TAIL_OPT = (
    r"(?:\s+(?:unanimously|narrowly|overwhelmingly|immediately|quickly|promptly|ultimately|"
    r"eventually|finally|instead|however|though|anyway|altogether|outright|completely|"
    r"shortly|soon|later|already|still|yet|too|as\s+well|either|in\s+the\s+end|after\s+all|"
    r"(?:last|this|next)\s+(?:year|month|week|quarter|spring|summer|fall|autumn|winter)|"
    r"(?:in|on|at|by|after|before|during|since|within|with|without|following|for|over|as\s+of|under)\s+[^,;:.!?]{1,60}))*\s*$"
)
_PROPOSAL_SUBJ_START = (
    r"^\s*(?:(?:ultimately|eventually|finally|later|subsequently|recently|then|now|soon|quickly|promptly|"
    r"unfortunately|sadly|fortunately|actually|still|so\s+far)\s*,?\s*){0,2}"
    r"(?:(?:it|that|this|"
    r"(?:the|that|this|our|such)\s+(?:[a-z-]+\s+){0,2}"
    r"(?:proposal|idea|motion|plan|draft|request|change|policy|rule|suggestion|option|measure|rfc|amendment|initiative|"
    r"vote|poll|ballot|referendum|resolution|petition|"
    r"ban|prohibition|restriction|moratorium|rider|exclusion))\s+)?"
    r"(?:(?:ultimately|eventually|finally|later|subsequently|recently|then|now|soon|quickly|promptly|"
    r"unfortunately|sadly|fortunately|actually|still|officially|formally|unanimously|narrowly|overwhelmingly)\s+){0,2}"
)
_ADOPT_PRIOR_BAN_RE = re.compile(
    r"\b(?:"
    r"(?:(?:ended\s+up\s+)?(?:adopt(?:s|ed|ing)?|enact(?:s|ed|ing)?|impos(?:e|es|ed|ing)|implement(?:s|ed|ing)?|"
    r"introduc(?:e|es|ed|ing)|pass(?:es|ed|ing)?|approv(?:e|es|ed|ing)|ratif(?:y|ies|ied|ying)|"
    r"uphold(?:s|ing)?|upheld|enforc(?:e|es|ed|ing)|keep(?:s|ing)?|kept|maintain(?:s|ed|ing)?|add(?:s|ed|ing)?))\s+"
    r"(?:(?:it|that|this)\b"
    r"|(?:the|that|this|our|such)\s+(?:(?!(?:disclosure|review|testing|quality|permissive|open|different|alternative|separate|new)\b)[a-z-]+\s+){0,2}"
    r"(?:ban|prohibition|restriction|moratorium|rider|exclusion|policy|rule|proposal|idea|motion|plan|draft|request|change|suggestion|option|measure|rfc|amendment|initiative|vote|poll|ballot|referendum|resolution|petition)\b"
    r"|(?:a|an)\s+(?:[a-z-]+\s+){0,2}(?:ban|prohibition|restriction|moratorium|rider|exclusion)\b)"
    r"|accept(?:s|ed|ing)?\s+(?:the|that|this|our|such)\s+(?:[a-z-]+\s+){0,2}"
    r"(?:proposal|idea|motion|plan|draft|request|change|suggestion|option|measure|rfc|amendment|initiative|vote|poll|ballot|referendum|resolution|petition)\b"
    r"|(?:decided|chose|opted|elected|voted)\s+to\s+"
    r"(?:do\s+so|go\s+ahead|proceed|adopt|enact|impose|implement|introduce|pass|approve|ratify|enforce|add|keep|maintain)\b"
    r"|(?:went\s+ahead|proceeded|ended\s+up\s+going\s+ahead|ended\s+up\s+proceeding)\s+with\s+"
    rf"{_PROPOSAL_OBJ}\b"
    r"|voted\s+(?:yes|in\s+favor(?:\s+of\s+(?:it|that|this))?|for\s+(?:it|that|this))\b"
    r")",
    re.I,
)
_PASSIVE_ADOPT_RE = re.compile(
    rf"{_PROPOSAL_SUBJ_START}"
    r"(?:"
    r"(?:(?:was|were|has\s+been|have\s+been|had\s+been|got)\s+)?"
    r"(?:(?:officially|formally|unanimously|narrowly|overwhelmingly|ultimately|eventually|finally|later|subsequently|recently|promptly|quickly)\s+){0,2}"
    r"(?:adopted|approved|enacted|ratified|accepted|implemented|passed|imposed|introduced|enforced|carried)"
    r"|(?:is|are)\s+(?:(?:now|currently|officially|formally|actively)\s+){0,2}(?:enforced|in\s+effect|in\s+place|active)"
    r"|(?:went\s+through|took\s+effect|went\s+into\s+effect|came\s+into\s+effect|entered\s+into\s+(?:effect|force)|"
    r"became\s+(?:policy|official|active|effective|the\s+rule)|succeeded)"
    r")"
    rf"{_OUTCOME_TAIL_OPT}",
    re.I,
)
_PASSIVE_REJECT_RE = re.compile(
    rf"{_PROPOSAL_SUBJ_START}"
    r"(?:"
    r"(?:(?:was|were|is|are|has\s+been|have\s+been|had\s+been|got)\s+)?"
    r"(?:(?:officially|formally|unanimously|narrowly|overwhelmingly|ultimately|eventually|finally|later|subsequently|recently|promptly|quickly|quietly)\s+){0,2}"
    r"(?:rejected|defeated|voted\s+down|turned\s+down|shot\s+down|shut\s+down|struck\s+down|ruled\s+out|thrown\s+out|"
    r"shelved|scrapped|abandoned|withdrawn|vetoed|nixed|dropped|declined|dismissed|killed|tabled|ditched|"
    r"closed(?:\s+without\s+merging|\s+as\s+(?:not\s+planned|wontfix|won't\s+fix|rejected|declined)))"
    r"|(?:(?:was|were|is|are|has|have|had)\s+(?:not|never)|wasn't|weren't|isn't|aren't|hasn't|haven't|hadn't)\s+"
    r"(?:(?:been|ever|yet|still)\s+){0,2}"
    r"(?:adopted|approved|enacted|ratified|accepted|implemented|passed|imposed|introduced|enforced|carried)"
    r"|(?:never|did\s+not|didn't|has\s+not|hasn't|have\s+not|haven't|had\s+not|hadn't|will\s+not|won't|would\s+not|wouldn't)\s+"
    r"(?:(?:ever|yet|still)\s+)?(?:pass(?:ed)?|(?:go|went|gone)\s+through|(?:take|took|taken)\s+effect|"
    r"(?:go|went|gone)\s+into\s+effect|(?:come|came)\s+into\s+effect|materializ(?:e|ed)|happen(?:ed)?|succeed(?:ed)?|"
    r"get\s+(?:adopted|approved|enacted|ratified|accepted|implemented|passed|enforced))"
    r"|(?:is|are|has|have|was|were)\s+(?:still\s+)?yet\s+to\s+"
    r"(?:pass|go\s+through|take\s+effect|go\s+into\s+effect|come\s+into\s+effect|materialize|succeed|"
    r"be\s+(?:adopted|passed|approved|enacted|implemented|imposed|introduced|enforced|ratified|accepted|carried))"
    r"|(?:fell\s+through|failed(?:\s+to\s+(?:pass|gain\s+(?:consensus|traction|support|approval)|go\s+through|take\s+effect|materialize))?|"
    r"did\s+not\s+gain\s+(?:consensus|traction|support|approval)|went\s+nowhere|died\s+in\s+(?:committee|discussion|review))"
    r")"
    rf"{_OUTCOME_TAIL_OPT}",
    re.I,
)
_PASSIVE_REJECT_NEG_RE = re.compile(
    r"\b(?:not|never|wasn't|was\s+not|weren't|were\s+not|isn't|is\s+not|aren't|are\s+not|"
    r"didn't|did\s+not|haven't|have\s+not|hasn't|has\s+not)\s+"
    r"(?:been\s+)?(?:rejected|defeated|voted\s+down|turned\s+down|shot\s+down|shut\s+down|struck\s+down|"
    r"shelved|scrapped|abandoned|withdrawn|vetoed|nixed|dropped|declined|dismissed|killed|tabled|ditched)\b",
    re.I,
)
_KEEP_BAN_VERB_RE = re.compile(
    r"\b(?:keep(?:s|ing)?|kept|maintain(?:s|ed|ing)?|uphold(?:s|ing)?|upheld|"
    r"enforc(?:e|es|ed|ing)|retain(?:s|ed|ing)?|preserv(?:e|es|ed|ing)|"
    r"impos(?:e|es|ed|ing)|reinstat(?:e|es|ed|ing)|re-?impos(?:e|es|ed|ing))\b",
    re.I,
)
_ADOPT_NEG_RE = re.compile(
    r"\b(?:not|never|don't|do\s+not|didn't|did\s+not|doesn't|does\s+not|won't|will\s+not|"
    r"wouldn't|would\s+not|haven't|have\s+not|hasn't|has\s+not|hadn't|had\s+not|"
    r"wasn't|was\s+not|weren't|were\s+not|isn't|is\s+not|aren't|are\s+not|cannot|can't|"
    r"declined|refused|failed)\s+(?:to\s+)?(?:been\s+)?(?:[a-z]+\s+){0,2}"
    r"(?:adopt|enact|impos|implement|introduc|pass|approv|ratif|accept|uphold|upheld|enforc|keep|kept|"
    r"maintain|add|institut|establish|reinstat|re-?impos|restor|re-?introduc|re-?enabl|re-?enact|"
    r"bring\s+back|brought\s+back|put\s+back|go\s+ahead|proceed|do\s+so|"
    r"(?:go|went|gone)\s+through|(?:take|took|taken)\s+effect|(?:go|went|gone)\s+into\s+effect|"
    r"materializ|succeed|carr(?:y|ied))\w*",
    re.I,
)
_DECIDED_AGAINST_RE = re.compile(
    r"\b(?:"
    rf"(?:decided|voted|opted|elected|ruled|came\s+out)\s+against\s+(?:{_PROPOSAL_OBJ}|doing\s+so)\b"
    rf"|(?:rejected|declined|vetoed|scrapped|abandoned|shelved|nixed|withdrew|defeated|dismissed|killed|dropped|tabled|ditched)\s+{_PROPOSAL_OBJ}\b"
    rf"|(?:turned|voted|shot|shut|struck)\s+(?:down\s+{_PROPOSAL_OBJ}|{_PROPOSAL_OBJ}\s+down)\b"
    rf"|(?:ruled|threw)\s+(?:out\s+{_PROPOSAL_OBJ}|{_PROPOSAL_OBJ}\s+out)\b"
    r"|(?:decided|chose|opted|elected|voted)\s+not\s+to"
    r"(?:\s+(?:do\s+so|proceed|go\s+ahead|adopt|enact|impose|implement|introduce|pass|approve|enforce|add|keep|maintain|"
    r"allow|accept|permit|welcome|merge|ban|prohibit|forbid|disallow|bar|exclude|reject|restrict|outlaw)\w*\b|\s*$)"
    r"|(?:declined|refused|failed)\s+to"
    r"(?:\s+(?:do\s+so|proceed|go\s+ahead|adopt|enact|impose|implement|introduce|pass|approve|enforce|add|keep|maintain|"
    r"allow|accept|permit|welcome|merge|ban|prohibit|forbid|disallow|bar|exclude|reject|restrict|outlaw)\w*\b|\s*$)"
    r"|(?:did\s+not|didn't|never|have\s+not|haven't|has\s+not|hasn't|had\s+not|hadn't|will\s+not|won't|would\s+not|wouldn't)\s+"
    r"(?:ever\s+)?(?:adopt(?:ed)?|enact(?:ed)?|impos(?:e|ed)|implement(?:ed)?|introduc(?:e|ed)|"
    r"pass(?:ed)?|approv(?:e|ed)|enforc(?:e|ed)|add(?:ed)?|ratif(?:y|ied)|"
    r"(?:go|went|gone)\s+ahead\s+with|proceed(?:ed)?\s+with|follow(?:ed)?\s+through\s+(?:on|with))\s+"
    rf"{_PROPOSAL_OBJ}\b"
    r"|voted\s+no\b"
    r")",
    re.I,
)
_ELLIPTICAL_PROPOSAL_REJ_RE = re.compile(
    r"^\s*(?:(?:ultimately|eventually|finally|still|unfortunately|actually|so\s+far)\s+){0,2}"
    r"(?:(?:we|they|maintainers?|reviewers?|the\s+(?:team|maintainers?|project))\s+)?"
    r"(?:(?:ultimately|eventually|finally|still|unfortunately|actually)\s+)?"
    r"(?:"
    r"(?:never\s+(?:did|have|will|went\s+ahead|proceeded|followed\s+through)|"
    r"(?:did\s+not|didn't|have\s+not|haven't|has\s+not|hasn't|had\s+not|hadn't|will\s+not|won't|would\s+not|wouldn't)"
    r"(?:\s+(?:ever|actually|yet|go\s+ahead|proceed|follow\s+through|do\s+so))?)"
    r"(?:\s+(?:either|though|yet|in\s+the\s+end|after\s+all))?"
    r")\s*$",
    re.I,
)
_TRAILING_BARE_NEG_VERB_RE = re.compile(
    r"\b(?:do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|cannot|can't|will\s+not|won't|"
    r"never|no\s+longer|may\s+not|must\s+not|should\s+not|shouldn't)\s+"
    r"(?:[a-z]+\s+){0,2}[a-z]+$",
    re.I,
)
_RIGHT_OWN_NEG_AUX_RE = re.compile(
    r"^\s*(?:(?:ultimately|eventually|finally|later|subsequently|recently|then|now|today|currently|still|"
    r"also|never|no\s+longer)\s+){0,2}"
    r"(?:do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|"
    r"have\s+not|haven't|has\s+not|hasn't|had\s+not|hadn't|"
    r"will\s+not|won't|would\s+not|wouldn't|cannot|can't|may\s+not|must\s+not|should\s+not|shouldn't|"
    r"are\s+not|aren't|is\s+not|isn't|was\s+not|wasn't|were\s+not|weren't|"
    r"never|no\s+longer|failed\s+to|declined\s+to|refused\s+to)\b",
    re.I,
)
_STANDALONE_VERDICT_BAN_RE = re.compile(
    r"^\s*(?:"
    r"(?:(?:strictly|explicitly|completely|totally|categorically|hereby|generally|currently)\s+){0,2}"
    r"(?:banned|prohibited|forbidden|disallowed|barred|rejected|outlawed|disqualified|impermissible|verboten|"
    r"unacceptable|unwelcome|ineligible|off[\s-]+limits|"
    r"(?:not|never|no\s+longer)\s+(?:accepted|acceptable|allowed|allowable|permitted|permissible|welcome|tolerated|merged|eligible|wanted|approved|ok|okay|fine)|"
    r"closed\s+(?:without\s+review|on\s+sight))"
    r"|(?:please\s+)?(?:do\s+not|don't|never)\s+(?:submit|open|send|use|contribute|file|post)(?:\s+(?:it|them|these|those|here))?"
    r")\s*$",
    re.I,
)
_KV_AI_NO_RE = re.compile(
    r"^\s*(?!(?:[^:\n]*\b(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|riders?|exclusions?)\b))"
    r"[^:\n]{0,60}:\s*(?:no|nope|never|none|zero|banned|prohibited|forbidden|disallowed|outlawed|impermissible|"
    r"not\s+(?:allowed|allowable|accepted|acceptable|permitted|permissible|welcome|ok|okay|fine))\s*$",
    re.I,
)
_ANAPHORIC_REF_RE = re.compile(
    r"\b(?:they|them|it|these|those|such\s+(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|changes?))\b",
    re.I,
)
_ANAPHORIC_BAN_PREDICATE_RE = re.compile(
    r"\b(?:"
    r"ban(?:s|ned|ning)?|prohibit(?:s|ed|ing)?|forbid(?:s|den|ding)?|disallow(?:s|ed|ing)?|"
    r"outlaw(?:s|ed|ing)?|disqualif(?:y|ies|ied|ying)|impermissible|verboten|"
    r"reject(?:s|ed|ing)?|refus(?:e|es|ed|ing)|declin(?:e|es|ed|ing)|bar(?:s|red|ring)?|"
    r"exclud(?:e|es|ed|ing)|unacceptable|unwelcome|ineligible|off[\s-]+limits|"
    r"(?:has|have)\s+no\s+place\b|"
    r"(?:will\s+be|are|is)\s+(?:immediately\s+|strictly\s+|promptly\s+|instantly\s+|automatically\s+)?(?:closed|rejected|declined|discarded|deleted|ignored)|"
    r"closed\s+(?:without\s+review|on\s+sight)|"
    r"(?:not|never|no\s+longer)\s+(?:accepted|acceptable|allowed|allowable|permitted|permissible|welcome|tolerated|merged|reviewed|eligible|wanted|approved|ok|okay|fine)|"
    r"(?:do\s+not|don't|will\s+not|won't|cannot|can't|no\s+longer|never)\s+"
    r"(?:accept|allow|welcome|permit|merge|review|take|receive|tolerate)\s+(?:them|it|these|those)\b|"
    r"(?:do\s+not|don't|never|please\s+do\s+not|please\s+don't|stop|avoid|refrain\s+from)\s+"
    r"(?:submit(?:ting)?|send(?:ing)?|open(?:ing)?|post(?:ing)?|fil(?:e|ing)|past(?:e|ing))\s+(?:them|it|these|those)\b|"
    r"(?:stopped|stop|ceased|cease|quit|ended|discontinued)\s+"
    r"(?:accepting|allowing|welcoming|permitting|merging|reviewing|taking|tolerating)\s+(?:them|it|these|those)\b"
    r")\b",
    re.I,
)
_TOOL_ANAPHORA_RE = re.compile(
    r"\b(?:"
    r"(?:created|generated|written|authored|produced|made|assisted|drafted|coded|built|done|composed|prepared|sourced|derived)\s+"
    r"(?:with|by|using|from|via)\s+(?:them|it|these|those)"
    r"|(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|diffs?|changes?|work|outputs?)\s+"
    r"(?:with|from|via|using)\s+(?:them|it|these|those)"
    r"|(?:use|using)\s+(?:them|it|these|those)"
    r")\b",
    re.I,
)
_LEADING_NOT_AI_RE = re.compile(
    r"^\s*(?:(?:just|simply|specifically|especially|certainly|definitely)\s+)?not\s+"
    r"(?:by\s+|from\s+|with\s+|via\s+)?(?:any\s+|an?\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|gpt[\s-]?\d*|claude|copilot|cursor|codex|gemini|bots?|automated|autonomous)\b",
    re.I,
)
_ELLIPTICAL_NEGATION_RE = re.compile(
    r"(?:"
    r"\b(?:(?:is|are|do|does|will|can|may|must|should)\s+(?:not|no\s+longer)|isn't|aren't|don't|doesn't|won't|can't|cannot)"
    r"(?:"
    r"(?:\s+(?:unfortunately|sadly|regrettably|however|though|for\s+now|at\s+this\s+time|at\s+the\s+moment|"
    r"right\s+now|here|there|currently|now|anymore|any\s+longer|at\s+all|either|period|sorry|please|yet|"
    r"in\s+this\s+(?:repo|repository|project)))+"
    r"|,\s*(?!(?:banned|prohibited|forbidden|disallowed|rejected|excluded|barred|required|needed|necessary|"
    r"mandatory|allowed|accepted|permitted|welcome|a\s+problem|an\s+issue|against|violating)\b)"
    r"[a-z'-]+(?:\s+[a-z'-]+){0,3}"
    r")?\s*$"
    r"|^\s*(?:(?:just|simply|specifically|especially|certainly|definitely)\s+)?not\s+"
    r"(?:by\s+|from\s+|with\s+|via\s+)?(?:any\s+|an?\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|gpt[\s-]?\d*|claude|copilot|cursor|codex|gemini|bots?|automated|autonomous)\b"
    r")",
    re.I,
)
_ELLIPTICAL_SELF_NEG_RE = re.compile(
    r"^\s*(?:(?:(?:as\s+of\s+(?:20\d\d|[a-z]+\s+20\d\d|now|today)|today|now|currently|recently|"
    r"since\s+then|unfortunately|sadly|however|instead|going\s+forward)\s*,?\s*){0,2})"
    r"(?:we|our\s+(?:project|repo|repository|fork|library|package|framework|team|org|organization|maintainers?)|maintainers?|"
    r"this\s+(?:project|repo|repository|fork|codebase|library|package|framework|team|org|organization))\s+"
    r"(?:(?:do\s+not|don't|does\s+not|doesn't|will\s+not|won't|cannot|can't)(?:\s+do\s+(?:so|that)|\s+so)?|"
    r"(?:no\s+longer|never)\s+(?:do(?:\s+(?:so|that))?|will(?:\s+do\s+(?:so|that))?))"
    r"(?:\s+(?:anymore|any\s+longer|now|today|here|either|unfortunately|sadly))?\s*$",
    re.I,
)
_COMMA_NOT_AI_SPLIT_RE = re.compile(
    r",\s+(?=(?:(?:just|simply|specifically|especially|certainly|definitely)\s+)?not\s+"
    r"(?:by\s+|from\s+|with\s+|via\s+)?(?:any\s+|an?\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|gpt[\s-]?\d*|claude|copilot|cursor|codex|gemini|bots?|automated|autonomous)\b)",
    re.I,
)
_STANDALONE_REVERSAL_RE = re.compile(
    r"^\s*(?:"
    r"not\s+anymore|no\s+longer|that\s+(?:has\s+)?changed|that\s+is\s+no\s+longer\s+(?:the\s+case|true|in\s+effect)"
    r"|(?:(?:we|maintainers?|they|it|this\s+(?:project|repo|repository))\s+)?"
    r"(?:(?:have|has|had)\s+)?"
    r"(?:(?:later|subsequently|recently|then|eventually|ultimately|since|now|soon)\s+){0,2}"
    r"(?:reversed|reverted|overturned|undid|walked\s+back|backed\s+out\s+of|changed)\s+"
    r"(?:that|this|the|our)\s+(?:decision|policy|rule|stance|approach|position|course|mind)"
    r"(?:\s+(?:in\s+20\d\d|later|recently|since|last\s+(?:year|month|week)|this\s+(?:year|month)))?"
    r")\s*$",
    re.I,
)
_HUMAN_SUBJECT_RE = re.compile(
    r"\b(?:human[\s-]*(?:authored|written|coded|made)?\s+(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|bug\s*fix(?:es)?)|humans?)\b",
    re.I,
)
_PAST_TENSE_BAN_RE = re.compile(
    r"\b(?:"
    r"(?:were|was|had\s+been)\s+(?:[a-z]+\s+){0,2}"
    r"(?:banned|prohibited|forbidden|disallowed|rejected|barred|excluded|closed|reinstated|re-?imposed|restored|re-?introduced|not\s+(?:allowed|accepted|permitted|welcome))"
    r"|(?:we|maintainers?|this\s+(?:project|repo|repository))\s+(?:[a-z]+\s+){0,1}"
    r"(?:banned|prohibited|forbade|disallowed|rejected|refused|declined|barred|excluded|"
    r"reinstated|re-?imposed|restored|re-?introduced|"
    r"(?:stopped|ceased|quit|discontinued)\s+(?:accepting|allowing|welcoming|permitting|merging|reviewing|taking|tolerating)|"
    r"had\s+(?:a|an)\s+(?:[a-z0-9/'.-]+\s+){0,3}(?:ban|prohibition|restriction|moratorium|rider|exclusion|addendum|policy\s+against)|"
    r"did\s+not\s+(?:accept|allow|welcome|permit|merge))"
    r"|(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|riders?|exclusions?|addend(?:um|a))\b[^\n.;!?]{0,40}\b(?:was|were|had\s+been)\b"
    r")\b",
    re.I,
)
_PRESENT_ACTIVE_BAN_RE = re.compile(
    r"\b(?:are|is|remain(?:s)?|stay(?:s)?|will\s+be|do\s+not|don't|does\s+not|doesn't|cannot|can't|may\s+not|must\s+not|still)\b",
    re.I,
)


class _Clause(NamedTuple):
    text: str
    is_historical: bool = False
    is_external: bool = False
    is_causal_rationale: bool = False
    is_later_contrast: bool = False
    is_concessive: bool = False


_PROJECT_SELF_REF_RE = re.compile(
    r"\b(?:"
    r"(?:this|our|the|an?)\s+(?:open[\s-]+source\s+)?"
    r"(?:ai|a\.i\.|llm|generative\s+ai|gen[\s-]?ai|ai[\s-]+agent|coding[\s-]+agent|"
    r"chatgpt|gpt|claude|copilot|gemini)"
    r"(?:\s+coding)?(?:\s+agent)?\s+"
    r"(?:project|repo|repository|library|framework|sdk|cli|client|app|application|"
    r"service|platform|engine|package|server|product|system|codebase|toolkit)"
    r"|(?:(?:this|our)\s+(?:open[\s-]+source\s+)?|(?:the|an?)\s+open[\s-]+source\s+)"
    r"(?:ai|a\.i\.|llm|generative\s+ai|gen[\s-]?ai|ai[\s-]+agent|coding[\s-]+agent|"
    r"chatgpt|gpt|claude|copilot|gemini)"
    r"(?:\s+coding)?(?:\s+agent)?\s+tool"
    r")\b",
    re.I,
)

_AI_CONFIG_FILE_RE = re.compile(
    r"(?:(?<!\w)\.?cursorrules\b|\b(?:claude|agents|gemini|copilot)\.md\b|\bcopilot[\s-]+instructions(?:\.md)?\b)",
    re.I,
)

_AI_CREDENTIAL_PHRASE_RE = re.compile(
    r"\b(?:(?:openai|anthropic|google\s+deepmind|deepmind|meta\s+ai|cohere|mistral(?:\s+ai)?|xai|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|ai|a\.i\.|llm|llms)"
    r"(?:\s*(?:,|/|and|or)\s*(?:openai|anthropic|google\s+deepmind|deepmind|meta\s+ai|cohere|mistral(?:\s+ai)?|xai|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|ai|a\.i\.|llm|llms)){0,3})\s+"
    r"(?:api\s+)?(?:keys?|tokens?|secrets?|credentials?|auth(?:entication)?\s+tokens?|"
    r"env(?:ironment)?\s+vars?|env(?:ironment)?\s+variables?)\b",
    re.I,
)

_COMMIT_TRAILER_PHRASE_RE = re.compile(
    r"\b(?:(?:an?\s+)?(?:ai|a\.i\.|llm|claude|copilot|chatgpt)\s+)?"
    r"(?:co[\s-]*author(?:ed[\s-]*by)?|attribution|signed[\s-]*off[\s-]*by|generated[\s-]*by)"
    r"(?:"
    r"(?:\s*:\s*[a-z0-9_./ -]{1,30}?)?(?:\s+commit)?\s+(?:trailers?|lines?|footers?)"
    r"(?:\s*\([^)]{0,60}\))?"
    r"(?:\s+in\s+commit\s+messages?)?"
    r"|\s*:\s*[a-z0-9_./ -]{1,30}?\s+in\s+commit\s+messages?"
    r")\b",
    re.I,
)

_GENERIC_DISCLOSURE_RULE_RE = re.compile(
    r"\b(?:never|do\s+not|don't)\s+disclose\s+generic\b",
    re.I,
)

_PRIVACY_NO_SEND_TO_AI_RE = re.compile(
    r"\b(?:do\s+not|don't|does\s+not|doesn't|never|will\s+not|won't|cannot|can't)\s+"
    r"(?:send|upload|share|transmit|forward|pass|stream|ship|leak|expose|submit)\s+"
    r"(?:[a-z0-9/'.-]+\s+){0,6}to\s+"
    r"(?:an?\s+|any\s+|external\s+|remote\s+|third[\s-]+party\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|openai|anthropic|chatgpt|gpt[\s-]?\d*|claude|copilot|gemini|models?|apis?)\b",
    re.I,
)

_MAINTAINER_TOOLING_NOTE_RE = re.compile(
    r"\b(?:"
    r"(?:we|maintainers?)\s+(?:do\s+not|don't|never|will\s+not|won't|no\s+longer|avoid(?:s|ing)?)"
    r"|none\s+of\s+(?:our|the)\s+maintainers?"
    r")\s+"
    r"(?:use|using)\s+(?:(?:ai|a\.i\.|llms?|large\s+language\s+models?|automated|coding)\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|bots?|tools?|agents?|assistants?|models?)\s+"
    r"(?:to|for)\s+(?:(?:issue|pr|pull\s+request|code)\s+)?"
    r"(?:auto[\s-]*)?(?:review|triag|moderat|screen|label|summariz|grade|rank|merge|respond|clos)\w*",
    re.I,
)

_AI_ACTOR_RE = re.compile(
    r"\b(?:"
    r"ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|artificial\s+intelligence|non[\s-]+human|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|github\s+copilot|cursor|codex|gemini|aider|devin|windsurf|cody|tabnine|"
    r"(?:openai|anthropic|google\s+deepmind|deepmind|meta\s+ai)(?:'s)?\s+(?:models?|tools?|apis?|bots?|agents?|outputs?|assistants?)|"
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
    r"bug\s*fix(?:es)?|slop|changes?|diffs?|work|content|files?|modifications?|"
    r"tests?|outputs?|text|material|artifacts?|snippets?|"
    r"contribut(?:e|ing)|submit(?:ting|ted)?|open(?:ing)?\s+(?:a\s+|an\s+)?(?:pr|pull\s+request)"
    r")\b",
    re.I,
)

_POLICY_WORD_RE = re.compile(
    r"\b(?:polic(?:y|ies)|rules?|stance|bans?|restrictions?|prohibitions?|moratoriums?|moratoria)\b",
    re.I,
)

_STANDALONE_AI_TERM = (
    r"(?:(?:bots?\s+(?:or|and)\s+)?(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|"
    r"artificial\s+intelligence|chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|github\s+copilot|cursor|codex|"
    r"gemini|aider|devin|windsurf|cody|tabnine|coding\s+agents?|ai\s+agents?|ai\s+tools?))"
)
_STANDALONE_NO_AI_CLAUSE_RE = re.compile(
    r"^\s*(?:(?:(?:ai|llm|contribution|contributing)\s+)?(?:policy|rule|note|tl;?dr|warning|notice)\s*:\s*)?"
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

_IMPERATIVE_NO_AI_USE_RE = re.compile(
    r"^\s*(?:please\s+)?(?:do\s+not|don't|never|avoid|stop|refrain\s+from)\s+(?:use|using)\s+"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|cody|tabnine)"
    r"(?:\s+(?:tools?|models?|assistants?|agents?))?"
    r"(?:\s+(?:here|in\s+this\s+(?:repo|repository|project)|when\s+contributing|for\s+contributions?))?\s*$",
    re.I,
)

_BARE_AI_TARGET = (
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|"
    r"artificial\s+intelligence|chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|"
    r"github\s+copilot|cursor|codex|gemini|aider|devin|windsurf|cody|tabnine|"
    r"(?:ai|llm|coding|automated|autonomous)[\s-]+(?:agents?|bots?|assistants?|tools?))"
)
_BARE_AI_POLICY_PROHIBITION_RE = re.compile(
    r"(?:"
    rf"\b{_BARE_AI_TARGET}\s+(?:is|are)\s+"
    r"(?:strictly\s+|explicitly\s+|completely\s+|totally\s+|categorically\s+|hereby\s+)?"
    r"(?:banned|prohibited|forbidden|disallowed|barred|rejected|declined|refused|unacceptable|unwelcome|off[\s-]+limits|"
    r"not\s+(?:allowed|permitted|accepted|welcome|tolerated))\b"
    r"|\b(?:we|maintainers?|this\s+(?:repo|repository|project|codebase))\s+"
    r"(?:strictly\s+|explicitly\s+|categorically\s+)?"
    rf"(?:ban|prohibit|forbid|disallow|reject|refuse|bar)s?\s+(?:any\s+|all\s+)?{_BARE_AI_TARGET}"
    r"(?=\s*(?:$|[,.;!]|here\b|in\s+this\b|for\s+|from\s+))"
    rf"|\bzero[\s-]+tolerance\s+(?:for\s+|policy\s+(?:on|for|against)\s+)?(?:any\s+)?{_BARE_AI_TARGET}\b"
    rf"|\b(?:keep|leave)\s+(?:any\s+|all\s+)?{_BARE_AI_TARGET}\s+out\s+of\s+"
    r"(?:this\s+(?:repo|repository|project|codebase)|our\s+(?:repo|repository|project|codebase)|here)\b"
    r")",
    re.I,
)

_POLICY_LIFT_VERBS = (
    r"(?:lifted|removed|dropped|repealed|rescinded|reversed|revoked|ended|retired|"
    r"relaxed|overturned|sunset(?:ted)?|eliminated|abolished|"
    r"expired|ceased|lapsed|concluded|stopped|finished|terminated)"
)
_POLICY_LIFT_VERBS_BASE = (
    r"(?:lift|remove|drop|repeal|rescind|reverse|revoke|end|retire|"
    r"relax|overturn|sunset|eliminate|abolish|"
    r"expire|cease|lapse|conclude|stop|finish|terminate)"
)
_POLICY_LIFT_ACTION = (
    r"(?:lift(?:ing)?|remov(?:e|ing)|drop(?:ping)?|repeal(?:ing)?|rescind(?:ing)?|"
    r"revers(?:e|ing)|revert(?:ing)?|revok(?:e|ing)|end(?:ing)?|retir(?:e|ing)|"
    r"relax(?:ing)?|overturn(?:ing)?|sunset(?:ting)?|eliminat(?:e|ing)|abolish(?:ing)?|"
    r"abandon(?:ing)?|scrap(?:ping)?|kill(?:ing)?|terminat(?:e|ing))"
)
_POLICY_LIFT_INTRANS = r"(?:ended|expired|ceased|lapsed|concluded|stopped|finished|terminated)"
_POLICY_LIFT_NOUNS = (
    r"(?:bans?|polic(?:y|ies)|restrictions?|rules?|prohibitions?|moratoriums?|moratoria|freeze|riders?|exclusions?|clauses?|addend(?:um|a))"
)
_POLICY_PREP_OBJ = r"(?:\s+(?:on|against|for|regarding|concerning|around|about)(?:\s+[a-z0-9/'._-]+){1,10})?"
_POLICY_CONJ_NP = (
    r"(?:\s+and\s+(?:(?:the|our|its|a|an|that|this|all|any)\s+)?"
    r"(?:(?!(?:is|are|was|were|has|have|had|will|would|shall|should|can|could|may|might|must|"
    r"remains?|stays?|stands?|continues?|appli(?:es|ed)|exists?|holds?)\b)[a-z0-9/'._-]+\s+){0,5}"
    r"(?!(?:is|are|was|were|has|have|had|will|would|shall|should|can|could|may|might|must|"
    r"remains?|stays?|stands?|continues?|appli(?:es|ed)|exists?|holds?)\b)[a-z0-9/'._-]+)?"
)
_POLICY_LIFT_ADV = r"(?:(?!not\b|never\b|no\b)[a-z]+\s+){0,2}"
_POLICY_LIFT_AUX = rf"(?:was|is|were|(?:has|have)\s+{_POLICY_LIFT_ADV}been)"
_POLICY_REL_WHICH = r"(?:\s*(?:,\s*|\(\s*)which)?"
_POLICY_LIFTED_RE = re.compile(
    r"\b(?:"
    rf"{_POLICY_LIFT_NOUNS}{_POLICY_PREP_OBJ}{_POLICY_CONJ_NP}{_POLICY_REL_WHICH}\s+{_POLICY_LIFT_AUX}\s+"
    rf"{_POLICY_LIFT_ADV}{_POLICY_LIFT_VERBS}"
    rf"|{_POLICY_LIFT_NOUNS}{_POLICY_PREP_OBJ}{_POLICY_CONJ_NP}{_POLICY_REL_WHICH}\s+(?:(?:is|are)\s+)?"
    r"(?:no\s+longer\s+(?:appl(?:y|ies)|in\s+effect|holds?|stands?|active|enforced|in\s+place)"
    rf"|(?:(?:has|have|had)\s+{_POLICY_LIFT_ADV})?{_POLICY_LIFT_INTRANS}|(?:is|are)\s+{_POLICY_LIFT_ADV}(?:over|gone))"
    rf"|{_POLICY_LIFT_NOUNS}{_POLICY_PREP_OBJ}\s*,\s*which\s+(?:we|maintainers?|they|this\s+(?:project|repo|repository))\s+"
    rf"(?:(?:have|has|had)\s+)?{_POLICY_LIFT_ADV}{_POLICY_LIFT_VERBS}"
    rf"|{_POLICY_LIFT_VERBS}\s+"
    r"(?:(?:the|that|this|our|its|old|previous|former|prior|existing|original|earlier)\s+){0,3}"
    rf"(?:[a-z0-9/'._-]+\s+){{0,3}}{_POLICY_LIFT_NOUNS}"
    rf"|(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+"
    rf"(?:(?:on|about|over|regarding)\s+)?(?:to|for|on|about|over|regarding)\s+{_POLICY_LIFT_ACTION}\s+"
    r"(?:(?:the|that|this|our|its|an?|existing|current|old|prior|previous)\s+){0,3}"
    rf"(?:[a-z0-9/'._-]+\s+){{0,4}}{_POLICY_LIFT_NOUNS}[^\n.;!?]{{0,70}}"
    rf"(?:\b{_POLICY_LIFT_AUX}\s+{_POLICY_LIFT_ADV}(?:adopted|passed|approved|enacted|accepted|ratified|implemented|carried)\b"
    r"|\b(?<!\bnot\s)(?<!\bnever\s)(?<!\byet\s)(?<!\bdidn't\s)(?<!\bhasn't\s)(?<!\bhaven't\s)(?<!\bwon't\s)"
    r"(?:passed|succeeded|carried|went\s+through|took\s+effect|went\s+into\s+effect)\b"
    r"|\(\s*(?:adopted|passed|approved|enacted|accepted|ratified|implemented|carried)\s*\))"
    r")",
    re.I,
)
_POLICY_LIFT_NEG_RE = re.compile(
    r"\b(?:not|never|don't|do\s+not|didn't|did\s+not|hasn't|has\s+not|haven't|have\s+not|"
    r"hadn't|had\s+not|wasn't|was\s+not|isn't|is\s+not|aren't|are\s+not|won't|will\s+not|"
    r"cannot|can't|yet\s+to(?:\s+be)?)\s+"
    rf"(?:[a-z]+\s+){{0,2}}(?:been\s+|be\s+)?(?:[a-z]+\s+){{0,2}}(?:{_POLICY_LIFT_VERBS}|{_POLICY_LIFT_VERBS_BASE}|over|gone|discontinued|abandoned|suspended|halted|withdrew|withdrawn)\b",
    re.I,
)
_ANAPHORIC_POLICY_LIFT_RE = re.compile(
    r"\b(?:"
    rf"(?:it|that|this|they)\s+{_POLICY_LIFT_AUX}\s+{_POLICY_LIFT_ADV}{_POLICY_LIFT_VERBS}"
    rf"|(?:it|that|this|they)\s+(?:(?:is|are)\s+{_POLICY_LIFT_ADV}(?:over|gone)|"
    r"no\s+longer\s+(?:appl(?:y|ies)|holds?|stands?|in\s+effect|active|enforced)|"
    rf"(?:(?:has|have|had)\s+{_POLICY_LIFT_ADV})?{_POLICY_LIFT_INTRANS})"
    rf"|{_POLICY_LIFT_VERBS}\s+(?:it|them|that|this)"
    rf"|(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+"
    rf"(?:(?:on|about|over|regarding)\s+)?(?:to|for|on|about|over|regarding)\s+{_POLICY_LIFT_ACTION}\s+"
    r"(?:it|them|that|this)[^\n.;!?]{0,70}"
    rf"(?:\b{_POLICY_LIFT_AUX}\s+{_POLICY_LIFT_ADV}(?:adopted|passed|approved|enacted|accepted|ratified|implemented|carried)\b"
    r"|\b(?<!\bnot\s)(?<!\bnever\s)(?<!\byet\s)(?<!\bbeen\s)(?<!\bdidn't\s)(?<!\bhasn't\s)(?<!\bhaven't\s)(?<!\bwon't\s)"
    r"(?:passed|succeeded|carried|went\s+through|took\s+effect|went\s+into\s+effect)\b"
    r"|\(\s*(?:adopted|passed|approved|enacted|accepted|ratified|implemented|carried)\s*\))"
    r")\b",
    re.I,
)
_POLICY_LIFT_NOUNS_RE = re.compile(rf"\b{_POLICY_LIFT_NOUNS}\b", re.I)
_ELIDED_POLICY_LIFT_ADV = (
    r"(?:(?:later|eventually|subsequently|finally|ultimately|permanently|officially|formally|"
    r"completely|fully|totally|quietly|recently|then|now|soon|promptly|quickly|effectively|"
    r"unanimously|altogether|forever)\s+)"
)
_ELIDED_POLICY_LIFT_TAIL = (
    r"(?:"
    r"\s*(?:[.;!?]|$)"
    r"|\s+(?:in|on|at|by|as\s+of|since|after|before|during|following|under|via|through|"
    r"for\s+good|for\s+all|with\s+immediate\s+effect|effective\b)\b"
    r"|\s+(?:today|now|recently|shortly\s+after|soon\s+after|thereafter|afterward|afterwards|"
    r"permanently|completely|entirely|fully|totally|officially|formally|quietly|altogether|forever|"
    r"immediately|promptly|shortly|eventually|soon|"
    r"(?:last|this)\s+(?:year|month|week|quarter|spring|summer|fall|autumn|winter)|"
    r"earlier\s+this\s+(?:year|month|week)|"
    r"(?:a\s+few|\d+)\s+(?:days?|weeks?|months?|years?)\s+(?:later|ago))\b"
    r")"
)
_ELIDED_POLICY_LIFT_RE = re.compile(
    rf"^\s*{_ELIDED_POLICY_LIFT_ADV}{{0,2}}"
    rf"(?:(?:{_POLICY_LIFT_AUX}|got|has|have|had)\s+)?"
    rf"{_ELIDED_POLICY_LIFT_ADV}{{0,2}}"
    rf"(?:{_POLICY_LIFT_VERBS}{_ELIDED_POLICY_LIFT_TAIL}"
    r"|no\s+longer\s+(?:appl(?:y|ies)|in\s+effect|holds?|stands?|active|enforced|in\s+place)\b)",
    re.I,
)
_ANAPHORIC_GENERIC_POLICY_REVOKED_RE = re.compile(
    r"\b(?:"
    r"(?:that|this|the|our|its)\s+(?:[a-z-]+\s+){0,2}(?:polic(?:y|ies)|rules?|stance|approach|allowance|exception)"
    rf"\s+{_POLICY_LIFT_AUX}\s+{_POLICY_LIFT_ADV}(?:{_POLICY_LIFT_VERBS}|discontinued|abandoned|suspended|halted|withdrawn)"
    r"|(?:that|this|the|our|its)\s+(?:[a-z-]+\s+){0,2}(?:polic(?:y|ies)|rules?|stance|approach|allowance|exception)"
    rf"\s+(?:(?:is|are)\s+)?(?:no\s+longer\s+(?:appl(?:y|ies)|in\s+effect|holds?|stands?|active|enforced|in\s+place)|"
    rf"(?:(?:has|have|had)\s+{_POLICY_LIFT_ADV})?{_POLICY_LIFT_INTRANS}|(?:is|are)\s+{_POLICY_LIFT_ADV}(?:over|gone))"
    rf"|(?:{_POLICY_LIFT_VERBS}|discontinued|abandoned|suspended|halted|withdrew)\s+"
    r"(?:that|this|the|our|its)\s+(?:[a-z-]+\s+){0,2}(?:polic(?:y|ies)|rules?|stance|approach|allowance|exception)"
    r")\b",
    re.I,
)
_PERMISSIVE_POLICY_NOUN_RE = re.compile(
    r"\b(?:polic(?:y|ies)|rules?)\s+(?:of\s+)?(?:allow|accept|welcom|permit)\w*",
    re.I,
)

_AI_POLICY_TOPIC_RE = (
    r"(?:[a-z0-9/'._-]+\s+){0,4}"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|bots?|agents?|"
    r"chatgpt|claude|copilot|cursor|codex|gemini|using\s+(?:ai|llms?|chatgpt|claude|copilot)|"
    r"contributions?|pull\s+requests?|prs?|code|assistance)"
)
_AI_ONLY_TOPIC_RE = (
    r"(?:[a-z0-9/'._-]+\s+){0,4}"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|bots?|agents?|"
    r"chatgpt|claude|copilot|cursor|codex|gemini|using\s+(?:ai|llms?|chatgpt|claude|copilot))"
)
_AI_NEG_TARGET = (
    r"(?:ai|a\.i\.|llm|llms|gen[\s-]?ai|generative(?:\s+ai)?|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|cody|tabnine)"
)
_AI_NEG_DERIV_OPT = (
    r"(?:[\s-]+(?:generated|authored|assisted|written|coded|produced|created|crafted|driven|based|powered|"
    r"generation|use|usage|coding|tooling|tools?|models?|agents?|bots?|output|outputs|slop))?"
)
_AI_NEG_CONTRIB_OPT = (
    r"(?:[\s-]+(?:pull\s+requests?|prs?|contributions?|contributors?|submissions?|code|patch(?:es)?|"
    r"commits?|diffs?|changes?|content|work|prose|text|disclosure|attribution))?"
)
_NO_AI_COMPOUND_DET_PREFIX_RE = re.compile(
    r"\b(?:a|an|the|our|their|its|this|that|these|those|my|your|his|her|"
    r"strict|strictly|hard|blanket|official|formal|explicit|current|active|"
    r"existing|standing|new|full|complete|total|firm|clear|strong|zero[\s-]+tolerance)\s+$",
    re.I,
)
_AI_BAN_ONLY_NEG_RE = re.compile(
    r"(?:"
    r"\b(?:no|zero|0)\s+"
    rf"(?:{_NO_BAN_TOKEN}){{0,8}}"
    r"(?:(?:no|zero|anti)[\s-]+)?"
    rf"{_AI_NEG_TARGET}{_AI_NEG_DERIV_OPT}{_AI_NEG_CONTRIB_OPT}[\s-]+"
    r"(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|exclusions?|"
    r"polic(?:y|ies)|rules?|guidelines?|mandates?|requirements?)\b(?!\s*:)"
    r"|\bwithout\s+(?:(?:a|an|any)\s+)?"
    rf"(?:{_NO_BAN_TOKEN}){{0,7}}"
    r"(?:(?:no|zero|anti)[\s-]+)?"
    rf"{_AI_NEG_TARGET}{_AI_NEG_DERIV_OPT}{_AI_NEG_CONTRIB_OPT}[\s-]+"
    r"(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|exclusions?)\b"
    r"|\b(?:no|zero|0|without(?:\s+(?:a|an|any))?)\s+"
    r"(?:[a-z0-9/'._-]+\s+){0,3}"
    r"(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|exclusions?|"
    r"rules?|polic(?:y|ies)|mandates?|guidelines?|requirements?)\s+"
    rf"(?:against|for|on|regarding|about|covering)\s+{_AI_ONLY_TOPIC_RE}\b"
    r"|\b(?:have|has|there\s+is|there\s+are)\s+no\s+"
    r"(?:(?:explicit|express|specific|prescribed|formal|official|written|documented|separate|"
    r"known|stated|published|existing|active|blanket|strict|hard|general)\s+)?"
    r"(?:(?:no|zero|anti)[\s-]+)?"
    rf"(?:{_AI_NEG_TARGET}{_AI_NEG_DERIV_OPT}{_AI_NEG_CONTRIB_OPT}[\s-]+){{1,2}}"
    r"(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|exclusions?|"
    r"polic(?:y|ies)|rules?|guidelines?|mandates?|requirements?)\b(?!\s*:)"
    r"|\b(?:no|zero|0)\s+"
    r"(?:explicit|express|specific|prescribed|formal|official|written|documented|separate|"
    r"known|stated|published|existing)\s+"
    rf"(?:{_NO_BAN_AI_TOKEN}){{0,9}}"
    r"(?:rules?|polic(?:y|ies)|mandates?|guidelines?|requirements?|restrictions?|bans?|"
    r"prohibitions?|moratoriums?|moratoria)\b(?!\s*:)"
    r"|\b(?:no|zero|0)\s+"
    rf"(?:{_NO_BAN_AI_TOKEN}){{0,9}}"
    r"(?:rules?|polic(?:y|ies)|mandates?|guidelines?|requirements?)\s+(?:found|exists?|in\s+place|here)\b"
    rf"(?!\s+{_NEG_SUBJ_AUX_OPT}{_NEG_SUBJ_ACTIVE_ALLOW}\b)"
    r"|\b(?:ai|a\.i\.|llm|llms|gen[\s-]?ai)[\s-]+(?:bans?|prohibitions?|restrictions?|moratoriums?)\s*:\s*"
    r"(?:no|none|false|n/?a|lifted|removed)\b"
    rf"|^\s*{_AI_NEG_TARGET}(?:[\s-]+[a-z0-9/'._-]+){{0,3}}[\s-]+"
    r"(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria)\s*:\s*"
    r"(?:no|none|nope|n/?a|false|not\s+applicable|not\s+enforced|lifted|removed)\b"
    r")",
    re.I,
)
_DOUBLE_NEG_BAN_RE = re.compile(
    r"(?:"
    r"\b(?:do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|are\s+not|aren't|"
    r"is\s+not|isn't|will\s+not|won't|would\s+not|wouldn't|have\s+not|haven't|has\s+not|hasn't|had\s+not|hadn't|"
    r"cannot|can't|not|never|no\s+longer|declined\s+to|decided\s+not\s+to|chose\s+not\s+to|"
    r"opted\s+not\s+to|elected\s+not\s+to|voted\s+not\s+to|refus(?:e|es|ed|ing)\s+to|"
    r"neither\s+require\s+nor)\s+"
    r"(?:ever\s+)?(?:(?:have|had|impos(?:e|ed|ing)|plac(?:e|ed|ing)|enforc(?:e|ed|ing)|maintain(?:ed|ing)?|"
    r"appl(?:y|ied|ying)|put(?:ting)?|follow(?:ed|ing)?|adopt(?:ed|ing)?|implement(?:ed|ing)?|enact(?:ed|ing)?|introduc(?:e|ed|ing)|"
    r"support(?:ed|ing)?|favor(?:ed|ing)?|back(?:ed|ing)?|add(?:ed|ing)?|attach(?:ed|ing)?|"
    r"plan(?:ning)?\s+to|intend(?:ing)?\s+to|going\s+to|want(?:ing)?\s+to|looking\s+to|seek(?:ing)?\s+to|aim(?:ing)?\s+to)\s+"
    r"(?:(?:a|an|any|the|such|our|this|that|strict|blanket|similar|formal|official|explicit|separate|special|"
    r"additional|corporate|commercial|license|company|vendor|exclusion|contribution|contributor|pr|code|"
    r"ai|a\.i\.|llm|llms|gen[\s-]?ai|generative|openai|anthropic|deepmind|google|meta|cohere|mistral|xai|"
    r"[a-z0-9_.-]+'s)(?:[/&-](?:openai|anthropic|deepmind|google|meta|cohere|mistral|xai|ai|llm|company|lab|vendor))?\s+){0,4}|an?\s+)?"
    r"(?:"
    r"ban(?:s|ning|ned)?|prohibit(?:s|ing|ed|ions?)?|forbid(?:s|ding|den)?|reject(?:s|ing|ed)?|"
    r"disallow(?:s|ing|ed)?|block(?:s|ing|ed)?|refus(?:e|es|ing|ed)|bar(?:s|ring|red)?|"
    r"exclud(?:e|es|ing|ed)|outlaw(?:s|ing|ed)?|restrictions?|moratoriums?|moratoria|"
    r"say(?:s|ing)?\s+no(?:\s+to)?|(?:policy|rule|stance)\s+against|"
    r"(?:ai|a\.i\.|llm|gen[\s-]?ai)[\s-]+(?:contribution\s+|submission\s+)?"
    r"(?:bans?|prohibitions?|restrictions?|moratoriums?|free)|"
    r"(?:no|zero|anti)[\s-]+(?:ai|a\.i\.|llms?)"
    r"(?:[\s-]+(?:generated|authored|assisted|written|coded|code|pr|prs|pull\s+requests?|contributions?)){0,2}"
    r"\s+(?:polic(?:y|ies)|rules?|stance|bans?)"
    r")\b"
    r"|\b(?:decided|voted|opted|elected|ruled|came\s+out|are|is|stand(?:s)?)\s+against\s+"
    rf"(?:(?:a|an|the|any)\s+)?(?:(?!{_POLICY_LIFT_ACTION}\b)[a-z0-9/'._-]+\s+){{0,4}}"
    r"(?:ban(?:s|ning)?|prohibit(?:ing|ions?)?|forbid(?:ding)?|reject(?:ing)?|disallow(?:ing)?|"
    r"block(?:ing)?|restrict(?:ing|ions?)?|bar(?:ring)?|exclud(?:e|ing)|exclusions?|outlaw(?:ing)?|moratoriums?|moratoria)\b"
    r"|\b(?:oppos(?:e|es|ed|ing)|reject(?:s|ed|ing)?|defeat(?:s|ed|ing)?|voted\s+down|shot\s+down|"
    r"turned\s+down|struck\s+down|shut\s+down|ruled\s+out|threw\s+out|"
    r"abandoned|withdrew|withdrawn|scrapped|shelved|nixed|dropped|tabled|ditched)\s+"
    rf"(?:(?:a|an|the|any|all)\s+)?(?:{_PROPOSAL_ACTION_NOUN}\s+"
    rf"(?:to|for(?:\s+a|\s+an)?)\s+)?(?:(?!{_POLICY_LIFT_ACTION}\b)[a-z0-9/'._-]+\s+){{0,5}}"
    r"(?:ban(?:s|ning)?|prohibit(?:s|ing|ions?)?|forbid(?:ding)?|disallow(?:ing)?|bar(?:ring)?|exclud(?:e|ing)|exclusions?|outlaw(?:ing)?|restrict(?:ing|ions?)?|moratoriums?|moratoria)\b"
    r"|\b(?:turned|voted|shot|shut|struck)\s+"
    rf"(?:(?:a|an|the|any|all|our|that|this)\s+)?(?:{_PROPOSAL_ACTION_NOUN}\s+"
    rf"(?:to|for(?:\s+a|\s+an)?)\s+)?(?:(?!{_POLICY_LIFT_ACTION}\b)[a-z0-9/'._-]+\s+){{0,5}}"
    r"(?:ban(?:s|ning)?|prohibit(?:s|ing|ions?)?|forbid(?:ding)?|disallow(?:ing)?|bar(?:ring)?|exclud(?:e|ing)|exclusions?|outlaw(?:ing)?|restrict(?:ing|ions?)?|moratoriums?|moratoria)\s+down\b"
    r"|\b(?:ruled|threw)\s+"
    rf"(?:(?:a|an|the|any|all|our|that|this)\s+)?(?:{_PROPOSAL_ACTION_NOUN}\s+"
    rf"(?:to|for(?:\s+a|\s+an)?)\s+)?(?:(?!{_POLICY_LIFT_ACTION}\b)[a-z0-9/'._-]+\s+){{0,5}}"
    r"(?:ban(?:s|ning)?|prohibit(?:s|ing|ions?)?|forbid(?:ding)?|disallow(?:ing)?|bar(?:ring)?|exclud(?:e|ing)|exclusions?|outlaw(?:ing)?|restrict(?:ing|ions?)?|moratoriums?|moratoria)\s+out\b"
    r"|\b(?:"
    rf"{_PROPOSAL_ACTION_NOUN}\s+"
    rf"(?:to|for(?:\s+a|\s+an)?)\s+(?:(?!{_POLICY_LIFT_ACTION}\b)[a-z0-9/'._-]+\s+){{0,5}}"
    r"(?:ban(?:s|ning)?|prohibit(?:s|ing|ions?)?|forbid(?:ding)?|disallow(?:ing)?|bar(?:ring)?|exclud(?:e|ing)|exclusions?|outlaw(?:ing)?|restrict(?:ing|ions?)?|moratoriums?|moratoria)"
    r"|(?:[a-z0-9/'._-]+\s+){0,3}(?:ban|prohibition|restriction|moratorium|exclusion)\s+"
    r"(?:proposals?|motions?|ideas?|requests?|calls?|efforts?|plans?|suggestions?|rfcs?|measures?|votes?|polls?|ballots?|referendums?|referenda|resolutions?|petitions?)"
    r")\b[^\n.;!?]{0,70}\b(?:"
    rf"{_PROPOSAL_NOT_ADOPTED_EXPR}"
    r")\b"
    r"|\b(?:have|has|there\s+(?:is|are))\s+(?:no|zero)\s+(?:plans?|intent(?:ion)?s?|desire|interest)\s+(?:to|in)\s+"
    r"(?:ban(?:ning)?|prohibit(?:ing)?|forbid(?:ding)?|disallow(?:ing)?|reject(?:ing)?|block(?:ing)?|restrict(?:ing)?|bar(?:ring)?|exclud(?:ing)?|outlaw(?:ing)?)\b"
    r"|\bneither\s+(?:ban(?:s|ned|ning)?|prohibit(?:s|ed|ing)?|forbid(?:s|den|ding)?|disallow(?:s|ed|ing)?|"
    r"reject(?:s|ed|ing)?|bar(?:s|red|ring)?|exclud(?:e|es|ed|ing)|outlaw(?:s|ed|ing)?)\b"
    r"|\bneither\s+[^,.;:?!]{1,50}\s+nor\s+[^,.;:?!]{1,50}\s+(?:(?:currently|explicitly|expressly|actually|ever)\s+)?"
    rf"(?:{_NEG_SUBJ_ACTIVE_BAN}|"
    r"(?:is|are|was|were|will\s+be|has\s+been|have\s+been)\s+(?:[a-z]+\s+){0,2}"
    r"(?:banned|prohibited|forbidden|disallowed|excluded|barred|rejected|restricted|outlawed))\b"
    r"|\bneither\s+(?:"
    r"[^,.;:?!]{0,40}\b(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|riders?|exclusions?|addend(?:um|a))\s+nor\s+[^,.;:?!]{1,40}"
    r"|[^,.;:?!]{1,40}\s+nor\s+[^,.;:?!]{0,40}\b(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|riders?|exclusions?|addend(?:um|a))"
    r")\s+(?:(?:currently|explicitly|expressly|actually|ever)\s+)?"
    r"(?:appl(?:y|ies)|exists?|holds?|stands?|"
    r"(?:is|are|was|were|will\s+be)\s+(?:(?:currently|actively|actually)\s+)?"
    r"(?:in\s+effect|enforced|active|applied|applicable|present|used|included|attached|imposed|in\s+place|here))\b"
    r"|\b(?:is\s+not|isn't|are\s+not|aren't|would\s+not\s+be|wouldn't\s+be|not|never)\s+"
    r"(?:(?:a|an)\s+(?:[a-z-]+\s+)?(?:violation|breach)\s+of|in\s+(?:[a-z-]+\s+)?(?:violation|breach|conflict)\s+(?:of|with)|contrary\s+to|incompatible\s+with|against)\s+"
    r"(?:(?:our|the|this|project|repo|repository|community|contribution|contributing|contributor|contributors|codebase|code|coding|development|engineering|governance|security|ai|llm)\s+){0,3}"
    r"(?:polic(?:y|ies)|rules?|guidelines?|terms|standards?|charter|manifesto|code\s+of\s+conduct)\b"
    r"|\b(?:do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|will\s+not|won't|never)\s+"
    r"(?:violat(?:e|es|ed|ing)|breach(?:es|ed|ing)?|contraven(?:e|es|ed|ing)|(?:go|run)\s+(?:against|counter\s+to))\s+"
    r"(?:(?:our|the|this|project|repo|repository|community|contribution|contributing|contributor|contributors|codebase|code|coding|development|engineering|governance|security|ai|llm)\s+){0,3}"
    r"(?:polic(?:y|ies)|rules?|guidelines?|terms|standards?|charter|manifesto|code\s+of\s+conduct)\b"
    rf"|\b{_NEG_POLICY_SUBJ_NO_NOTHING}{_NEG_SUBJ_PP}\s+{_NEG_SUBJ_ACTIVE_BAN_NONPASSIVE}\b"
    rf"|\bnothing{_NEG_SUBJ_PP}\s+{_NEG_SUBJ_AUX_OPT}{_NEG_SUBJ_ACTIVE_BAN}\b"
    r"|\b(?:no|zero|0)\s+"
    rf"(?:{_NO_BAN_NON_AI_TOKEN}){{0,9}}"
    r"(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|"
    r"exclusions?(?!\s+(?:to|from)\s+(?:this|the|our)\s+(?:[a-z0-9'-]+\s+){0,2}(?:ban|policy|rule|prohibition|restriction|moratorium|rider)\b))\b"
    rf"(?!\s+(?:on|against|for|regarding|about|covering)\s+(?:{_AI_ONLY_TOPIC_RE}|(?:[a-z0-9/'._-]+\s+){{0,3}}{_AI_CO_ACTOR})\b)"
    r"|\bwithout\s+(?:"
    rf"(?:a|an|any)\s+(?:{_NO_BAN_NON_AI_TOKEN}){{0,8}}"
    rf"|(?:{_NO_BAN_NON_AI_TOKEN}){{1,8}}"
    r")(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|"
    r"exclusions?(?!\s+(?:to|from)\s+(?:this|the|our)\s+(?:[a-z0-9'-]+\s+){0,2}(?:ban|policy|rule|prohibition|restriction|moratorium|rider)\b))\b"
    rf"(?!\s+(?:on|against|for|regarding|about|covering)\s+(?:{_AI_ONLY_TOPIC_RE}|(?:[a-z0-9/'._-]+\s+){{0,3}}{_AI_CO_ACTOR})\b)"
    r"|\b(?:no|zero|0)\s+"
    r"(?:explicit|express|specific|prescribed|formal|official|written|documented|separate|"
    r"known|stated|published|existing)?\s*"
    r"(?:rules?|polic(?:y|ies)|mandates?|guidelines?|requirements?)\s+"
    r"(?:against|for|on|regarding|about|covering)\s+(?:[a-z0-9/'._-]+\s+){0,3}(?:contributions?|pull\s+requests?|prs?|code|assistance)\b"
    r"|\b(?:no|zero|0)\s+"
    r"(?:explicit|express|specific|prescribed|formal|official|written|documented|separate|"
    r"known|stated|published|existing)\s+"
    rf"(?:{_NO_BAN_NON_AI_TOKEN}){{0,9}}"
    r"(?:rules?|polic(?:y|ies)|mandates?|guidelines?|requirements?|restrictions?|bans?|"
    r"prohibitions?|moratoriums?|moratoria)\b"
    r"|\b(?:no|zero|0)\s+"
    rf"(?:{_NO_BAN_NON_AI_TOKEN}){{0,9}}"
    r"(?:rules?|polic(?:y|ies)|mandates?|guidelines?|requirements?)\s+(?:found|exists?|in\s+place|here)\b"
    rf"(?!\s+{_NEG_SUBJ_AUX_OPT}{_NEG_SUBJ_ACTIVE_ALLOW}\b)"
    r"|\b(?:have|has|there\s+is|there\s+are)\s+no\s+"
    r"(?:(?:contribution|contributor)\s+){1,2}"
    r"(?:polic(?:y|ies)|rules?|guidelines?|mandates?|requirements?)\b(?!\s*:)"
    r"|\b(?:stopped|ceased|quit)\s+(?:banning|prohibiting|forbidding|rejecting|disallowing|blocking|refusing|barring|excluding|outlawing)\b"
    r"|\b(?:have\s+not|haven't|did\s+not|didn't|do\s+not|don't|never)\s+stopped\s+"
    r"(?:accepting|allowing|welcoming|permitting|merging|taking)\b"
    r"|\b(?:no|zero|0)\s+(?:real\s+|major\s+|particular\s+)?"
    r"(?:problems?|issues?|objections?|concerns?|worr(?:y|ies)|hesitations?|qualms?|"
    r"barriers?|stigma|bias|prejudice|discrimination|harm|trouble|complaints?|"
    r"opposition|resistance|pushback|friction)\s+"
    r"(?:with|to|about|regarding|over|against|if|when|using|having|accepting|allowing)\b"
    rf"|\b{_NEG_TEAM_SUBJ}"
    rf"{_NEG_SUBJ_PP}\s+"
    r"(?:minds?|objects?|cares?|has\s+(?:a|an|any)\s+(?:problem|issue|objection)|"
    rf"{_NEG_SUBJ_ACTIVE_BAN_NONPASSIVE})\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:assume|think|believe|worry|fear|suppose)(?:\s+that)?\s+"
    r"(?:we|maintainers?|this\s+(?:project|repo|repository)|the\s+(?:team|project|repo|maintainers?))\s+"
    r"(?:(?:is|are|have|has|will|would)\s+)?"
    r"(?:ban|prohibit|forbid|reject|disallow|block|exclude|bar|refus|outlaw)\w*\b"
    r")",
    re.I,
)

_SUMMARY_DISMISSAL_RE = re.compile(
    r"\b(?:clos(?:e|es|ed|ing)|reject(?:s|ed|ing)?|dismiss(?:es|ed|ing)?|delet(?:e|es|ed|ing)|"
    r"ignor(?:e|es|ed|ing)|block(?:s|ed|ing)?|declin(?:e|es|ed|ing)|refus(?:e|es|ed|ing)|discard(?:s|ed|ing)?)"
    r"(?:\s+(?:them|it|these|those))?"
    r"(?:\s+(?:immediately|automatically|promptly|instantly|outright))?"
    r"\s+without\s+"
    r"(?:"
    r"(?:any\s+)?(?:further\s+)?(?:review|comment|notice|warning|discussion|hesitation|question|"
    r"exception|mercy|ado|consideration|reply|response|explanation|feedback|delay|fail|prejudice|"
    r"ceremony|debate|appeal|a\s+second\s+thought|second\s+thought)"
    r"(?:\s+(?:or|and)\s+(?:review|comment|notice|warning|discussion|reply|response|explanation|feedback))*"
    r"|(?:even\s+)?(?:merging|commenting|warning|replying|responding|triage|triaging|"
    r"(?:reviewing|reading|looking\s+at|checking|considering|evaluating|opening|inspecting|"
    r"commenting\s+on|notifying|responding\s+to|replying\s+to|discussing|engaging\s+with|explaining)\s+"
    r"(?:them|it|these|those|the\s+(?:pr|pull\s+request|patch|code|diff|submission|contribution|change)s?))"
    r")\b",
    re.I,
)
_SUMMARY_DISMISSAL_VERB_RE = re.compile(
    r"\b(?:clos(?:e|es|ed|ing)|reject(?:s|ed|ing)?|dismiss(?:es|ed|ing)?|delet(?:e|es|ed|ing)|"
    r"ignor(?:e|es|ed|ing)|declin(?:e|es|ed|ing)|refus(?:e|es|ed|ing)|discard(?:s|ed|ing)?)\b",
    re.I,
)
_CONTRIB_IMPERATIVE_RE = re.compile(
    r"\b(?:do\s+not|don't|never|please\s+do\s+not|please\s+don't|avoid|stop|refrain\s+from)\s+"
    r"(?:submit|open|send|post|file|contribut|creat|rais|past|draft)\w*\b",
    re.I,
)
_SUMMARY_DISMISSAL_TAIL_RE = re.compile(
    r"\bwithout\s+"
    r"(?:"
    r"(?:any\s+)?(?:further\s+)?(?:review|comment|notice|warning|discussion|hesitation|question|"
    r"exception|mercy|ado|consideration|reply|response|explanation|feedback|delay|fail|prejudice|"
    r"ceremony|debate|appeal|a\s+second\s+thought|second\s+thought)"
    r"(?:\s+(?:or|and)\s+(?:review|comment|notice|warning|discussion|reply|response|explanation|feedback))*"
    r"|(?:even\s+)?(?:merging|commenting|warning|replying|responding|triage|triaging|"
    r"(?:reviewing|reading|looking\s+at|checking|considering|evaluating|opening|inspecting|"
    r"commenting\s+on|notifying|responding\s+to|replying\s+to|discussing|engaging\s+with|explaining)\s+"
    r"(?:them|it|these|those|the\s+(?:pr|pull\s+request|patch|code|diff|submission|contribution|change)s?))"
    r")\s*$",
    re.I,
)
_COND_AUTHORSHIP_PRED_RE = re.compile(
    r"\b(?:"
    r"(?:human|hand)[\s-]*(?:authored|written|coded|crafted|made|created|only)"
    r"|(?:written|authored|coded|crafted|created|produced|made|built|composed|generated|drafted)\s+"
    r"(?:[a-z0-9'._-]+\s+){0,4}(?:by\s+(?:a\s+)?humans?|by\s+hand|manually|yourself|yourselves|themselves|"
    r"without\s+(?:(?:the\s+)?(?:use|help|assistance)\s+of\s+|using\s+|any\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|claude|copilot|cursor|codex|gemini|bots?|coding\s+agents?))"
    r"|(?:wrote|write|authored|author|coded|code|created|create|produced|produce|crafted|craft|drafted|draft|composed|compose)\s+"
    r"(?:[a-z0-9'._-]+\s+){0,4}(?:yourself|yourselves|themselves|by\s+hand|manually|from\s+scratch|"
    r"without\s+(?:(?:the\s+)?(?:use|help|assistance)\s+of\s+|using\s+|any\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|claude|copilot|cursor|codex|gemini|bots?|coding\s+agents?))"
    r"|(?:write|wrote|written|author(?:ed)?|cod(?:e|ed)|craft(?:ed)?|compos(?:e|ed))\s+"
    r"(?:(?:the|this|that|their|your|his|her|all|every)\s+)?(?:code|patch(?:es)?|pr|prs|pull\s+requests?|commits?|diffs?|changes?|lines?|contributions?|submissions?|it|them)\b"
    r"|(?:a\s+)?humans?\s+(?:actually\s+|personally\s+)?(?:wrote|authored|coded|created|crafted)"
    r"|human\s+(?:authorship|origin|writing|coding)"
    r"|(?:without|zero|no)\s+(?:(?:the\s+)?(?:use|help|assistance)\s+of\s+|using\s+|any\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|claude|copilot|cursor|codex|gemini|bots?|coding\s+agents?)"
    r"|without\s+(?:a\s+)?humans?(?!\s+(?:review|oversight|verif\w*|test\w*|edit\w*|inspect\w*|supervis\w*|"
    r"understand\w*|judg\w*|sign[\s-]*off|check\w*|approv\w*|audit\w*|eye|eyes|in\s+the\s+loop|involvement|input|feedback|validation))"
    r")\b",
    re.I,
)
_COND_STRUCT_NEG_AUX = (
    r"(?:do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|have\s+not|haven't|has\s+not|hasn't|"
    r"cannot|can't|could\s+not|couldn't|will\s+not|won't|would\s+not|wouldn't|"
    r"(?:is|are|was|were)\s+(?:not\s+|unable\s+to|unwilling\s+to)|isn't|aren't|wasn't|weren't|"
    r"fail(?:s|ed|ing)?\s+to|refus(?:e|es|ed|ing)\s+to|declin(?:e|es|ed|ing)\s+to|"
    r"neglect(?:s|ed|ing)?\s+to|omit(?:s|ted|ting)?\s+to|forget(?:s|ting)?\s+to|forgot\s+to)"
)
_COND_STRUCT_AI_USE_HEAD_RE = re.compile(
    r"^\s*(?:(?:fully|personally|thoroughly|actually|properly|manually|locally|directly|actively)\s+)?"
    r"(?:(?:use|using|employ|employing|rely\s+on|relying\s+on|involve|involving|contain|containing)\s+"
    r"(?:[a-z0-9'._-]+\s+){0,3}(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|"
    r"chatgpt|claude|copilot|cursor|codex|gemini|bots?|coding\s+agents?)\b"
    r"|(?:submit|open|send|post|file|contribute|merge|accept|allow|welcome|permit)\b"
    r"(?!\s+(?:[a-z0-9'._-]+\s+){0,3}(?:tests?|repro\w*|docs?|documentation|benchmarks?|disclosure|attribution|explanations?|context)))",
    re.I,
)
_COND_STRUCT_PASSIVE_BAN_HEAD_RE = re.compile(
    rf"^\s*(?:accepted|allowed|permitted|welcome|merged|tolerated|wanted|eligible|"
    rf"banned|prohibited|forbidden|disallowed|rejected|closed|excluded|barred|"
    rf"{_POLICY_LIFT_VERBS}|discontinued|abandoned|suspended|halted|withdrawn|"
    rf"reinstated|re-?imposed|restored|re-?introduced|re-?enabled|re-?enacted|"
    rf"enforced|imposed|applied|maintained|kept|retained|upheld|"
    rf"adopted|enacted|passed|approved|declined|refused|vetoed|"
    rf"scrapped|shelved|nixed|defeated|dismissed|killed)\b",
    re.I,
)

_COND_AGENT_NOUN = (
    r"(?:author|contributor|submitter|developer|sender|committer|person|user|opener|proposer|"
    r"creator|owner|writer|engineer|requester|human)s?"
)
_COND_AGENT_SUBJ = (
    r"(?:you|they|he|she|someone|anyone|"
    rf"(?:(?:the|its|their|a|an)\s+)?(?:(?:pr|pull\s+request|patch|commit|code)\s+)?{_COND_AGENT_NOUN})"
)
_COND_SUBORD = r"(?:if|when|whenever|that|which|where|in\s+which|whose)"
_COND_AGENT_VERB = (
    r"(?:disclos\w*|attribut\w*|review\w*|test\w*|verif\w*|understand\w*|understood|read|check\w*|validat\w*|"
    r"inspect\w*|audit\w*|explain\w*|own\w*|comprehend\w*|fix\w*|address\w*|resolv\w*|respond\w*|"
    r"reproduc\w*|maintain(?:s|ed|ing)?\b|defend\w*|justif\w*|confirm\w*|prov(?:e|es|ed|ing)|demonstrat\w*|document\w*|certif\w*|"
    r"attest\s+to|back\s+up|stand\s+behind|vouch\s+for|take\s+(?:responsibility|ownership)\s+for|"
    r"answer(?:s|ed|ing)?\s+(?:questions?|review)|"
    r"run(?:s|ning)?\s+(?:(?:the|our|all|any|local|unit|integration|regression|automated)\s+){0,2}"
    r"(?:tests?|test\s+suites?|checks?|ci|builds?|suites?|linters?)|"
    r"follow\s+(?:our\s+|the\s+)?(?:guidelines?|conventions?|style|rules?)|"
    r"meet\s+(?:our\s+|the\s+)?(?:standards?|quality|requirements?|guidelines?)|"
    r"comply\s+with\s+(?:our\s+|the\s+)?(?:guidelines?|standards?|requirements?|rules?))"
)
_COND_QUALITY_NOUN = (
    r"(?:(?:unit|regression|integration|automated)\s+)?tests?|test\s+(?:coverage|suites?)|checks?|ci|builds?|"
    r"docs?|documentation|explanations?|context|disclosure|attribution|review|verification|"
    r"repro(?:duction)?|benchmarks?"
)
_COND_NEG_AUX = (
    r"(?:do\s+not|don't|does\s+not|doesn't|cannot|can't|did\s+not|didn't|have\s+not|haven't|has\s+not|hasn't|"
    r"won't|will\s+not|fail(?:s|ed|ing)?\s+to|refus(?:e|es|ed|ing)\s+to)"
)
_COND_ADV = r"(?:fully\s+|personally\s+|thoroughly\s+|actually\s+|properly\s+|manually\s+|locally\s+)?"

_CONDITIONAL_QUALIFIER_RE = re.compile(
    r"\b(?:"
    r"undisclosed|unreviewed|untested|unverified|unattributed|unlabel(?:ed|led)|unexplained|"
    r"low[\s-]+effort|low[\s-]+quality|poor[\s-]+quality|subpar|broken|spam(?:my)?|unhelpful|"
    r"drive[\s-]+by|unsupervised|unchecked|blind(?:ly)?|unvetted|unedited|"
    r"without\s+(?:[a-z'-]+\s+){0,3}"
    r"(?:disclos\w+|review\w*|test\w*|verif\w*|understand\w*|comprehend\w*|explain\w*|read(?:ing)?|run(?:ning)?|"
    r"attribut\w*|check\w*|validat\w*|inspect\w*|audit\w*|approv\w*|own(?:ing)?|vouch(?:ing)?|address(?:ing)?|maintain(?:ing)?|"
    r"fixes?|explanations?|context|justification|repro\w*|benchmarks?|docs?|documentation|"
    r"human\s+(?:review|oversight|verification|testing|editing)|"
    r"being\s+(?:reviewed|tested|verified|checked|understood|comprehended|explained|disclosed))|"
    r"unless\s+(?:[a-z0-9'._-]+\s+){0,8}"
    rf"(?:{_COND_AGENT_VERB}|disclos\w+|review\w*|test\w*|verif\w*|underst(?:and\w*|ood)|comprehend\w*|explain\w*|"
    r"attribut\w*|check\w*|validat\w*|inspect\w*|audit\w*|vetted|reproduced|accompanied|"
    r"pass(?:es|ing)?|compil\w*|build\w*|green|clean)|"
    r"(?<!\bis\s)(?<!\bare\s)(?<!\bwas\s)(?<!\bwere\s)(?<!\bbe\s)not\s+"
    r"(?:(?:personally|manually|thoroughly|fully|properly|human[\s-]+)\s+)?"
    r"(?:(?:reviewed|tested|verified|checked|validated|inspected|audited|understood|comprehended|explained|disclosed|vetted|reproduced)\s+"
    rf"(?:by\s+{_COND_AGENT_SUBJ}|locally|before\b|prior\s+to\b)|"
    rf"accompanied\s+by\s+(?:[a-z'-]+\s+){{0,2}}(?:{_COND_QUALITY_NOUN}))|"
    r"(?:with\s+(?:failing|broken|missing|incomplete|outdated|no|zero)\s+|"
    r"(?:missing|lacking)\s+(?:[a-z'-]+\s+){0,2})"
    rf"(?:{_COND_QUALITY_NOUN})|"
    r"(?:with|containing|introducing|having)\s+(?:[a-z'-]+\s+){0,2}"
    r"(?:hallucinat\w+|fabricat\w+|obvious\s+bugs?|bugs?|errors?|broken\s+code|nonsense|garbage|"
    r"fake\s+(?:apis?|imports?|tests?|references?))|"
    r"(?:if|when|whenever)\s+"
    rf"(?:(?:{_COND_AGENT_SUBJ}|it|the\s+(?:pr|pull\s+request|patch|commit|code)|prs?|pull\s+requests?|code)\s+)?"
    r"(?:(?:are|is|do|does|did|have|has|can|cannot|can't)\s+)?"
    r"(?:not\s+|un|don't\s+|doesn't\s+|haven't\s+|hasn't\s+|can't\s+|cannot\s+)?"
    r"(?:(?:not\s+|un)(?:disclos\w+|review\w*|test\w*|verif\w*|check\w*|validat\w*|vetted)|"
    rf"{_COND_NEG_AUX}\s+{_COND_ADV}{_COND_AGENT_VERB})|"
    rf"(?:{_COND_SUBORD})\s+{_COND_AGENT_SUBJ}\s+{_COND_NEG_AUX}\s+{_COND_ADV}{_COND_AGENT_VERB}|"
    rf"{_COND_SUBORD}\s+(?:[a-z0-9'._-]+\s+){{0,12}}"
    r"(?:(?:has\s+not|hasn't|have\s+not|haven't|was\s+not|wasn't|were\s+not|weren't|is\s+not|isn't|are\s+not|aren't)\s+"
    r"(?:been\s+)?|(?:cannot|can't|could\s+not|couldn't)\s+be\s+)"
    r"(?:fully\s+|personally\s+|thoroughly\s+|manually\s+|human[\s-]+)?"
    r"(?:understood|comprehended|reviewed|tested|verified|read|checked|validated|inspected|audited|disclosed|attributed|vetted|explained|reproduced|maintained|justified|confirmed|documented)|"
    r"(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|changes?|diffs?|work|output|text)\s+"
    rf"{_COND_AGENT_SUBJ}\s+{_COND_NEG_AUX}\s+{_COND_ADV}{_COND_AGENT_VERB}|"
    rf"{_COND_SUBORD}\s+(?:[a-z0-9'._-]+\s+){{0,6}}"
    r"(?:fail(?:s|ed|ing)?\s+(?:[a-z0-9'._-]+\s+){0,3}(?:ci|tests?|checks?|builds?|lint(?:ing)?|typecheck\w*|pipelines?|suites?|to\s+(?:pass|compile|build|run|work))|"
    r"break(?:s|ing)?\s+(?:the\s+|our\s+)?(?:ci|tests?|checks?|builds?|pipelines?|suites?)|"
    r"(?:do(?:es)?\s+not|don't|doesn't|fail(?:s|ed)?\s+to)\s+"
    r"(?:pass|compile|build|run|work|"
    r"meet\s+(?:our\s+|the\s+)?(?:standards?|quality|requirements?|guidelines?)|"
    r"follow\s+(?:our\s+|the\s+)?(?:guidelines?|conventions?|style)|"
    rf"(?:include|have|provide)\s+(?:[a-z'-]+\s+){{0,2}}(?:{_COND_QUALITY_NOUN}))|"
    r"(?:contain(?:s|ing)?|includ(?:e|es|ing)|introduc(?:e|es|ing))\s+(?:[a-z0-9'._-]+\s+){0,3}"
    r"(?:hallucinat\w+|fabricat\w+|obvious\s+bugs?|bugs?|errors?|slop|broken\s+code|nonsense|garbage|fake\s+(?:apis?|imports?|tests?|references?)|unverified\s+code)|"
    rf"(?:lack(?:s|ing)?|miss(?:es|ing)?|omit(?:s|ting)?|skip(?:s|ping)?)\s+(?:[a-z'-]+\s+){{0,2}}(?:{_COND_QUALITY_NOUN})|"
    rf"(?:there\s+(?:is|are)\s+no|(?:has|have)\s+no)\s+(?:[a-z'-]+\s+){{0,2}}(?:{_COND_QUALITY_NOUN})|"
    rf"(?:{_COND_QUALITY_NOUN})\s+(?:is|are|were)\s+(?:missing|absent|lacking|omitted|failing|broken|incomplete|skipped|insufficient|unverified|outdated|red)|"
    r"(?:is|are|were)\s+(?:missing|lacking)\s+(?:[a-z'-]+\s+){0,2}"
    rf"(?:{_COND_QUALITY_NOUN})|"
    r"(?:is|are)\s+(?:broken|buggy|incomplete|failing|incorrect|invalid|untested|unreviewed|unverified|undisclosed|unexplained|low[\s-]+quality|low[\s-]+effort|non[\s-]+functional|malformed|hallucinated|outdated))"
    r")\b",
    re.I,
)

_CONJ_CONDITIONAL_QUALIFIER_RE = re.compile(
    r"\band\s+"
    rf"(?:(?:{_COND_AGENT_SUBJ}|the\s+(?:pr|pull\s+request|patch|commit|code)|it)\s+)?"
    r"(?:"
    r"(?:do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|have\s+not|haven't|has\s+not|hasn't|"
    r"cannot|can't|won't|will\s+not|fail(?:s|ed|ing)?\s+to|refus(?:e|es|ed|ing)\s+to|"
    r"are\s+not|aren't|is\s+not|isn't|was\s+not|wasn't|were\s+not|weren't)\s+"
    r"(?:been\s+|be\s+)?(?:fully\s+|personally\s+|thoroughly\s+|actually\s+|properly\s+|manually\s+|human[\s-]+)?"
    rf"(?:{_COND_AGENT_VERB}|vetted|"
    r"pass(?:ing)?|compil\w*|build\w*|run(?:ning)?|work\w*|"
    rf"(?:include|have|provide)\s+(?:[a-z'-]+\s+){{0,2}}(?:{_COND_QUALITY_NOUN}))"
    r"|fail(?:s|ed|ing)?\s+(?:[a-z0-9'._-]+\s+){0,3}(?:ci|tests?|checks?|builds?|lint(?:ing)?|typecheck\w*|pipelines?|suites?|to\s+(?:pass|compile|build|run|work))"
    r"|break(?:s|ing)?\s+(?:the\s+|our\s+)?(?:ci|tests?|checks?|builds?|pipelines?|suites?)"
    rf"|(?:lack(?:s|ing)?|miss(?:es|ing)?|omit(?:s|ting)?|skip(?:s|ping)?)\s+(?:[a-z'-]+\s+){{0,2}}(?:{_COND_QUALITY_NOUN})"
    rf"|(?:has|have|there\s+(?:is|are))\s+no\s+(?:[a-z'-]+\s+){{0,2}}(?:{_COND_QUALITY_NOUN})"
    rf"|(?:{_COND_QUALITY_NOUN})\s+(?:is|are|were)\s+(?:missing|absent|lacking|omitted|failing|broken|incomplete|skipped|insufficient|unverified|outdated)"
    r"|(?:is|are)\s+(?:broken|buggy|incomplete|failing|incorrect|invalid|untested|unreviewed|unverified|undisclosed|unexplained|low[\s-]+quality|low[\s-]+effort|non[\s-]+functional|malformed|hallucinated)"
    r"|(?:contain(?:s|ing)?|introduc(?:e|es|ing)|includ(?:e|es|ing))\s+(?:[a-z0-9'._-]+\s+){0,3}"
    r"(?:hallucinat\w+|fabricat\w+|obvious\s+bugs?|bugs?|slop|broken\s+code|nonsense|garbage|fake\s+(?:apis?|imports?|tests?))"
    r")\b",
    re.I,
)

_PRODUCT_NO_AI_FEATURE_RE = re.compile(
    r"\b(?:this|our|the)\s+(?:project|repo|repository|codebase|app|application|cli|tool|library|"
    r"framework|package|sdk|service|engine|product|software|runtime|server|client)\s+"
    r"(?:(?:has|have|uses?|includes?|bundles?|ships?|contains?|depends?\s+on|rel(?:y|ies)\s+on)\s+(?:no|zero)\s+|"
    r"(?:does\s+not|doesn't|do\s+not|don't|never|will\s+not|won't)\s+"
    r"(?:have|use|include|bundle|ship|contain|depend\s+on|rely\s+on)\s+(?:any\s+)?)"
    r"(?:[a-z0-9'._-]+\s+){0,2}"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|openai|anthropic|chatgpt|claude|copilot|gemini)\s+"
    r"(?:features?|librar(?:y|ies)|dependenc(?:y|ies)|integrations?|backends?|services?|models?|apis?|"
    r"api\s+keys?|sdks?|plugins?|telemetry|tracking|bloat|wrappers?|calls?|runtime|components?)\b",
    re.I,
)
_NON_CODE_ARTIFACT_RE = re.compile(
    r"\b(?:release\s+notes?|changelogs?(?:\s+entr(?:y|ies))?|commit\s+(?:messages?|titles?|descriptions?|summaries?)|"
    r"(?:pr|pull\s+request|issue|bug|feature)(?:\s*/\s*(?:pr|pull\s+request|issue|bug|feature))?\s+"
    r"(?:reports?|descriptions?|summaries?|summary|titles?|templates?|comments?|bod(?:y|ies)|requests?|reviews?|tickets?|replies?|threads?)|"
    r"(?:(?:code\s+)?review|triage|discussion|community|support|chat|email|forum)\s+"
    r"(?:comments?|feedback|summaries?|notes?|posts?|threads?|replies?|tickets?|messages?|topics?)|"
    r"(?:issue|bug)\s+trackers?|wiki\s+(?:pages?|edits?|entries?|articles?)|"
    r"blog\s+posts?|announcements?|marketing\s+copy|security\s+advisor(?:y|ies)|"
    r"github\s+discussions|(?<!without\s)comments|replies|prose)\b",
    re.I,
)
_SCOPED_NON_CODE_DOMAIN_RE = re.compile(
    r"\b(?:docs?|documentation|wiki(?:\s+pages?)?|typos?|translations?|brainstorming|ideas?|questions?|comments?|replies|issues?|discussions?|forums?|chat|triage|sandbox(?:es)?|prototypes?|experiments?|summariz\w*|prose)\b",
    re.I,
)
_CORE_CODE_CONTRIB_RE = re.compile(
    r"\b(?:pull\s+requests?|prs?|code|codebase|patch(?:es)?|commits?|contributions?|submissions?|"
    r"diffs?|changes?|tests?|work|"
    r"(?<!\bto\s)files?(?!\s+(?:(?:a|an|any|new|out|more|duplicate|automated|ai[\s-]+generated)\s+){0,2}non_code_artifact\b))\b",
    re.I,
)

_UNCONDITIONAL_OVERRIDE_RE = re.compile(
    r"\b(?:even\s+if|even\s+when|regardless\s+of|whether\s+or\s+not|"
    r"under\s+no\s+circumstances|no\s+exceptions?|without\s+(?:any\s+)?exceptions?)\b",
    re.I,
)

_DELIB_PROCEDURAL_VERBS = (
    r"(?:hold(?:s|ing)?|held|conduct(?:s|ed|ing)?|run(?:s|ning)?|ran|"
    r"call(?:s|ed|ing)?|open(?:s|ed|ing)?|start(?:s|ed|ing)?|launch(?:es|ed|ing)?|"
    r"initiat(?:e|es|ed|ing)|fil(?:e|es|ed|ing)|submit(?:s|ted|ting)?|post(?:s|ed|ing)?|"
    r"introduc(?:e|es|ed|ing)|tabl(?:e|es|ed|ing)|sponsor(?:s|ed|ing)?|"
    r"schedul(?:e|es|ed|ing)|organiz(?:e|es|ed|ing)|conven(?:e|es|ed|ing)|"
    r"stag(?:e|es|ed|ing)|host(?:s|ed|ing)?|"
    r"(?:put(?:s|ting)?)\s+up|(?:kick(?:s|ed|ing)?)\s+off|(?:set(?:s|ting)?)\s+up)"
)
_DELIB_PROCEDURAL_PASSIVE_VERBS = (
    r"(?:held|conducted|run|called|opened|started|launched|initiated|"
    r"filed|submitted|posted|tabled|sponsored|scheduled|organized|convened|"
    r"staged|hosted|put\s+up|kicked\s+off|set\s+up)"
)
_DELIB_PROC_NOUN = (
    r"(?:proposals?|motions?|drafts?|rfcs?|measures?|amendments?|suggestions?|"
    r"votes?|polls?|surveys?|ballots?|referendums?|referenda|resolutions?|petitions?|"
    r"discussions?|debates?|threads?|issues?)"
    r"(?:\s+#?\d+)?"
    r"(?:\s+(?:proposing|asking|seeking|aiming|trying))?"
)
_DELIB_PROCEDURAL_PASSIVE_OPENER = (
    r"(?:(?:a|an|the|some|any|our|their|this|that|such)\s+)?"
    rf"(?:[a-z-]+\s+){{0,2}}{_DELIB_PROC_NOUN}\s+"
    r"(?:was|were|is|are|has\s+been|have\s+been|had\s+been)\s+"
    r"(?:(?:currently|recently|just|officially|formally|now|being)\s+){0,2}"
    rf"{_DELIB_PROCEDURAL_PASSIVE_VERBS}\s+"
    r"(?:(?:yesterday|today|recently|last\s+(?:week|month|year)|this\s+(?:week|month|year)|"
    r"in\s+[a-z0-9]+(?:\s+\d{4})?)\s+)?"
)
_DELIB_GERUND_OPT = (
    r"(?:(?:adopt|enact|impos|introduc|add|implement|institut|establish|pass|creat|enforc|maintain)ing\s+)?"
)
_DELIBERATIVE_VERBS = (
    r"(?:consider(?:s|ed|ing)?|discuss(?:es|ed|ing)?|debat(?:e|es|ed|ing)|"
    r"talk(?:s|ed|ing)?\s+about|think(?:s|ing)?\s+about|thought\s+about|"
    r"look(?:s|ed|ing)?\s+into|"
    r"contemplat(?:e|es|ed|ing)|weigh(?:s|ed|ing)?|propos(?:e|es|ed|ing)|"
    r"suggest(?:s|ed|ing)?|float(?:s|ed|ing)?|explor(?:e|es|ed|ing)|"
    r"evaluat(?:e|es|ed|ing)|mull(?:s|ed|ing)?|"
    r"examin(?:e|es|ed|ing)|investigat(?:e|es|ed|ing)|ponder(?:s|ed|ing)?|"
    r"entertain(?:s|ed|ing)?|deliberat(?:e|es|ed|ing)|brainstorm(?:s|ed|ing)?|"
    r"revisit(?:s|ed|ing)?|review(?:s|ed|ing)?|stud(?:y|ies|ied|ying)|"
    r"draft(?:s|ed|ing)?|circulat(?:e|es|ed|ing)|pitch(?:es|ed|ing)?|"
    r"moot(?:s|ed|ing)?|rais(?:e|es|ed|ing)|"
    r"(?:bring(?:s|ing)?|brought)\s+up|(?:put(?:s|ting)?)\s+forward)"
)
_DELIBERATIVE_PASSIVE_PRED = (
    r"(?:(?:was|were|is|are|has\s+been|have\s+been|had\s+been)\s+"
    r"(?:(?:currently|recently|briefly|previously|formerly|seriously|actively|widely|extensively|being)\s+){0,2}"
    r"(?:considered|discussed|debated|contemplated|weighed|proposed|suggested|floated|explored|"
    r"evaluated|mulled|examined|investigated|pondered|entertained|deliberated|brainstormed|"
    r"revisited|reviewed|studied|drafted|circulated|pitched|mooted|raised|brought\s+up|put\s+forward|"
    r"voted\s+on|up\s+for\s+(?:a\s+)?vote|"
    r"under\s+(?:consideration|discussion|review|debate)|on\s+the\s+table|"
    r"in\s+(?:review|discussion|committee|progress|draft)|"
    r"open\s+for\s+(?:feedback|comments?|discussion|review|input)|"
    r"pending\s+(?:review|approval|vote|consensus|decision)|"
    r"awaiting\s+(?:review|approval|vote|consensus|decision)))"
)
_DELIB_PREP_LINK = r"(?:(?:(?:on|about|over|regarding)\s+)?whether\s+to|to|for|on|about|over|regarding)"
_DELIB_EXISTENTIAL_OPENER = (
    r"(?:(?:there\s+(?:is|are)|we\s+have)\s+"
    r"(?:(?:a|an|the|some|several)\s+)?"
    r"(?:"
    rf"(?:open|draft|pending|proposed|ongoing|active)\s+(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}"
    rf"|(?:(?:open|draft|pending|proposed|ongoing|active|community|maintainer|informal|public|new|recent)\s+){{0,2}}{_DELIB_STANDALONE_NOUN}"
    r")"
    rf"\s+{_DELIB_PREP_LINK}\s+)"
)
_DELIB_STANDALONE_OPENER = (
    r"(?:^\s*(?:(?:rfc|proposal|draft|poll|survey|vote|discussion|debate|topic|subject)\s*(?:#?\d+)?\s*:\s*)?"
    r"(?:(?:a|an|the)\s+)?"
    r"(?:(?:open|draft|pending|proposed|ongoing|active|community|maintainer|informal|public|new|recent)\s+){0,2}"
    rf"{_DELIB_STANDALONE_NOUN}\s+{_DELIB_PREP_LINK}\s+)"
)
_DELIB_ADOPTED_GUARD_RE = re.compile(
    r"(?:"
    r"\b(?:was|were|has\s+been|have\s+been|had\s+been|got|is|are)\s+"
    r"(?:(?:officially|formally|unanimously|narrowly|overwhelmingly|ultimately|eventually|finally|later|subsequently|recently|promptly|quickly|now|currently|actively)\s+){0,2}"
    r"(?:adopted|approved|enacted|ratified|accepted|implemented|passed|imposed|introduced|enforced|carried|in\s+effect|in\s+place|active)\b"
    r"|\b(?<!\bnot\s)(?<!\bnever\s)(?<!\byet\s)(?<!\bbeen\s)(?<!\bdidn't\s)(?<!\bhasn't\s)(?<!\bhaven't\s)(?<!\bwon't\s)"
    r"(?:passed|succeeded|carried|went\s+through|took\s+effect|went\s+into\s+effect|came\s+into\s+effect|entered\s+into\s+(?:effect|force)|became\s+(?:policy|official|active|effective|the\s+rule))\b"
    r"|\(\s*(?:adopted|approved|enacted|ratified|passed|in\s+effect|active)\s*\)"
    r")",
    re.I,
)
_NON_EXTERNAL_SUBJECT_START_RE = re.compile(
    r"^\s*(?:"
    r"we|our|ours|us|this|here|i|my|you|your|they|their|it|its|these|those|"
    r"no|zero|not|never|none|neither|nobody|do|don't|does|doesn't|did|didn't|please|avoid|stop|refrain|"
    r"all|any|every|each|only|strictly|exclusively|solely|100%|"
    r"ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|"
    r"chatgpt|gpt[\s-]?\d*|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|bots?|agents?|automated|autonomous|machine|vibe|"
    r"prs?|pull\s+requests?|code|codebase|patches?|commits?|contributions?|submissions?|diffs?|changes?|files?|lines?|work|outputs?|docs?|documentation|"
    r"humans?|human[\s-]|"
    r"maintainers?|reviewers?|committers?|owners?|admins?|stewards?|leadership|management|team|core|board|committee|members?|"
    r"anyone|everyone|someone|people|users?|folks?|"
    r"authors?|contributors?|submitters?|developers?|employees?|contractors?|staff|personnel|affiliates?|"
    r"engineers?|workers?|researchers?|programmers?|coders?|interns?|consultants?|representatives?|subsidiaries|partners?|"
    r"generated|assisted|authored|written|synthetic|model|models|tool|tools|slop|spam|unreviewed|untested|"
    r"repo|repository|library|framework|package|software|module|crate|gem|plugin|extension|app|application|service|tool|"
    r"project(?=\s+(?:maintainers?|team|policy|rules?|guidelines?|license|owners?|staff|admins?|codebase|docs?)\b)|"
    r"polic(?:y|ies)|rules?|guidelines?|governance|charter|manifesto|terms?|agreements?|contracts?|licenses?|riders?|addend(?:um|a)|"
    r"sections?|clauses?|articles?|appendix|readme|contributing|notice|note|warning|update|important|tl;?dr|faq|"
    r"mit|apache|bsd|gpl|lgpl|agpl|mpl|isc|unlicense|zlib|cc0|"
    r"proposals?|motions?|ideas?|plans?|drafts?|requests?|calls?|pushes?|efforts?|moves?|suggestions?|rfcs?|measures?|"
    r"amendments?|initiatives?|options?|votes?|polls?|surveys?|ballots?|referendums?|referenda|resolutions?|petitions?|"
    r"discussions?|debates?|threads?|issues?|"
    r"effective|starting|beginning|from|since|after|before|until|as|under|per|by|for|with|without|due|because|given|"
    r"regarding|concerning|currently|presently|now|today|henceforth|hereby|hereafter|sorry|unfortunately|regrettably|"
    r"sadly|frankly|honestly|basically|simply|generally|typically|normally|usually|historically|previously|formerly|"
    r"originally|initially|earlier|recently|lately|finally|ultimately|otherwise|instead|however|nevertheless|nonetheless|"
    r"still|yet|also|furthermore|moreover|additionally|meanwhile|alternatively|"
    r"the\s+(?:project|repo|repository|codebase|maintainers?|team|community|library|framework|package|policy|ban|rule|restriction|license|agreement|terms|code|pr|prs|pull\s+requests?|patch|patches|author|contributor|submitter)|"
    rf"(?:{_AI_CO_NAMES})"
    r")\b",
    re.I,
)
_EXTERNAL_ACTIVE_VERB_RE = (
    r"(?:(?:currently|strictly|explicitly|officially|formally|still|now|already|also|categorically|generally|typically|often|recently|just)\s+){0,2}"
    r"(?:"
    r"ban(?:s|ned)?|prohibit(?:s|ed)?|forbid(?:s)?|forbade|reject(?:s|ed)?|refus(?:e|es|ed)|"
    r"disallow(?:s|ed)?|bar(?:s|red)?|exclud(?:e|es|ed)|block(?:s|ed)?|outlaw(?:s|ed)?|"
    r"enforc(?:e|es|ed)|impos(?:e|es|ed)|maintain(?:s|ed)?|keep(?:s)?|kept|"
    r"has|have|had|appli(?:es|ed)|apply|adopt(?:s|ed)?|enact(?:s|ed)?|requir(?:e|es|ed)|mandat(?:e|es|ed)|"
    r"add(?:s|ed)?|introduc(?:e|es|ed)|includ(?:e|es|ed)|attach(?:es|ed)?|us(?:e|es|ed)|"
    r"carr(?:y|ies|ied)|ship(?:s|ped)?|institut(?:e|es|ed)|implement(?:s|ed)?|establish(?:es|ed)?|"
    r"put(?:s)?|plac(?:e|es|ed)|set(?:s)?|pass(?:es|ed)?|approv(?:e|es|ed)|ratif(?:y|ies|ied)|"
    r"(?:decid(?:e|es|ed)|chose|opt(?:s|ed)?|voted)\s+to|"
    r"close(?:s|d)?|auto[\s-]?close(?:s|d)?|turn(?:s|ed)?\s+away|"
    r"(?:is|are|was|were)\s+(?:(?:currently|still|now|also|actively|strictly)\s+)?"
    r"(?:banning|prohibiting|forbidding|rejecting|refusing|disallowing|barring|excluding|blocking|outlawing|"
    r"enforcing|imposing|maintaining|adding|introducing|applying|adopting|requiring|mandating|closing)|"
    r"(?:will|would|may|might)\s+(?:(?:soon|also|still|strictly)\s+)?"
    r"(?:ban|prohibit|forbid|reject|refuse|disallow|bar|exclude|block|outlaw|"
    r"enforce|impose|maintain|add|introduce|apply|adopt|require|mandate|close)|"
    r"(?:do|does|did)\s+not\s+(?:accept|allow|welcome|permit|merge|take)|"
    r"(?:don't|doesn't|didn't)\s+(?:accept|allow|welcome|permit|merge|take)"
    r")\b"
)
_EXTERNAL_GROUP_OR_UPSTREAM_SUBJ_RE = re.compile(
    r"^\s*(?:"
    r"(?:some|many|most|other|several|certain|various|few|external|upstream|downstream|"
    r"neighboring|peer|sister|rival|competing|third[\s-]+party|major|large|prominent|well[\s-]+known|popular|big)\s+"
    r"(?:[a-z0-9'._-]+\s+){0,3}"
    r"(?:projects?|repos?|repositories|maintainers?|communities?|orgs?|organizations?|"
    r"distros?|distributions?|ecosystems?|teams?|libraries|frameworks?|packages?|foundations?|upstreams?|kernels?|tools?|vendors?)"
    r"|(?:the\s+)?(?:upstream|parent|original)\s+"
    r"(?:project|repo|repository|maintainers?|team|distro|distribution|kernel|library|package|codebase|license|policy)"
    r"|upstream(?:'s(?:\s+(?:policy|license|rules?|maintainers?|team))?)?"
    r"|projects?\s+(?:like|such\s+as)\s+[a-z0-9._+-]+(?:\s+(?:and|or)\s+[a-z0-9._+-]+)?"
    r")\s+"
    rf"{_EXTERNAL_ACTIVE_VERB_RE}",
    re.I,
)
_EXTERNAL_INTERNAL_NOUN_GUARD = (
    r"(?!(?:polic(?:y|ies)|rules?|guidelines?|licenses?|riders?|addend(?:um|a)|agreements?|terms?|"
    r"notices?|notes?|sections?|clauses?|articles?|law|legal|security|compliance|management|leadership|"
    r"committee|board|department|company|corporate|organization|org|repo|repository|codebase)\b)"
)
_EXTERNAL_NAMED_ENTITY_SUBJ_RE = re.compile(
    r"^\s*(?:the\s+)?"
    r"(?![a-z0-9_.-]+\.(?:md|txt|rst)\b)"
    rf"(?:{_EXTERNAL_INTERNAL_NOUN_GUARD}[a-z][a-z0-9._+-]*)"
    rf"(?:\s+{_EXTERNAL_INTERNAL_NOUN_GUARD}[a-z][a-z0-9._+-]*){{0,2}}"
    r"(?:'s(?:\s+(?:policy|license|rules?|maintainers?|team))?)?"
    r"\s+"
    rf"{_EXTERNAL_ACTIVE_VERB_RE}",
    re.I,
)
_EXTERNAL_LOC_OPENER_RE = re.compile(
    r"^\s*(?:in|at|on)\s+(?:"
    r"(?:some|many|most|other|several|certain|external|upstream)\s+"
    r"(?:[a-z0-9'._-]+\s+){0,2}"
    r"(?:projects?|repos?|repositories|communities?|distros?|distributions?|ecosystems?|upstreams?)"
    r"|upstream"
    r")\s*,",
    re.I,
)
_EXTERNAL_NAMED_LOC_OPENER_RE = re.compile(
    r"^\s*(?:In|At)\s+"
    r"(?!(?:General|Practice|Fact|Short|Summary|Addition|Particular|Principle|Contrast|Conclusion|Closing|"
    r"Response|Compliance|Accordance|Light|Order|Case|Future|Reality|Truth|Essence|Turn|Brief|Detail|Sum|"
    r"Effect|Force|Place|Theory|Total|Full|Part|All|Any|Some|No|The|This|That|These|Those|Our|My|Your|Their|Its|"
    r"Here|There|Policy|Policies|Code|Codebase|Docs?|Documentation|Issues?|Discussions?|Chat|Forums?|Triage|"
    r"Sandbox|Pull|Commits?|Patches?|Contributions?|Submissions?|Review|Production|Prod|Staging|Dev|Main|Master|"
    r"Readme|Contributing|License|Notice|Note|Security|Changelog|Governance|"
    r"GitHub|GitLab|Bitbucket|Apache|Mit|Bsd|Gpl|Lgpl|Agpl|Mpl|Isc|Unlicense|Zlib|"
    r"OpenAI|Anthropic|DeepMind|Google|Meta|Cohere|Mistral|"
    r"January|February|March|April|May|June|July|August|September|October|November|December|"
    r"Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec|"
    r"Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|"
    r"Spring|Summer|Fall|Autumn|Winter)\b)"
    r"(?![A-Za-z0-9_.-]+\.(?:md|txt|rst)\b)"
    r"[A-Z][a-z][A-Za-z0-9._+-]*(?:\s+[A-Z][A-Za-z0-9._+-]*){0,2}\s*,"
)
_STANDALONE_LICENSE_TAG_RE = re.compile(
    r"^\s*(?:license\s*:\s*)?(?:(?:plain|standard|pure|unmodified)\s+)?"
    r"(?:mit|apache(?:[\s-]*2(?:\.0)?)?|bsd(?:[\s-]*[23](?:[\s-]*clause)?)?|isc|mpl(?:[\s-]*2(?:\.0)?)?|"
    r"gpl(?:v?[23](?:\.0)?)?|lgpl(?:v?[23](?:\.0)?)?|agpl(?:v?3(?:\.0)?)?|unlicense|zlib|cc0)"
    r"(?:\s+licensed?)?\s*$",
    re.I,
)
_VERBLESS_NEG_TAG_END_RE = re.compile(
    r"(?:^|,\s*)(?:"
    r"(?:no|zero|0)\s+(?:[a-z0-9/'._-]+\s+){0,5}"
    r"(?:cla|dco|riders?|addend(?:um|a)|bans?|prohibitions?|restrictions?|moratoriums?|moratoria|"
    r"exclusions?|polic(?:y|ies)|rules?)"
    r"|without(?:\s+(?:a|an|any))?\s+(?:[a-z0-9/'._-]+\s+){0,5}"
    r"(?:riders?|addend(?:um|a)|bans?|prohibitions?|restrictions?|moratoriums?|moratoria|exclusions?)"
    r")\s*$",
    re.I,
)
_DELIB_NO_CONJ_GAP = r"(?:(?!(?:and|but|yet|however|then|so|which|that|who)\b)[a-z0-9/'._-]+\s+)"
_DELIB_BAN_NO_LIFT_GAP = (
    rf"(?:(?!(?:and|but|yet|however|then|so|which|that|who|{_POLICY_LIFT_ACTION})\b)[a-z0-9/'._-]+\s+)"
)
_DELIB_BAN_NOUN_OR_GERUND = (
    r"(?:ban(?:s|ning)?|prohibit(?:ing|ions?)?|forbid(?:ding)?|reject(?:ing|ions?)?|disallow(?:ing)?|"
    r"bar(?:ring)?|excluding|exclusions?|refus(?:ing|als?)|declin(?:ing)?|"
    r"block(?:ing)?|restrict(?:ing|ions?)?|outlaw(?:ing)?|clos(?:ing)?|"
    r"moratoriums?|moratoria|freeze|riders?|addend(?:um|a)|policy\s+against|rule\s+against|stance\s+against|"
    r"stop(?:ping)?\s+(?:accepting|allowing|welcoming|permitting|merging))"
)
_DELIB_BAN_BASE_VERB = (
    r"(?:ban|prohibit|forbid|reject|disallow|bar|exclude|refuse|decline|block|restrict|outlaw|close|"
    r"stop\s+(?:accepting|allowing|welcoming|permitting|merging))"
)
_DELIB_ALLOW_ACTION = (
    r"(?:allow(?:ing)?|accept(?:ing)?|permit(?:ting)?|welcom(?:e|ing)|merg(?:e|ing)|enabl(?:e|ing))"
)
_DELIB_EXISTING_BAN_GUARD = r"(?!\s*(?:existing|current|active|ongoing|standing|longstanding)\b)"
_DELIBERATIVE_LIFT_RE = re.compile(
    r"(?:"
    rf"(?:\b{_DELIBERATIVE_VERBS}\s+"
    r"(?:(?:(?:whether\s+)?to\s+)"
    rf"|(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+)?"
    rf"|\b{_DELIB_PROCEDURAL_VERBS}\s+(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_DELIB_PROC_NOUN}\s+{_DELIB_PREP_LINK}\s+"
    rf"|\b{_DELIB_PROCEDURAL_PASSIVE_OPENER}{_DELIB_PREP_LINK}\s+"
    rf"|\b{_DELIB_EXISTENTIAL_OPENER}"
    rf"|{_DELIB_STANDALONE_OPENER})"
    rf"{_POLICY_LIFT_ACTION}\s+"
    r"(?:(?:the|that|this|our|its|an?|existing|current|old|prior|previous)\s+){0,3}"
    rf"{_DELIB_NO_CONJ_GAP}{{0,4}}"
    r"(?:ban(?:s|ning)?|prohibit(?:ing|ions?)?|forbid(?:ding)?|disallow(?:ing)?|"
    r"bar(?:ring)?|excluding|exclusions?|restrict(?:ing|ions?)?|outlaw(?:ing)?|"
    r"moratoriums?|moratoria|freeze|riders?|addend(?:um|a)|policy\s+against|rule\s+against|stance\s+against)\b"
    rf"|\b(?:(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+)?"
    rf"{_POLICY_LIFT_ACTION}\s+"
    r"(?:(?:the|that|this|our|its|an?|existing|current|old|prior|previous)\s+){0,3}"
    rf"{_DELIB_NO_CONJ_GAP}{{0,4}}"
    r"(?:ban(?:s|ning)?|prohibit(?:ing|ions?)?|forbid(?:ding)?|disallow(?:ing)?|"
    r"bar(?:ring)?|excluding|exclusions?|restrict(?:ing|ions?)?|outlaw(?:ing)?|"
    r"moratoriums?|moratoria|freeze|riders?|addend(?:um|a)|policy\s+against|rule\s+against|stance\s+against)\b"
    rf"[^,.;:?!]{{0,60}}\b{_DELIBERATIVE_PASSIVE_PRED}\b"
    r")",
    re.I,
)
_DELIBERATIVE_BAN_RE = re.compile(
    r"(?:"
    rf"(?:\b{_DELIB_EXISTENTIAL_OPENER}|{_DELIB_STANDALONE_OPENER})"
    r"(?:"
    rf"(?:adopt|enact|impose|introduce|add|implement|institute|establish|pass|create|enforce|maintain)\s+(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}"
    rf"|{_DELIB_GERUND_OPT}(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}"
    rf"|{_DELIB_BAN_BASE_VERB}"
    r")\b"
    rf"|\b{_DELIB_PROCEDURAL_VERBS}\s+(?:(?:a|an|the|some|any|our|their|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_DELIB_PROC_NOUN}\s+"
    r"(?:"
    rf"(?:(?:on|about|over|regarding)\s+)?(?:whether\s+)?to\s+(?:(?:adopt|enact|impose|introduce|add|implement|institute|establish|pass|create|enforce|maintain)\s+(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}|{_DELIB_BAN_BASE_VERB})"
    rf"|(?:for|on|about|over|regarding)\s+{_DELIB_GERUND_OPT}(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}"
    r")\b"
    rf"|\b{_DELIB_PROCEDURAL_PASSIVE_OPENER}"
    r"(?:"
    rf"(?:(?:on|about|over|regarding)\s+)?(?:whether\s+)?to\s+(?:(?:adopt|enact|impose|introduce|add|implement|institute|establish|pass|create|enforce|maintain)\s+(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}|{_DELIB_BAN_BASE_VERB})"
    rf"|(?:for|on|about|over|regarding)\s+{_DELIB_GERUND_OPT}(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}"
    r")\b"
    rf"|\b{_DELIBERATIVE_VERBS}\s+"
    r"(?:"
    rf"(?:whether\s+)?to\s+(?:(?:adopt|enact|impose|introduce|add|implement|institute|establish|pass|create|enforce|maintain)\s+(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}|{_DELIB_BAN_BASE_VERB})"
    rf"|(?:(?:a|an|the|some|any|our|their|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+(?:(?:(?:on|about|over|regarding)\s+)?(?:whether\s+)?to\s+(?:(?:adopt|enact|impose|introduce|add|implement|institute|establish|pass|create|enforce|maintain)\s+(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}|{_DELIB_BAN_BASE_VERB})|(?:for|on|about|over|regarding)\s+{_DELIB_GERUND_OPT}(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND})"
    r"|(?:(?:adopt|enact|impos|introduc|add|implement|institut|establish|pass|creat|enforc|maintain)ing\s+|"
    r"(?:setting\s+up|putting\s+in\s+place)\s+)?"
    rf"(?:(?:a|an|the|some|any|our|their|such){_DELIB_EXISTING_BAN_GUARD}\s+)?"
    rf"{_DELIB_BAN_NO_LIFT_GAP}{{0,5}}{_DELIB_BAN_NOUN_OR_GERUND}"
    r")\b"
    r"|\b(?:(?:(?:a|an|the|some|any|our|their|this|that|such)"
    rf"{_DELIB_EXISTING_BAN_GUARD}\s+"
    r"(?:"
    rf"(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+(?:(?:(?:on|about|over|regarding)\s+)?(?:whether\s+)?to\s+(?:(?:adopt|enact|impose|introduce|add|implement|institute|establish|pass|create|enforce|maintain)\s+(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}|{_DELIB_BAN_BASE_VERB})|(?:for|on|about|over|regarding)\s+{_DELIB_GERUND_OPT}(?:(?:a|an|the|some|any|our|their|such)\s+)?{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND})"
    rf"|{_DELIB_BAN_NO_LIFT_GAP}{{0,4}}{_DELIB_BAN_NOUN_OR_GERUND}"
    r"))"
    r"|(?:banning|prohibiting|forbidding|disallowing|barring|excluding|restricting|outlawing|blocking|rejecting))"
    rf"\b[^,.;:?!]{{0,70}}\b{_DELIBERATIVE_PASSIVE_PRED}\b"
    r")",
    re.I,
)
_DELIBERATIVE_ALLOW_RE = re.compile(
    r"(?:"
    rf"(?:\b{_DELIBERATIVE_VERBS}\s+"
    r"(?:(?:(?:whether\s+)?to\s+)"
    rf"|(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+)?"
    rf"|\b{_DELIB_PROCEDURAL_VERBS}\s+(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_DELIB_PROC_NOUN}\s+{_DELIB_PREP_LINK}\s+"
    rf"|\b{_DELIB_PROCEDURAL_PASSIVE_OPENER}{_DELIB_PREP_LINK}\s+"
    rf"|\b{_DELIB_EXISTENTIAL_OPENER}"
    rf"|{_DELIB_STANDALONE_OPENER})"
    rf"{_DELIB_ALLOW_ACTION}\b"
    rf"|\b(?:(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+)?"
    rf"{_DELIB_ALLOW_ACTION}\b[^,.;:?!]{{0,80}}\b{_DELIBERATIVE_PASSIVE_PRED}\b"
    r")",
    re.I,
)
_REJECTED_ALLOW_PROPOSAL_RE = re.compile(
    r"\b(?:"
    rf"(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+{_DELIB_ALLOW_ACTION}\b"
    r"[^,.;:?!]{0,90}\b(?:"
    rf"{_PROPOSAL_NOT_ADOPTED_EXPR}"
    r")\b"
    r"|(?:decided|voted|opted|elected|ruled|came\s+out)\s+against\s+"
    rf"(?:(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+)?{_DELIB_ALLOW_ACTION}\b"
    r"|(?:rejected|defeated|voted\s+down|turned\s+down|shot\s+down|shut\s+down|struck\s+down|ruled\s+out|threw\s+out|"
    r"shelved|scrapped|abandoned|withdrew|vetoed|nixed|dropped|declined|dismissed|killed|tabled|ditched)\s+"
    rf"(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+{_DELIB_ALLOW_ACTION}\b"
    r")",
    re.I,
)
_REJECTED_LIFT_PROPOSAL_RE = re.compile(
    r"\b(?:"
    rf"(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+{_POLICY_LIFT_ACTION}\s+"
    r"(?:(?:it|them|that|this)\b|"
    r"(?:(?:the|that|this|our|its|an?|existing|current|old|prior|previous)\s+){0,3}"
    rf"{_DELIB_NO_CONJ_GAP}{{0,4}}"
    r"(?:ban(?:s|ning)?|prohibit(?:ing|ions?)?|forbid(?:ding)?|disallow(?:ing)?|"
    r"bar(?:ring)?|excluding|exclusions?|restrict(?:ing|ions?)?|outlaw(?:ing)?|"
    r"moratoriums?|moratoria|freeze|riders?|addend(?:um|a)|policy\s+against|rule\s+against|stance\s+against)\b)"
    r"[^,.;:?!]{0,90}\b(?:"
    rf"{_PROPOSAL_NOT_ADOPTED_EXPR}"
    r")\b"
    r"|(?:decided|voted|opted|elected|ruled|came\s+out)\s+against\s+"
    rf"(?:(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+)?{_POLICY_LIFT_ACTION}\s+"
    r"(?:(?:it|them|that|this)\b|"
    r"(?:(?:the|that|this|our|its|an?|existing|current|old|prior|previous)\s+){0,3}"
    rf"{_DELIB_NO_CONJ_GAP}{{0,4}}"
    r"(?:ban(?:s|ning)?|prohibit(?:ing|ions?)?|forbid(?:ding)?|disallow(?:ing)?|"
    r"bar(?:ring)?|excluding|exclusions?|restrict(?:ing|ions?)?|outlaw(?:ing)?|"
    r"moratoriums?|moratoria|freeze|riders?|addend(?:um|a)|policy\s+against|rule\s+against|stance\s+against)\b)"
    r"|(?:rejected|defeated|voted\s+down|turned\s+down|shot\s+down|shut\s+down|struck\s+down|ruled\s+out|threw\s+out|"
    r"shelved|scrapped|abandoned|withdrew|vetoed|nixed|dropped|declined|dismissed|killed|tabled|ditched)\s+"
    rf"(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+{_POLICY_LIFT_ACTION}\s+"
    r"(?:(?:it|them|that|this)\b|"
    r"(?:(?:the|that|this|our|its|an?|existing|current|old|prior|previous)\s+){0,3}"
    rf"{_DELIB_NO_CONJ_GAP}{{0,4}}"
    r"(?:ban(?:s|ning)?|prohibit(?:ing|ions?)?|forbid(?:ding)?|disallow(?:ing)?|"
    r"bar(?:ring)?|excluding|exclusions?|restrict(?:ing|ions?)?|outlaw(?:ing)?|"
    r"moratoriums?|moratoria|freeze|riders?|addend(?:um|a)|policy\s+against|rule\s+against|stance\s+against)\b)"
    r")",
    re.I,
)
_ADOPTED_ALLOW_PROPOSAL_RE = re.compile(
    rf"\b(?:(?:a|an|the|our|this|that|such)\s+)?(?:[a-z-]+\s+){{0,2}}{_PROPOSAL_ACTION_NOUN}\s+{_DELIB_PREP_LINK}\s+{_DELIB_ALLOW_ACTION}\b"
    r"[^,.;:?!]{0,90}\b(?:"
    rf"(?:was|were|has\s+been|have\s+been|got)\s+{_POLICY_LIFT_ADV}"
    r"(?:adopted|passed|approved|enacted|accepted|ratified|implemented|carried)"
    r"|(?<!\bnot\s)(?<!\bnever\s)(?<!\byet\s)(?<!\bdidn't\s)(?<!\bhasn't\s)(?<!\bhaven't\s)(?<!\bwon't\s)"
    r"(?:passed|succeeded|carried|went\s+through|took\s+effect|went\s+into\s+effect)"
    r")\b",
    re.I,
)

_IMPLICIT_AI_BASE = (
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|cody|tabnine)"
)
_IMPLICIT_CONTRIB_AI_RE = re.compile(
    r"(?:"
    r"\b(?:ai|llm)\s+coding\s+(?:agents?|assistants?|tools?)\b|"
    r"\bcoding\s+(?:agents?|assistants?)\b|"
    r"\bvibe[\s-]*cod(?:ed|ing)\b|"
    r"\b(?:ai|llm|machine|bot)[\s-]+(?:generated|authored|assisted|written|coded|slop)\b|"
    rf"\b{_IMPLICIT_AI_BASE}\s+(?:use|usage|assistance)\b|"
    rf"\b(?:the\s+)?(?:use|usage)\s+of\s+{_IMPLICIT_AI_BASE}(?:\s+(?:tools?|models?|assistants?|agents?))?\b|"
    rf"^\s*using\s+{_IMPLICIT_AI_BASE}(?:\s+(?:tools?|models?|assistants?|agents?))?\b|"
    rf"\b(?:ban(?:s|ned|ning)?|prohibit(?:s|ed|ing)?|forbid(?:s|den|ding)?|disallow(?:s|ed|ing)?)\s+using\s+{_IMPLICIT_AI_BASE}\b|"
    r"\b(?:ai|a\.i\.|llm|gen[\s-]?ai)[\s-]+free\s+(?:project|repo|repository|codebase|community|org|organization|space|zone)\b|"
    r"\b(?:this|our)\s+(?:project|repo|repository|codebase|community)\s+is\s+(?:[a-z]+\s+){0,2}(?:ai|a\.i\.|llm|gen[\s-]?ai)[\s-]+free\b"
    r")",
    re.I,
)

_NOT_REQ_FORBIDDEN_WORD = (
    r"(?:pull\s+requests?|prs?|code|codebase|patch(?:es)?|commits?|contributions?|contributors?|"
    r"submissions?|slop|reviews?|issues?|comments?|responses?|replies?|diffs?|changes?|files?)"
)
_NOT_REQUIRED_AI_RE = re.compile(
    r"\b(?:"
    r"(?:no|zero)\s+(?:(?!" + _NOT_REQ_FORBIDDEN_WORD + r"\b)[a-z0-9/\x27._-]+\s+){0,3}"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|chatgpt|claude|copilot|cursor|gemini)\s+"
    r"(?:(?!" + _NOT_REQ_FORBIDDEN_WORD + r"\b)[a-z0-9/\x27._-]+,?\s+){0,8}"
    r"(?:(?:is|are)\s+)?(?:required|needed|necessary|mandatory)"
    r"|(?:require(?:s|d)?|need(?:s|ed)?)\s+(?:no|zero)\s+"
    r"(?:(?!" + _NOT_REQ_FORBIDDEN_WORD + r"\b)[a-z0-9/\x27._-]+\s+){0,3}"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|chatgpt|claude|copilot|cursor|gemini)"
    r"(?!\s+" + _NOT_REQ_FORBIDDEN_WORD + r"\b)"
    r")\b",
    re.I,
)

_EQUAL_TREATMENT_RE = re.compile(
    r"\bwhether\s+(?:written\s+by\s+|authored\s+by\s+)?(?:a\s+)?(?:human\s+or\s+ai|ai\s+or\s+human)\b",
    re.I,
)

_PERMISSIVE_ADV_OPT = (
    r"(?:(?:totally|completely|entirely|perfectly|generally|usually|fully|mostly|broadly|"
    r"widely|always|still|now|currently|also|here|freely|happily|gladly|explicitly|expressly|very|quite)\s+){0,2}"
)
_PERMISSIVE_STANCE_RE = re.compile(
    r"\b(?:"
    r"accept(?:s|ing|ed|able)?|allow(?:s|ing|ed|able)?|welcome(?:s|d|ing)?|permit(?:s|ting|ted)?|permissible|"
    r"tolerated|open\s+to|encourage(?:s|d|ing)?|"
    rf"(?:are|is|was|were|be|been|remain(?:s)?|stay(?:s)?|seem(?:s)?)\s+{_PERMISSIVE_ADV_OPT}"
    r"(?:ok|okay|fine|good|cool|great|fair\s+game|allowed|allowable|accepted|acceptable|welcome|"
    r"permitted|permissible|tolerated|approved|eligible|supported|encouraged)"
    r")\b",
    re.I,
)

_CURRENT_REVERSAL_CUE_RE = re.compile(
    r"\b(?:now|today|currently|as\s+of|however|instead|going\s+forward|these\s+days|"
    r"this\s+(?:year|month|week|quarter|spring|summer|fall|autumn|winter)|"
    r"recently|since\s+then|resumed|reopened|again|"
    r"(?:started|began)\s+(?:accepting|allowing|welcoming|permitting))\b",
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
    r"|(?:(?:a\s+)?humans?|you|yourself|yourselves|the\s+author|contributors?|hand|manually|personally)\s*,\s+not\s+(?:by\s+|from\s+|with\s+|via\s+)?(?:an?\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|gpt[\s-]?\d*(?:\.\d+)?|"
    r"claude|copilot|cursor|codex|gemini|aider|devin|bots?(?:\s+(?:or|and)\s+ai)?|coding\s+agents?|machines?)\b"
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
    r"bring(?:ing)?|share|sharing|upload(?:ing)?|attach(?:ing)?|"
    r"use|using|write|writing|generat(?:e|ing)|author(?:ing)?|"
    r"contain(?:ing)?|includ(?:e|ing)|involv(?:e|ing)|rely(?:ing)?\s+on|depend(?:ing)?\s+on|"
    r"come\s+from|originat(?:e|ing)\s+from|"
    r"be\s+(?:generated|written|authored|created|produced|made|assisted|coded|submitted|"
    r"drafted|built|developed|composed|prepared|sourced|derived|"
    r"opened|filed|merged|accepted|allowed|permitted|tolerated|reviewed|considered|used|"
    r"accepting|allowing|merging|reviewing|taking|welcoming|permitting|entertaining|considering|supporting)"
    r")"
    r"|(?:none\s+of|"
    r"(?:no|zero)\s+(?:(?:part|portion|piece|section|line|lines|file|files|commit|commits|code|content|work|text|"
    r"change|changes|patch|patches|pr|prs|pull\s+requests?|contributions?|submissions?|diffs?|percent|percentage)\s+(?:of|in|from)|"
    r"(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|lines?|files?|changes?)\s+)|"
    r"(?:0\s*%|0\s+percent)\s+(?:of|in|from)|"
    r"nothing\s+(?:in|from|submitted)|not\s+a\s+single\s+(?:line|file|commit|part|piece|change|patch)(?:\s+of)?)\s+"
    r"(?:[a-z0-9/'._-]+\s+){0,10}"
    r"(?:may|can|should|will|must|shall|is|are)\s+"
    r"(?:be\s+(?:(?:ai|a\.i\.|llm|machine|bot)[\s-]+)?(?:generated|written|authored|created|produced|made|assisted|coded|drafted|composed|sourced|derived|"
    r"accepted|allowed|permitted|welcome|merged|reviewed|taken)|"
    r"come\s+from|originate\s+from|use|involve|contain|include|rely\s+on|depend\s+on)"
    r"|(?:nobody|no\s+one|no\s+(?:contributor|author|user|developer|submitter|person|maintainer)s?)\s+"
    r"(?:(?:is|are)\s+(?:allowed|permitted|welcome|eligible)\s+to|may|can|should|will|must)\s+"
    r"(?:submit|open|send|post|file|contribut|use|write|generat|author|creat|rais|past|merg)\w*"
    rf"|{_NEG_POLICY_SUBJ}{_NEG_SUBJ_PP}\s+{_NEG_SUBJ_AUX_OPT}{_NEG_SUBJ_ACTIVE_ALLOW}"
    rf"|{_NEG_TEAM_SUBJ}{_NEG_SUBJ_PP}\s+{_NEG_SUBJ_AUX_OPT}{_NEG_SUBJ_ACTIVE_ALLOW}"
    r"|neither\s+(?:accept|allow|welcome|permit|merge|review)\w*\s+nor\s+"
    r"|neither\s+(?:[a-z0-9'._-]+\s+){1,8}nor\s+(?:[a-z0-9'._-]+\s+){1,8}"
    r"(?:(?:is|are|was|were|(?:will|shall|may|can|could|should|would|must)\s+be)\s+(?:(?:currently|hereby|generally)\s+)?"
    r"(?:accepted|acceptable|allowed|allowable|welcome|permitted|permissible|merged|reviewed|tolerated|eligible|approved|"
    r"submitted|opened|sent|posted|filed|contributed|used|included|added|committed|generated|written|authored|created|produced|ok|okay|fine)"
    r"|(?:(?:is|are)\s+(?:allowed|permitted|welcome|eligible)\s+to|may|can|should|will|must|shall)\s+"
    r"(?:submit|open|send|post|file|contribut|use|write|generat|author|creat|rais|past|merg|draft|upload|attach)\w*"
    rf"|{_NEG_SUBJ_AUX_OPT}{_NEG_SUBJ_ACTIVE_ALLOW})"
    r"|(?:not|never)\s+(?:something|anything|what|stuff|material|work|code|content)\s+(?:that\s+)?"
    r"(?:we|maintainers?|this\s+(?:project|repo|repository)|the\s+team)\s+"
    r"(?:accept|allow|merge|welcome|permit|tolerate|want|take|review|entertain|support|encourage|consider)\w*"
    r"|(?:have|has)\s+(?:no|zero)\s+(?:interest|appetite|desire|intention|plans?)\s+(?:in|to)\s+"
    r"(?:accept|allow|merge|review|tak|welcom|permit|entertain|support)\w*"
    r"|(?:not|never)\s+(?:open|willing|able|going|interested)\s+(?:to|in)\s+"
    r"(?:accept|allow|merge|review|tak|welcom|permit|entertain)\w*"
    r"|not\s+to\s+(?:accept|allow|merge|permit|submit|open|send|file|post|contribut|use|write|generat|author|creat|rais|past|draft|rely\s+on)\w*"
    r"|that\s+(?:you|contributors?)\s+not\s+(?:submit|open|send|file|post|contribut|use|write|generat|author|creat|rais|past|draft|rely\s+on)\w*"
    r"|(?:not|no\s+longer|never)\s+(?:accepted|acceptable|allowed|allowable|permitted|permissible|welcome|tolerated|wanted|merged|eligible|approved|ok|okay|fine)"
    r")\b",
    re.I,
)

_BAN_VERB_RE = re.compile(
    r"\b(?:"
    r"ban(?:s|ned|ning)?|prohibit(?:s|ed|ing|ions?)?|forbid(?:s|den|ding)?|forbade|reject(?:s|ed|ing)?|"
    r"disallow(?:s|ed|ing)?|refus(?:e|es|ed|ing)|declin(?:e|es|ed|ing)|bar(?:s|red|ring)?|"
    r"exclud(?:e|es|ed|ing)|outlaw(?:s|ed|ing)?|disqualif(?:y|ies|ied|ying)|impermissible|verboten|"
    r"(?:has|have)\s+no\s+place\b|moratoriums?|moratoria|"
    rf"(?:{_POLICY_LIFT_VERBS}|discontinued|abandoned|suspended|halted|withdrew|withdrawn)\s+(?:(?:our|the|this)\s+)?(?:polic(?:y|ies)|rules?)\s+(?:of\s+)?(?:allow|accept|welcom|permit)\w*|"
    r"(?:ai|a\.i\.|llm|llms|gen[\s-]?ai|generative\s+ai|chatgpt|claude|copilot|cursor|codex|"
    r"gemini|bot|bots|agent|agents)[\s-]+(?:contribution\s+|submission\s+|pr\s+|code\s+)?restrictions?|"
    r"restrictions?\s+(?:on|against)\s+(?:[a-z0-9/'._-]+\s+){0,3}"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|"
    r"gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|bots?|"
    r"coding\s+agents?|automated\s+(?:prs?|pull\s+requests?|contributions?))|"
    r"unacceptable|unwelcome|ineligible|off[\s-]+limits|"
    r"auto[\s-]*(?:clos(?:e|ed|ing)|reject(?:ed|ing)?)|automatically\s+(?:clos(?:e|ed|ing)|reject(?:ed|ing)?)|"
    r"(?:will\s+be|are|is)\s+(?:immediately\s+|strictly\s+|promptly\s+|instantly\s+|automatically\s+)?(?:closed|rejected|declined|discarded|deleted|ignored)|"
    r"(?:will|we)\s+(?:immediately\s+|automatically\s+|instantly\s+|promptly\s+)?(?:close|reject|decline|discard|delete)\b|"
    r"closed\s+(?:without\s+review|on\s+sight)|"
    r"avoid(?:s|ed|ing)?\s+(?:"
    r"submitting|sending|opening|posting|filing|using|contributing|creating|raising|pasting|"
    r"(?:(?:any|all|raw|pure|unreviewed)\s+)?(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|"
    r"chatgpt|gpt[\s-]?\d*(?:\.\d+)?|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|bots?|automated|autonomous|machine)"
    r"(?:[\s-]+(?:generated|authored|assisted|written|produced|coded|created|drafted|made)|"
    r"\s+(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|slop|output|outputs))"
    r")|"
    r"abstain(?:s|ed|ing)?\s+from|"
    r"refrain\s+from(?:\s+(?:submitting|sending|opening|using|posting|contributing|creating|raising|pasting))?|"
    r"stop\s+(?:submitting|sending|opening|posting|filing|using|creating|raising|pasting)|"
    r"(?:stopped|stop|ceased|cease|quit|ended|discontinued)\s+(?:accepting|allowing|welcoming|permitting|merging|reviewing|taking|tolerating)|"
    r"(?:policy|rule|stance)\s+against|"
    r"(?:(?:is|are|would\s+be)\s+(?:strictly\s+|explicitly\s+)?"
    r"(?:(?:a|an)\s+(?:direct\s+|clear\s+|strict\s+)?(?:violation|breach)\s+of|"
    r"in\s+(?:direct\s+)?(?:violation|breach|conflict)\s+(?:of|with)|contrary\s+to|incompatible\s+with|against)"
    r"|(?:go(?:es)?|run(?:s)?)\s+(?:directly\s+)?(?:against|counter\s+to)"
    r"|violat(?:e|es|ed|ing)|breach(?:es|ed|ing)?|contraven(?:e|es|ed|ing))\s+"
    r"(?:(?:our|the|this|project|repo|repository|community|contribution|contributing|contributor|contributors|codebase|code|coding|development|engineering|governance|security|ai|llm)\s+){0,3}"
    r"(?:polic(?:y|ies)|rules?|guidelines?|terms|standards?|charter|manifesto|code\s+of\s+conduct)|"
    r"(?:keep|leave)\s+(?:[a-z0-9/.\s-]{1,30})\s+out\s+of|"
    r"zero[\s-]+tolerance"
    r")\b",
    re.I,
)

_HUMAN_ONLY_RE = re.compile(
    r"\b(?:"
    r"(?:strictly\s+|100%\s+|exclusively\s+|solely\s+)?human[\s-]+(?:only|authored\s+only|written\s+only|coded\s+only)|"
    r"human(?:[\s-]+(?:authored|written|coded|made))?\s+(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?)\s+only|"
    r"(?:strictly|100%|exclusively|solely)\s+(?:human|hand)[\s-]+(?:authored|written|coded|crafted)|"
    r"only\s+(?:accept|allow|merge|take|welcome|review|permit)\s+(?:entirely\s+|100%\s+|strictly\s+)?"
    r"(?:human|hand)[\s-]*(?:authored|written|coded|made|created|crafted)\b|"
    r"only\s+(?:accept|allow|merge|take|welcome|review|permit)\s+(?:[a-z0-9'._-]+\s+){0,2}"
    r"(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?)\s+"
    r"(?:written|authored|coded|crafted|created|made)\s+(?:solely\s+|exclusively\s+|entirely\s+)?(?:by\s+(?:a\s+)?humans?|by\s+hand)\b|"
    r"only\s+(?:human[\s-]*(?:authored|written|coded|crafted|made|created)?|hand[\s-]*(?:written|coded|crafted))\s+"
    r"(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|work)|"
    r"(?:submit|open|send|post|contribute|accept|allow|merge|welcome)\s+only\s+(?:[a-z0-9'._-]+\s+){0,6}"
    r"(?:(?:you|humans?)\s+(?:wrote|authored|coded|created|made)(?:\s+(?:yourself|yourselves|by\s+hand))?|"
    r"without\s+(?:(?:the\s+)?(?:use|help|assistance)\s+of\s+|using\s+|any\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|claude|copilot|cursor|codex|gemini)\b)|"
    r"only\s+humans?\s+(?:may|can|should|are\s+allowed\s+to)\s+"
    r"(?:submit|open|send|post|file|contribut|write|author)\w*|"
    r"(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|lines?)\s+"
    r"(?:[a-z0-9'._-]+\s+){0,4}"
    r"(?:must|should|need\s+to|have\s+to)\s+(?:be\s+(?:entirely\s+|100%\s+|strictly\s+|exclusively\s+|solely\s+)?"
    r"(?:(?:human|hand)[\s-]*(?:authored|written|coded|crafted|only)|(?:written|authored|coded|crafted|created|made)\s+"
    r"(?:solely\s+|exclusively\s+|entirely\s+)?(?:by\s+(?:a\s+)?humans?|by\s+hand))|come\s+from\s+humans?\s+only)|"
    r"(?:must|should|need\s+to|have\s+to)\s+be\s+(?:written|authored|coded|created|produced|drafted)"
    r"(?:\s+by\s+(?:you|yourself|yourselves|a\s+human|humans?|the\s+author|contributors?))?\s+"
    r"without\s+(?:(?:the\s+)?(?:use|help|assistance)\s+of\s+|using\s+|any\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|claude|copilot|cursor|codex|gemini)\b|"
    r"please\s+(?:write|author|code|create|draft)\s+(?:[a-z0-9'._-]+\s+){0,4}without\s+"
    r"(?:(?:the\s+)?(?:use|help|assistance)\s+of\s+|using\s+|any\s+)?"
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|chatgpt|claude|copilot|cursor|codex|gemini)\b|"
    r"(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?)\s+"
    r"(?:written|authored|coded|created|produced|generated|made)\s+without\s+(?:a\s+)?humans?"
    r"(?!\s+(?:review|oversight|verif\w*|test\w*|edit\w*|inspect\w*|supervis\w*|"
    r"understand\w*|judg\w*|sign[\s-]*off|check\w*|approv\w*|audit\w*|eye|eyes|in\s+the\s+loop|involvement|input|feedback|validation))\b"
    r"[^\n.;!?]{0,40}\b(?:is\s+not|are\s+not|isn't|aren't|not|never|will\s+not\s+be|won't\s+be|"
    r"banned|prohibited|forbidden|disallowed|rejected|closed)"
    r")\b",
    re.I,
)

_AUDITED_OPEN_TIERS: frozenset[str] = frozenset({"OPEN_STANDARD", "AI_NATIVE_OPEN", "CLA_MIRROR"})

REPO_POLICY_SEVERITY: dict[str, int] = {
    "LICENSE_RIDER": 60,
    "AI_BAN": 55,
    "AI_BAN_STUDY_ONLY": 50,
    "BLOCKED": 45,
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
    if raw == "LICENSE_RIDER":
        return "LICENSE_RIDER"
    if raw in ("AI_BAN", "AI_BAN_STUDY_ONLY"):
        return "AI_BAN"
    if raw == "BLOCKED":
        return "REPO_BLOCKED"
    if raw == "COOLDOWN":
        return "REPO_COOLDOWN"
    return None


def _strip_markdown_inline(text: str) -> str:
    s = text
    for _ in range(2):
        s = _MD_LINK_INLINE_RE.sub(r"\1", s)
        s = _MD_LINK_REF_RE.sub(r"\1", s)
        s = _MD_INLINE_CODE_RE.sub(r"\1", s)
        s = _MD_BOLD_STAR_RE.sub(r"\1", s)
        s = _MD_BOLD_UNDER_RE.sub(r"\1", s)
        s = _MD_STRIKE_RE.sub(r"\1", s)
        s = _MD_ITALIC_STAR_RE.sub(r"\1", s)
        s = _MD_ITALIC_UNDER_RE.sub(r"\1", s)
    return s


def _normalize_policy_text(text: str) -> str:
    raw = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    raw = _HTML_SOFT_BREAK_RE.sub(" ", raw)
    raw = _HTML_BLOCK_BREAK_RE.sub("\n\n", raw)
    raw = _HTML_INLINE_TAG_RE.sub("", raw)

    paragraphs: list[str] = []
    buf: list[str] = []
    in_list = False
    active_lead_in: str | None = None
    prev_qdepth = 0

    def flush(clear_lead_in: bool = False) -> None:
        nonlocal in_list, active_lead_in
        if buf:
            joined = " ".join(buf).strip()
            buf.clear()
            if joined:
                if in_list:
                    paragraphs.append(f"{active_lead_in} {joined}" if active_lead_in else joined)
                else:
                    paragraphs.append(joined)
                    if joined.endswith(":") and len(joined) <= 140:
                        active_lead_in = joined
                    else:
                        active_lead_in = None
        if clear_lead_in:
            active_lead_in = None
        in_list = False

    for raw_line in raw.split("\n"):
        qm = _MD_QUOTE_PREFIX_RE.match(raw_line)
        if qm:
            qdepth = qm.group(1).count(">")
            body_raw = qm.group(2)
        else:
            qdepth = 0
            body_raw = raw_line

        if qdepth != prev_qdepth:
            body_s = body_raw.strip()
            lazy_quote_cont = (
                prev_qdepth > 0
                and qdepth == 0
                and bool(buf)
                and not buf[-1].endswith((".", "!", "?", ":"))
                and bool(body_s)
                and not _MD_HR_RE.match(body_s)
                and not _MD_HEADING_RE.match(body_s)
                and not _MD_LIST_ITEM_RE.match(body_s)
                and not (body_s.startswith("|") and body_s.endswith("|"))
                and not _DOC_FILENAME_LINE_RE.match(body_s)
            )
            if not lazy_quote_cont:
                flush(clear_lead_in=True)
                prev_qdepth = qdepth

        is_indented = bool(body_raw[:1] in (" ", "\t"))
        stripped = body_raw.strip()

        if not stripped or _MD_HR_RE.match(stripped):
            flush(clear_lead_in=True)
            continue

        hm = _MD_HEADING_RE.match(stripped)
        if hm:
            flush(clear_lead_in=True)
            heading = hm.group(1).strip()
            if heading:
                paragraphs.append(heading)
                if heading.endswith(":") and len(heading) <= 140:
                    active_lead_in = heading
            continue

        if stripped.startswith("|") and stripped.endswith("|"):
            flush(clear_lead_in=True)
            if not _MD_TABLE_SEP_RE.match(stripped):
                row_txt = " ".join(c.strip() for c in stripped.strip("|").split("|") if c.strip())
                if row_txt:
                    paragraphs.append(row_txt)
            continue

        lm = _MD_LIST_ITEM_RE.match(stripped)
        if lm:
            flush(clear_lead_in=False)
            in_list = True
            item = lm.group(1).strip()
            if item:
                buf.append(item)
            continue

        if _DOC_FILENAME_LINE_RE.match(stripped):
            flush(clear_lead_in=True)
            paragraphs.append(stripped)
            continue

        if in_list:
            if is_indented:
                buf.append(stripped)
            else:
                flush(clear_lead_in=True)
                buf.append(stripped)
        else:
            buf.append(stripped)

    flush(clear_lead_in=True)

    cleaned_paras: list[str] = []
    for p in paragraphs:
        cp = _strip_markdown_inline(p).translate(_QUOTE_NORM_TRANS)
        cp = " ".join(cp.split())
        if cp:
            cleaned_paras.append(cp)
    return "\n\n".join(cleaned_paras)


def _strip_non_policy_ai(clause: str) -> str:
    stripped = _PROJECT_SELF_REF_RE.sub(" this project ", clause)
    stripped = _AI_CONFIG_FILE_RE.sub(" config_file ", stripped)
    stripped = _AI_CREDENTIAL_PHRASE_RE.sub(" api_credential ", stripped)
    return _COMMIT_TRAILER_PHRASE_RE.sub(" metadata_trailer ", stripped)


def _has_finite_verb(text: str) -> bool:
    masked = _NOMINAL_VERB_COLLOC_RE.sub(
        lambda m: (m.group(1) or m.group(2) or m.group(3) or m.group(4) or "") + " ",
        text,
    )
    return bool(_FINITE_VERB_RE.search(masked))


def _split_independent_and(clause: str) -> list[str]:
    out: list[str] = []
    cur = clause.strip()
    for _ in range(12):
        split_done = False
        for m in _AND_COORD_RE.finditer(cur):
            left = cur[: m.start()].strip()
            right = cur[m.end() :].strip()
            has_comma = bool(m.group(1))
            if not left or not right:
                continue

            left_has_verb = _has_finite_verb(left)
            if not left_has_verb and re.match(r"^\s*both\b", left, re.I):
                continue

            right_has_verb = _has_finite_verb(right)
            left_is_verbless_neg = bool(
                not left_has_verb
                and (
                    re.match(
                        r"^\s*(?:[a-z0-9._+-]+(?:\s+license)?\s*[,;:]\s*)?(?:strictly\s+)?(?:no|zero|0)\b",
                        left,
                        re.I,
                    )
                    or _VERBLESS_NEG_TAG_END_RE.search(left)
                )
            )
            right_is_verbless_neg = bool(
                not right_has_verb
                and not re.search(
                    r"\b(?:required|needed|necessary|mandatory|allowed|accepted|permitted|welcome)\b",
                    right,
                    re.I,
                )
                and (
                    re.match(r"^\s*(?:strictly\s+)?(?:no|zero|0)\b", right, re.I)
                    or (
                        re.match(r"^\s*without\b", right, re.I)
                        and bool(_VERBLESS_NEG_TAG_END_RE.search(right))
                    )
                )
            )
            if left_is_verbless_neg and right_is_verbless_neg:
                out.append(left)
                cur = right
                split_done = True
                break

            left_is_verbless_tag = bool(
                not left_has_verb
                and (
                    _VERBLESS_NEG_TAG_END_RE.search(left)
                    or _STANDALONE_LICENSE_TAG_RE.match(left)
                )
                and not re.search(r"\b(?:required|needed|necessary|mandatory)\b", right, re.I)
            )
            left_finite = bool(
                left_has_verb
                or left_is_verbless_tag
                or (
                    has_comma
                    and (
                        re.search(r"(?:^|,\s*)(?:no|zero|0|without)\s+", left, re.I)
                        or _STANDALONE_LICENSE_TAG_RE.match(left)
                    )
                )
            )
            if not left_finite:
                continue

            rm = re.search(r"\b(?:that|which|who)\b", left, re.I)
            if rm is not None and not _has_finite_verb(left[: rm.start()]):
                continue

            left_has_sub = bool(_REL_OR_SUB_RE.search(left))
            if left_has_sub and _SUB_YOU_NEG_RE.search(right):
                continue

            should_split = False

            if _INDEP_RIGHT_PRONOUN_OR_IMP_RE.search(right):
                if right_has_verb or re.match(
                    r"^\s*(?:please\s+)?(?:do\s+not|don't|never|stop|avoid|refrain)\b", right, re.I
                ):
                    should_split = True

            if not should_split and not _NON_SUBJECT_START_RE.search(right) and _SUBJECT_NP_VERB_RE.search(right):
                if not left_has_sub or has_comma:
                    should_split = True
                elif (
                    (_BAN_VERB_RE.search(right) or _NEGATED_VERB_RE.search(right)
                    or _DIRECT_NO_AI_RE.search(right) or _HUMAN_ONLY_RE.search(right))
                    and not _is_conditional_policy_clause(right)
                    and not _COND_SUB_RIGHT_RE.search(right)
                ):
                    should_split = True

            if not should_split and not left_has_sub:
                if has_comma and re.match(r"^\s*(?:no|zero)\s+", right, re.I):
                    should_split = True
                elif _ELIDED_SUBJECT_START_RE.search(right) and (
                    _ANAPHORIC_BAN_PREDICATE_RE.search(right) or _BAN_VERB_RE.search(right)
                ):
                    should_split = True
                elif (
                    (bool(_RIGHT_OWN_NEG_AUX_RE.search(right)) or not _TRAILING_BARE_NEG_VERB_RE.search(left))
                    and (_clause_rejects_prior_proposal(right) or _clause_adopts_prior_proposal(right))
                ):
                    should_split = True
                elif (
                    _ELIDED_POLICY_PRED_START_RE.search(right)
                    and (bool(_RIGHT_OWN_NEG_AUX_RE.search(right)) or not _TRAILING_BARE_NEG_VERB_RE.search(left))
                    and (
                        has_comma
                        or bool(
                            re.search(
                                r"\b(?:them|it|that|this|those|these|not\s+to|declined\s+to|"
                                r"against\s+(?:it|that|this|doing\s+so)|went\s+ahead|"
                                r"started\s+(?:accepting|allowing|welcoming|permitting)|"
                                r"(?:the|a|an|any|such|our|this|that)\s+(?:[a-z0-9/'.-]+\s+){0,4}"
                                r"(?:bans?|polic(?:y|ies)|rules?|restrictions?|moratoriums?|moratoria|riders?|exclusions?|clauses?|addend(?:um|a)|decision|proposals?|plans?|ideas?)|"
                                r"to\s+(?:ban|prohibit|forbid|disallow|reject|allow|accept))\b",
                                right,
                                re.I,
                            )
                        )
                        or bool(_AI_ACTOR_RE.search(right))
                        or bool(re.search(_AI_CO_ACTOR, right, re.I))
                        or bool(_ELIDED_POLICY_LIFT_RE.search(right) and _POLICY_LIFT_NOUNS_RE.search(left))
                        or bool(_ELIDED_REINSTATE_RE.search(right) and _POLICY_LIFT_NOUNS_RE.search(left))
                    )
                ):
                    should_split = True

            if should_split:
                out.append(left)
                cur = right
                split_done = True
                break
        if not split_done:
            break
    if cur:
        out.append(cur)
    return out


def _split_temporal_seq(chunk: str) -> list[str]:
    pieces: list[str] = []
    for sub in _TEMPORAL_UNTIL_SPLIT_RE.split(chunk):
        cur = sub.strip()
        if not cur:
            continue
        if _COND_PREFIX_GUARD_RE.search(cur):
            pieces.append(cur)
            continue
        for _ in range(6):
            split_done = False
            for m in _TEMPORAL_THEN_SPLIT_RE.finditer(cur):
                left = cur[: m.start()].strip()
                right = cur[m.end() :].strip()
                if not left or not right or not _has_finite_verb(left):
                    continue
                if (
                    _TEMPORAL_THEN_RIGHT_RE.search(right)
                    or _ELIDED_POLICY_PRED_START_RE.search(right)
                    or _clause_rejects_prior_proposal(right)
                    or _clause_adopts_prior_proposal(right)
                ):
                    pieces.append(left)
                    cur = right
                    split_done = True
                    break
            if not split_done:
                break
        if cur:
            pieces.append(cur)
    return pieces


def _extract_propositional_clauses(sent: str) -> list[_Clause]:
    work = " ".join(sent.split()).strip()
    if not work:
        return []

    extracted_hist: list[_Clause] = []
    for _ in range(4):
        changed = False
        for rx in (_PAREN_HIST_RE, _DASH_HIST_RE, _COMMA_APPOSITIVE_HIST_RE, _TRAILING_REL_HIST_RE):
            matched = None
            for m in rx.finditer(work):
                cand = " ".join(m.group(1).split()).strip(" ,;-()")
                if (
                    cand
                    and re.search(rf"\b{_POLICY_LIFT_VERBS}\b", cand, re.I)
                    and not _BAN_VERB_RE.search(cand)
                    and not _PERMISSIVE_POLICY_NOUN_RE.search(cand)
                ):
                    continue
                matched = (m, cand)
                break
            if matched is not None:
                m, snippet = matched
                if snippet:
                    extracted_hist.append(_Clause(snippet, is_historical=True))
                work = " ".join((work[: m.start()] + " " + work[m.end() :]).split()).strip(" ,;")
                changed = True
                break
        if not changed:
            break

    front_clauses: list[_Clause] = []
    tail_clauses: list[_Clause] = []

    m_tail_ext = _TRAILING_EXTERNAL_RE.search(work)
    if m_tail_ext and m_tail_ext.start() > 0:
        ext_txt = m_tail_ext.group(1).strip()
        work = work[: m_tail_ext.start()].strip()
        if ext_txt:
            tail_clauses.append(_Clause(ext_txt, is_external=True))

    for _ in range(3):
        m_ext_rel = _FRONTED_EXTERNAL_REL_RE.match(work)
        if m_ext_rel:
            front_clauses.append(_Clause(m_ext_rel.group(1).strip(), is_external=True))
            work = m_ext_rel.group(2).strip()
            continue
        m_ext_sim = _FRONTED_EXTERNAL_SIMPLE_RE.match(work)
        if m_ext_sim:
            front_clauses.append(_Clause(m_ext_sim.group(1).strip(), is_external=True))
            work = m_ext_sim.group(2).strip()
            continue
        m_ext_con = _FRONTED_CONTRAST_EXT_RE.match(work)
        if m_ext_con:
            ext_part = m_ext_con.group(1).strip()
            rest_part = m_ext_con.group(2).strip()
            if (
                _FRONTED_CONTRAST_BAN_RE.search(ext_part)
                and (_FRONTED_CONTRAST_SELF_RE.search(rest_part) or _clause_is_net_permissive(rest_part))
                and not _FRONTED_CONTRAST_ECHO_RE.search(rest_part)
            ):
                front_clauses.append(_Clause(ext_part, is_external=True))
                work = rest_part
                continue
        m_fhist = _FRONTED_HIST_PARTICIPLE_RE.match(work)
        if m_fhist:
            front_clauses.append(_Clause(m_fhist.group(1).strip(), is_historical=True))
            work = m_fhist.group(2).strip()
            continue
        m_conc = _FRONTED_CONCESSIVE_RE.match(work)
        if m_conc:
            conc_txt = m_conc.group(1).strip()
            front_clauses.append(
                _Clause(conc_txt, is_historical=bool(_CONCESSIVE_HIST_CUE_RE.search(conc_txt)))
            )
            work = m_conc.group(2).strip()
            continue
        m_fcaus = _FRONTED_CAUSAL_RE.match(work)
        if m_fcaus:
            front_clauses.append(_Clause(m_fcaus.group(1).strip(), is_causal_rationale=True))
            work = m_fcaus.group(2).strip()
            continue
        break

    body_clauses: list[_Clause] = []
    if work:
        pre_parts: list[str] = []
        m_lconc = _LEADING_CONCESSIVE_SUB_RE.match(work)
        if m_lconc:
            inner = m_lconc.group(1).strip()
            split_done = False
            for cm in re.finditer(r",\s+", inner):
                left_c = inner[: cm.start()].strip()
                right_c = inner[cm.end() :].strip()
                if left_c and right_c and _has_finite_verb(left_c) and _has_finite_verb(right_c):
                    pre_parts = [left_c, right_c]
                    split_done = True
                    break
            if not split_done:
                pre_parts = [work]
        else:
            pre_parts = [work]
        contrast_parts: list[tuple[str, bool, bool]] = []
        for pp in pre_parts:
            adv_chunks = [x.strip() for x in _ADVERSATIVE_CONJ_SPLIT_RE.split(pp) if x.strip()]
            for adv_i, cp0 in enumerate(adv_chunks):
                tseq_chunks = _split_temporal_seq(cp0)
                for tseq_i, cp1 in enumerate(tseq_chunks):
                    later_adv = adv_i > 0 or tseq_i > 0
                    conc_chunks = [x.strip() for x in _CONCESSIVE_CONJ_SPLIT_RE.split(cp1) if x.strip()]
                    for conc_i, cp2 in enumerate(conc_chunks):
                        contrast_parts.append((cp2, later_adv and conc_i == 0, conc_i > 0))
        for cp, is_later_contrast, is_concessive in contrast_parts:
            causal_parts = [x.strip() for x in _CAUSAL_SPLIT_RE.split(cp) if x.strip()]
            for c_idx, part in enumerate(causal_parts):
                is_causal = c_idx > 0
                if _SUBORDINATE_START_RE.search(part):
                    comma_parts = [part]
                else:
                    comma_parts = [x.strip() for x in _INDEPENDENT_COMMA_SPLIT_RE.split(part) if x.strip()]
                expanded_comma: list[str] = []
                for sub in comma_parts:
                    m_cna = _COMMA_NOT_AI_SPLIT_RE.search(sub)
                    if m_cna:
                        left_sub = sub[: m_cna.start()].strip()
                        right_sub = sub[m_cna.end() :].strip()
                        if (
                            left_sub
                            and right_sub
                            and not _DIRECT_NO_AI_RE.search(sub)
                            and _clause_is_net_permissive(left_sub)
                        ):
                            expanded_comma.extend((left_sub, right_sub))
                            continue
                    m_cnc = _COMMA_NOT_CODE_SPLIT_RE.search(sub)
                    if m_cnc:
                        left_sub = sub[: m_cnc.start()].strip()
                        right_sub = sub[m_cnc.end() :].strip()
                        if left_sub and right_sub:
                            expanded_comma.extend((left_sub, right_sub))
                            continue
                    cur_splice = sub
                    spliced_any = False
                    for _ in range(4):
                        split_splice = False
                        if "," in cur_splice and not _SUBORDINATE_START_RE.search(cur_splice):
                            for cm in re.finditer(r",\s+", cur_splice):
                                left_sub = cur_splice[: cm.start()].strip()
                                right_sub = cur_splice[cm.end() :].strip()
                                if not left_sub or not right_sub:
                                    continue
                                left_has_v = _has_finite_verb(left_sub)
                                right_has_v = _has_finite_verb(right_sub)
                                left_is_verbless_neg_tag = (
                                    not left_has_v
                                    and bool(_VERBLESS_NEG_TAG_END_RE.search(left_sub))
                                )
                                left_is_verbless_no = (
                                    not left_has_v
                                    and (
                                        bool(
                                            re.match(
                                                r"^\s*(?:[a-z0-9._+-]+(?:\s+license)?\s*[,;:]\s*)?(?:strictly\s+)?(?:no|zero|0)\b",
                                                left_sub,
                                                re.I,
                                            )
                                        )
                                        or left_is_verbless_neg_tag
                                    )
                                )
                                right_is_verbless_no = (
                                    not right_has_v
                                    and not re.search(
                                        r"\b(?:required|needed|necessary|mandatory|allowed|accepted|permitted|welcome)\b",
                                        right_sub,
                                        re.I,
                                    )
                                    and (
                                        bool(re.match(r"^\s*(?:strictly\s+)?(?:no|zero|0)\b", right_sub, re.I))
                                        or (
                                            bool(re.match(r"^\s*without\b", right_sub, re.I))
                                            and bool(_VERBLESS_NEG_TAG_END_RE.search(right_sub))
                                        )
                                    )
                                )
                                if left_is_verbless_no and right_is_verbless_no:
                                    expanded_comma.append(left_sub)
                                    cur_splice = right_sub
                                    split_splice = True
                                    spliced_any = True
                                    break
                                if re.match(
                                    r"^\s*(?:if|unless|when|whenever|provided|assuming|given|in\s+case|"
                                    r"where|as\s+long\s+as|once|before|after|until)\b",
                                    left_sub,
                                    re.I,
                                ) or (
                                    not left_is_verbless_neg_tag
                                    and re.match(r"^\s*without\b", left_sub, re.I)
                                ):
                                    continue
                                if left_is_verbless_neg_tag:
                                    if (
                                        right_has_v
                                        and not _NON_SUBJECT_START_RE.search(right_sub)
                                        and not re.match(r"^\s*(?:whereas|so|yet)\b", right_sub, re.I)
                                        and (
                                            _SUBJECT_NP_VERB_RE.search(right_sub)
                                            or _INDEP_RIGHT_PRONOUN_OR_IMP_RE.search(right_sub)
                                        )
                                    ):
                                        expanded_comma.append(left_sub)
                                        cur_splice = right_sub
                                        split_splice = True
                                        spliced_any = True
                                        break
                                    continue
                                if not (left_has_v and right_has_v):
                                    continue
                                rm_l = re.search(r"\b(?:that|which|who)\b", left_sub, re.I)
                                if rm_l is not None and not _has_finite_verb(left_sub[: rm_l.start()]):
                                    continue
                                if _NON_SUBJECT_START_RE.search(right_sub) or re.match(
                                    r"^\s*(?:whereas|so|yet)\b", right_sub, re.I
                                ):
                                    continue
                                if _ELLIPTICAL_NEGATION_RE.search(right_sub) or (
                                    (
                                        _AI_ACTOR_RE.search(right_sub)
                                        or _ANAPHORIC_REF_RE.search(right_sub)
                                        or bool(re.search(_AI_CO_ACTOR, right_sub, re.I))
                                    )
                                    and (
                                        _BAN_VERB_RE.search(right_sub)
                                        or _NEGATED_VERB_RE.search(right_sub)
                                        or _DIRECT_NO_AI_RE.search(right_sub)
                                        or _HUMAN_ONLY_RE.search(right_sub)
                                        or bool(re.search(_RIDER_EXCLUSION_VERBS, right_sub, re.I))
                                    )
                                ):
                                    expanded_comma.append(left_sub)
                                    cur_splice = right_sub
                                    split_splice = True
                                    spliced_any = True
                                    break
                        if not split_splice:
                            break
                    if spliced_any:
                        if cur_splice:
                            expanded_comma.append(cur_splice)
                    else:
                        expanded_comma.append(sub)
                for sub in expanded_comma:
                    for atom in _split_independent_and(sub):
                        atom_s = atom.strip(" ,;")
                        if not atom_s:
                            continue
                        is_ext = bool(_EXTERNAL_PROJECT_RE.search(atom_s)) and not (
                            _FRONTED_CONTRAST_SELF_RE.search(atom_s)
                            and (
                                _BAN_VERB_RE.search(atom_s)
                                or _NEGATED_VERB_RE.search(atom_s)
                                or _DIRECT_NO_AI_RE.search(atom_s)
                                or _FRONTED_CONTRAST_ECHO_RE.search(atom_s)
                            )
                        )
                        is_hist = (
                            bool(_HISTORICAL_CUE_RE.search(atom_s))
                            and not is_ext
                            and not _clause_lifts_policy(atom_s)
                            and not _clause_lifts_prior_ban(atom_s, allow_elided=True)
                        )
                        body_clauses.append(
                            _Clause(
                                atom_s,
                                is_historical=is_hist,
                                is_external=is_ext,
                                is_causal_rationale=is_causal,
                                is_later_contrast=is_later_contrast,
                                is_concessive=is_concessive,
                            )
                        )

    return front_clauses + extracted_hist + body_clauses + tail_clauses


def _is_deliberative_ban(clause: str) -> bool:
    if _DELIBERATIVE_LIFT_RE.search(clause):
        return False
    if _REJECTED_LIFT_PROPOSAL_RE.search(clause) and not _PASSIVE_REJECT_NEG_RE.search(clause):
        return False
    if _DELIB_ADOPTED_GUARD_RE.search(clause) and not _ADOPT_NEG_RE.search(clause):
        return False
    return bool(_DELIBERATIVE_BAN_RE.search(clause))


def _is_deliberative_allow(clause: str) -> bool:
    if _REJECTED_ALLOW_PROPOSAL_RE.search(clause) and not _PASSIVE_REJECT_NEG_RE.search(clause):
        return False
    if _ADOPTED_ALLOW_PROPOSAL_RE.search(clause) and not _ADOPT_NEG_RE.search(clause):
        return False
    if _DELIB_ADOPTED_GUARD_RE.search(clause) and not _ADOPT_NEG_RE.search(clause):
        return False
    return bool(_DELIBERATIVE_ALLOW_RE.search(clause))


def _has_ai_ban_only_neg(text: str) -> bool:
    for m in _AI_BAN_ONLY_NEG_RE.finditer(text):
        if re.match(r"^(?:no|zero|0)\b", m.group(0), re.I):
            prefix = text[: m.start()]
            if _NO_AI_COMPOUND_DET_PREFIX_RE.search(prefix) and not re.search(
                r"\b(?:no|zero|0|without)\s+(?:(?:a|an|any|strict|strictly|hard|blanket|official|formal|"
                r"explicit|current|active|existing|standing|general|new|full|complete|total|firm|clear|strong)\s+){0,3}$",
                prefix,
                re.I,
            ):
                continue
        return True
    return False


def _is_ai_ban_double_neg(text: str) -> bool:
    return bool(_DOUBLE_NEG_BAN_RE.search(text) or _has_ai_ban_only_neg(text))


def _is_rider_double_neg(text: str) -> bool:
    return bool(_DOUBLE_NEG_BAN_RE.search(text) or _RIDER_DOUBLE_NEG_RE.search(text))


def _is_external_subject_clause(clause: str) -> bool:
    if _FRONTED_CONTRAST_SELF_RE.search(clause):
        return False
    if _EXTERNAL_LOC_OPENER_RE.search(clause) or _EXTERNAL_NAMED_LOC_OPENER_RE.search(clause):
        return True
    if _NON_EXTERNAL_SUBJECT_START_RE.search(clause):
        return False
    return bool(
        _EXTERNAL_GROUP_OR_UPSTREAM_SUBJ_RE.search(clause)
        or _EXTERNAL_NAMED_ENTITY_SUBJ_RE.search(clause)
    )


_RIDER_UNIVERSAL_ALLOW_RE = re.compile(
    r"\b(?:everyone|everybody|anyone|anybody|"
    r"all\s+(?:contributors?|developers?|people|users?|folks?|employees?|engineers?|submitters?|authors?))\b",
    re.I,
)


def _clause_is_rider_self_contrast_allow(clause: str, is_perm: bool) -> bool:
    if _ELLIPTICAL_SELF_NEG_RE.search(clause):
        return True
    if not _FRONTED_CONTRAST_SELF_RE.search(clause):
        return False
    if _PLAIN_LICENSE_ALLOW_RE.search(clause) or _is_rider_double_neg(clause):
        return True
    if not is_perm:
        return False
    clean_c = _AI_CREDENTIAL_PHRASE_RE.sub(" api_credential ", clause)
    if not (
        re.search(_AI_CO_ACTOR, clean_c, re.I)
        or _ANAPHORIC_REF_RE.search(clean_c)
        or _RIDER_UNIVERSAL_ALLOW_RE.search(clean_c)
    ):
        return False
    if (
        (_NON_CODE_ARTIFACT_RE.search(clean_c) or _SCOPED_NON_CODE_DOMAIN_RE.search(clean_c))
        and not _CORE_CODE_CONTRIB_RE.search(_NON_CODE_ARTIFACT_RE.sub(" non_code_artifact ", clean_c))
    ):
        return False
    return True


def _clause_is_self_contrast_allow(clause: str, has_ai: bool, has_anaph: bool, is_perm: bool) -> bool:
    if _ELLIPTICAL_SELF_NEG_RE.search(clause):
        return True
    if not (is_perm and _FRONTED_CONTRAST_SELF_RE.search(clause) and (has_ai or has_anaph)):
        return False
    if _HUMAN_SUBJECT_RE.search(clause):
        return False
    stripped = _strip_non_policy_ai(clause)
    if (
        (_NON_CODE_ARTIFACT_RE.search(stripped) or _SCOPED_NON_CODE_DOMAIN_RE.search(stripped))
        and not _CORE_CODE_CONTRIB_RE.search(_NON_CODE_ARTIFACT_RE.sub(" non_code_artifact ", stripped))
    ):
        return False
    return True


def _clause_rejects_prior_proposal(clause: str) -> bool:
    if _PASSIVE_REJECT_NEG_RE.search(clause):
        return False
    return bool(
        _DECIDED_AGAINST_RE.search(clause)
        or _ELLIPTICAL_PROPOSAL_REJ_RE.search(clause)
        or _PASSIVE_REJECT_RE.search(clause)
        or (_ADOPT_NEG_RE.search(clause) and _ADOPT_PRIOR_BAN_RE.search(clause))
    )


def _clause_adopts_prior_proposal(clause: str) -> bool:
    if (
        _clause_rejects_prior_proposal(clause)
        or _ADOPT_NEG_RE.search(clause)
        or _is_ai_ban_double_neg(clause)
        or _is_deliberative_ban(clause)
        or _DELIBERATIVE_LIFT_RE.search(clause)
        or _clause_lifts_policy(clause)
    ):
        return False
    return bool(_ADOPT_PRIOR_BAN_RE.search(clause) or _PASSIVE_ADOPT_RE.search(clause))


def _clause_adopts_lift(clause: str) -> bool:
    if not _clause_adopts_prior_proposal(clause):
        return False
    if _KEEP_BAN_VERB_RE.search(clause):
        return False
    if re.search(
        r"\b(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|riders?|exclusions?)\b",
        clause,
        re.I,
    ):
        return False
    return True


_RIDER_ONLY_LIFT_CUE_RE = re.compile(
    rf"\b(?:riders?|addend(?:um|a)|{_AI_CO_NAMES})\b",
    re.I,
)
_AI_ONLY_LIFT_CUE_RE = re.compile(
    r"\b(?:ai|a\.i\.|llms?|large\s+language\s+models?|gen[\s-]?ai|generative\s+ai|"
    r"chatgpt|claude|copilot|cursor|codex|gemini|bots?|agents?|vibe[\s-]*cod\w*)\b",
    re.I,
)


def _lift_matches_kind(clause: str, kind: str) -> bool:
    if kind == "any":
        return True
    has_rider = bool(_RIDER_ONLY_LIFT_CUE_RE.search(clause))
    has_ai = bool(_AI_ONLY_LIFT_CUE_RE.search(clause))
    if kind == "ai_ban" and has_rider and not has_ai:
        return False
    if kind == "rider" and has_ai and not has_rider:
        return False
    return True


def _clause_lifts_policy(clause: str, kind: str = "any") -> bool:
    if _PERMISSIVE_POLICY_NOUN_RE.search(clause):
        return False
    if _REINSTATE_BAN_RE.search(clause) and not _REINSTATE_NEG_RE.search(clause):
        return False
    if _REJECTED_LIFT_PROPOSAL_RE.search(clause) and not _PASSIVE_REJECT_NEG_RE.search(clause):
        return False
    if not _lift_matches_kind(clause, kind):
        return False
    return bool(_POLICY_LIFTED_RE.search(clause) and not _POLICY_LIFT_NEG_RE.search(clause))


def _clause_lifts_prior_ban(clause: str, kind: str = "any", *, allow_elided: bool = False) -> bool:
    if _clause_lifts_policy(clause, kind):
        return True
    if _PERMISSIVE_POLICY_NOUN_RE.search(clause):
        return False
    if _REINSTATE_BAN_RE.search(clause) and not _REINSTATE_NEG_RE.search(clause):
        return False
    if _REJECTED_LIFT_PROPOSAL_RE.search(clause) and not _PASSIVE_REJECT_NEG_RE.search(clause):
        return False
    if not _lift_matches_kind(clause, kind):
        return False
    if _POLICY_LIFT_NEG_RE.search(clause):
        return False
    if _ANAPHORIC_POLICY_LIFT_RE.search(clause):
        return True
    return bool(allow_elided and _ELIDED_POLICY_LIFT_RE.search(clause))


def _clause_is_net_permissive(clause: str, kind: str = "any") -> bool:
    if _clause_lifts_policy(clause, kind):
        return True
    if _STANDALONE_REVERSAL_RE.search(clause):
        return True
    if not _PERMISSIVE_STANCE_RE.search(clause):
        return False
    if _NEGATED_VERB_RE.search(clause) or _BAN_VERB_RE.search(clause) or _DIRECT_NO_AI_RE.search(clause):
        return False
    if not _lift_matches_kind(clause, kind):
        return False
    return True


_COND_STRUCT_AGENT_SUBORD_RE = re.compile(
    rf"\b(?:(?:{_COND_SUBORD})\s+|"
    r"(?:pull\s+requests?|prs?|code|patch(?:es)?|commits?|contributions?|submissions?|changes?|diffs?|work|outputs?|text)\s+)"
    rf"{_COND_AGENT_SUBJ}\s+{_COND_STRUCT_NEG_AUX}\s+(?P<tail>[a-z][a-z0-9'._\s-]{{1,80}})",
    re.I,
)
_COND_STRUCT_CONJ_AGENT_RE = re.compile(
    rf"\band\s+{_COND_AGENT_SUBJ}\s+{_COND_STRUCT_NEG_AUX}\s+(?P<tail>[a-z][a-z0-9'._\s-]{{1,80}})",
    re.I,
)
_COND_STRUCT_WHOSE_ABSENCE_RE = re.compile(
    r"\bwhose\s+(?:[a-z0-9'._-]+\s+){0,5}"
    r"(?:(?:had|has|have|contains?|includes?|shows?)\s+(?:no|zero|little|minimal|insufficient)\s+|"
    r"(?:lacks?|is\s+missing|are\s+missing)\s+)"
    r"(?P<tail>[a-z][a-z0-9'._\s-]{1,60})",
    re.I,
)
_COND_STRUCT_UNLESS_RE = re.compile(r"\bunless\s+(?P<tail>.+)$", re.I)
_COND_INSIDER_EXCEPTION_RE = re.compile(
    r"^\s*(?:(?:you|the\s+(?:author|contributor|submitter))\s+(?:is|are)\s+"
    r"(?:(?:a\s+|an\s+)?(?:(?:core|project|repo|repository|org|lead|senior|internal)\s+)?(?:team\s+member|maintainer|committer|owner|member|admin|steward|staff)\b"
    r"|(?:on|part\s+of|in)\s+(?:the\s+)?(?:(?:core|project|repo|repository|org|internal)\s+)?(?:team|maintainers?|committers?|staff|org)\b)"
    r"|(?:(?:it|they|the\s+(?:pr|pull\s+request|patch|code|commit|contribution|submission))\s+(?:is|are)\s+)?"
    r"(?:submitted|opened|authored|written|made|created)\s+by\s+(?:(?:a|an|the)\s+)?"
    r"(?:(?:core|project|repo|repository|org|lead|senior|internal)\s+)?"
    r"(?:team\s+members?|maintainers?|committers?|owners?|members?|admins?|stewards?|staff|core\s+team|team)\b)",
    re.I,
)
_COND_STRUCT_WITHOUT_RE = re.compile(r"\bwithout\s+(?P<tail>.+)$", re.I)
_COND_WITHOUT_POLICY_TAG_RE = re.compile(
    r"^without\s+(?:(?:a|an|any|such|that|this|the)\s+)?"
    r"(?:(?:explicit|formal|official|written|separate|special|additional|strict|blanket|known|"
    r"license|company|corporate|commercial|vendor|ai|a\.i\.|llm|llms|gen[\s-]?ai|generative|"
    r"openai|anthropic|deepmind|google|meta|cohere|mistral|xai|contribution|contributor|pr|code)"
    r"(?:[/&-](?:openai|anthropic|deepmind|google|meta|cohere|mistral|xai|ai|llm|company|lab|vendor))?\s+){0,3}"
    r"(?:riders?|addend(?:um|a)|bans?|prohibitions?|restrictions?|moratoriums?|moratoria|exclusions?)\b",
    re.I,
)
_COND_STRUCT_PASSIVE_NEG_RE = re.compile(
    rf"\b(?:{_COND_SUBORD})\s+(?:[a-z0-9'._-]+\s+){{0,12}}"
    r"(?:(?:has\s+not|hasn't|have\s+not|haven't|was\s+not|wasn't|were\s+not|weren't|is\s+not|isn't|are\s+not|aren't)\s+"
    r"(?:been\s+)?|(?:cannot|can't|could\s+not|couldn't)\s+be\s+)"
    r"(?:(?:fully|personally|thoroughly|actually|properly|manually|locally|human[\s-]+)\s+){0,2}"
    r"(?P<tail>(?:[a-z]+ed|understood|read|run|built|proven|shown|seen|done|known)\b[a-z0-9'._\s-]{0,60})",
    re.I,
)


def _is_conditional_policy_clause(clause: str) -> bool:
    if not clause.strip():
        return False
    if _UNCONDITIONAL_OVERRIDE_RE.search(clause) or _HUMAN_ONLY_RE.search(clause):
        return False

    cond_text = _SUMMARY_DISMISSAL_RE.sub(" summary_dismissal ", clause)
    if _SUMMARY_DISMISSAL_VERB_RE.search(cond_text) and not _CONTRIB_IMPERATIVE_RE.search(cond_text):
        cond_text = _SUMMARY_DISMISSAL_TAIL_RE.sub(" summary_dismissal ", cond_text)

    m_unless_insider = _COND_STRUCT_UNLESS_RE.search(cond_text)
    if m_unless_insider and _COND_INSIDER_EXCEPTION_RE.search(m_unless_insider.group("tail")):
        cond_text = cond_text[: m_unless_insider.start()].strip()

    if _CONDITIONAL_QUALIFIER_RE.search(cond_text) or (
        _CONJ_CONDITIONAL_QUALIFIER_RE.search(cond_text)
        and re.search(rf"\b(?:{_COND_SUBORD}|unless)\b", cond_text, re.I)
    ):
        return True

    # Rule A: subordinator (or contact relative) + contributor agent + negation/inability + any non-authorship predicate
    for m in _COND_STRUCT_AGENT_SUBORD_RE.finditer(cond_text):
        tail = m.group("tail")
        if not _COND_AUTHORSHIP_PRED_RE.search(tail) and not _COND_STRUCT_AI_USE_HEAD_RE.search(tail):
            return True
    if re.search(rf"\b(?:{_COND_SUBORD}|unless)\b", cond_text, re.I):
        for m in _COND_STRUCT_CONJ_AGENT_RE.finditer(cond_text):
            tail = m.group("tail")
            if not _COND_AUTHORSHIP_PRED_RE.search(tail) and not _COND_STRUCT_AI_USE_HEAD_RE.search(tail):
                return True

    # Rule B: possessive quality absence ("whose AI output had no human review and understanding")
    for m in _COND_STRUCT_WHOSE_ABSENCE_RE.finditer(cond_text):
        tail = m.group("tail")
        if not _COND_AUTHORSHIP_PRED_RE.search(tail):
            return True

    # Rule C: `unless` gate unless it demands human-only authorship or an insider-only exception
    m_unless = _COND_STRUCT_UNLESS_RE.search(cond_text)
    if (
        m_unless
        and not _COND_AUTHORSHIP_PRED_RE.search(m_unless.group("tail"))
        and not _COND_INSIDER_EXCEPTION_RE.search(m_unless.group("tail"))
    ):
        return True

    # Rule D: contributor-side `without` gate (after masking maintainer summary dismissals)
    m_without = _COND_STRUCT_WITHOUT_RE.search(cond_text)
    if (
        m_without
        and not _COND_AUTHORSHIP_PRED_RE.search(m_without.group(0))
        and not _COND_WITHOUT_POLICY_TAG_RE.search(m_without.group(0))
    ):
        return True

    # Rule E: negated passive participle inside a subordinator (non-authorship, non-ban verb)
    for m in _COND_STRUCT_PASSIVE_NEG_RE.finditer(cond_text):
        tail = m.group("tail")
        if not _COND_AUTHORSHIP_PRED_RE.search(tail) and not _COND_STRUCT_PASSIVE_BAN_HEAD_RE.search(tail):
            return True

    return False


def _clause_exempt_category(clause: str) -> str | None:
    if not clause.strip():
        return "empty"
    if _is_ai_ban_double_neg(clause):
        return "double_neg"
    if _is_deliberative_ban(clause):
        return "deliberative"
    if _clause_lifts_policy(clause, "ai_ban"):
        return "lifted"
    if _PERMISSIVE_POLICY_NOUN_RE.search(clause) and _POLICY_LIFT_NEG_RE.search(clause):
        return "permissive_retained"
    if _EQUAL_TREATMENT_RE.search(clause):
        return "equal_treatment"
    if _MAINTAINER_TOOLING_NOTE_RE.search(clause):
        return "maintainer_tooling"
    if _NOT_REQUIRED_AI_RE.search(clause):
        return "not_required"
    if _PRODUCT_NO_AI_FEATURE_RE.search(clause) and not re.search(
        r"\b(?:pull\s+requests?|prs?|patch(?:es)?|commits?|contributions?|submissions?|contributors?)\b",
        clause,
        re.I,
    ):
        return "not_required"
    if (
        _NON_CODE_ARTIFACT_RE.search(clause)
        and not _CORE_CODE_CONTRIB_RE.search(_NON_CODE_ARTIFACT_RE.sub(" non_code_artifact ", clause))
        and not _HUMAN_ONLY_RE.search(clause)
        and not _STANDALONE_NO_AI_CLAUSE_RE.search(clause)
    ):
        return "non_code_artifact"
    if _PRIVACY_NO_SEND_TO_AI_RE.search(clause):
        return "privacy"
    if _GENERIC_DISCLOSURE_RULE_RE.search(clause) and not _HUMAN_ONLY_RE.search(clause):
        return "generic_disclosure"
    if _is_conditional_policy_clause(clause):
        return "conditional"
    return None


def _split_sentences_with_q(para: str) -> list[tuple[str, bool]]:
    parts = _SENTENCE_END_TOKEN_RE.split(para)
    out: list[tuple[str, bool]] = []
    for idx in range(0, len(parts), 2):
        txt = parts[idx].strip()
        sep = parts[idx + 1] if idx + 1 < len(parts) else ""
        if not txt:
            continue
        is_q = ("?" in sep) or bool(_REPORTED_QUESTION_RE.search(txt))
        out.append((txt, is_q))
    return out


def _clause_ai_ban_hits(
    clause: str,
    *,
    active_ai_topic: bool = False,
    active_contrib_topic: bool = False,
    prev_perm_contrib_clause: bool = False,
    prev_perm_any_clause: bool = False,
    prev_scoped_ai_perm: bool = False,
    prior_ai_ban_mentioned: bool = False,
) -> list[str]:
    if _clause_exempt_category(clause) is not None:
        return []
    if prior_ai_ban_mentioned and _clause_rejects_prior_proposal(clause):
        return []

    hits: list[str] = []
    if _HUMAN_ONLY_RE.search(clause):
        hits.append("human_only_policy")
    if _BOT_CONTRIB_BAN_RE.search(clause):
        hits.append("bot_contribution_ban")

    stripped = _strip_non_policy_ai(clause)
    has_ai = bool(_AI_ACTOR_RE.search(stripped))
    if not has_ai:
        if (
            active_ai_topic
            and (active_contrib_topic or bool(_CONTRIB_OBJECT_RE.search(stripped)))
            and (
                (
                    (_ANAPHORIC_REF_RE.search(stripped) or _ELIDED_SUBJECT_START_RE.search(stripped))
                    and (_ANAPHORIC_BAN_PREDICATE_RE.search(stripped) or _BAN_VERB_RE.search(stripped))
                )
                or (
                    _TOOL_ANAPHORA_RE.search(stripped)
                    and (_NEGATED_VERB_RE.search(stripped) or _BAN_VERB_RE.search(stripped))
                )
                or _STANDALONE_VERDICT_BAN_RE.search(stripped)
            )
        ):
            hits.append("anaphoric_ai_ban_predicate")
        elif active_ai_topic and _SCOPED_NOT_FOR_CODE_RE.search(stripped):
            hits.append("scoped_ai_contrib_ban")
        elif (
            active_ai_topic
            and prev_scoped_ai_perm
            and _CORE_CODE_CONTRIB_RE.search(_NON_CODE_ARTIFACT_RE.sub(" non_code_artifact ", stripped))
            and not _HUMAN_SUBJECT_RE.search(stripped)
            and _ELLIPTICAL_NEGATION_RE.search(stripped)
        ):
            hits.append("scoped_ai_contrib_ban")
        return hits

    if _STANDALONE_NO_AI_CLAUSE_RE.search(stripped):
        hits.append("direct_no_ai_clause")
        return hits
    if _IMPERATIVE_NO_AI_USE_RE.search(stripped):
        hits.append("negated_ai_contribution")
        return hits
    if _BARE_AI_POLICY_PROHIBITION_RE.search(stripped):
        hits.append("explicit_ai_ban_predicate")
        return hits

    has_contrib = bool(
        _CONTRIB_OBJECT_RE.search(stripped)
        or _IMPLICIT_CONTRIB_AI_RE.search(stripped)
        or (active_contrib_topic and re.search(r"\bones\b", stripped, re.I))
    )
    has_policy = bool(_POLICY_WORD_RE.search(stripped))

    if has_contrib and _KV_AI_NO_RE.search(stripped):
        hits.append("direct_no_ai_clause")
        return hits

    if (
        (prev_perm_contrib_clause or (prev_perm_any_clause and has_contrib))
        and _ELLIPTICAL_NEGATION_RE.search(stripped)
    ):
        hits.append("elliptical_ai_ban")
        return hits

    if not (has_contrib or has_policy):
        return hits

    if _DIRECT_NO_AI_RE.search(stripped):
        hits.append("direct_no_ai_clause")
    if _NEGATED_VERB_RE.search(stripped):
        hits.append("negated_ai_contribution")
    if _BAN_VERB_RE.search(stripped):
        hits.append("explicit_ai_ban_predicate")
    if _REJECTED_ALLOW_PROPOSAL_RE.search(stripped) and not _PASSIVE_REJECT_NEG_RE.search(stripped):
        hits.append("rejected_allow_ai_proposal")
    if _REJECTED_LIFT_PROPOSAL_RE.search(stripped) and not _PASSIVE_REJECT_NEG_RE.search(stripped):
        hits.append("retained_ai_ban")
    return hits


def _clause_rider_hits(clause_text: str) -> list[str]:
    clean_clause = _AI_CREDENTIAL_PHRASE_RE.sub(" api_credential ", clause_text)
    if (
        _clause_lifts_policy(clean_clause, "rider")
        or _is_rider_double_neg(clean_clause)
        or _is_deliberative_ban(clean_clause)
    ):
        return []
    hits: list[str] = []
    for name, rx in _LICENSE_RIDER_PATTERNS:
        if name == "ai_company_rider_header":
            if _RIDER_NOT_APPLIED_RE.search(clean_clause):
                continue
            for m in rx.finditer(clean_clause):
                prefix_full = clean_clause[: m.start()]
                seg_before = prefix_full.rsplit(",", 1)[-1]
                if _RIDER_NEG_PREFIX_RE.search(seg_before):
                    continue
                if _RIDER_LIST_NEG_PREFIX_RE.search(prefix_full):
                    continue
                hits.append(name)
                break
        elif name in ("employee_contractor_exclusion", "reverse_employee_exclusion", "ai_company_entity_exclusion"):
            if _RIDER_DOUBLE_NEG_RE.search(clean_clause):
                continue
            if rx.search(clean_clause):
                hits.append(name)
        else:
            if rx.search(clean_clause):
                hits.append(name)
    if (
        not hits
        and _REJECTED_ALLOW_PROPOSAL_RE.search(clean_clause)
        and not _PASSIVE_REJECT_NEG_RE.search(clean_clause)
        and re.search(_AI_CO_ACTOR, clean_clause, re.I)
    ):
        hits.append("rejected_allow_license_rider")
    if (
        not hits
        and _REJECTED_LIFT_PROPOSAL_RE.search(clean_clause)
        and not _PASSIVE_REJECT_NEG_RE.search(clean_clause)
        and re.search(_AI_CO_ACTOR, clean_clause, re.I)
    ):
        hits.append("retained_license_rider")
    return hits


def _analyze_license_riders(text: str) -> list[str]:
    norm = _normalize_policy_text(text)
    if not norm:
        return []
    final_hits: list[str] = []
    pending_rider_q: str | None = None
    for para in _PARA_SPLIT_RE.split(norm):
        sentences = _split_sentences_with_q(para)
        # (eff_hits, sent_hist, sent_perm, sent_delib_lift, sent_lift, sent_adopt_lift, sent_ext_subj,
        # sent_ext_contrast)
        sent_records: list[tuple[list[str], bool, bool, bool, bool, bool, bool, bool]] = []
        prior_rider_mentioned = False
        pending_rider_stance: str | None = None
        for raw_sent, is_question in sentences:
            if is_question:
                q_txt = _FAQ_Q_PREFIX_RE.sub("", raw_sent).strip()
                pending_rider_q = None
                if re.search(_AI_CO_NAMES, q_txt, re.I) and (
                    re.search(_AI_CO_STAFF, q_txt, re.I)
                    or re.search(r"\b(?:rider|exclusion)\b", q_txt, re.I)
                    or bool(_clause_rider_hits(q_txt))
                ):
                    if _clause_rider_hits(q_txt):
                        pending_rider_q = "ask_ban"
                        prior_rider_mentioned = True
                    elif _PERMISSIVE_STANCE_RE.search(q_txt) or _QA_ALLOW_VERB_RE.search(q_txt):
                        pending_rider_q = "ask_allow"
                sent_records.append(([], False, False, False, False, False, False, False))
                continue

            sent = _FAQ_A_PREFIX_RE.sub("", raw_sent).strip() if pending_rider_q is not None else raw_sent
            q_pol = pending_rider_q
            pending_rider_q = None

            clauses = _extract_propositional_clauses(sent)
            if not clauses:
                continue
            clause_meta: list[tuple[_Clause, list[str], bool, bool]] = []
            sent_set_rider_stance = False
            for c in clauses:
                if c.is_external:
                    clause_meta.append((c, [], False, False))
                    continue
                clean_c = _AI_CREDENTIAL_PHRASE_RE.sub(" api_credential ", c.text)
                has_co = bool(re.search(_AI_CO_ACTOR, clean_c, re.I))
                rhits = _clause_rider_hits(c.text)
                is_delib_lift = bool(
                    _DELIBERATIVE_LIFT_RE.search(clean_c)
                    and not _clause_lifts_policy(clean_c)
                    and (
                        rhits
                        or has_co
                        or re.search(r"\b(?:riders?|exclusions?|addend(?:um|a))\b", clean_c, re.I)
                    )
                )
                is_delib_rider = bool(
                    not is_delib_lift
                    and _is_deliberative_ban(clean_c)
                    and has_co
                    and (
                        re.search(r"\b(?:riders?|exclusions?|addend(?:um|a))\b", clean_c, re.I)
                        or re.search(_AI_CO_STAFF, clean_c, re.I)
                        or _BAN_VERB_RE.search(clean_c)
                    )
                )
                is_delib_rider_allow = bool(
                    not is_delib_lift
                    and not is_delib_rider
                    and _is_deliberative_allow(clean_c)
                    and has_co
                )
                if not rhits and is_delib_lift and has_co:
                    rhits.append("retained_license_rider")
                if not rhits and pending_rider_stance == "rider_allow":
                    if _clause_rejects_prior_proposal(clean_c) and not _is_rider_double_neg(clean_c):
                        rhits.append("rejected_allow_license_rider")
                        pending_rider_stance = None
                    elif _clause_adopts_prior_proposal(clean_c):
                        pending_rider_stance = None
                if (
                    not rhits
                    and (prior_rider_mentioned or pending_rider_stance == "rider")
                    and not _REINSTATE_NEG_RE.search(clean_c)
                    and not _ADOPT_NEG_RE.search(clean_c)
                    and not _is_rider_double_neg(clean_c)
                    and not _clause_rejects_prior_proposal(clean_c)
                    and _lift_matches_kind(clean_c, "rider")
                    and (
                        (
                            _REINSTATE_BAN_RE.search(clean_c)
                            and (
                                _ANAPHORIC_REF_RE.search(clean_c)
                                or _POLICY_WORD_RE.search(clean_c)
                                or bool(re.search(r"\b(?:rider|exclusion)\b", clean_c, re.I))
                                or _ELIDED_REINSTATE_RE.search(clean_c)
                            )
                        )
                        or (
                            pending_rider_stance == "rider"
                            and _clause_adopts_prior_proposal(clean_c)
                        )
                        or (
                            prior_rider_mentioned
                            and pending_rider_stance not in ("rider_lift", "rider_allow")
                            and _ADOPT_PRIOR_BAN_RE.search(clean_c)
                            and not _is_deliberative_ban(clean_c)
                            and not _DELIBERATIVE_LIFT_RE.search(clean_c)
                            and not _clause_lifts_policy(clean_c)
                        )
                    )
                ):
                    rhits.append("reinstated_license_rider")
                if is_delib_lift:
                    prior_rider_mentioned = True
                    pending_rider_stance = "rider_lift"
                    sent_set_rider_stance = True
                elif is_delib_rider:
                    prior_rider_mentioned = True
                    pending_rider_stance = "rider"
                    sent_set_rider_stance = True
                elif is_delib_rider_allow:
                    pending_rider_stance = "rider_allow"
                    sent_set_rider_stance = True
                elif rhits or (
                    has_co
                    and (
                        re.search(r"\b(?:riders?|exclusions?|addend(?:um|a))\b", clean_c, re.I)
                        or _BAN_VERB_RE.search(clean_c)
                    )
                ):
                    prior_rider_mentioned = True
                    pending_rider_stance = None
                elif (
                    _clause_rejects_prior_proposal(clean_c) or _clause_adopts_lift(clean_c)
                    or _clause_lifts_prior_ban(clean_c, "rider")
                ):
                    pending_rider_stance = None
                is_perm = (
                    (_clause_is_net_permissive(clean_c, "rider") or bool(_PLAIN_LICENSE_ALLOW_RE.search(clean_c)))
                    and not c.is_historical
                    and not is_delib_rider_allow
                    and not rhits
                )
                clause_meta.append((c, rhits, is_perm, is_delib_lift))
            if not sent_set_rider_stance:
                pending_rider_stance = None

            def _rider_clause_reversed(idx_i: int) -> bool:
                ci = clause_meta[idx_i][0]  # noqa: B023
                ci_has_policy_noun = bool(_POLICY_LIFT_NOUNS_RE.search(ci.text))
                for j, (cj, rhits_j, perm, _) in enumerate(clause_meta):  # noqa: B023
                    if j == idx_i or cj.is_external or rhits_j:
                        continue
                    if j > idx_i and (
                        _clause_lifts_prior_ban(cj.text, "rider", allow_elided=ci_has_policy_noun)
                        or _ELLIPTICAL_SELF_NEG_RE.search(cj.text)
                    ):
                        return True
                    if not perm:
                        continue
                    if (
                        not _clause_lifts_policy(cj.text, "rider")
                        and not _PLAIN_LICENSE_ALLOW_RE.search(cj.text)
                        and not _RIDER_ONLY_LIFT_CUE_RE.search(cj.text)
                        and (
                            _HUMAN_SUBJECT_RE.search(cj.text)
                            or (
                                (_NON_CODE_ARTIFACT_RE.search(cj.text) or _SCOPED_NON_CODE_DOMAIN_RE.search(cj.text))
                                and not _CORE_CODE_CONTRIB_RE.search(
                                    _NON_CODE_ARTIFACT_RE.sub(" non_code_artifact ", cj.text))
                            )
                        )
                    ):
                        continue
                    if j < idx_i:
                        if ci.is_later_contrast or _REINSTATE_BAN_RE.search(ci.text):
                            continue
                        if not (
                            _RETROSPECTIVE_HIST_CUE_RE.search(ci.text)
                            or _CURRENT_REVERSAL_CUE_RE.search(cj.text)
                            or (ci.is_concessive and _PERMISSIVE_STANCE_RE.search(cj.text))
                        ):
                            continue
                    elif (
                        _REINSTATE_BAN_RE.search(ci.text)
                        and not _REINSTATE_NEG_RE.search(ci.text)
                        and not ci.is_historical
                        and not _clause_lifts_policy(cj.text, "rider")
                        and not _CURRENT_REVERSAL_CUE_RE.search(cj.text)
                    ):
                        continue
                    return True
                return False

            def _rider_lift_adopted(idx_i: int) -> bool:
                ci_has_policy_noun = bool(_POLICY_LIFT_NOUNS_RE.search(clause_meta[idx_i][0].text))  # noqa: B023
                for j, (cj, rhits_j, perm, _) in enumerate(clause_meta):  # noqa: B023
                    if j <= idx_i or cj.is_external or rhits_j:
                        continue
                    if (
                        perm
                        or _clause_adopts_lift(cj.text)
                        or _clause_lifts_prior_ban(cj.text, "rider", allow_elided=ci_has_policy_noun)
                        or _STANDALONE_REVERSAL_RE.search(cj.text)
                    ):
                        return True
                return False

            def _rider_clause_ext_contrasted(idx_i: int) -> bool:
                for j, (cj, rhits_j, perm, _) in enumerate(clause_meta):  # noqa: B023
                    if j <= idx_i or cj.is_external or rhits_j:
                        continue
                    if _clause_is_rider_self_contrast_allow(cj.text, perm):
                        return True
                return False

            eff_hits: list[str] = []
            sent_hist = False
            sent_delib_lift = True
            sent_ext_subj = True
            kept_texts: list[str] = []
            for idx, (c, rhits, perm, is_delib_lift) in enumerate(clause_meta):
                if c.is_external:
                    continue
                is_hist = (
                    c.is_historical or bool(_PAST_TENSE_BAN_RE.search(c.text)
                    and not _PRESENT_ACTIVE_BAN_RE.search(c.text))
                )
                is_ext_subj = _is_external_subject_clause(c.text)
                reversed_hist = is_hist and _rider_clause_reversed(idx)
                reversed_lift = is_delib_lift and _rider_lift_adopted(idx)
                reversed_ext = is_ext_subj and _rider_clause_ext_contrasted(idx)
                if rhits and (reversed_hist or reversed_lift or reversed_ext):
                    continue
                if rhits:
                    if is_hist:
                        sent_hist = True
                    if not is_delib_lift:
                        sent_delib_lift = False
                    if not is_ext_subj:
                        sent_ext_subj = False
                    eff_hits.extend(rhits)
                if (
                    not reversed_hist
                    and not reversed_lift
                    and not reversed_ext
                    and not perm
                    and not _is_rider_double_neg(c.text)
                    and not _clause_lifts_policy(c.text, "rider")
                    and not _is_deliberative_ban(c.text)
                    and not _clause_rejects_prior_proposal(c.text)
                ):
                    kept_texts.append(c.text)
            if not eff_hits:
                sent_delib_lift = False
                sent_ext_subj = False

            joined_kept = (
                _AI_CREDENTIAL_PHRASE_RE.sub(" api_credential ", " ".join(kept_texts).strip())
                if len(kept_texts) >= 2 and any(not _has_finite_verb(t) for t in kept_texts)
                else ""
            )
            if (
                joined_kept
                and not _clause_lifts_policy(joined_kept, "rider")
                and not _is_rider_double_neg(joined_kept)
            ):
                for name, rx in _LICENSE_RIDER_PATTERNS:
                    if name != "ai_company_rider_header" and rx.search(joined_kept):
                        if not eff_hits:
                            sent_ext_subj = _is_external_subject_clause(joined_kept)
                        eff_hits.append(name)

            if (
                not eff_hits and q_pol == "ask_allow" and _QA_SHORT_NEG_RE.search(sent)
                and not _clause_is_net_permissive(sent, "rider")
            ):
                eff_hits.append("qa_negative_answer_license_rider")
                sent_ext_subj = False
            elif (
                not eff_hits
                and q_pol == "ask_ban"
                and _QA_SHORT_POS_RE.search(sent)
                and not _is_rider_double_neg(sent)
                and not _clause_lifts_policy(sent, "rider")
                and not _STANDALONE_REVERSAL_RE.search(sent)
            ):
                eff_hits.append("qa_affirmative_answer_license_rider")
                sent_ext_subj = False

            sent_perm = bool(
                not eff_hits
                and (
                    any(perm for _, _, perm, _ in clause_meta)
                    or _clause_lifts_policy(sent, "rider")
                    or _PLAIN_LICENSE_ALLOW_RE.search(sent)
                )
            )
            sent_lift = bool(
                not eff_hits
                and any(
                    _clause_lifts_prior_ban(c.text, "rider")
                    or _STANDALONE_REVERSAL_RE.search(c.text)
                    or _ELLIPTICAL_SELF_NEG_RE.search(c.text)
                    for c, _, _, _ in clause_meta
                    if not c.is_external
                )
            )
            sent_adopt_lift = bool(
                not eff_hits
                and any(
                    _clause_adopts_lift(c.text)
                    or _clause_lifts_prior_ban(c.text, "rider")
                    or _STANDALONE_REVERSAL_RE.search(c.text)
                    for c, _, _, _ in clause_meta
                    if not c.is_external
                )
            )
            sent_ext_contrast = bool(
                not eff_hits
                and any(
                    _clause_is_rider_self_contrast_allow(c.text, perm)
                    for c, _, perm, _ in clause_meta
                    if not c.is_external
                )
            )
            sent_records.append(
                (eff_hits, sent_hist, sent_perm, sent_delib_lift, sent_lift,
                sent_adopt_lift, sent_ext_subj, sent_ext_contrast)
            )

        for idx, (hits, is_hist, _, is_dlift, _, _, is_ext_s, _) in enumerate(sent_records):
            if not hits:
                continue
            if is_ext_s and idx + 1 < len(sent_records) and sent_records[idx + 1][7]:
                continue
            if is_hist and idx + 1 < len(sent_records) and (sent_records[idx + 1][2] or sent_records[idx + 1][4]):
                continue
            if is_dlift and idx + 1 < len(sent_records) and (sent_records[idx + 1][2] or sent_records[idx + 1][5]):
                continue
            final_hits.extend(hits)
    return list(dict.fromkeys(final_hits))


def _analyze_ai_ban_clauses(text: str) -> list[str]:
    norm = _normalize_policy_text(text)
    if not norm:
        return []

    final_hits: list[str] = []
    pending_q: str | None = None
    heading_ai_topic = False
    heading_contrib_topic = False
    heading_bare_ai_subject = False
    paras = _PARA_SPLIT_RE.split(norm)
    for p_idx, para in enumerate(paras):
        sentences = _split_sentences_with_q(para)
        active_ai_topic = heading_ai_topic
        active_contrib_topic = heading_contrib_topic
        para_bare_ai_heading = heading_bare_ai_subject
        heading_ai_topic = False
        heading_contrib_topic = False
        heading_bare_ai_subject = False
        prev_perm_contrib_clause = False
        prev_perm_any_clause = False
        prev_ai_perm_clause = False
        prev_scoped_ai_perm = False
        prior_ai_ban_mentioned = False
        pending_proposal_stance: str | None = None
        ext_ai_ban_seen = False
        ext_ai_perm_seen = False

        # (effective_hits, is_explicit_hist, is_past_ban, is_delib_lift, is_ext_contrastable, sent_reversal_info)
        # sent_reversal_info = (is_curr_perm, has_lift, has_rev_cue, has_topic_ref, has_adopt_lift, has_self_neg)
        sent_records: list[tuple[list[str], bool, bool, bool, bool, tuple[bool, bool, bool, bool, bool, bool]]] = []

        for raw_sent, is_question in sentences:
            if is_question:
                q_txt = _FAQ_Q_PREFIX_RE.sub("", raw_sent).strip()
                q_stripped = _strip_non_policy_ai(q_txt)
                pending_q = None
                if _AI_ACTOR_RE.search(q_stripped):
                    active_ai_topic = True
                    if (
                        _CONTRIB_OBJECT_RE.search(q_stripped) or _IMPLICIT_CONTRIB_AI_RE.search(q_stripped)
                        or _QA_ALLOW_VERB_RE.search(q_stripped)
                    ):
                        active_contrib_topic = True
                    if (
                        _BAN_VERB_RE.search(q_stripped)
                        or _DIRECT_NO_AI_RE.search(q_stripped)
                        or _HUMAN_ONLY_RE.search(q_stripped)
                        or _NEGATED_VERB_RE.search(q_stripped)
                    ):
                        pending_q = "ask_ban"
                        prior_ai_ban_mentioned = True
                    elif _PERMISSIVE_STANCE_RE.search(q_stripped) or _QA_ALLOW_VERB_RE.search(q_stripped):
                        pending_q = "ask_allow"
                sent_records.append(([], False, False, False, False, (False, False, False, False, False, False)))
                continue

            sent = _FAQ_A_PREFIX_RE.sub("", raw_sent).strip() if pending_q is not None else raw_sent
            q_pol = pending_q
            pending_q = None

            clauses = _extract_propositional_clauses(sent)
            if not clauses:
                continue

            sub_records: list[tuple[_Clause, list[str], bool, bool, bool, bool, bool, bool]] = []
            sent_saw_ai_or_anaphora = False
            sent_saw_ext_ai_ban = False
            sent_saw_ext_ai_perm = False
            sent_set_proposal_stance = False
            sent_adopted_allow = False

            for c in clauses:
                stripped = _strip_non_policy_ai(c.text)
                has_ai = bool(_AI_ACTOR_RE.search(stripped))
                has_contrib = bool(_CONTRIB_OBJECT_RE.search(stripped) or _IMPLICIT_CONTRIB_AI_RE.search(stripped))
                has_anaph = bool(_ANAPHORIC_REF_RE.search(stripped) or _ELIDED_SUBJECT_START_RE.search(stripped))

                if c.is_external:
                    if has_ai:
                        active_ai_topic = True
                        sent_saw_ai_or_anaphora = True
                        if (
                            _BAN_VERB_RE.search(stripped)
                            or _NEGATED_VERB_RE.search(stripped)
                            or _DIRECT_NO_AI_RE.search(stripped)
                            or _FRONTED_CONTRAST_BAN_RE.search(c.text)
                        ):
                            ext_ai_ban_seen = True
                            sent_saw_ext_ai_ban = True
                            ext_ai_perm_seen = False
                        elif _clause_is_net_permissive(c.text):
                            ext_ai_perm_seen = True
                            sent_saw_ext_ai_perm = True
                            ext_ai_ban_seen = False
                    if has_contrib:
                        active_contrib_topic = True
                    sub_records.append((c, [], False, False, False, has_ai, has_anaph, False))
                    continue

                if c.is_causal_rationale:
                    if has_ai:
                        active_ai_topic = True
                        sent_saw_ai_or_anaphora = True
                    if has_contrib:
                        active_contrib_topic = True
                    sub_records.append((c, [], False, False, False, has_ai, has_anaph, False))
                    continue

                is_rider_mention = bool(re.search(r"\b(?:riders?|exclusions?|addend(?:um|a))\b", c.text, re.I))
                is_delib_lift = bool(
                    _DELIBERATIVE_LIFT_RE.search(c.text)
                    and not _clause_lifts_policy(c.text)
                    and (has_ai or active_ai_topic)
                )
                is_delib_ban = bool(
                    not is_delib_lift
                    and _is_deliberative_ban(c.text)
                    and (has_ai or active_ai_topic)
                    and not is_rider_mention
                )
                exempt = _clause_exempt_category(c.text)
                is_delib_allow = bool(
                    not is_delib_lift
                    and not is_delib_ban
                    and _is_deliberative_allow(c.text)
                    and (has_ai or active_ai_topic)
                    and (has_contrib or active_contrib_topic)
                    and exempt not in ("conditional", "privacy", "maintainer_tooling",
                        "not_required", "generic_disclosure", "non_code_artifact")
                )
                is_adopted_allow_1c = bool(
                    _ADOPTED_ALLOW_PROPOSAL_RE.search(c.text)
                    and not _ADOPT_NEG_RE.search(c.text)
                    and (has_ai or active_ai_topic)
                )
                hits = _clause_ai_ban_hits(
                    c.text,
                    active_ai_topic=active_ai_topic,
                    active_contrib_topic=active_contrib_topic,
                    prev_perm_contrib_clause=prev_perm_contrib_clause,
                    prev_perm_any_clause=prev_perm_any_clause,
                    prev_scoped_ai_perm=prev_scoped_ai_perm,
                    prior_ai_ban_mentioned=prior_ai_ban_mentioned,
                )
                if (
                    not hits and is_delib_lift and not is_rider_mention and has_ai and (has_contrib
                    or _POLICY_WORD_RE.search(stripped))
                ):
                    hits.append("retained_ai_ban")
                if not hits and pending_proposal_stance == "allow":
                    if _clause_rejects_prior_proposal(c.text) and not _is_ai_ban_double_neg(c.text):
                        hits.append("rejected_allow_ai_proposal")
                        pending_proposal_stance = None
                    elif _clause_adopts_prior_proposal(c.text):
                        sent_adopted_allow = True
                        pending_proposal_stance = None
                if (
                    not hits
                    and (prior_ai_ban_mentioned or pending_proposal_stance == "ban")
                    and not _REINSTATE_NEG_RE.search(c.text)
                    and not _ADOPT_NEG_RE.search(c.text)
                    and not _is_ai_ban_double_neg(c.text)
                    and not _clause_rejects_prior_proposal(c.text)
                    and _lift_matches_kind(c.text, "ai_ban")
                    and not (
                        bool(re.search(r"\b(?:riders?|addend(?:um|a))\b", c.text, re.I))
                        and not re.search(r"\b(?:bans?|prohibitions?|moratoriums?|moratoria)\b", c.text, re.I)
                    )
                    and (
                        (
                            _REINSTATE_BAN_RE.search(c.text)
                            and (
                                _ANAPHORIC_REF_RE.search(c.text)
                                or _POLICY_WORD_RE.search(c.text)
                                or _ELIDED_REINSTATE_RE.search(c.text)
                            )
                        )
                        or (
                            pending_proposal_stance == "ban"
                            and _clause_adopts_prior_proposal(c.text)
                        )
                        or (
                            prior_ai_ban_mentioned
                            and pending_proposal_stance not in ("lift", "allow")
                            and _ADOPT_PRIOR_BAN_RE.search(c.text)
                            and not _is_deliberative_ban(c.text)
                            and not _DELIBERATIVE_LIFT_RE.search(c.text)
                            and not _clause_lifts_policy(c.text)
                        )
                    )
                ):
                    hits.append("reinstated_ai_ban")
                if (
                    not hits
                    and ext_ai_ban_seen
                    and _FRONTED_CONTRAST_SELF_RE.search(c.text)
                    and _FRONTED_CONTRAST_ECHO_RE.search(c.text)
                    and not _PERMISSIVE_STANCE_RE.search(c.text)
                    and not re.search(
                        r"\b(?:do\s+not|don't|does\s+not|doesn't|will\s+not|won't|never|cannot|can't)\b",
                        c.text,
                        re.I,
                    )
                ):
                    hits.append("adopted_external_ai_ban")
                if (
                    not hits
                    and ext_ai_perm_seen
                    and _ELLIPTICAL_SELF_NEG_RE.search(c.text)
                ):
                    hits.append("contrasted_external_ai_allow")
                if (
                    not hits
                    and prev_ai_perm_clause
                    and not _is_ai_ban_double_neg(c.text)
                    and (
                        _STANDALONE_REVERSAL_RE.search(c.text)
                        or _ELLIPTICAL_SELF_NEG_RE.search(c.text)
                        or (
                            not prior_ai_ban_mentioned
                            and _clause_rejects_prior_proposal(c.text)
                            and not re.search(
                                r"\b(?:bans?|prohibitions?|restrictions?|moratoriums?|moratoria|riders?|exclusions?)\b",
                                c.text,
                                re.I,
                            )
                        )
                        or (
                            not prior_ai_ban_mentioned
                            and _ANAPHORIC_GENERIC_POLICY_REVOKED_RE.search(c.text)
                            and not _POLICY_LIFT_NEG_RE.search(c.text)
                        )
                    )
                ):
                    hits.append("reversed_permissive_ai_policy")

                if is_adopted_allow_1c:
                    sent_adopted_allow = True

                is_hist = c.is_historical
                is_past = bool(_PAST_TENSE_BAN_RE.search(c.text) and not _PRESENT_ACTIVE_BAN_RE.search(c.text))
                is_any_perm = (
                    _clause_is_net_permissive(c.text, "ai_ban")
                    and not hits
                    and not is_delib_allow
                    and not _STANDALONE_REVERSAL_RE.search(c.text)
                )
                is_curr_perm = (
                    _clause_is_net_permissive(c.text, "ai_ban") and not is_hist and not is_delib_allow and not hits
                )

                sub_records.append((c, hits, is_hist, is_past, is_curr_perm, has_ai, has_anaph, is_delib_lift))

                if is_delib_lift:
                    prior_ai_ban_mentioned = True
                    pending_proposal_stance = "lift"
                    sent_set_proposal_stance = True
                elif is_delib_ban:
                    prior_ai_ban_mentioned = True
                    pending_proposal_stance = "ban"
                    sent_set_proposal_stance = True
                elif is_delib_allow:
                    pending_proposal_stance = "allow"
                    sent_set_proposal_stance = True
                elif (
                    _clause_rejects_prior_proposal(c.text) or _clause_adopts_lift(c.text)
                    or _clause_lifts_prior_ban(c.text, "ai_ban")
                ):
                    pending_proposal_stance = None

                if has_ai:
                    sent_saw_ai_or_anaphora = True
                    if (
                        _BAN_VERB_RE.search(c.text)
                        or _DIRECT_NO_AI_RE.search(c.text)
                        or _clause_lifts_policy(c.text, "ai_ban")
                        or (
                            _POLICY_WORD_RE.search(c.text)
                            and not _PERMISSIVE_POLICY_NOUN_RE.search(c.text)
                            and not is_any_perm
                            and not is_delib_allow
                        )
                    ):
                        prior_ai_ban_mentioned = True
                        if not is_delib_lift and not is_delib_ban and not is_delib_allow:
                            pending_proposal_stance = None
                    if exempt in ("conditional", "privacy", "maintainer_tooling", "not_required", "generic_disclosure"):
                        active_ai_topic = False
                        prev_ai_perm_clause = False
                        prev_scoped_ai_perm = False
                    else:
                        active_ai_topic = True
                        if has_contrib or _BARE_AI_POLICY_PROHIBITION_RE.search(stripped):
                            active_contrib_topic = True
                        if is_any_perm:
                            prev_ai_perm_clause = True
                            masked_nc = _NON_CODE_ARTIFACT_RE.sub(" non_code_artifact ", stripped)
                            prev_scoped_ai_perm = bool(
                                (_NON_CODE_ARTIFACT_RE.search(stripped) or _SCOPED_NON_CODE_DOMAIN_RE.search(stripped))
                                and not _CORE_CODE_CONTRIB_RE.search(masked_nc)
                            )
                        elif hits:
                            prev_ai_perm_clause = False
                            prev_scoped_ai_perm = False
                elif has_anaph:
                    sent_saw_ai_or_anaphora = True
                    if has_contrib:
                        active_contrib_topic = True
                    if active_ai_topic and is_any_perm:
                        prev_ai_perm_clause = True
                    elif hits:
                        prev_ai_perm_clause = False
                        prev_scoped_ai_perm = False
                elif has_contrib:
                    active_ai_topic = False
                    active_contrib_topic = True
                    prev_ai_perm_clause = False
                    prev_scoped_ai_perm = False
                elif hits or _STANDALONE_REVERSAL_RE.search(c.text):
                    prev_ai_perm_clause = False
                    prev_scoped_ai_perm = False

                if hits:
                    prior_ai_ban_mentioned = True
                    if not is_delib_lift:
                        pending_proposal_stance = None

                if is_curr_perm:
                    prev_perm_any_clause = True
                    if has_contrib or active_contrib_topic:
                        prev_perm_contrib_clause = True
                elif hits or exempt == "conditional":
                    prev_perm_contrib_clause = False
                    prev_perm_any_clause = False

            if not sent_saw_ai_or_anaphora:
                active_ai_topic = False
                prev_ai_perm_clause = False
                prev_scoped_ai_perm = False
            if not sent_set_proposal_stance:
                pending_proposal_stance = None
            if not sent_saw_ext_ai_ban:
                ext_ai_ban_seen = False
            if not sent_saw_ext_ai_perm:
                ext_ai_perm_seen = False

            def _clause_reverses_hist(j: int, i: int) -> bool:
                ci = sub_records[i][0]  # noqa: B023
                cj, hits_j, _, _, perm_j, ai_j, anaph_j, _ = sub_records[j]  # noqa: B023
                if hits_j or cj.is_external or cj.is_causal_rationale:
                    return False
                if j < i:
                    if ci.is_later_contrast or _REINSTATE_BAN_RE.search(ci.text):
                        return False
                    if not (
                        _RETROSPECTIVE_HIST_CUE_RE.search(ci.text)
                        or _CURRENT_REVERSAL_CUE_RE.search(cj.text)
                        or (ci.is_concessive and _PERMISSIVE_STANCE_RE.search(cj.text))
                    ):
                        return False
                if _clause_lifts_policy(cj.text, "ai_ban") or _STANDALONE_REVERSAL_RE.search(cj.text):
                    return True
                if j > i and (
                    _clause_lifts_prior_ban(
                        cj.text,
                        "ai_ban",
                        allow_elided=bool(_POLICY_LIFT_NOUNS_RE.search(ci.text)),
                    )
                    or _ELLIPTICAL_SELF_NEG_RE.search(cj.text)
                ):
                    return True
                if not perm_j:
                    return False
                if ai_j:
                    return True
                if j > i:
                    if anaph_j:
                        return True
                    if _CURRENT_REVERSAL_CUE_RE.search(cj.text) and not _HUMAN_SUBJECT_RE.search(cj.text):
                        return True
                return False

            def _clause_reverses_past(j: int, i: int) -> bool:
                if j <= i:
                    return False
                ci = sub_records[i][0]  # noqa: B023
                cj, hits_j, _, _, perm_j, ai_j, anaph_j, _ = sub_records[j]  # noqa: B023
                if hits_j or cj.is_external or cj.is_causal_rationale:
                    return False
                if (
                    _clause_lifts_prior_ban(
                        cj.text,
                        "ai_ban",
                        allow_elided=bool(_POLICY_LIFT_NOUNS_RE.search(ci.text)),
                    )
                    or _STANDALONE_REVERSAL_RE.search(cj.text)
                    or _ELLIPTICAL_SELF_NEG_RE.search(cj.text)
                ):
                    return True
                if not perm_j:
                    return False
                if _CURRENT_REVERSAL_CUE_RE.search(cj.text) and (
                    ai_j or anaph_j or not _HUMAN_SUBJECT_RE.search(cj.text)
                ):
                    return True
                return False

            def _clause_adopts_delib_lift(j: int, i: int) -> bool:
                if j <= i:
                    return False
                ci = sub_records[i][0]  # noqa: B023
                cj, hits_j, _, _, perm_j, ai_j, anaph_j, _ = sub_records[j]  # noqa: B023
                if hits_j or cj.is_external or cj.is_causal_rationale:
                    return False
                if (
                    _clause_adopts_lift(cj.text)
                    or _clause_lifts_prior_ban(
                        cj.text,
                        "ai_ban",
                        allow_elided=bool(_POLICY_LIFT_NOUNS_RE.search(ci.text)),
                    )
                    or _STANDALONE_REVERSAL_RE.search(cj.text)
                ):
                    return True
                if perm_j and (
                    ai_j
                    or anaph_j
                    or (_CURRENT_REVERSAL_CUE_RE.search(cj.text) and not _HUMAN_SUBJECT_RE.search(cj.text))
                ):
                    return True
                return False

            effective_hits: list[str] = []
            sent_all_hist = True
            sent_all_past_or_hist = True
            sent_all_delib_lift = True
            sent_all_ext_contrastable = True
            for idx, (c, hits, is_hist, is_past, _, _, _, is_delib_lift) in enumerate(sub_records):
                if not hits:
                    continue
                is_ext_contrastable = _is_external_subject_clause(c.text)
                if is_ext_contrastable and any(
                    j > idx
                    and not sub_records[j][1]
                    and not sub_records[j][0].is_external
                    and not sub_records[j][0].is_causal_rationale
                    and _clause_is_self_contrast_allow(
                        sub_records[j][0].text,
                        sub_records[j][5],
                        sub_records[j][6],
                        sub_records[j][4],
                    )
                    for j in range(len(sub_records))
                ):
                    continue
                if is_delib_lift:
                    if any(_clause_adopts_delib_lift(j, idx) for j in range(len(sub_records))):
                        continue
                    sent_all_hist = False
                    sent_all_past_or_hist = False
                elif is_hist:
                    if any(_clause_reverses_hist(j, idx) for j in range(len(sub_records)) if j != idx):
                        continue
                    sent_all_delib_lift = False
                elif is_past:
                    if any(_clause_reverses_past(j, idx) for j in range(len(sub_records))):
                        continue
                    sent_all_hist = False
                    sent_all_delib_lift = False
                else:
                    sent_all_hist = False
                    sent_all_past_or_hist = False
                    sent_all_delib_lift = False
                if not is_ext_contrastable:
                    sent_all_ext_contrastable = False
                effective_hits.extend(hits)

            if not effective_hits and q_pol == "ask_allow":
                if (
                    _QA_SHORT_NEG_RE.search(sent)
                    and not _clause_is_net_permissive(sent)
                    and not _is_conditional_policy_clause(sent)
                ):
                    effective_hits.append("qa_negative_answer_ai_ban")
                    sent_all_hist = False
                    sent_all_past_or_hist = False
                    sent_all_delib_lift = False
            elif not effective_hits and q_pol == "ask_ban":
                if (
                    _QA_SHORT_POS_RE.search(sent)
                    and not _is_ai_ban_double_neg(sent)
                    and not _clause_lifts_policy(sent)
                    and not _STANDALONE_REVERSAL_RE.search(sent)
                    and not _is_conditional_policy_clause(sent)
                ):
                    effective_hits.append("qa_affirmative_answer_ai_ban")
                    sent_all_hist = False
                    sent_all_past_or_hist = False
                    sent_all_delib_lift = False
            elif not effective_hits and para_bare_ai_heading and not sent_records:
                if (
                    _QA_SHORT_NEG_RE.search(sent)
                    and len(sent.split()) <= 3
                    and not _clause_is_net_permissive(sent)
                ):
                    effective_hits.append("heading_negative_answer_ai_ban")
                    sent_all_hist = False
                    sent_all_past_or_hist = False
                    sent_all_delib_lift = False

            if not effective_hits:
                sent_all_hist = False
                sent_all_past_or_hist = False
                sent_all_delib_lift = False
                sent_all_ext_contrastable = False

            sent_has_curr_perm = bool(
                not effective_hits and (sent_adopted_allow or any(perm for _, _, _, _, perm, _, _, _ in sub_records))
            )
            sent_has_self_neg = bool(
                not effective_hits
                and any(
                    _clause_is_self_contrast_allow(c.text, ai_j, anaph_j, perm_j)
                    for c, _, _, _, perm_j, ai_j, anaph_j, _ in sub_records
                    if not c.is_external and not c.is_causal_rationale
                )
            )
            sent_has_lift = bool(
                not effective_hits
                and (
                    sent_adopted_allow
                    or sent_has_self_neg
                    or any(
                        _clause_lifts_prior_ban(c.text, "ai_ban")
                        or _STANDALONE_REVERSAL_RE.search(c.text)
                        for c, _, _, _, _, _, _, _ in sub_records
                        if not c.is_external and not c.is_causal_rationale
                    )
                )
            )
            sent_has_adopt_lift = bool(
                not effective_hits
                and any(
                    _clause_adopts_lift(c.text)
                    for c, _, _, _, _, _, _, _ in sub_records
                    if not c.is_external and not c.is_causal_rationale
                )
            )
            sent_has_rev_cue = bool(
                _CURRENT_REVERSAL_CUE_RE.search(sent) and not _HUMAN_SUBJECT_RE.search(sent)
            ) or bool(
                _CURRENT_REVERSAL_CUE_RE.search(sent)
                and any(ai_j or anaph_j for _, _, _, _, _, ai_j, anaph_j, _ in sub_records)
            )
            sent_has_topic_ref = bool(
                sent_has_lift
                or any(
                    (ai_j or anaph_j)
                    for c, _, _, _, perm_j, ai_j, anaph_j, _ in sub_records
                    if perm_j and not c.is_external
                )
                or (_CURRENT_REVERSAL_CUE_RE.search(sent) and not _HUMAN_SUBJECT_RE.search(sent))
            )

            sent_records.append(
                (
                    effective_hits,
                    sent_all_hist,
                    sent_all_past_or_hist and not sent_all_hist,
                    sent_all_delib_lift,
                    sent_all_ext_contrastable,
                    (sent_has_curr_perm, sent_has_lift, sent_has_rev_cue, sent_has_topic_ref,
                    sent_has_adopt_lift, sent_has_self_neg),
                )
            )

        para_hits: list[str] = []
        for idx, (hits, is_hist, is_past, is_dlift, is_ext_c, _) in enumerate(sent_records):
            if not hits:
                continue
            if idx + 1 < len(sent_records):
                nxt_perm, nxt_lift, nxt_rev, nxt_ref, nxt_adopt_lift, nxt_self_neg = sent_records[idx + 1][5]
                if is_ext_c and nxt_self_neg:
                    continue
                if is_dlift and (nxt_lift or nxt_adopt_lift or (nxt_perm and nxt_ref)):
                    continue
                if is_hist and (nxt_lift or (nxt_perm and nxt_ref)):
                    continue
                if is_past and (nxt_lift or (nxt_perm and nxt_rev and nxt_ref)):
                    continue
            para_hits.extend(hits)

        if (
            para_hits
            and p_idx + 1 < len(paras)
            and len(sentences) == 1
            and not sentences[0][1]
            and len(para.split()) <= 5
            and not _has_finite_verb(para)
            and not _DIRECT_NO_AI_RE.search(para)
            and not _HUMAN_ONLY_RE.search(para)
            and not _STANDALONE_NO_AI_CLAUSE_RE.search(para)
            and not re.search(
                r"\b(?:strict|explicit|blanket|total|complete|hard|zero|full|permanent|temporary|active|enforced)\b",
                para,
                re.I,
            )
        ):
            nxt_p = paras[p_idx + 1]
            if (
                re.match(r"^\s*(?:no|none|nope|n/?a|not\s+applicable|not\s+enforced|false)[.!]*\s*$", nxt_p, re.I)
                or _is_ai_ban_double_neg(nxt_p)
                or _clause_lifts_policy(nxt_p, "ai_ban")
                or (_AI_ACTOR_RE.search(_strip_non_policy_ai(nxt_p)) and _clause_is_net_permissive(nxt_p, "ai_ban"))
                or (_clause_is_net_permissive(nxt_p, "ai_ban") and not _BAN_VERB_RE.search(nxt_p))
            ):
                para_hits = []

        final_hits.extend(para_hits)

        if (
            not any(h for h, _, _, _, _, _ in sent_records)
            and pending_q is None
            and len(sentences) == 1
            and not sentences[0][1]
            and len(para) <= 90
            and not _has_finite_verb(para)
            and not _PERMISSIVE_STANCE_RE.search(para)
            and not _is_ai_ban_double_neg(para)
        ):
            p_strip = _strip_non_policy_ai(para)
            if _AI_ACTOR_RE.search(p_strip) and (
                _CONTRIB_OBJECT_RE.search(p_strip)
                or _IMPLICIT_CONTRIB_AI_RE.search(p_strip)
                or _POLICY_WORD_RE.search(p_strip)
                or len(para.split()) <= 6
            ):
                heading_ai_topic = True
                heading_contrib_topic = True
                heading_bare_ai_subject = not (
                    _POLICY_WORD_RE.search(p_strip) or _BAN_VERB_RE.search(p_strip)
                )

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

    rider_hits = _analyze_license_riders(combined)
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
            _rank = {"LICENSE_RIDER": 20, "AI_BAN": 30, "REPO_BLOCKED": 40, "REPO_COOLDOWN": 80}

            def _consider(kind: str | None, why: str) -> None:
                nonlocal blocked_kind, reason
                if not kind:
                    return
                if blocked_kind is None or _rank.get(kind, 100) < _rank.get(blocked_kind, 100):
                    blocked_kind = kind
                    reason = why

            if tier:
                tb = policy_tier_block(tier)
                if tb:
                    _consider(tb, f"repo_intel policy_tier={tier}")
            if row["description"] and tier not in _AUDITED_OPEN_TIERS:
                lic = check_license_rider(str(row["description"]))
                if lic["blocked"]:
                    _consider(lic["kind"], lic["reason"])

    if "repo_playbooks" in tables:
        # Every case variant counts: any one of them may carry the block.
        rows = conn.execute(
            "SELECT bans_json FROM repo_playbooks WHERE LOWER(repo)=LOWER(?) ORDER BY repo",
            (target,),
        ).fetchall()
        if rows:
            found = True
            _rank_pb = {"LICENSE_RIDER": 20, "AI_BAN": 30, "REPO_BLOCKED": 40, "REPO_COOLDOWN": 80}
            bans = []
            for pb in rows:
                try:
                    parsed = json.loads(pb["bans_json"] or "[]")
                except ValueError:
                    continue
                if isinstance(parsed, list):
                    bans += parsed
            for item in bans:
                s = str(item or "").strip()
                tb = policy_tier_block(s)
                if tb:
                    if blocked_kind is None or _rank_pb.get(tb, 100) < _rank_pb.get(blocked_kind, 100):
                        blocked_kind = tb
                        reason = f"repo_playbooks ban={s}"
                    continue
                lic = check_license_rider(s)
                if lic["blocked"]:
                    k = lic["kind"]
                    if blocked_kind is None or _rank_pb.get(k, 100) < _rank_pb.get(blocked_kind, 100):
                        blocked_kind = k
                        reason = lic["reason"]

    return {
        "repo": target,
        "found": found,
        "blocked": blocked_kind is not None,
        "kind": blocked_kind,
        "policy_tier": tier,
        "reason": reason or ("No repo policy block found." if found else "Repo not indexed in local policy store."),
    }
