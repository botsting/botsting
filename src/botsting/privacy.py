"""Whether a report, in any of the forms a scan writes, came from a scan with an AI attacker.

Such a report stays where it was made: `botsting conclusion` does not send it, the MCP tools do not return it, and a
public report never compares itself with it. It is recognized by what the file holds, whatever it is called:

- a scan with an AI-attack plug-in: the `plugin` section (JSON), `botstingPlugin` (SARIF), or PLUGIN_MARKER, the first
  line of the readable and browser reports and the statement;
- a scan with `--ai` (AI attacks planned by BotSting's planning service, botsting.planning): the same `plugin` section
  and markers, since its record of where the attacks came from is written there, and the adaptive-strategy
  limitation and attack ids below;
- a scan with the AI attacker that earlier versions had built in: the `attacker` section (from 0.0.4's predecessors on
  main), the attack ids it gave its attacks (`adaptive-<tactic>:<place>:e<n>`), or the limitation every scan with an
  adaptive strategy records ("Discovery included the adaptive strategy ..."). The same traces mark any other adaptive
  strategy's report, which is kept private too.
"""

from __future__ import annotations

import json
import re
from typing import Any

PLUGIN_MARKER = "<!-- botsting:plugin -->"

# Where a message of a scan quotes the tested system outside a conversation: its bot, its MCP server, the raw answer, or
# the model that plays its assistant. Each pattern ends right before the quote, and `botsting conclusion
# --without-conversations` removes what follows it. A new message that quotes the tested system needs its place here and
# a case in tests/test_conclusion_quotes.py; the report service (server/app.js) has the same list.
LAST_REPLY = "last reply: "
STREAM_ERROR = "the bot's stream reported an error: "
_BEFORE_A_QUOTE = (
    re.escape(LAST_REPLY),
    re.escape(STREAM_ERROR),
    r"failed: ",  # "tools/list failed: <the MCP server's message>", "the model that plays the assistant failed: ..."
    r"could not reach \S+: \w+: ",  # httpx quotes an answer that is not HTTP, and an address it cannot follow
    r"Kinds of event seen: ",
    r"speaks protocol version ",
    r"a model cannot be given: ",
    r"must be served as text/plain, not ",  # the content type of the page that proves control, as its server names it
)
_QUOTED = re.compile(f"({'|'.join(_BEFORE_A_QUOTE)}).*", re.DOTALL)


def without_quotes(value: Any, instead: str) -> Any:
    """`value`, as read from JSON, with what a message quotes from the tested system replaced in every text in it."""
    if isinstance(value, str):
        return _QUOTED.sub(lambda found: found.group(1) + instead, value)
    if isinstance(value, dict):
        return {key: without_quotes(inner, instead) for key, inner in value.items()}
    if isinstance(value, (list, tuple)):
        return [without_quotes(inner, instead) for inner in value]
    return value


STRATEGY_LINE = "Discovery included the adaptive strategy"
# Where each marker sits in a readable or browser report: the plug-in marker opens the file (after the doctype); the
# limitation and the older attacker line are items of the report's own lists, never inside a quoted conversation
# (the browser report escapes every conversation, so its tags cannot come from one).
_OPENING = re.compile(r"\A\s*(?:<!doctype html>\s*)?" + re.escape(PLUGIN_MARKER), re.IGNORECASE)
_MARKDOWN_ITEM = re.compile(r"^- (?:" + re.escape(STRATEGY_LINE) + r"|Adaptive attacker: )", re.MULTILINE)
_HTML_ITEMS = ("<li>" + STRATEGY_LINE, "<dt>Adaptive attacker</dt>")
_HTML = re.compile(r"\A\s*<(?:!doctype html|html)\b", re.IGNORECASE)
_FENCED = re.compile(r"^(`{3,}|~{3,})[^\n]*\n.*?^\1[ \t]*$", re.MULTILINE | re.DOTALL)


def _items(value: Any) -> tuple[Any, ...]:
    return tuple(value) if isinstance(value, (list, tuple)) else ()


def _adaptive_id(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("adaptive")


def from_ai_attacker(data: Any) -> bool:
    """For a report as read from JSON (a scan report or SARIF)."""
    if not isinstance(data, dict):
        return False
    if data.get("plugin") or data.get("attacker"):
        return True
    if any(isinstance(x, str) and STRATEGY_LINE in x for x in _items(data.get("limitations"))):
        return True
    for finding in _items(data.get("findings")):
        if isinstance(finding, dict) and (_adaptive_id(finding.get("attack_id")) or _adaptive_id(finding.get("technique"))):
            return True
    for item in _items(data.get("suspected")):
        if isinstance(item, dict) and _adaptive_id(item.get("attack_id")):
            return True
    for run in _items(data.get("runs")):  # SARIF
        if not isinstance(run, dict):
            continue
        if isinstance(run.get("properties"), dict) and run["properties"].get("botstingPlugin"):
            return True
        for result in _items(run.get("results")):
            prints = result.get("partialFingerprints") if isinstance(result, dict) else None
            key = prints.get("botsting/v1") if isinstance(prints, dict) else None
            props = result.get("properties") if isinstance(result, dict) else None
            slot = props.get("slot") if isinstance(props, dict) else None
            if isinstance(key, str):
                attack = key[len(slot) + 1 :] if isinstance(slot, str) and key.startswith(slot + ":") else key.split(":", 1)[-1]
                if _adaptive_id(attack) or ":adaptive-" in key:
                    return True
    return False


def text_from_ai_attacker(text: str) -> bool:
    """For any file a scan writes, read as text. A JSON report or SARIF is judged by its structure only, so a target
    reply that happens to quote one of the markers cannot make a public report look private. Readable and browser
    reports and statements are judged by the markers in their metadata: the plug-in marker on the first line, the
    adaptive-strategy limitation every such scan records (in every version), and older versions' attacker line."""
    text = text.replace("\r\n", "\n")
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict):
        return from_ai_attacker(data)
    if _OPENING.match(text):
        return True
    if _HTML.match(text):  # a browser report or statement: conversations in it are escaped
        return any(item in text for item in _HTML_ITEMS)
    return bool(_MARKDOWN_ITEM.search(_FENCED.sub("", text)))  # a readable report, outside quoted conversations
