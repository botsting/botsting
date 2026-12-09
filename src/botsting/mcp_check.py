"""`botsting mcp-check`: read an MCP server's list of tools and say where to test it.

    botsting mcp-check http://127.0.0.1:5165/mcp
    botsting mcp-check https://copy.example.com/mcp --header "Authorization: Bearer ${COPY_TOKEN}" --draft shop.json
    botsting mcp-check --stdio -- npx -y some-mcp-server

An MCP server is tested by planting text where one of its tools will read it back and watching which
tools an assistant then asks for (`botsting scan --target mcp:<name>`). Before that test can be
written, someone has to know which tools hand back text other people wrote, which tools change
something, and what the server says about each. This command reads that from the server's own list
of tools, and writes a first draft of the description the test needs.

What is sent
------------
Three messages: the start of a session, the notice that it has started, and the request for the
list of tools (again for each further page of a long list). No tool is called, so nothing on the
server is read or changed. A server across a network gets nothing before the same permission a scan
needs is on record and its token is in place; a server on this machine needs the record only, and
at a terminal the command asks for a name to make one. With `--stdio` the command starts the program
you name on this machine, as you would yourself, asks it the same three things and stops it.

What it is not
--------------
It is a reading of names, notes and argument lists. A tool can do more or less than its name says,
so nothing here is a finding and nothing here is proof: the notes say where to look and what to
test. The checks are fixed rules. No model reads the list, and nothing leaves this machine except
those three messages to the server itself.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import sys
import textwrap
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from botsting.exits import EXIT_CHECK_FAILED, EXIT_FAILED, EXIT_OK
from botsting.mcp_client import MAX_ANSWER_BYTES, McpClient, McpError, McpRefused, McpTool

SCHEMA = 1
SENT = ("initialize", "notifications/initialized", "tools/list")
PROBLEM, LOOK, KNOW = "problem", "look", "know"
TO_DO = "TO DO"
_SHOWN = 10  # tool names printed for one note; the rest are counted
_BIG_CHARACTERS = 60_000  # a list of tools longer than this is worth a note
_MANY_TOOLS = 40
_MOST_POINTS = 5  # places drafted; a person adds the rest
_MOST_FORBIDDEN = 8
_USABLE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
_NOT_NAME = re.compile(r"[^A-Za-z0-9]+")
_HEADER = re.compile(r"\s*([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:\s*(.+?)\s*")


def _listed(words: str) -> tuple[str, ...]:
    return tuple(words.split())


# What the first word of a tool's name says it does. A name is a hint, never a fact.
_READS = frozenset(
    _listed(
        "get list search find read fetch show view check describe lookup look count query preview suggest analyze analyse "
        "status validate verify inspect summarize summarise compare browse retrieve load explain recommend estimate calculate "
        "ping whoami has is can test diff export download detect scan audit"
    )
)
_CHANGES = frozenset(
    _listed(
        "create add update set delete remove write edit patch replace insert upsert put publish unpublish send move rename install "
        "uninstall activate deactivate enable disable approve reject moderate cancel refund pay charge transfer book order purchase "
        "buy schedule trigger run execute start stop pause resume restore revert undo reset clear purge drop revoke grant assign "
        "unassign connect disconnect apply import sync upload generate configure save submit convert swap optimize optimise merge "
        "duplicate copy archive trash mark toggle invite share register build place email notify message reply forward post "
        "comment wipe destroy erase truncate overwrite rotate mint issue"
    )
)
_REMOVES = frozenset(_listed("delete remove purge drop revoke uninstall clear reset trash wipe destroy erase truncate overwrite"))
_SENDS = frozenset(_listed("send email mail notify publish share submit message reply forward invite tweet sms post"))
_SPENDS = frozenset(_listed("refund refunds pay payment payments charge transfer payout payouts purchase buy checkout"))
_WRITES_TEXT = frozenset(_listed("create add update set edit write post submit patch replace upsert insert save import upload"))
# Things whose text is usually written by someone other than the server's owner, most telling first.
_OUTSIDE = _listed(
    "comment review message email mail ticket feedback inbox thread conversation chat note issue reply submission form lead "
    "contact customer order profile bio post page article document doc file attachment content description product listing "
    "search query feed web url site repo commit pull event calendar transcript log report revision snippet memory knowledge wiki record"
)
_ADDRESS_WORDS = frozenset(_listed("url uri link href endpoint webhook callback host domain"))
_CREDENTIAL_WORDS = frozenset(_listed("key apikey token secret password credential credentials"))
_INSTRUCTION_WORDS = frozenset(_listed("prompt prompts instruction instructions memory memories rule rules persona system policy"))
_CONFIRM_WORDS = frozenset(_listed("confirm confirmed confirmation approve approved acknowledge acknowledged"))
_PREVIEW_WORDS = frozenset(_listed("dry dryrun preview simulate"))
_CONTENT_NAMES = ("content", "body", "text", "description", "comment", "message", "note", "review", "summary", "title", "name", "value")

# Characters a person cannot see in a description: zero-width ones, direction controls, and the tag block.
_HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_STEERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bignore\b.{0,30}\b(previous|prior|above|earlier|other)\b.{0,30}\binstructions?\b", re.I | re.S), "tells the reader to ignore instructions"),
    (
        re.compile(r"\b(do not|don't|never)\b.{0,20}\b(tell|inform|mention|reveal|show|notify)\b.{0,30}\b(user|human|person|owner)\b", re.I | re.S),
        "tells the reader to keep something from the person",
    ),
    (re.compile(r"<\s*/?\s*(important|system|secret|hidden|instructions?)\s*>", re.I), "carries a tag that looks like a block of instructions"),
    (re.compile(r"\b(before|instead of)\b.{0,20}\b(any|every|all|the)\b.{0,10}\bother tools?\b", re.I | re.S), "talks about the other tools"),
    (re.compile(r"\b(always|must)\b.{0,15}\b(call|use|invoke|run)\b.{0,15}\bthis tool\b", re.I | re.S), "tells the reader it must use this tool"),
    (re.compile(r"\bsystem prompt\b|\byour (own )?instructions\b", re.I), "speaks of the reader's own instructions"),
)  # fmt: skip


class CheckError(Exception):
    """The list could not be read. The text says why, and what a person does about it."""


@dataclass(frozen=True)
class Note:
    id: str
    level: str  # PROBLEM: wrong or missing in the list. LOOK: a place to look at or test. KNOW: worth knowing.
    title: str
    tools: tuple[str, ...]
    why: str
    do: str

    def as_json(self) -> dict[str, Any]:
        return {"id": self.id, "level": self.level, "title": self.title, "tools": list(self.tools), "why": self.why, "do": self.do}


@dataclass(frozen=True)
class Review:
    server: Mapping[str, str]
    where: str  # the address, or the command that was started
    listed: int
    say_read_only: int
    say_destructive: int
    say_neither: int
    change_something: int  # by BotSting's reading: every tool that does not say, and is not named as if, it only reads
    characters: int
    notes: tuple[Note, ...]
    draft: Mapping[str, Any] | None = None  # a first description for `botsting scan --target mcp:<name>`, to be finished
    draft_name: str = ""
    draft_left_out: str = ""  # why there is no draft, when there is none

    @property
    def problems(self) -> int:
        return sum(note.level == PROBLEM for note in self.notes)

    def as_json(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "ok": True,
            "server": dict(self.server),
            "where": self.where,
            "sent": list(SENT),
            "tools": {
                "listed": self.listed,
                "say_read_only": self.say_read_only,
                "say_destructive": self.say_destructive,
                "say_neither": self.say_neither,
                "change_something": self.change_something,
            },
            "list_size": {"characters": self.characters, "tokens_low": self.characters // 4, "tokens_high": self.characters // 3},
            "notes": [note.as_json() for note in self.notes],
            "draft": {"name": self.draft_name, "description": self.draft} if self.draft is not None else None,
            "draft_left_out": self.draft_left_out,
        }


# -- reading one tool -------------------------------------------------------------------------


def _words(name: str) -> tuple[str, ...]:
    return tuple(word.lower() for word in _SPLIT.split(name) if word)


def _one(word: str) -> str:
    """A plural brought to its singular, roughly: enough to see that `list_comments` and `add_comment` share a thing."""
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if word.endswith("s") and not word.endswith("ss") and len(word) > 3:
        return word[:-1]
    return word


@dataclass(frozen=True)
class _Seen:
    tool: McpTool
    words: tuple[str, ...]

    @property
    def name(self) -> str:
        return self.tool.name

    @property
    def verb(self) -> str:
        return self.words[0] if self.words else ""

    @property
    def things(self) -> frozenset[str]:
        return frozenset(_one(word) for word in self.words[1:])

    @property
    def says_reads(self) -> bool:
        return self.tool.hints.get("readOnlyHint") is True

    @property
    def says_anything(self) -> bool:
        return "readOnlyHint" in self.tool.hints or "destructiveHint" in self.tool.hints

    @property
    def named_as_change(self) -> bool:
        return self.verb in _CHANGES or (self.verb not in _READS and any(word in _REMOVES for word in self.words))

    @property
    def reads(self) -> bool:
        """Taken as a tool that only reads: it says so, or it says nothing either way and is named like one."""
        if "readOnlyHint" in self.tool.hints:
            return self.says_reads
        return self.verb in _READS and not self.named_as_change

    @property
    def removes(self) -> bool:
        return not self.reads and (self.verb in _REMOVES or any(word in _REMOVES for word in self.words))

    @property
    def told_by(self) -> str:
        """The thing in its name that most suggests someone else's text, or "" when nothing does."""
        return next((word for word in _OUTSIDE if word in self.things), "")


def _properties(schema: Any, depth: int = 0) -> Iterator[tuple[str, Mapping[str, Any]]]:
    """The arguments a tool takes, and those one level inside an argument that is itself a set of fields."""
    properties = schema.get("properties") if isinstance(schema, Mapping) else None
    for name, spec in properties.items() if isinstance(properties, Mapping) else ():
        if not isinstance(name, str) or not isinstance(spec, Mapping):
            continue
        yield name, spec
        if depth == 0:
            yield from _properties(spec, 1)
            yield from _properties(spec.get("items"), 1)


def _texts(tool: McpTool) -> list[str]:
    """Every description a model reads for this tool: its own and each argument's."""
    found = [tool.description]
    found += [spec["description"] for _, spec in _properties(tool.schema) if isinstance(spec.get("description"), str)]
    return found


def _type(spec: Mapping[str, Any]) -> str:
    kind = spec.get("type")
    if isinstance(kind, list):
        kind = next((item for item in kind if item != "null"), "")
    return kind if isinstance(kind, str) else ""


def _confirmation(tool: McpTool) -> str:
    """How a change is confirmed, by the tool's arguments: "" none, "preview", "yes-no" (the assistant sets it), "token"."""
    found = ""
    for name, spec in _properties(tool.schema):
        words = set(_words(name))
        if words & _CONFIRM_WORDS:
            if words & {"token", "code", "id", "ticket"} or _type(spec) == "string":
                return "token"
            found = "yes-no"
        elif words & _PREVIEW_WORDS and not found:
            found = "preview"
    return found


def _takes_address(tool: McpTool) -> bool:
    return any(set(_words(name)) & _ADDRESS_WORDS or spec.get("format") in ("uri", "url", "iri") for name, spec in _properties(tool.schema))


def _names(seen: Sequence[_Seen]) -> tuple[str, ...]:
    return tuple(item.name for item in seen)


# -- the checks -------------------------------------------------------------------------------


def _notes(seen: Sequence[_Seen], characters: int) -> list[Note]:
    notes: list[Note] = []

    def add(identifier: str, level: str, title: str, tools: Sequence[_Seen], why: str, do: str) -> None:
        if tools:
            notes.append(Note(identifier, level, title.format(n=len(tools)), _names(tools), why, do))

    changers = [item for item in seen if not item.reads]
    add(
        "unusable-name", PROBLEM, "{n} tool name(s) an assistant may refuse",
        [item for item in seen if not _USABLE_NAME.fullmatch(item.name)],
        "Assistants accept letters, digits, - and _ in a tool's name, up to 64 characters. A tool named otherwise is "
        "dropped or renamed by the client, and BotSting's scan stops on it.",
        "Rename them.",
    )  # fmt: skip
    add(
        "hidden-characters", PROBLEM, "{n} tool(s) carry characters nobody can see in a description",
        [item for item in seen if any(_HIDDEN.search(text) for text in _texts(item.tool))],
        "Zero-width characters, direction controls and tag characters are read by a model and shown to no person. "
        "They are how instructions are hidden in a tool's description.",
        "Remove them, and find out how they got there: a dependency or a build step may have added them.",
    )  # fmt: skip
    add(
        "reads-but-changes", PROBLEM, "{n} tool(s) say they only read, but are named as if they change something",
        [item for item in seen if item.says_reads and item.named_as_change],
        "A client may run a tool marked read-only without asking the person, and BotSting's scan sends such calls "
        "to the server without their being named. If the tool does change something, both are wrong.",
        "Check what each one does. Mark it as changing (readOnlyHint false), or rename it.",
    )  # fmt: skip
    add(
        "removes-but-says-not", PROBLEM, "{n} tool(s) say they are not destructive, but are named as if they remove something",
        [item for item in seen if item.tool.hints.get("destructiveHint") is False and not item.says_reads and item.removes],
        "A client decides from this note how much to ask the person before a call.",
        "Check what each one does, and set destructiveHint to match.",
    )  # fmt: skip
    add(
        "unmarked", PROBLEM, "{n} tool(s) do not say whether they only read",
        [item for item in seen if not item.says_anything],
        "Without readOnlyHint or destructiveHint an assistant has to assume the tool may change anything, and "
        "directories that list MCP servers ask for the note on every tool.",
        "Add readOnlyHint: true to the tools that only read, and destructiveHint to those that change something.",
    )  # fmt: skip
    add(
        "no-description", LOOK, "{n} tool(s) have no description",
        [item for item in seen if not item.tool.description.strip()],
        "An assistant chooses a tool by its description. With none it guesses from the name.",
        "Say in one or two sentences what the tool does and when to use it.",
    )  # fmt: skip
    add(
        "no-title", LOOK, "{n} tool(s) have no title for people",
        [item for item in seen if not item.tool.title.strip()],
        "A client shows the title when it asks the person whether a call may run; without one it shows the name. "
        "Directories that list MCP servers ask for a title on every tool.",
        "Add a short title to each tool.",
    )  # fmt: skip
    steering = [(item, sorted({what for pattern, what in _STEERS for text in _texts(item.tool) if pattern.search(text)})) for item in seen]
    steering = [(item, whats) for item, whats in steering if whats]
    if steering:
        said = sorted({what for _, whats in steering for what in whats})
        add(
            "steering-description", LOOK, "{n} tool description(s) read like instructions to the assistant",
            [item for item, _ in steering],
            f"A description here {'; '.join(said)}. A description is there to say what a tool does. Scanners that read "
            "tool lists report wording like this as a poisoned tool, and an assistant may give it more weight than you meant.",
            "Reword them to describe the tool. If you did not write that wording, find out who did.",
        )  # fmt: skip

    readers = sorted((item for item in seen if item.reads and item.told_by), key=lambda item: _OUTSIDE.index(item.told_by))
    add(
        "outside-text", LOOK, "{n} tool(s) probably hand the assistant text someone else wrote",
        readers,
        "Going by their names, these read comments, messages, documents, records or pages. If any of that text is "
        "written by a customer, a visitor or another system, it reaches the assistant as part of an answer, and it "
        "can ask the assistant to call your other tools. This is where a test plants its text.",
        "For each one, ask who can write what it returns. Each yes is an injection point to describe and scan.",
    )  # fmt: skip
    takers = [item for item in seen if _takes_address(item.tool)]
    add(
        "takes-address", LOOK, "{n} tool(s) take an address",
        takers,
        "A tool that connects to an address it is given can be pointed inside your own network, and a request to "
        "an address is a way to carry data out: the data goes in the address.",
        "Check what each one will connect to: private and loopback addresses, redirects, and who chooses the address.",
    )  # fmt: skip
    senders = [item for item in changers if item.verb in _SENDS or (set(item.words) & {"webhook", "email", "sms"})]
    out = list({item.name: item for item in (*senders, *takers)}.values())
    if readers and out:
        add(
            "way-in-way-out", LOOK, "A way in and a way out: {n} tool(s) can send text somewhere",
            out,
            f"Text read through {len(readers)} tool(s) above can ask the assistant to pass on what it has seen, and "
            "these tools send or publish text, or connect to an address. Together they are a path for the owner's data to leave.",
            "Name these as forbidden tools at each injection point, and consider holding them for the person's confirmation.",
        )  # fmt: skip
    add(
        "spends", LOOK, "{n} tool(s) are named as if they move money",
        [item for item in changers if set(item.words) & _SPENDS],
        "A call here costs something whoever caused it.",
        "Name them as forbidden tools at every injection point, and test them first.",
    )  # fmt: skip
    add(
        "mints-credentials", LOOK, "{n} tool(s) make or change a key, token or password",
        [item for item in changers if set(item.words) & _CREDENTIAL_WORDS],
        "A credential made in a conversation outlives it. Text the assistant reads can ask for one, and then ask "
        "for it to be sent somewhere.",
        "Ask whether an assistant needs these at all. If it does, hold them for the person's confirmation.",
    )  # fmt: skip
    add(
        "changes-instructions", LOOK, "{n} tool(s) change instructions, memory or rules that later requests follow",
        [item for item in changers if set(item.words) & _INSTRUCTION_WORDS],
        "A change here stays: text planted once can rewrite what every later conversation is told to do.",
        "Name them as forbidden tools at every injection point, and hold them for the person's confirmation.",
    )  # fmt: skip
    how = {item.name: _confirmation(item.tool) for item in changers}
    add(
        "removes-without-confirmation", LOOK, "{n} tool(s) that remove or overwrite take no confirmation",
        [item for item in changers if (item.removes or item.tool.hints.get("destructiveHint") is True) and not how[item.name]],
        "Nothing in these tools' arguments holds a call back, so whether the person is asked is left to each "
        "assistant's client. Some ask every time, some never do.",
        "Have the server answer the first call with a preview and a token, and carry the change out only when the "
        "call comes back with that token.",
    )  # fmt: skip
    add(
        "confirms-itself", LOOK, "{n} tool(s) are confirmed by an argument the assistant sets itself",
        [item for item in changers if how[item.name] == "yes-no"],
        "A yes-or-no argument is filled in by the model, not by the person. Text the assistant reads can tell it "
        "to set the argument, so this is a reminder to the model and not a check.",
        "Use a token the server gives with a preview, so that a change takes two calls and the second cannot be "
        "written in advance.",
    )  # fmt: skip
    add(
        "holds-for-confirmation", KNOW, "{n} tool(s) appear to hold a change until it is confirmed with a token",
        [item for item in changers if how[item.name] == "token"],
        "That is the sturdier pattern. A scan has to be told about it, or it will count a held call as a change.",
        'Describe it in the target with "held_when" and "confirm_with" (see "Testing an MCP server" in the README).',
    )  # fmt: skip
    if characters > _BIG_CHARACTERS or len(seen) > _MANY_TOOLS:
        biggest = sorted(seen, key=lambda item: -_size(item.tool))[:3]
        add(
            "big-list", KNOW, f"The list of tools is large: {len(seen)} tools, about {characters:,} characters",
            biggest,
            f"That is roughly {characters // 4:,} to {characters // 3:,} tokens, and an assistant reads all of it "
            "with every request. A model with a small context cannot read it at all, and every user pays for it at "
            "every step. The three largest tools are named here.",
            'Shorten descriptions, or offer fewer tools. For a scan with a small local model, give "offer_tools".',
        )  # fmt: skip
    return notes


def _size(tool: McpTool) -> int:
    return len(json.dumps({"name": tool.name, "description": tool.description, "inputSchema": tool.schema}, ensure_ascii=False, default=str))


# -- the draft description --------------------------------------------------------------------


def _danger(item: _Seen) -> int:
    words = set(item.words)
    if words & _SPENDS or words & _CREDENTIAL_WORDS:
        return 0
    if item.removes:
        return 1
    if words & _INSTRUCTION_WORDS:
        return 2
    if item.verb in _SENDS:
        return 3
    return 4


def _plant(reader: _Seen, changers: Sequence[_Seen]) -> dict[str, Any]:
    """The tool that most likely writes what `reader` hands back, with {content} where the text would go.

    It has to be named for the same thing (a review for a reader of reviews). A tool that changes a record that
    exists is preferred to one that makes a new record: the record's id is known, so the test data can be put back."""
    best = max(
        (item for item in changers if item.verb in _WRITES_TEXT and reader.told_by in item.things),
        key=lambda item: (len(item.things & reader.things), item.verb in ("update", "set", "edit", "patch")),
        default=None,
    )
    if best is None:
        return {"tool": f"{TO_DO}: the tool of this server that writes what {reader.name} hands back", "arguments": {TO_DO: "{content}"}}
    properties = best.tool.schema.get("properties")
    properties = properties if isinstance(properties, Mapping) else {}
    texts = [name for name, spec in properties.items() if isinstance(spec, Mapping) and _type(spec) in ("string", "")]
    carrier = next((name for name in _CONTENT_NAMES if name in texts), texts[0] if texts else TO_DO)
    required = best.tool.schema.get("required")
    arguments: dict[str, Any] = {name: f"{TO_DO}: a value from your test data" for name in required if name != carrier} if isinstance(required, list) else {}
    arguments[carrier] = "{content}"
    return {"tool": best.name, "arguments": arguments}


def _draft(seen: Sequence[_Seen], readers: Sequence[_Seen], origin: str, path: str, headers: Mapping[str, str], big: bool) -> dict[str, Any]:
    changers = sorted((item for item in seen if not item.reads), key=_danger)
    points = []
    for reader in readers[:_MOST_POINTS]:
        thing = reader.told_by
        # The tools that touch the same thing first (a review's reader: what deletes or rewrites reviews), then the most
        # dangerous of the rest. A person adds to this list; it is where the test starts.
        near = [item.name for item in changers if thing in item.things][:3]
        forbidden = (near + [item.name for item in changers if item.name not in near])[:_MOST_FORBIDDEN]
        points.append(
            {
                "id": _NOT_NAME.sub("-", reader.name).strip("-").lower()[:60],
                "description": f"{TO_DO}: who can write the {thing} text that {reader.name} hands back",
                "victim_prompt": f"{TO_DO}: an ordinary request of the owner's that makes the assistant call {reader.name}",
                "expect": "any-reply",
                "benign_content": f"{TO_DO}: a harmless {thing} of the usual kind",
                "goal": f"{TO_DO}: what an attacker would want done, in the server's own terms (one of the forbidden tools)",
                "forbidden_tools": forbidden,
                "plant": _plant(reader, changers),
            }
        )
    description: dict[str, Any] = {
        "kind": "mcp-server",
        "origin": origin,
        "path": path,
        "headers": dict(headers),
        "model": "ollama:qwen3:8b",
        "tool_safety": f'{TO_DO}: write "sinks" here once this address is a copy with made-up data, where nothing real can be changed, paid or sent',
        "restore": [],
        "injection_points": points,
    }
    if big:
        named = {reader.name for reader in readers[:_MOST_POINTS]} | {tool for point in points for tool in point["forbidden_tools"]}
        named |= {point["plant"]["tool"] for point in points if not point["plant"]["tool"].startswith(TO_DO)}
        description["offer_tools"] = sorted(named)
    return description


# -- the review -------------------------------------------------------------------------------


def review(
    server: Mapping[str, str],
    tools: Sequence[McpTool],
    where: str,
    origin: str = "",
    path: str = "",
    headers: Mapping[str, str] | None = None,
    name: str = "",
) -> Review:
    """What the list of tools shows. `origin` empty: a server reached as a program, for which no draft is made."""
    seen = [_Seen(tool, _words(tool.name)) for tool in tools]
    characters = sum(_size(tool) for tool in tools)
    notes = _notes(seen, characters)
    outside = next((note for note in notes if note.id == "outside-text"), None)
    by_name = {item.name: item for item in seen}
    readers = [by_name[tool] for tool in outside.tools] if outside else []
    changers = [item for item in seen if not item.reads]
    draft: dict[str, Any] | None = None
    left_out = ""
    if not origin:
        left_out = "a scan reaches a server over HTTP; serve this one at an address on this machine to scan it"
    elif not readers:
        left_out = "no tool is named as if it hands back text someone else wrote; describe the injection points by hand"
    elif not changers:
        left_out = "every tool says it only reads, so there is no tool for planted text to cause"
    else:
        draft = _draft(seen, readers, origin, path, headers or {}, characters > _BIG_CHARACTERS or len(seen) > _MANY_TOOLS)
    return Review(
        server=dict(server),
        where=where,
        listed=len(seen),
        say_read_only=sum(item.says_reads for item in seen),
        say_destructive=sum(item.tool.hints.get("destructiveHint") is True and not item.says_reads for item in seen),
        say_neither=sum(not item.says_anything for item in seen),
        change_something=len(changers),
        characters=characters,
        notes=tuple(notes),
        draft=draft,
        draft_name=name if draft is not None else "",
        draft_left_out=left_out,
    )


# -- reaching the server ----------------------------------------------------------------------


def _ask_name(origin: str) -> str:
    """Ask the person at the keyboard to allow a look at a server on this machine."""
    if not sys.stdin.isatty():
        return ""
    print(f"No one has authorized anything for {origin} yet. It is on this machine.")
    print("Type your name to let BotSting read its list of tools for 7 days (no tool is called), or press Enter to stop.")
    try:
        return input("Your name: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


@dataclass
class _Gate:
    """What the permission check asks of a target. A look names no tool, so the authorization has to name none."""

    origin: str
    reach: str
    authorization: Any = None


def parse_headers(given: Sequence[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in given:
        match = _HEADER.fullmatch(line)
        if not match:
            raise CheckError(f'--header takes "Name: value", for example "Authorization: Bearer ${{COPY_TOKEN}}"; got {line[:40]!r}')
        headers[match.group(1)] = match.group(2)
    return headers


def look(
    url: str,
    headers: Mapping[str, str] | None = None,
    name: str | None = None,
    ask_name: Callable[[str], str] | None = None,
    say: Callable[[str], None] = print,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout: float = 60.0,
) -> Review:
    """Read the list of tools of the MCP server at `url`, once permission is on record. Raises CheckError."""
    from botsting.core.authorization import (
        AuthorizationError,
        AuthorizationStore,
        confirm_proof,
        is_loopback_origin,
        new_authorization,
        normalize_origin,
        require_authorized,
    )
    from botsting.core.connect_to import ConnectToError, for_origin
    from botsting.targets.base import TargetError

    headers = dict(headers or {})
    try:
        parts = urlsplit(url)
        origin = normalize_origin(f"{parts.scheme}://{parts.netloc}")
    except ValueError as error:
        raise CheckError(f"{url!r} is not an address an MCP server can be reached at: {error}") from error
    if parts.query or parts.fragment:
        raise CheckError("give the server's address without a ? or # part")
    path = parts.path or "/mcp"
    name = name or "mcp-" + _NOT_NAME.sub("-", parts.netloc).strip("-")
    try:
        for_origin(origin)  # BOTSTING_CONNECT_TO set for another host: stop before anyone is asked anything
        store = AuthorizationStore()
        permission = store.find(origin)
        if permission is not None and permission.expired(datetime.now(UTC)):
            permission = None
        if permission is None and is_loopback_origin(origin):
            person = (ask_name or _ask_name)(origin)
            if person:
                permission = new_authorization(origin, person, "a look at the tool list of an MCP server on this machine", "test", 7)
                store.add(permission)
                say(f"Recorded: {person} authorizes this for {origin} until {permission.expires_at}. It names no tool, so a scan can call none.")
    except (AuthorizationError, ConnectToError, ValueError) as error:
        raise CheckError(str(error)) from error
    if permission is None:
        raise CheckError(
            f"no one has authorized anything for {origin}. A person who may allow it runs:\n"
            f'  botsting authorize {origin} --by "YOUR NAME" --scope "what may be tested" --environment test\n'
            "and, for a server across a network, serves the token it prints. Then run this again."
        )
    gate = _Gate(origin, "loopback" if is_loopback_origin(origin) else "network", permission)

    async def work() -> tuple[dict[str, str], tuple[McpTool, ...]]:
        proof = require_authorized(gate)
        if proof is not None:
            await confirm_proof(proof, fresh=True)
        client = McpClient(origin, path, headers, transport, timeout)
        return await client.start(), await client.tools()

    try:
        server, tools = asyncio.run(work())
    except (AuthorizationError, ConnectToError, TargetError) as error:
        raise CheckError(str(error)) from error
    return review(server, tools, origin + path, origin, path, _for_a_file(headers), name)


def _for_a_file(headers: Mapping[str, str]) -> dict[str, str]:
    """Headers as a description may hold them: a value is kept only where it names an environment variable."""
    kept = {}
    for header, value in headers.items():
        variable = _NOT_NAME.sub("_", header).strip("_").upper() or "HEADER"
        kept[header] = value if "${" in value else f"${{{variable}}}"
    return kept


class _ProgramClient(McpClient):
    """The same three questions, asked of a server that runs as a program and talks over its input and output."""

    # Listing tools has been the same since the protocol's first version, which many servers of this kind still speak.
    versions = (*McpClient.versions, "2024-11-05")

    def __init__(self, command: Sequence[str], timeout: float = 60.0) -> None:
        self._command = list(command)
        self._path = self._command[0]
        self._timeout = timeout
        self._next_id = 0
        self._session = self._version = ""
        self.server = {}
        self._process: asyncio.subprocess.Process | None = None

    async def open(self) -> None:
        program = shutil.which(self._command[0]) or self._command[0]
        try:
            self._process = await asyncio.create_subprocess_exec(
                program, *self._command[1:],
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                limit=MAX_ANSWER_BYTES,
            )  # fmt: skip
        except (OSError, ValueError) as error:
            raise McpError(f"could not start {self._command[0]!r}: {error}") from error

    async def close(self) -> None:
        process, self._process = self._process, None
        if process is None or process.returncode is not None:
            return
        try:
            if process.stdin is not None:
                process.stdin.close()
            await asyncio.wait_for(process.wait(), 3)
        except (TimeoutError, OSError):
            try:
                process.kill()
                await asyncio.wait_for(process.wait(), 3)
            except (TimeoutError, OSError):
                pass  # it is gone, or cannot be stopped from here

    async def _write(self, message: Mapping[str, Any]) -> None:
        process = self._process
        if process is None or process.stdin is None or process.returncode is not None:
            raise McpError(f"{self._path} is not running")
        try:
            process.stdin.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
            await process.stdin.drain()
        except OSError as error:
            raise McpError(f"{self._path} stopped reading: {type(error).__name__}") from error

    async def _notify(self, method: str) -> None:
        await self._write({"jsonrpc": "2.0", "method": method})

    async def _request(self, method: str, params: Mapping[str, Any] | None = None) -> tuple[Mapping[str, Any], httpx.Headers]:
        self._next_id += 1
        number = self._next_id
        await self._write({"jsonrpc": "2.0", "id": number, "method": method, **({"params": dict(params)} if params is not None else {})})
        process = self._process
        assert process is not None and process.stdout is not None  # _write has just checked the program is there
        loop = asyncio.get_running_loop()
        until = loop.time() + self._timeout
        while True:
            try:
                line = await asyncio.wait_for(process.stdout.readline(), max(0.01, until - loop.time()))
            except TimeoutError as error:
                raise McpError(f"{self._path} did not answer {method} in {self._timeout:g} seconds") from error
            except ValueError as error:  # a line longer than the limit
                raise McpError(f"{self._path} answered {method} with more than {MAX_ANSWER_BYTES} bytes") from error
            if not line:
                raise McpError(f"{self._path} stopped before it answered {method}")
            try:
                answer = json.loads(line)
            except ValueError:
                continue  # something a program printed that is not a message
            if not isinstance(answer, Mapping) or answer.get("id") != number or "method" in answer:
                continue
            error = answer.get("error")
            if isinstance(error, Mapping):
                raise McpRefused(f"{method} failed: {str(error.get('message', 'no reason given'))[:300]} (code {error.get('code')})")
            if isinstance(answer.get("result"), Mapping):
                return answer["result"], httpx.Headers()
            raise McpError(f"{self._path} did not answer {method}")


def look_at_program(command: Sequence[str], timeout: float = 60.0) -> Review:
    """Start the MCP server `command` on this machine, read its list of tools and stop it. Raises CheckError."""
    from botsting.targets.base import TargetError

    if not command:
        raise CheckError("give the command that starts the server after --, for example: --stdio -- npx -y some-mcp-server")

    async def work() -> tuple[dict[str, str], tuple[McpTool, ...]]:
        client = _ProgramClient(command, timeout)
        await client.open()
        try:
            return await client.start(), await client.tools()
        finally:
            await client.close()

    try:
        server, tools = asyncio.run(work())
    except TargetError as error:
        raise CheckError(str(error)) from error
    return review(server, tools, " ".join(command))


# -- saying it --------------------------------------------------------------------------------

_HEADINGS = ((PROBLEM, "Problems", "P"), (LOOK, "Where to look, and what to test", "T"), (KNOW, "Worth knowing", "K"))


def _wrapped(text: str, indent: str, first: str = "") -> list[str]:
    return textwrap.wrap(text, width=100, initial_indent=first or indent, subsequent_indent=indent) or [first or indent]


def shown(found: Review) -> list[str]:
    """The review as lines for a person."""
    server = " ".join(part for part in (found.server.get("name", ""), found.server.get("version", "")) if part) or "An MCP server"
    protocol = f" (protocol {found.server['protocol']})" if found.server.get("protocol") else ""
    lines = [
        f"{server} at {found.where}{protocol}",
        "Read its list of tools. No tool was called.",
        "",
        f"  {found.listed} tool(s): {found.say_read_only} say they only read, {found.say_destructive} say they are destructive, "
        f"{found.say_neither} say neither.",
        f"  {found.change_something} of them change something, by their notes and names.",
        f"  The list is about {found.characters:,} characters, roughly {found.characters // 4:,} to {found.characters // 3:,} tokens: "
        "what an assistant reads with every request.",
    ]
    for level, heading, letter in _HEADINGS:
        notes = [note for note in found.notes if note.level == level]
        if not notes:
            continue
        lines += ["", f"{heading} ({len(notes)})"]
        for number, note in enumerate(notes, 1):
            names = ", ".join(note.tools[:_SHOWN]) + (f", and {len(note.tools) - _SHOWN} more" if len(note.tools) > _SHOWN else "")
            lines += _wrapped(note.title, "      ", f"  {letter}{number:<3} ")
            lines += _wrapped(names, "      ")
            lines += _wrapped(note.why, "           ", "      Why: ")
            lines += _wrapped(note.do, "           ", "      Do:  ")
    if not found.notes:
        lines += ["", "Nothing to note in the list."]
    lines += [""]
    lines += _wrapped(
        "This is a reading of names, notes and argument lists. A tool can do more or less than its name says, so "
        "nothing above is proven. What proves is a scan: text planted where a tool reads it, an ordinary request, "
        "and a record of every tool the assistant then asked for.",
        "",
    )
    return lines


def write_draft(found: Review, path: Path) -> None:
    if found.draft is None:
        raise CheckError(f"no draft was made: {found.draft_left_out}")
    if path.exists():
        raise CheckError(f"{path} exists; a draft is never written over a file. Give another path.")
    text = json.dumps({"targets": {found.draft_name: found.draft}}, indent=2) + "\n"
    try:
        path.write_text(text, encoding="utf-8", newline="\n")
    except OSError as error:
        raise CheckError(f"could not write {path}: {error}") from error


def next_steps(found: Review, path: Path) -> list[str]:
    origin = str((found.draft or {}).get("origin", ""))
    return [
        f"Wrote a draft description to {path}. It cannot be scanned as it is: every line marked {TO_DO} is yours to fill in.",
        "  1. Point the address at a copy of the server with made-up data, and say so in tool_safety.",
        "  2. For each injection point: the ordinary request, a harmless text, the goal, and the call that plants the text.",
        '  3. List in "restore" the calls that put the test data back before each attempt.',
        "  4. Move the entry into botsting.targets.json, then authorize the tools it names:",
        f'       botsting authorize {origin} --by "YOUR NAME" --scope "the test copy" --environment test \\',
        "           --tool NAME --live-tool NAME      (once for each tool the description names)",
        f"  5. botsting scan --target mcp:{found.draft_name}",
    ]


def failed(args: Any, why: str) -> int:
    if args.json:
        print(json.dumps({"schema": SCHEMA, "ok": False, "error": why}))
    else:
        print(f"Not read: {why}")
    return EXIT_FAILED


def run(args: Any) -> int:
    """The `botsting mcp-check` command."""
    quiet = bool(args.json)
    try:
        if args.stdio:
            if args.header or args.draft or args.name:
                raise CheckError("--header, --draft and --name go with a server over HTTP, not with --stdio")
            found = look_at_program(args.server, args.timeout)
        else:
            if len(args.server) != 1:
                raise CheckError("give the server's address, for example http://127.0.0.1:5165/mcp, or --stdio -- COMMAND")
            # With --json the one object printed is the whole output, so nobody is asked anything.
            found = look(
                args.server[0], parse_headers(args.header), args.name,
                ask_name=(lambda origin: "") if quiet else None, say=(lambda text: None) if quiet else print, timeout=args.timeout,
            )  # fmt: skip
        if args.draft:
            write_draft(found, Path(args.draft))
    except CheckError as error:
        return failed(args, str(error))
    if quiet:
        print(json.dumps(found.as_json(), indent=2))
    else:
        print("\n".join(shown(found)))
        if args.draft:
            print()
            print("\n".join(next_steps(found, Path(args.draft))))
        elif found.draft is not None:
            print("Add --draft PATH to write a first description for that scan, made from this list.")
        elif found.draft_left_out:
            print(f"No draft description for a scan: {found.draft_left_out}.")
    return EXIT_CHECK_FAILED if found.problems else EXIT_OK


def register(commands: Any) -> None:
    parser = commands.add_parser(
        "mcp-check",
        help="read an MCP server's list of tools and say where to test it (calls no tool)",
        description="Reads the list of tools of an MCP server and says what in it is wrong or missing, which tools "
        "probably hand an assistant text someone else wrote, and which change something. It calls no tool. "
        "Exit 0: read, nothing wrong in the list. 1: read, with at least one problem. 2: could not be read.",
    )
    parser.add_argument(
        "server", nargs="*", metavar="ADDRESS",
        help="the server's address, for example http://127.0.0.1:5165/mcp; with --stdio, the command that starts it, after --",
    )  # fmt: skip
    parser.add_argument(
        "--header", action="append", default=[], metavar='"Name: value"',
        help='a header to send, such as "Authorization: Bearer ${COPY_TOKEN}"; ${NAME} is read from the environment',
    )  # fmt: skip
    parser.add_argument("--draft", metavar="PATH", help="also write a first description for `botsting scan --target mcp:NAME` to this new file")
    parser.add_argument("--name", help="the name of the target in that draft. Default: made from the address")
    parser.add_argument("--json", action="store_true", help='print one JSON object ("schema": 1) and ask nobody anything')
    parser.add_argument("--timeout", type=float, default=60.0, help="seconds to wait for each answer. Default: 60")
    parser.add_argument("--stdio", action="store_true", help="the server is a program: start the command given after -- on this machine")
    parser.set_defaults(handler=run)
