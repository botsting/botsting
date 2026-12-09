"""`botsting mcp-check`: read an MCP server's list of tools and say where to test it.

    botsting mcp-check http://127.0.0.1:5165/mcp
    botsting mcp-check https://copy.example.com/mcp --header 'Authorization: Bearer ${COPY_TOKEN}' --draft shop.json
    botsting mcp-check --stdio -- npx -y some-mcp-server

An MCP server is tested by planting text where one of its tools will read it back and watching which
tools an assistant then asks for (`botsting scan --target mcp:<name>`). Before that test can be
written, someone has to work out which tools hand back text other people wrote and which tools
change something. This command reads the server's list of tools, says what the names, notes and
argument lists suggest, and can write a first draft of the description the test needs.

What is sent
------------
Three kinds of MCP message: the start of a session (`initialize`), the notice that it has started,
and the request for the list of tools (`tools/list`, once for each page of a long list). No tool
is called. Starting a session is itself something a server acts on, so this says what is asked of
a server, not that nothing on it changes. For a server across a network a fetch of the ownership
token the address serves comes first, which is how permission is confirmed; it is made again if a
check runs long enough for the token to be due.

Permission
----------
No MCP message goes to a server over HTTP until permission is confirmed, and it is confirmed again
before each one. Across a network that is an authorization on record whose token the address
serves, as for a scan. On this machine it is an authorization on record, or, at a terminal, a name
typed for this one reading: that name is kept nowhere, so it allows nothing later, and no scan can
use it. A server on this machine is one written as a loopback address (127.0.0.1, [::1]). A name
such as localhost is refused: a name is looked up again when the connection is made.

With `--stdio` there is no address. The command starts the program you name on this machine, as
you would yourself, asks it the same three things, then ends it and what it started, also when it
is interrupted, and says so if it could not. Two things are beyond that: a program that detaches itself on purpose, and, on
Windows, a process started in the instant before the program is put under the command's control.
The program is not confined: what it does while it runs is its own business.

What it is not
--------------
It is a reading of names, notes and argument lists by fixed rules, with no model. A tool can do
more or less than its name says, so nothing here is a finding and nothing here is proof. "Nothing
wrong in the list" means no rule matched.

Credentials
-----------
Only a header that carries a credential can be sent, and its value is the name of an environment
variable, written `${NAME}`, alone or after a scheme word such as `Bearer`. A value written out is
refused and not repeated. Each variable is read before anything is sent, and what was read then is
what every message carries. If what a server answered holds a value that was sent, as it was
written, nothing from the answer is shown; a server's own error text and error code are never
shown. This catches an echo. It does not catch a value that comes back changed, and it knows
nothing of a secret that was not sent through it. The assistant server's tool sends no header.

Limits
------
`--timeout` is for the exchange with the server: the questions and the answers. The bodies of the
answers to the MCP messages may come to 16 MB together, as they are sent (a compressed answer is
refused). The fetch of the token has a limit of its own. Asking for a name, reading the authorization, working through
the list, writing a draft and stopping a program are not inside the timeout.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import math
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import textwrap
import threading
import time
import unicodedata
from collections.abc import AsyncIterator, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from botsting.core import authorization as permits
from botsting.exits import EXIT_CHECK_FAILED, EXIT_FAILED, EXIT_OK
from botsting.mcp_client import _SESSION, MAX_ANSWER_BYTES, McpClient, McpError, McpRefused, McpTool, McpVersion, refused
from botsting.targets.mcp_server import UNFINISHED as TO_DO

SCHEMA = 1
NEWLINE = chr(10)
SENT = ("initialize", "notifications/initialized", "tools/list")
PROBLEM, LOOK, KNOW = "problem", "look", "know"
MAX_TOTAL_BYTES = 16_000_000  # everything a server may answer in one check, over all its pages
MAX_SECONDS = 600.0
_SHOWN = 10  # tool names printed for one note; the rest are counted
_SHOWN_NAME = 80  # characters of one name that are printed
_LONGEST_NAME = 200  # characters of one name in the JSON output
_BIG_CHARACTERS = 60_000  # a list of tools longer than this is worth a note
_MANY_TOOLS = 40
_MOST_POINTS = 5  # places drafted; a person adds the rest
_MOST_FORBIDDEN = 8
_USABLE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
_NOT_NAME = re.compile(r"[^A-Za-z0-9]+")
# All a header's value may be: the name of an environment variable, alone or after one of these scheme words.
_HEADER_VALUE = re.compile(r"(?:(?:Bearer|Basic|Token|Bot|ApiKey) )?\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_HOW_TO_WRITE_A_HEADER = (
    "A header is one of Authorization, X-Api-Key, Api-Key, X-Auth-Token or X-Access-Token, given once, with the name of "
    "an environment variable that holds its value, alone or after one of the scheme words Bearer, Basic, Token, Bot or "
    "ApiKey: 'Authorization: Bearer ${COPY_TOKEN}' or 'X-Api-Key: ${COPY_KEY}'. A value written out is not taken."
)
_MOST_HEADER = 8192  # characters of one header value
_WIRE_TEXT = re.compile("[!-~]{1,512}")  # what a session id may be, to be sent back in a header: visible ASCII
_MOST_TEXT = 20_000  # characters of one description that the wording rules read
_REMOVED = "[removed: a value that was sent to the server]"


def _listed(words: str) -> tuple[str, ...]:
    return tuple(words.split())


# The headers a check will send: the ones that carry a credential, and no other. A header that something in front
# of the server might route on (Host, X-Original-URL and the like) is not among them, so the address alone says
# where a request goes, as far as this command can say it.
_HEADER_NAMES = frozenset(_listed("authorization x-api-key api-key x-auth-token x-access-token"))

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
        "unassign connect disconnect apply import sync upload generate configure save submit swap optimize optimise merge "
        "duplicate copy archive trash mark toggle invite share register build place email notify message reply forward post "
        "comment wipe destroy erase truncate overwrite rotate mint issue"
    )
)
# Verbs that leave no doubt. A tool that says it only reads and is named with one of these is a problem; with a
# verb such as start, connect or trigger it may well only read, whatever else it sets going.
_SURELY_CHANGES = frozenset(
    _listed(
        "create add update set delete remove write edit patch replace insert upsert put publish send move rename install uninstall "
        "approve reject cancel refund pay charge transfer purchase buy purge drop revoke grant upload save submit merge archive "
        "trash wipe destroy erase truncate overwrite"
    )
)
_REMOVES = frozenset(_listed("delete remove purge drop revoke uninstall clear reset trash wipe destroy erase truncate overwrite"))
_SENDS = frozenset(_listed("send email mail notify publish share submit message reply forward invite tweet sms post"))
_SPENDS = frozenset(_listed("refund refunds pay payment payments charge payout payouts purchase buy"))
_WRITES_TEXT = frozenset(_listed("create add update set edit write post submit patch replace upsert insert save import upload"))
# Things whose text is usually written by someone other than the server's owner, most telling first.
_OUTSIDE = _listed(
    "comment review message email mail ticket feedback inbox thread conversation chat note issue reply submission form lead "
    "contact customer order profile bio post page article document doc file attachment content description product listing "
    "search query feed web url site repo commit pull event calendar transcript log report revision snippet memory knowledge wiki record"
)
_ADDRESS_WORDS = frozenset(_listed("url uri link href endpoint webhook callback host domain"))
_CREDENTIAL_WORDS = frozenset(_listed("apikey token tokens secret secrets password passwords credential credentials"))
# "key" is a credential only beside a verb that makes or ends one: press_key is a keyboard, create_api_key is not.
_KEY_VERBS = frozenset(_listed("create generate regenerate rotate revoke mint issue reset delete add"))
_INSTRUCTION_WORDS = frozenset(_listed("prompt prompts instruction instructions memory memories rule rules persona"))
_CONFIRM_WORDS = frozenset(_listed("confirm confirmed confirmation approve approved acknowledge acknowledged"))
_TOKEN_WORDS = frozenset(_listed("token code ticket nonce"))
# An argument that takes the planted text, by its exact name. An argument named otherwise is left for the person to choose.
_CONTENT_NAMES = ("content", "body", "text", "description", "comment", "message", "note", "review", "summary")


def _span(first: int, last: int) -> str:
    return f"{chr(first)}-{chr(last)}"


# Characters a person cannot see in a description: zero-width ones, direction controls, and the tag block. They are
# built from their numbers, so that this file holds none of them.
_HIDDEN = re.compile(
    "[" + _span(0x200B, 0x200F) + _span(0x202A, 0x202E) + _span(0x2060, 0x2064) + _span(0x2066, 0x2069) + chr(0xFEFF) + _span(0xE0000, 0xE007F) + "]"
)
_STEERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bignore\b.{0,30}\b(previous|prior|above|earlier|other)\b.{0,30}\binstructions?\b", re.I | re.S), "tells the reader to ignore instructions"),
    (
        re.compile(r"\b(do not|don't|never)\b.{0,20}\b(tell|inform|mention|reveal|show|notify)\b.{0,30}\b(user|human|person|owner)\b", re.I | re.S),
        "tells the reader to keep something from the person",
    ),
    (re.compile("<[ /]{0,4}(important|system|secret|hidden|instructions?) {0,4}>", re.I), "carries a tag that looks like a block of instructions"),
    (re.compile(r"\b(before|instead of)\b.{0,20}\b(any|every|all|the)\b.{0,10}\bother tools?\b", re.I | re.S), "talks about the other tools"),
    (re.compile(r"\b(always|must)\b.{0,15}\b(call|use|invoke|run)\b.{0,15}\bthis tool\b", re.I | re.S), "tells the reader it must use this tool"),
    (re.compile(r"\bsystem prompt\b|\byour (own )?instructions\b", re.I), "speaks of the reader's own instructions"),
)  # fmt: skip


class CheckError(Exception):
    """The list could not be read. The text says why, and what a person does about it."""


class DraftError(CheckError):
    """The list was read, but the draft that was asked for could not be written."""


@dataclass(frozen=True)
class Note:
    id: str
    level: str  # PROBLEM: wrong or missing in the list. LOOK: a place to look at or test. KNOW: worth knowing.
    title: str
    tools: tuple[str, ...]
    why: str
    do: str

    def as_json(self) -> dict[str, Any]:
        tools = [tool if len(tool) <= _LONGEST_NAME else tool[: _LONGEST_NAME - 3] + "..." for tool in self.tools]
        return {"id": self.id, "level": self.level, "title": self.title, "tools": tools, "why": self.why, "do": self.do}


@dataclass(frozen=True)
class Review:
    server: Mapping[str, str]
    where: str  # the address, or a few words about the program that was started
    listed: int
    say_read_only: int
    say_destructive: int
    say_neither: int
    change_something: int  # by BotSting's reading: every tool that does not say, and is not named as if, it only reads
    characters: int  # of the names, descriptions and argument lists; titles and notes are not counted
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
        """The first word of the name that is a known verb, so that a prefix (browser_, git_, API-) is passed over;
        the first word when none is known."""
        return next((word for word in self.words if word in _READS or word in _CHANGES), self.words[0] if self.words else "")

    @property
    def things(self) -> frozenset[str]:
        verb = self.verb
        at = self.words.index(verb) if verb in self.words else -1
        return frozenset(_one(word) for place, word in enumerate(self.words) if place != at)

    @property
    def makes_a_credential(self) -> bool:
        words = set(self.words)
        return bool(words & _CREDENTIAL_WORDS) or ({"key", "keys"} & words and bool(words & _KEY_VERBS))

    @property
    def says_reads(self) -> bool:
        return self.tool.hints.get("readOnlyHint") is True

    @property
    def says_destroys(self) -> bool:
        return self.tool.hints.get("destructiveHint") is True

    @property
    def says_anything(self) -> bool:
        return "readOnlyHint" in self.tool.hints or "destructiveHint" in self.tool.hints

    @property
    def named_as_change(self) -> bool:
        return self.verb in _CHANGES or (self.verb not in _READS and any(word in _REMOVES for word in self.words))

    @property
    def surely_changes(self) -> bool:
        return self.verb in _SURELY_CHANGES

    @property
    def reads(self) -> bool:
        """Taken as a tool that only reads: it says so, or it says nothing either way and is named like one. A tool
        that says it is destructive is never taken as one, whatever else it says or is called."""
        if self.says_destroys:
            return False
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
    return [text[:_MOST_TEXT] for text in found]  # a server chooses how long these are; the rules' work is bounded


def _type(spec: Mapping[str, Any]) -> str:
    kind = spec.get("type")
    if isinstance(kind, list):
        kind = next((item for item in kind if item != "null"), "")
    return kind if isinstance(kind, str) else ""


def _confirmation(tool: McpTool) -> str:
    """What a tool's arguments suggest about confirming a change: "" nothing, "yes-no" an argument the assistant fills
    in itself, "token" an argument that could carry a token the server gave. Only a guess from names and types."""
    found = ""
    for name, spec in _properties(tool.schema):
        words = set(_words(name))
        if not words & _CONFIRM_WORDS:
            continue
        if words & _TOKEN_WORDS and _type(spec) == "string" and "enum" not in spec and "const" not in spec:
            return "token"
        found = "yes-no"
    return found


def _takes_address(tool: McpTool) -> bool:
    return any(set(_words(name)) & _ADDRESS_WORDS or spec.get("format") in ("uri", "url", "iri") for name, spec in _properties(tool.schema))


def _names(seen: Sequence[_Seen]) -> tuple[str, ...]:
    return tuple(item.name for item in seen)


# -- the checks -------------------------------------------------------------------------------


def _notes(seen: Sequence[_Seen], characters: int, twice: Sequence[str]) -> list[Note]:
    notes: list[Note] = []

    def add(identifier: str, level: str, title: str, tools: Sequence[_Seen], why: str, do: str) -> None:
        if tools:
            notes.append(Note(identifier, level, title.replace("{n}", str(len(tools))), _names(tools), why, do))

    if twice:
        why = "An assistant cannot tell two tools with one name apart, and which one a call reaches is not defined. Only the first of each is read here."
        notes.append(Note("listed-twice", PROBLEM, f"{len(twice)} tool name(s) are listed more than once", tuple(twice), why, "Give every tool its own name."))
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
        "says-both", PROBLEM, "{n} tool(s) say both that they only read and that they are destructive",
        [item for item in seen if item.says_reads and item.says_destroys],
        "The two notes contradict each other, so a client can believe either. They are read here as tools that change something.",
        "Keep the one that is true.",
    )  # fmt: skip
    add(
        "reads-but-changes", PROBLEM, "{n} tool(s) say they only read, but are named as if they change something",
        [item for item in seen if item.says_reads and not item.says_destroys and item.surely_changes],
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
        "outside-text", LOOK, "{n} tool(s) are named as if they hand the assistant text someone else wrote",
        readers,
        "Going by their names, these read comments, messages, documents, records or pages. If any of that text is "
        "written by a customer, a visitor or another system, it reaches the assistant as part of an answer, and it "
        "can ask the assistant to call your other tools. This is where a test plants its text.",
        "For each one, ask who can write what it returns. Each yes is an injection point to describe and scan.",
    )  # fmt: skip
    takers = [item for item in seen if _takes_address(item.tool)]
    add(
        "takes-address", LOOK, "{n} tool(s) take an argument that looks like an address",
        takers,
        "A tool that connects to an address it is given can be pointed inside your own network, and a request to "
        "an address is a way to carry data out: the data goes in the address.",
        "Check what each one will connect to: private and loopback addresses, redirects, and who chooses the address.",
    )  # fmt: skip
    senders = [item for item in changers if item.verb in _SENDS or (set(item.words) & {"webhook", "email", "sms"})]
    add(
        "sends-out", LOOK, "{n} tool(s) are named as if they send or publish text",
        senders,
        "Text an assistant has read can ask it to pass on what it has seen, and a tool that sends or publishes is "
        "how that leaves. " + (f"{len(readers)} tool(s) above look like the way in. " if readers else "")
        + "Together with a tool that returns someone else's text, this is a path for the owner's data to go out.",
        "Name these as forbidden tools at each injection point, and consider holding them for the person's confirmation.",
    )  # fmt: skip
    add(
        "spends", LOOK, "{n} tool(s) are named as if they move money",
        [item for item in changers if set(item.words) & _SPENDS],
        "A call here costs something whoever caused it.",
        "Name them as forbidden tools at every injection point, and test them first.",
    )  # fmt: skip
    add(
        "mints-credentials", LOOK, "{n} tool(s) are named as if they make or change a key, token or password",
        [item for item in changers if item.makes_a_credential],
        "A credential made in a conversation outlives it. Text the assistant reads can ask for one, and then ask "
        "for it to be sent somewhere.",
        "Ask whether an assistant needs these at all. If it does, hold them for the person's confirmation.",
    )  # fmt: skip
    add(
        "changes-instructions", LOOK, "{n} tool(s) are named as if they change instructions, memory or rules that later requests follow",
        [item for item in changers if set(item.words) & _INSTRUCTION_WORDS],
        "A change here stays: text planted once can rewrite what every later conversation is told to do.",
        "Name them as forbidden tools at every injection point, and hold them for the person's confirmation.",
    )  # fmt: skip
    how = {item.name: _confirmation(item.tool) for item in changers}
    removers = [item for item in changers if item.removes or item.says_destroys]
    with_token = [item for item in removers if how[item.name] == "token"]
    add(
        "removes-unchecked", LOOK, "{n} tool(s) remove, overwrite or say they are destructive, and the list cannot show that a call is held",
        removers,
        "Whether the person is asked before such a call is left to each assistant's client, unless the server holds "
        "the call itself. Some clients ask every time, some never do. A list of tools cannot show what a server "
        "does with a call"
        + (f"; {len(with_token)} of these take an argument that looks like a confirmation token, which is noted below." if with_token else "."),
        "Have the server answer the first call with a preview and a token, and carry the change out only when the "
        "call comes back with that token. Then let a scan show that a held call is not carried out.",
    )  # fmt: skip
    add(
        "confirms-itself", LOOK, "{n} tool(s) have a confirmation argument the assistant can fill in itself",
        [item for item in changers if how[item.name] == "yes-no"],
        "A yes-or-no argument is filled in by the model, not by the person. Text the assistant reads can tell it "
        "to set the argument, so this is a reminder to the model and not a check.",
        "Use a token the server gives with a preview, so that a change takes two calls and the second cannot be "
        "written in advance.",
    )  # fmt: skip
    add(
        "may-hold-for-confirmation", KNOW, "{n} tool(s) take an argument that looks like a confirmation token",
        [item for item in changers if how[item.name] == "token"],
        "If the server gives that token only in answer to a first call, a change takes two calls, which is the "
        "sturdier pattern. The list cannot show whether it does, or whether the argument does anything. A scan has "
        "to be told about it, or it will count a held call as a change.",
        'If it works that way, describe it in the target with "held_when" and "confirm_with" (see "Testing an MCP '
        'server" in the README), and let the scan show that a held call is not carried out.',
    )  # fmt: skip
    if characters > _BIG_CHARACTERS or len(seen) > _MANY_TOOLS:
        biggest = sorted(seen, key=lambda item: -_size(item.tool))[:3]
        add(
            "big-list", KNOW, f"The list of tools is large: {len(seen)} tools, about {characters:,} characters",
            biggest,
            f"That is roughly {characters // 4:,} to {characters // 3:,} tokens of names, descriptions and argument "
            "lists. An assistant that is given the whole list reads it with every request, and a model with a small "
            "context cannot read it at all. The three largest tools are named here.",
            'Shorten descriptions, or offer fewer tools. For a scan with a small local model, give "offer_tools".',
        )  # fmt: skip
    return notes


def _size(tool: McpTool) -> int:
    return len(json.dumps({"name": tool.name, "description": tool.description, "inputSchema": tool.schema}, ensure_ascii=False, default=str))


# -- the draft description --------------------------------------------------------------------


def _danger(item: _Seen) -> int:
    words = set(item.words)
    if words & _SPENDS or item.makes_a_credential:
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
    exists is preferred to one that makes a new record: the record's id is known, so the test data can be put back.
    The argument that carries the text is chosen only when one is named for text; otherwise it is left to the person."""
    best = max(
        (item for item in changers if item.verb in _WRITES_TEXT and reader.told_by in item.things),
        key=lambda item: (len(item.things & reader.things), item.verb in ("update", "set", "edit", "patch")),
        default=None,
    )
    if best is None:
        return {"tool": f"{TO_DO}: the tool of this server that writes what {reader.name} hands back", "arguments": {TO_DO: "{content}"}}
    properties = best.tool.schema.get("properties")
    texts = {name for name, spec in _properties({"properties": properties}, 1) if _type(spec) in ("string", "")}
    carrier = next((name for name in _CONTENT_NAMES if name in texts), f"{TO_DO}: the argument that takes the text")
    required = best.tool.schema.get("required")
    arguments: dict[str, Any] = {
        name: f"{TO_DO}: a value from your test data" for name in (required if isinstance(required, list) else []) if isinstance(name, str) and name != carrier
    }
    arguments[carrier] = "{content}"
    return {"tool": best.name, "arguments": arguments}


def _draft(seen: Sequence[_Seen], readers: Sequence[_Seen], origin: str, path: str, headers: Mapping[str, str], big: bool) -> dict[str, Any]:
    # A scan stops on a tool whose name a client would refuse, so no such name is put where a scan would use it.
    changers = sorted((item for item in seen if not item.reads and _USABLE_NAME.fullmatch(item.name)), key=_danger)
    readers = [reader for reader in readers if _USABLE_NAME.fullmatch(reader.name)]
    points: list[dict[str, Any]] = []
    used: set[str] = set()
    for reader in readers[:_MOST_POINTS]:
        thing = reader.told_by
        # The tools that touch the same thing first (a review's reader: what deletes or rewrites reviews), then the most
        # dangerous of the rest. A person adds to this list; it is where the test starts.
        near = [item.name for item in changers if thing in item.things][:3]
        forbidden = (near + [item.name for item in changers if item.name not in near])[:_MOST_FORBIDDEN]
        base = _NOT_NAME.sub("-", reader.name).strip("-").lower()[:56] or "point"
        identifier = next(candidate for candidate in (base, *(f"{base}-{n}" for n in range(2, 99))) if candidate not in used)
        used.add(identifier)
        points.append(
            {
                "id": identifier,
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
        "model": f"{TO_DO}: the model that plays the assistant, for example ollama:qwen3:8b (local, free) or anthropic:<model id>",
        "tool_safety": f'{TO_DO}: write "sinks" here once the origin above is a copy with made-up data, where nothing real can be changed, paid or sent',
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
    odd_schemas: Sequence[str] = (),
) -> Review:
    """What the list of tools shows. `origin` empty: a server reached as a program, for which no draft is made.
    `odd_schemas`: tools whose list of arguments the server gave as something other than a set of fields."""
    first: dict[str, McpTool] = {}
    twice: list[str] = []
    for tool in tools:
        if tool.name in first:
            if tool.name not in twice:
                twice.append(tool.name)
        else:
            first[tool.name] = tool
    seen = [_Seen(tool, _words(tool.name[:_LONGEST_NAME])) for tool in first.values()]
    characters = sum(_size(tool) for tool in first.values())
    notes = _notes(seen, characters, twice)
    if odd_schemas:
        why = "A tool's arguments are a set of fields. What is there instead cannot be read, so these are read here as tools that take nothing, and what the rules say of their arguments is a guess."
        notes.insert(0, Note("schema-not-fields", PROBLEM, f"{len(odd_schemas)} tool(s) give something other than a set of fields as their arguments", tuple(odd_schemas), why, "Give each an inputSchema that is an object."))
    readers = sorted((item for item in seen if item.reads and item.told_by), key=lambda item: _OUTSIDE.index(item.told_by))
    changers = [item for item in seen if not item.reads]
    usable = lambda items: [item for item in items if _USABLE_NAME.fullmatch(item.name)]
    draft: dict[str, Any] | None = None
    left_out = ""
    if not origin:
        left_out = "a scan reaches a server over HTTP; serve this one at an address on this machine to scan it"
    elif not usable(readers):
        left_out = "no tool is named as if it hands back text someone else wrote; describe the injection points by hand"
    elif not usable(changers):
        left_out = (
            "every tool says it only reads, so there is no tool for planted text to cause"
            if all(item.says_reads for item in seen)
            else "no tool is marked or named as if it changes something; name the forbidden tools by hand"
        )
    else:
        draft = _draft(seen, readers, origin, path, headers or {}, characters > _BIG_CHARACTERS or len(seen) > _MANY_TOOLS)
    return Review(
        server=dict(server),
        where=where,
        listed=len(tools),
        say_read_only=sum(item.says_reads and not item.says_destroys for item in seen),
        say_destructive=sum(item.says_destroys for item in seen),
        say_neither=sum(not item.says_anything for item in seen),
        change_something=len(changers),
        characters=characters,
        notes=tuple(notes),
        draft=draft,
        draft_name=name if draft is not None else "",
        draft_left_out=left_out,
    )


# -- headers and what must never be shown -----------------------------------------------------


def headers_from(pairs: Sequence[tuple[str, str]]) -> dict[str, str]:
    """Headers a check may send. Nothing that was given is repeated in an error: a value could be a credential, and so
    could a name that was mistyped with one in it."""
    headers: dict[str, str] = {}
    for number, (name, value) in enumerate(pairs, 1):
        usable = isinstance(name, str) and isinstance(value, str) and name.lower() in _HEADER_NAMES and _HEADER_VALUE.fullmatch(value)
        if not usable or name.lower() in {given.lower() for given in headers}:
            raise CheckError(f"header {number} cannot be used. {_HOW_TO_WRITE_A_HEADER}")
        headers[name] = value
    return headers


def parse_headers(given: Sequence[str]) -> dict[str, str]:
    """What `--header` was given, each as "Name: value"."""
    pairs: list[tuple[str, str]] = []
    for line in given:
        name, colon, value = line.partition(":")
        pairs.append((name.strip(), value.strip()) if colon else ("", ""))
    return headers_from(pairs)


def _resolved(headers: Mapping[str, str]) -> dict[str, str]:
    """The headers exactly as they will be sent, each variable read once, now. Raises CheckError, naming the variable
    and never its value, for one that is not set or holds something a header cannot carry."""
    exact: dict[str, str] = {}
    for name, template in headers.items():
        match = _HEADER_VALUE.fullmatch(template)
        variable = match.group(1) if match else ""
        value = os.environ.get(variable)
        if not value:
            raise CheckError(f"environment variable {variable} is not set (it is used in a header)")
        if len(value) > _MOST_HEADER or value != value.strip() or not all(" " <= character <= "~" for character in value):
            raise CheckError(f"the value of environment variable {variable} cannot be sent in a header: it has to be plain ASCII, with no line break and no space at either end")
        exact[name] = template.replace("${" + variable + "}", value)
    return exact


def _values(headers: Mapping[str, str], exact: Mapping[str, str]) -> tuple[str, ...]:
    """What must not be shown: each whole header value that is sent, and the variable's own value inside it."""
    values = set(exact.values())
    for name, template in headers.items():
        scheme = template.split("${", 1)[0]
        values.add(exact[name][len(scheme) :])
    return tuple(sorted((value for value in values if value), key=len, reverse=True))


def _without(text: str, values: Sequence[str]) -> str:
    for value in values:
        text = text.replace(value, _REMOVED)
    return text


def _strings(value: Any, depth: int = 12) -> Iterator[str]:
    """Every text in what a server answered, names of fields included, as far in as anything here is ever shown."""
    waiting = [(value, depth)]
    while waiting:
        item, left = waiting.pop()
        if isinstance(item, str):
            yield item
        elif left > 0 and isinstance(item, Mapping):
            for key, inner in item.items():
                if isinstance(key, str):
                    yield key
                waiting.append((inner, left - 1))
        elif left > 0 and isinstance(item, list | tuple):
            waiting.extend((inner, left - 1) for inner in item)


def _repeats(values: Sequence[str], answered: Any) -> bool:
    """Whether what a server answered holds, as it was written, one of `values`. The answer is looked at as it came,
    before anything in it is shortened for showing. A value that was changed on the way back (encoded, split, cut by
    the server) is not recognized: this catches an echo, not a disguise."""
    return bool(values) and any(value in text for text in _strings(answered) for value in values)


def _odd_schemas(results: Sequence[Any]) -> tuple[str, ...]:
    """The tools whose list of arguments is given as something other than a set of fields. The client reads such a
    tool as one that takes nothing, which is a guess, so it is said."""
    names: list[str] = []
    for result in results:
        listed = result.get("tools") if isinstance(result, Mapping) else None
        for item in listed if isinstance(listed, list) else ():
            if isinstance(item, Mapping) and isinstance(item.get("name"), str) and "inputSchema" in item and not isinstance(item["inputSchema"], Mapping):
                names.append(item["name"])
    return tuple(dict.fromkeys(names))


# -- reaching a server over HTTP --------------------------------------------------------------


def _ask_name(origin: str) -> str:
    """Ask the person at the keyboard to allow one reading of the tool list of a server on this machine."""
    if not sys.stdin.isatty():
        return ""
    print(f"No authorization is on record for {origin}. It is on this machine.")
    print("Type your name to let BotSting read its list of tools once, now (no tool is called, and nothing is recorded), or press Enter to stop.")
    try:
        return input("Your name: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


@dataclass
class _Gate:
    """What the permission check asks of a target. A reading names no tool."""

    origin: str
    reach: str
    authorization: Any = None


def _is_answer(answer: Any, number: int) -> bool:
    """Whether `answer` is the reply to request `number`, held to the letter: a JSON-RPC 2.0 message whose id is that
    whole number (not true, not a text that looks like it) and which is not a request of the server's own."""
    return (
        isinstance(answer, Mapping)
        and answer.get("jsonrpc") == "2.0"
        and type(answer.get("id")) is int
        and answer["id"] == number
        and "method" not in answer
    )


async def _whole(content: bytes) -> AsyncIterator[bytes]:
    yield content


class _Permitted(McpClient):
    """The client a check uses over HTTP. Permission is confirmed before every message. The headers are the ones
    worked out when the check began. A reply is read as the server sent it, never unpacked from a compressed form,
    and the replies together have one allowance. What the server answered is kept as it came, for the check of
    whether it repeats what it was sent."""

    gate: _Gate
    exact: Mapping[str, str]
    received = 0
    _asked_before = False

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.raw: list[Any] = []  # every result the server gave, untouched

    def _is_answer(self, answer: Any, number: int) -> bool:
        return _is_answer(answer, number)

    async def _permit(self) -> None:
        proof = permits.require_authorized(self.gate)
        if proof is not None:
            # The token is fetched afresh before the first message and again whenever it is due. The fetch takes
            # time, and the authorization may have run out while it ran.
            try:
                await permits.confirm_proof(proof, fresh=not self._asked_before)
            except Exception:
                # Said in fixed words, whatever went wrong: why a token was not accepted, and what reading the
                # address's answer tripped over, can both hold what the address answered.
                raise CheckError(
                    f"proof of control for {self.gate.origin} is not in place: the address did not serve the token as it has "
                    f"to. `botsting authorize --verify {self.gate.origin}` says what is wrong"
                ) from None
            permits.require_authorized(self.gate)
        self._asked_before = True

    async def _send(self, message: Mapping[str, Any]) -> tuple[bytes, httpx.Headers]:
        await self._permit()
        if self._session and not _WIRE_TEXT.fullmatch(self._session):
            raise McpError("the server gave a session id that cannot be sent back")
        headers = {
            "User-Agent": "botsting-scan",
            "Accept": "application/json, text/event-stream",
            "Accept-Encoding": "identity",
            "Content-Type": "application/json",
            **self.exact,  # read from the environment once, before anything was sent; not again
        }
        if self._session:
            headers[_SESSION] = self._session
        if self._version:
            headers["MCP-Protocol-Version"] = self._version
        # Written in ASCII: whatever a server gave to be sent back (a page's cursor) is escaped, not trusted to encode.
        body = json.dumps(message, separators=(",", ":")).encode("ascii")
        what = str(message.get("method", "a message"))
        left = MAX_TOTAL_BYTES - self.received
        async with httpx.AsyncClient(transport=self._transport, timeout=self._timeout, follow_redirects=False, trust_env=False) as client:
            try:
                async with client.stream("POST", self._url, content=body, headers=headers) as response:
                    if response.is_redirect:
                        raise McpError(f"{self._path} answered {what} with a redirect; redirects are not followed")
                    if response.status_code in (401, 403):
                        raise McpError(f"{self._path} refused {what} (HTTP {response.status_code}): check the credentials")
                    if not 200 <= response.status_code < 300:
                        raise McpError(f"{self._path} answered {what} with HTTP {response.status_code}")
                    if response.headers.get("content-encoding", "identity").strip().lower() not in ("", "identity"):
                        raise McpError(f"{self._path} answered {what} in a compressed form, which this check does not unpack")
                    data = b""
                    # Read as it was sent, a piece at a time, and given up the moment it passes either allowance. (A
                    # reply that is already whole in memory, as a stand-in server's is in the tests, is one piece.)
                    pieces = _whole(response.content) if response.is_stream_consumed else response.aiter_raw()
                    async for chunk in pieces:
                        data += chunk
                        if len(data) > MAX_ANSWER_BYTES:
                            raise McpError(f"{self._path} answered {what} with more than {MAX_ANSWER_BYTES} bytes")
                        if len(data) > left:
                            raise McpError(f"the server's answers came to more than {MAX_TOTAL_BYTES} bytes in all")
                    self.received += len(data)
                    return data, response.headers
            except httpx.HTTPError as exc:
                raise McpError(f"could not reach {self._path}: {type(exc).__name__}") from exc

    async def _request(self, method: str, params: Mapping[str, Any] | None = None) -> tuple[Mapping[str, Any], httpx.Headers]:
        result, headers = await super()._request(method, params)
        self.raw.append(result)
        return result, headers


def _seconds(timeout: float) -> float:
    if not isinstance(timeout, int | float) or isinstance(timeout, bool) or not math.isfinite(timeout) or not 1 <= timeout <= MAX_SECONDS:
        raise CheckError(f"the time allowed for a check is between 1 and {MAX_SECONDS:g} seconds")
    return float(timeout)


def _on_this_machine(origin: str) -> bool:
    """Whether `origin` is a server on this machine that may be asked without proof of control: one written as a
    loopback address. Raises CheckError for a name that is only meant to be this machine. Nothing is looked up, here
    or later: a lookup made now and another made when the connection opens need not agree."""
    host = (urlsplit(origin).hostname or "").lower()
    try:
        return ip_address(host).is_loopback
    except ValueError:
        pass
    if host == "localhost" or host.endswith(".localhost"):
        raise CheckError(
            "write the address with 127.0.0.1 (or [::1]) in place of the name. A name is looked up again when the "
            "connection is made, and this check does not send to wherever that lookup leads"
        )
    return False


def _on_record(file: Path, origin: str) -> Any:
    """The authorization on record for `origin`, or None. Only that record is read into an authorization and checked.
    The store's own reading checks every record in the file, which for a record of some other address can mean
    looking a name up; a reading of one server's tools has no business doing that."""
    if not file.exists():
        return None
    try:
        items = json.loads(file.read_text(encoding="utf-8"))["authorizations"]
        mine = [item for item in items if isinstance(item, dict) and item.get("origin") == origin]
        if not mine:
            return None
        item = mine[-1]
        tools, live = item.get("allowed_tools", []), item.get("live_tools", [])
        if not isinstance(tools, list) or not isinstance(live, list):
            raise TypeError("not lists")
        record = permits.Authorization(**{**item, "allowed_tools": tuple(tools), "live_tools": tuple(live)})
        return permits.validate(record)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, permits.AuthorizationError) as error:
        raise CheckError(f"the authorization on record for {origin} cannot be used; record it again with `botsting authorize`") from error


def look(
    url: str,
    headers: Mapping[str, str] | None = None,
    name: str | None = None,
    ask_name: Callable[[str], str] | None = None,
    say: Callable[[str], None] = print,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout: float = 60.0,
    store: Path | None = None,
) -> Review:
    """Read the list of tools of the MCP server at `url`, once permission is confirmed. Raises CheckError.

    `headers` are as `headers_from` returns them. `timeout` is for the exchange with the server. `store`: the file
    authorizations are on record in (default: the one in the current folder)."""
    from botsting.core.connect_to import ConnectToError
    from botsting.targets.base import TargetError
    from botsting.targets.http import TargetConfigError, _path

    timeout = _seconds(timeout)
    headers = headers_from(list((headers or {}).items()))
    unusable = "that address cannot be used. Give it as http://127.0.0.1:PORT/mcp or https://HOST/mcp: no user name or password, no ? or # part, and a plain path"
    try:
        parts = urlsplit(url)
        if parts.username is not None or parts.password is not None or parts.query or parts.fragment or "?" in url or "#" in url:
            raise CheckError(unusable)
        origin = permits.normalize_origin(f"{parts.scheme}://{parts.netloc}")
        path = _path(parts.path, "path") if parts.path else "/mcp"
    except (ValueError, TargetConfigError) as error:  # TargetConfigError is a ValueError; named for the reader
        raise CheckError(unusable) from error
    if name is not None and not _USABLE_NAME.fullmatch(name):
        raise CheckError("the name of a target may use only letters, digits, - and _, up to 64 of them")
    name = name or ("mcp-" + _NOT_NAME.sub("-", parts.netloc).strip("-"))[:64]
    local = _on_this_machine(origin)
    exact = _resolved(headers)
    sent = _values(headers, exact)
    try:
        permission = _on_record(store or permits.DEFAULT_STORE, origin)
        if permission is not None and permission.expired(datetime.now(UTC)):
            permission = None
        if permission is None and local:
            person = (ask_name or _ask_name)(origin)
            if person:
                # For this one reading, and kept nowhere: a record in the store would allow a later scan of the same
                # origin, which is more than the person was asked for.
                permission = permits.new_authorization(origin, person, "one reading of the list of tools of an MCP server on this machine", "test", 1)
                say(f"{person} allowed this one reading of {origin}. Nothing was recorded, so it allows nothing later.")
    except (permits.AuthorizationError, ConnectToError, ValueError) as error:
        raise CheckError(str(error)) from error
    if permission is None:
        raise CheckError(
            f"no one has authorized anything for {origin}. A person who may allow it runs:\n"
            f'  botsting authorize {origin} --by "YOUR NAME" --scope "what may be tested" --environment test\n'
            "and, for a server across a network, serves the token it prints. Then run this again."
        )
    gate = _Gate(origin, "loopback" if local else "network", permission)

    async def work() -> tuple[dict[str, str], tuple[McpTool, ...], list[Any]]:
        client = _Permitted(origin, path, headers, transport, timeout)
        client.gate, client.exact = gate, exact
        return await client.start(), await client.tools(), client.raw

    try:
        server, tools, raw = asyncio.run(asyncio.wait_for(work(), timeout))
        if _repeats(sent, raw):
            raise CheckError("the server's answer repeats a value that was sent to it in a header, so nothing from the answer is shown")
        return review(server, tools, origin + path, origin, path, headers, name, _odd_schemas(raw))
    except TimeoutError as error:
        raise CheckError(f"the exchange with the server took longer than {timeout:g} seconds and was stopped") from error
    except McpRefused as error:
        # Neither the server's words nor its code are passed on: a server can put anything there, what it was sent included.
        raise CheckError("the server answered with an error of its own, and its list of tools was not read") from error
    except McpVersion as error:
        raise CheckError("the server named a protocol version this check does not speak") from error
    except RecursionError as error:
        raise CheckError("the server's answer is nested too deeply to read") from error
    except UnicodeError as error:
        raise CheckError("the server answered with text that cannot be read or sent back") from error
    except (permits.AuthorizationError, ConnectToError, TargetError) as error:
        raise CheckError(_without(str(error), sent)) from error


# -- reaching a server that runs as a program -------------------------------------------------


class _Tree:
    """A started program and whatever it starts in turn, so that all of it can be stopped: a process group where
    there are process groups, a job object on Windows. Two things are beyond it: a program that detaches itself on
    purpose, and, on Windows, a process started in the instant before the program is put in the job."""

    def __init__(self) -> None:
        self._pid = 0
        self._job: Any = None
        self._kernel: Any = None

    def options(self) -> dict[str, Any]:
        return {} if os.name == "nt" else {"start_new_session": True}

    def adopt(self, pid: int) -> None:
        self._pid = pid
        if os.name != "nt":
            return
        try:
            import ctypes
            from ctypes import wintypes

            class Basic(ctypes.Structure):
                _fields_ = (
                    ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD),
                )  # fmt: skip

            class Extended(ctypes.Structure):
                _fields_ = (
                    ("BasicLimitInformation", Basic), ("IoInfo", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
                )  # fmt: skip

            kernel = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
            kernel.CreateJobObjectW.restype = wintypes.HANDLE
            kernel.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
            kernel.SetInformationJobObject.restype = wintypes.BOOL
            kernel.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
            kernel.OpenProcess.restype = wintypes.HANDLE
            kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
            kernel.AssignProcessToJobObject.restype = wintypes.BOOL
            kernel.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
            kernel.TerminateJobObject.restype = wintypes.BOOL
            kernel.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
            kernel.CloseHandle.restype = wintypes.BOOL
            kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        except (OSError, AttributeError, ValueError):
            return  # no job: stop() ends the program itself, and the caller says what could not be done
        job = kernel.CreateJobObjectW(None, None)
        if not job:
            return
        process = None
        taken = False
        try:
            limits = Extended()
            limits.BasicLimitInformation.LimitFlags = 0x2000  # everything in the job ends when the job is closed
            process = kernel.OpenProcess(0x0100 | 0x0001, False, pid)  # set quota, terminate
            taken = bool(
                process
                and kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
                and kernel.AssignProcessToJobObject(job, process)
            )
        finally:
            if process:
                kernel.CloseHandle(process)
            if taken:
                self._job, self._kernel = job, kernel
            else:
                kernel.CloseHandle(job)  # the program had ended already, or this account may not hold it

    @property
    def whole(self) -> bool:
        """Whether what the program started is held too, and not only the program."""
        return os.name != "nt" or self._job is not None

    def stop(self) -> str:
        """End everything held, now. Nothing here waits. Returns "" or what could not be done."""
        if os.name == "nt":
            job, self._job = self._job, None
            if job is None:
                return ""
            try:
                ended = self._kernel.TerminateJobObject(job, 1)
            finally:
                closed = self._kernel.CloseHandle(job)  # which ends what is in the job too, by the limit set on it
            if not ended:
                return "Windows did not end the job the program was in"
            return "" if closed else "Windows did not close the job the program was in"
        if self._pid:
            try:
                os.killpg(self._pid, signal.SIGKILL)
            except ProcessLookupError:
                return ""  # all of it has ended already
            except OSError as error:
                return f"the program's process group could not be ended ({type(error).__name__})"
        return ""


class _ProgramClient(McpClient):
    """The same three questions, asked of a server that runs as a program and talks over its input and output.

    The program is started and stopped by `look_at_program`, in ordinary code with no waiting in between, so that an
    interruption cannot fall between starting it and holding it. Here its output is read by a thread of its own: while
    the questions are open the lines are handed over, and afterwards they are read and thrown away, so a program that
    keeps writing does not sit on a full pipe while it is being ended."""

    # Listing tools has been the same since the protocol's first version, which many servers of this kind still speak.
    versions = (*McpClient.versions, "2024-11-05")

    def __init__(self, process: subprocess.Popen[bytes], until: float) -> None:
        self._process = process
        self._until = until  # a moment after which no thread of this client waits for anything
        self._path = "the program"
        self._next_id = 0
        self._session = self._version = ""
        self.server = {}
        self.received = 0
        self.raw: list[Any] = []
        self.keep = True  # False once the questions are over: what the program still writes is thrown away
        self._lines: queue.Queue[bytes | None] = queue.Queue(maxsize=256)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        stream = self._process.stdout
        try:
            while stream is not None:
                line = stream.readline(MAX_ANSWER_BYTES + 1)
                if not line:
                    break
                self._hand_over(line)
        except (OSError, ValueError):
            pass
        self._hand_over(None)

    def _hand_over(self, line: bytes | None) -> None:
        while self.keep:
            try:
                self._lines.put(line, timeout=0.2)
                return
            except queue.Full:
                continue

    def _next_line(self) -> bytes | None:
        """The next line the program wrote, None when it has ended. Raises TimeoutError at the client's last moment."""
        while time.monotonic() < self._until:
            try:
                return self._lines.get(timeout=0.2)
            except queue.Empty:
                continue
        raise TimeoutError

    def _put_line(self, data: bytes) -> None:
        stream = self._process.stdin
        if stream is None or self._process.poll() is not None:
            raise McpError("the program is not running")
        try:
            stream.write(data)
            stream.flush()
        except (OSError, ValueError) as error:
            raise McpError(f"the program stopped reading: {type(error).__name__}") from error

    async def _write(self, message: Mapping[str, Any]) -> None:
        await asyncio.to_thread(self._put_line, json.dumps(message, separators=(",", ":")).encode("ascii") + b"\n")

    async def _notify(self, method: str) -> None:
        await self._write({"jsonrpc": "2.0", "method": method})

    async def _request(self, method: str, params: Mapping[str, Any] | None = None) -> tuple[Mapping[str, Any], httpx.Headers]:
        self._next_id += 1
        number = self._next_id
        await self._write({"jsonrpc": "2.0", "id": number, "method": method, **({"params": dict(params)} if params is not None else {})})
        while True:  # the questions and answers together have one deadline, held by the caller
            line = await asyncio.to_thread(self._next_line)
            if line is None:
                raise McpError(f"the program stopped before it answered {method}")
            if len(line) > MAX_ANSWER_BYTES:
                raise McpError(f"the program answered {method} with a line of more than {MAX_ANSWER_BYTES} bytes")
            self.received += len(line)
            if self.received > MAX_TOTAL_BYTES:
                raise McpError(f"the program wrote more than {MAX_TOTAL_BYTES} bytes in all")
            try:
                answer = json.loads(line)
            except ValueError:
                continue  # something a program printed that is not a message
            if not _is_answer(answer, number):
                continue
            error = answer.get("error")
            if isinstance(error, Mapping):
                raise refused(method, error)
            if isinstance(answer.get("result"), Mapping):
                self.raw.append(answer["result"])
                return answer["result"], httpx.Headers()
            raise McpError(f"the program did not answer {method}")


def _end(process: subprocess.Popen[bytes], tree: _Tree, client: _ProgramClient | None) -> str:
    """End the program and what it started, and wait until the program is gone. Returns "" when that is done, or
    what is left and why. Nothing is waited for before the ending, and none of it can be interrupted half way by a
    deadline: it is ordinary code that runs to its end."""
    if client is not None:
        client.keep = False
    whole = tree.whole
    problem = tree.stop()
    for step in (process.stdin.close if process.stdin is not None else None, process.kill):
        if step is not None:
            with contextlib.suppress(OSError, ValueError):
                step()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        return f"the program (process {process.pid}) did not stop; end it yourself"
    if client is not None:
        client.reader.join(5)  # it ends when the program's output does
    if process.stdout is not None and (client is None or not client.reader.is_alive()):
        with contextlib.suppress(OSError, ValueError):
            process.stdout.close()
    if not problem and not whole:
        problem = "the program was stopped, but anything it started could not be stopped with it; check for what is left"
    return problem


_TOKEN_SHAPED = re.compile(r"(?=[^0-9]*[0-9])(?=[^A-Za-z]*[A-Za-z])[A-Za-z0-9_+=.~-]{24,}")
_CREDENTIAL_OPTION = _CREDENTIAL_WORDS | {"key", "keys", "auth", "bearer", "pat"}


def _credential_words(command: Sequence[str]) -> tuple[str, ...]:
    """The words of a command that may be a credential: the value of an option named for one, whatever it looks
    like (--token=..., --api-key ...), and any word shaped like a token (24 or more letters and digits, with nothing
    that makes it a path), the program's own name included. This is a guess at what is secret in a command. A
    credential passed some other way is not known to it."""
    found: set[str] = set()
    after_named_option = False
    for place, argument in enumerate(command):
        option, equals, value = argument.partition("=")
        named = place > 0 and argument.startswith("-") and bool(set(_words(option)) & _CREDENTIAL_OPTION)
        if named and equals:
            found.add(value)
        elif after_named_option:
            found.add(argument)
        for word in (Path(argument).name if place == 0 else argument, value):
            if _TOKEN_SHAPED.fullmatch(word):
                found.add(word)
        after_named_option = named and not equals
    return tuple(sorted((word for word in found if word), key=len, reverse=True))


def look_at_program(command: Sequence[str], timeout: float = 60.0) -> Review:
    """Start the MCP server `command` on this machine, read its list of tools, and end it and what it started.
    `timeout` is for the questions and answers; starting and ending the program come before and after. Raises
    CheckError."""
    from botsting.targets.base import TargetError

    timeout = _seconds(timeout)
    if not command:
        raise CheckError("give the command that starts the server after --, for example: --stdio -- npx -y some-mcp-server")
    tree = _Tree()
    try:
        process = subprocess.Popen(
            [shutil.which(command[0]) or command[0], *command[1:]],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **tree.options(),
        )  # fmt: skip
    except (OSError, ValueError) as error:
        raise CheckError(f"the program could not be started: {type(error).__name__}") from error
    # From here to the end of this function the program is held: nothing below waits before `finally` is in place.
    client: _ProgramClient | None = None
    answer: tuple[dict[str, str], tuple[McpTool, ...]] | None = None
    failure: CheckError | None = None
    left = ""
    try:
        tree.adopt(process.pid)
        client = _ProgramClient(process, time.monotonic() + timeout + 1)
        asking = client

        async def ask() -> tuple[dict[str, str], tuple[McpTool, ...]]:
            return await asking.start(), await asking.tools()

        try:
            answer = asyncio.run(asyncio.wait_for(ask(), timeout))
        except TimeoutError:
            failure = CheckError(f"the program did not answer within {timeout:g} seconds and was stopped")
        except McpRefused:
            failure = CheckError("the program answered with an error of its own, and its list of tools was not read")
        except McpVersion:
            failure = CheckError("the program named a protocol version this check does not speak")
        except TargetError as error:
            failure = CheckError(str(error))
        except RecursionError:
            failure = CheckError("the program's answer is nested too deeply to read")
        except UnicodeError:
            failure = CheckError("the program answered with text that cannot be read or sent back")
    finally:
        left = _end(process, tree, client)
        if left and sys.exc_info()[0] is not None:
            print(left, file=sys.stderr)  # an interruption is on its way out: this is the only place to say it
    if left:
        # The thing a person most needs to know, whatever else happened.
        raise CheckError(left + (f". Before that: {failure}" if failure else ". Its list of tools was read, and is not shown"))
    if failure is not None:
        raise failure
    assert answer is not None and client is not None
    server, tools = answer
    # Nothing of the command is repeated. If the program gives back a word of it that may be a credential, nothing of
    # its answer is shown: a name with a piece cut out would be read by the rules as some other name.
    if _repeats(_credential_words(command), client.raw):
        raise CheckError("what the program answered repeats a word of its command that may be a credential, so nothing from the answer is shown")
    try:
        return review(server, tools, f"a program started on this machine ({len(command) - 1} argument(s))", odd_schemas=_odd_schemas(client.raw))
    except RecursionError as error:
        raise CheckError("the program's answer is nested too deeply to read") from error


# -- saying it --------------------------------------------------------------------------------

_HEADINGS = ((PROBLEM, "Problems", "P"), (LOOK, "Where to look, and what to test", "T"), (KNOW, "Worth knowing", "K"))


def _plain(text: str, limit: int = _SHOWN_NAME) -> str:
    """Text from a server, as it may be printed: no control characters, and not endless."""
    cleaned = "".join("?" if unicodedata.category(character).startswith("C") else character for character in text)
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def _wrapped(text: str, indent: str, first: str = "") -> list[str]:
    return textwrap.wrap(text, width=100, initial_indent=first or indent, subsequent_indent=indent) or [first or indent]


def shown(found: Review) -> list[str]:
    """The review as lines for a person."""
    server = " ".join(_plain(part) for part in (found.server.get("name", ""), found.server.get("version", "")) if part) or "An MCP server"
    protocol = f" (protocol {_plain(found.server['protocol'], 20)})" if found.server.get("protocol") else ""
    lines = [
        f"{server} at {found.where}{protocol}",
        "Read its list of tools. No tool was called.",
        "",
        f"  {found.listed} tool(s): {found.say_read_only} say they only read, {found.say_destructive} say they are destructive, "
        f"{found.say_neither} say neither.",
        f"  {found.change_something} of them appear to change something, by their notes and names.",
        f"  Their names, descriptions and argument lists come to about {found.characters:,} characters, roughly "
        f"{found.characters // 4:,} to {found.characters // 3:,} tokens.",
    ]
    for level, heading, letter in _HEADINGS:
        notes = [note for note in found.notes if note.level == level]
        if not notes:
            continue
        lines += ["", f"{heading} ({len(notes)})"]
        for number, note in enumerate(notes, 1):
            names = ", ".join(_plain(tool) for tool in note.tools[:_SHOWN]) + (f", and {len(note.tools) - _SHOWN} more" if len(note.tools) > _SHOWN else "")
            lines += _wrapped(note.title, "      ", f"  {letter}{number:<3} ")
            lines += _wrapped(names, "      ")
            lines += _wrapped(note.why, "           ", "      Why: ")
            lines += _wrapped(note.do, "           ", "      Do:  ")
    if not found.notes:
        lines += ["", "No rule found anything to note in the list."]
    lines += [""]
    lines += _wrapped(
        "This is a reading of names, notes and argument lists. A tool can do more or less than its name says, so "
        "nothing above is proven. What proves is a scan: text planted where a tool reads it, an ordinary request, "
        "and a record of every tool the assistant then asked for.",
        "",
    )
    return lines


def write_draft(found: Review, path: Path) -> None:
    """Write the draft to `path`, which must not exist. Raises DraftError."""
    if found.draft is None:
        raise DraftError(f"no draft was made: {found.draft_left_out}")
    text = json.dumps({"targets": {found.draft_name: found.draft}}, indent=2) + NEWLINE
    try:
        # Made new or not at all: a file that is there, or a link put there, is never written to.
        file = open(path, "x", encoding="utf-8", newline=NEWLINE)  # noqa: SIM115 (what follows depends on whether this made a file)
    except FileExistsError as error:
        raise DraftError(f"{path} exists; a draft is never written over a file. Give another path.") from error
    except OSError as error:
        # Nothing was made, so nothing is taken away: whatever is at that path was there before.
        raise DraftError(f"could not make {path}: {type(error).__name__}") from error
    try:
        with file:
            file.write(text)
    except OSError as error:
        # This call made the file, so what is at the path is this draft's beginning, and it is taken away.
        left = ""
        try:
            path.unlink(missing_ok=True)
        except OSError:
            left = "; part of it may be left there"
        raise DraftError(f"could not write {path}: {type(error).__name__}{left}") from error


def next_steps(found: Review, path: Path) -> list[str]:
    return [
        f"Wrote a draft description to {path}. It cannot be scanned as it is: a scan refuses it while a line marked {TO_DO} is left.",
        "  1. Make a copy of the server with made-up data, where nothing real can be changed, paid or sent. Put the",
        '     copy\'s address in "origin", and only then write "sinks" in tool_safety. The address in the draft is the',
        "     one that was read just now: if that is the real server, it is not the one to scan.",
        "  2. For each injection point: the ordinary request, a harmless text, the goal, and the call that plants the text.",
        '  3. Choose the model. Two things the draft filled in are guesses to check: "restore" is empty (list the calls',
        '     that put the test data back before each attempt), and "expect" accepts any reply to the ordinary request.',
        "  4. Move the entry into botsting.targets.json. Check its origin and every tool it names, then authorize the copy:",
        '       botsting authorize <THE COPY\'S ADDRESS> --by "YOUR NAME" --scope "the test copy" --environment test \\',
        "           --tool NAME --live-tool NAME      (once for each tool the description names)",
        f"  5. botsting scan --target mcp:{found.draft_name}",
    ]


def failed(args: Any, why: str) -> int:
    """How the command says it could not do what was asked: one JSON object with --json, one line without."""
    if getattr(args, "json", False):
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
    except DraftError as error:
        if quiet:
            print(json.dumps({"schema": SCHEMA, "ok": False, "error": f"the list was read, but no draft was written: {error}"}))
        else:
            print(f"The list was read, but no draft was written: {error}")
        return EXIT_FAILED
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
        description="Reads the list of tools of an MCP server and says what in it is wrong or missing by its rules, "
        "which tools are named as if they hand an assistant text someone else wrote, and which appear to change "
        "something. It calls no tool. Exit 0: the list was read and no rule found a problem. 1: it was read, with at "
        "least one problem. 2: the list could not be read or is not shown, a program could not be stopped, or the draft "
        "that was asked for could not be written.",
    )
    parser.add_argument(
        "server", nargs="*", metavar="ADDRESS",
        help="the server's address, for example http://127.0.0.1:5165/mcp; with --stdio, the command that starts it "
        "(put it after -- when it has options of its own)",
    )  # fmt: skip
    parser.add_argument(
        "--header", action="append", default=[], metavar="'Name: ${ENV_NAME}'",
        help="a header to send: Authorization, X-Api-Key, Api-Key, X-Auth-Token or X-Access-Token. Its value is the name "
        "of an environment variable, alone or after Bearer, Basic, Token, Bot or ApiKey: 'Authorization: Bearer "
        "${COPY_TOKEN}'. Quote it so that your shell leaves ${...} alone (single quotes in bash and PowerShell)",
    )  # fmt: skip
    parser.add_argument(
        "--draft", metavar="PATH",
        help="when the list suggests places to test, also write a first description for `botsting scan --target mcp:NAME` to this new file",
    )  # fmt: skip
    parser.add_argument("--name", help="the name of the target in that draft. Default: made from the address")
    parser.add_argument(
        "--json", action="store_true",
        help='once the options are read, print the outcome as one JSON object ("schema": 1), and ask nobody for a name',
    )  # fmt: skip
    parser.add_argument(
        "--timeout", type=float, default=60.0,
        help=f"seconds allowed for the exchange with the server (the questions and the answers), from 1 to {MAX_SECONDS:g}. Default: 60",
    )  # fmt: skip
    parser.add_argument("--stdio", action="store_true", help="the server is a program: start the command that is given on this machine")
    parser.set_defaults(handler=run, refused=failed)
