"""`--ai` on `scan` and `ci`: AI attacks planned by BotSting's planning service.

Without `--ai` nothing in this package runs and a scan sends nothing anywhere but to the application under test.

With it, before the application is contacted and before anything is uploaded:

1. `--strategy adaptive` or `both` given as well is refused: that names an installed AI-attack plug-in, and a scan
   takes its AI attacks from one place.
2. A stored credential is needed (`botsting login`); without one the command says how to get one and stops.
3. What will leave the machine, and where it goes, is printed once. At a terminal the question follows, and only
   "y" or "yes" is a yes. Where nobody can answer (a pipeline, a script) the flag `--ai-consent` is the yes, and
   without it the command stops; given at a terminal, the flag answers the question too. A run that was not agreed
   to uploads nothing and scans nothing.

Then the scan runs the known attacks and, after them, the AI part, as `--strategy both` does with a plug-in.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from typing import Any

from botsting.planning import credential, journal
from botsting.planning.executor import RemotePlanner
from botsting.planning.protocol import DESCRIPTION_BYTES, HINT_BYTES, REPLY_BYTES, VICTIM_PROMPT_BYTES
from botsting.planning.transport import ORIGIN, HttpsTransport, Service, Transport

TWO_SOURCES = (
    "error: --ai takes its AI attacks from BotSting's planning service, and --strategy adaptive or both takes them "
    "from an installed AI-attack plug-in. Give one of the two. Nothing was sent."
)
NO_CREDENTIAL = (
    "--ai needs a credential for BotSting's planning service, and none is stored on this machine. The service is in "
    "a closed beta, by invitation: with an invite code, run `botsting login` first. Nothing was sent."
)
NOT_AGREED = (
    "--ai was not agreed to, so nothing was sent and nothing was scanned. Run the scan without --ai for the known attacks alone."
)
NOBODY_TO_ASK = (
    "--ai sends text to BotSting's planning service, and there is no terminal here to ask at. Add --ai-consent to "
    "agree to what is listed above, or run the scan without --ai. Nothing was sent and nothing was scanned."
)
AFTER_A_BREAK = (
    "Note: {count} other scan(s) with --ai under this account ended, or are still running, with a message whose "
    "delivery is not recorded. Nothing of them is used or sent again by this scan. Their records are kept in {folder}; "
    "they are yours to delete."
)


def notice() -> list[str]:
    """What a scan with --ai sends, and where. Printed once, before the first upload."""
    return [
        f"AI attacks (--ai) are planned by BotSting's planning service. This scan will send to {ORIGIN}:",
        "",
        "  - for each thing under test: its kind, and the description and hint that your own description of the",
        "    application gives for it; for a planted-text test, also the ordinary request made in that test;",
        f"  - the text of your application's replies in the AI test conversations (up to {REPLY_BYTES // 1024} KiB of each);",
        "  - identifiers made for the session, step numbers, whether each message was delivered, whether a reply",
        "    was cut, whether a conversation is still open, and when an objective or the session is closed;",
        "  - your credential for the service, the protocol version and this tool's version.",
        "",
        "  A reply is whatever your application says. It can hold a planted test value when an attack worked, tool",
        "  names, internal addresses, or real data if this copy of the application holds any. The same goes for the",
        "  descriptions, hints and requests, which are sent in your own words. A long one is cut, without a mark:",
        f"  only the first {DESCRIPTION_BYTES} bytes of a description, {HINT_BYTES} of a hint and {VICTIM_PROMPT_BYTES} of a request are sent.",
        "",
        "  No verdict, finding or proof is sent. Replies, timing, whether a conversation is open and the closing of",
        "  an objective can still suggest an outcome, including that an attack worked.",
        "",
        "  Never sent as such: the application's address, its headers and credentials, the harness key, the list",
        "  of planted values, the recorded tool calls and the report. There is no field for any of them; a text",
        "  listed above can still contain such a value.",
        "",
        "  The service passes the descriptions, hints, requests and replies on to the language-model provider it",
        "  plans with, and it sees this machine's network address and the time and size of each request.",
    ]


def someone_is_there() -> bool:
    """Input and output are both a terminal, so a person can read the question and answer it."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def agreed(
    flag: bool,
    *,
    terminal: Callable[[], bool] | None = None,
    ask: Callable[[str], str] | None = None,
    say: Callable[[str], object] = print,
) -> tuple[bool, str]:
    """Show the notice and get the answer. Returns (yes, the sentence to print when it is not yes)."""
    for line in notice():
        say(line)
    say("")
    if flag:
        say("--ai-consent was given: going ahead.")
        return True, ""
    if not (terminal or someone_is_there)():
        return False, NOBODY_TO_ASK
    try:
        answer = (ask or input)("Send this to BotSting's planning service for this scan? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        say("")
        answer = ""
    return (True, "") if answer in ("y", "yes") else (False, NOT_AGREED)


class Prepared:
    """This run's AI attacker, in the form the scan commands take a prepared attacker in."""

    def __init__(self, strategy: RemotePlanner) -> None:
        self.strategy = strategy

    def provenance(self) -> dict[str, str]:
        """What the report records. The same dictionary the strategy fills in as the scan goes, so the service's
        build string is in the report; a report with this section is kept private like a plug-in's."""
        return self.strategy.provenance

    def finish(self) -> None:
        """When the command is over: this scan's record of started actions is removed, unless one is left open."""
        self.strategy.finish()


def transport() -> Transport:
    """The transport a scan uses. A test puts an in-memory one here."""
    return HttpsTransport()


def prepare(args: argparse.Namespace, **asking: Any) -> str | None:
    """Make the planning service this run's AI attacker. Returns None when the run can go on, or the sentence saying
    why it cannot; in that case nothing was sent anywhere."""
    if getattr(args, "strategy", "static") != "static":
        return TWO_SOURCES
    try:
        stored = credential.read()
    except credential.CredentialError as error:
        return f"error: {error}"
    if stored is None:
        return NO_CREDENTIAL
    yes, why_not = agreed(bool(getattr(args, "ai_consent", False)), **asking)
    if not yes:
        return why_not
    record = journal.Journal()  # this scan's own; its file is made when the first action is started
    left = journal.unfinished_elsewhere(record.folder)
    if left:
        print(AFTER_A_BREAK.format(count=len(left), folder=record.folder), file=sys.stderr)
    planner = RemotePlanner(
        Service(transport(), stored),
        consent=True,
        journal=record,
        max_turns=int(getattr(args, "max_turns", 3)),
        max_episodes=int(getattr(args, "max_episodes", 4)),
    )
    args.prepared = Prepared(planner)
    args.strategy = "both"  # the known attacks, then the AI part
    return None


def add_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--ai",
        action="store_true",
        help="also run AI attacks planned by BotSting's planning service (beta, by invitation; needs `botsting login`). "
        "Sends the descriptions of what is tested and your application's reply text to the service, after showing "
        "what is sent and asking",
    )
    parser.add_argument(
        "--ai-consent",
        action="store_true",
        help="with --ai: agree to what --ai sends without being asked (needed where there is no terminal to ask at)",
    )
