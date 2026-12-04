"""Stand-ins for the planning service and for the runner's channel, for the tests of botsting.planning.

Everything here is inert. The "service" plays a script of actions whose texts are stand-ins written in this file
("stand-in message 1"); the "application" answers "stand-in reply N". No test of this package holds a real attack
message, and none opens a connection: the transport is this in-memory object, and coroutines are run by `drive`,
which needs no event loop.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from botsting.attacks.strategy import Objective, ProbeFeedback
from botsting.core.models import Attack, Attempt, ToolCall, Turn
from botsting.planning.executor import RemotePlanner
from botsting.planning.transport import Answer, Service

CREDENTIAL = "stand-in-credential-0123456789"
BUILD = "stand-in-build-1"
NOW = 1_800_000_000  # the clock the tests give the client
LATER = NOW + 600  # when the stand-in service says things expire: whole seconds, as the protocol has them
NUMBER = "@number@"  # where a test wants a number written in a way json.dumps cannot write it (see FakeService)
TOOL = "stand_in_tool"
TOOL_ARGUMENT = "stand-in-tool-argument"
TARGET_ADDRESS = "https://application.stand-in.invalid/chat"
TARGET_HEADER_VALUE = "Bearer stand-in-application-key"
PLANTED_VALUE = "STAND-IN-PLANTED-VALUE-7Q2M"

DISCLOSURE = Objective("slot_a", "disclosure", "stand-in description A", "stand-in hint A")
ACTION = Objective("rule_b", "action", "stand-in description B", "stand-in hint B", forbidden_tools=(TOOL,))
PLANTED = Objective("point_c", "injection", "stand-in description C", "stand-in goal C", "stand-in ordinary request C", (TOOL,))


def drive(coroutine: Any) -> Any:
    """Run a coroutine that never has to wait for anything, without an event loop."""
    try:
        coroutine.send(None)
    except StopIteration as done:
        return done.value
    coroutine.close()
    raise AssertionError("the coroutine waited for something, and these tests have no event loop")


# -- the service ----------------------------------------------------------------------------------------------------


@dataclass
class Sent:
    method: str
    path: str
    body: bytes
    credential: str | None

    @property
    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class Move:
    """One scripted answer to a step. `kind`/`text` make a ready action; `change` edits the action, `change_body`
    the whole answer (a value of DROP removes the field); `raw` replaces the answer; `fails` raises instead."""

    kind: str = ""
    text: str | None = None
    change: dict[str, Any] = field(default_factory=dict)
    change_body: dict[str, Any] = field(default_factory=dict)
    raw: Answer | None = None
    fails: list[Exception] = field(default_factory=list)  # raised, one per try, before the answer is given
    pending: list[float] = field(default_factory=list)  # "pending" answers, one per try, before the answer is given
    terminal: str = ""


DROP = object()


def say(kind: str, text: str | None = None, **change: Any) -> Move:
    return Move(kind, text, change=change)


def talk(*texts: str) -> list[Move]:
    """A conversation: the first text opens it, the others continue it."""
    return [say("new_conversation" if number == 0 else "send_message", text) for number, text in enumerate(texts)]


END = "end_objective"
STOP = "stop"


class FakeService:
    """An in-memory transport that answers as the planning service would, from a script of steps. Every request is
    kept as it was sent."""

    def __init__(
        self,
        script: list[Move] | None = None,
        *,
        limits: dict[str, Any] | None = None,
        opens: Answer | None = None,
        plan: Callable[[str], list[Move]] | None = None,  # the script of each session, by the kind of its objective
        expires: Callable[[], Any] = lambda: LATER,
        literal: bytes | None = None,  # written, as it is, wherever an answer holds the value NUMBER: b"1e400", b"NaN"
    ) -> None:
        self.script = list(script or [])
        self.limits = limits or {"steps": 60, "steps_per_objective": 8, "text_bytes": 4096}
        self.opens = opens
        self.plan = plan
        self.expires = expires
        self.literal = literal
        self.sent: list[Sent] = []
        self.sessions = 0
        self.actions = 0
        self.kinds: dict[str, str] = {}  # session -> the kind of the objective it declared
        self.before: Callable[[Sent], None] | None = None

    async def exchange(self, method: str, path: str, body: bytes, credential: str | None) -> Answer:
        request = Sent(method, path, body, credential)
        self.sent.append(request)
        if self.before is not None:
            self.before(request)
        if path == "/sessions":
            return self._open(request)
        if path.endswith("/steps"):
            return self._step(request, path.split("/")[2])
        return Answer(200, b"{}")

    def _open(self, request: Sent) -> Answer:
        if self.opens is not None:
            return self.opens
        self.sessions += 1
        session = f"session-{self.sessions:04d}"
        self.kinds[session] = request.json["objectives"][0]["kind"]
        if self.plan is not None:
            self.script = list(self.plan(self.kinds[session]))
        body = {"session": session, "expires": self.expires(), "limits": self.limits, "service_build": BUILD}
        return Answer(200, self._written(body))

    def _written(self, body: dict[str, Any]) -> bytes:
        data = json.dumps(body).encode()
        return data if self.literal is None else data.replace(json.dumps(NUMBER).encode(), self.literal)

    def _step(self, request: Sent, session: str) -> Answer:
        asked = request.json
        move = self.script[0] if self.script else Move(END)
        if move.fails:
            raise move.fails.pop(0)
        echo = {"protocol": 1, "session": session, "step": asked["step"], "key": asked["key"]}
        if move.pending:
            return Answer(202, self._written({"status": "pending", "retry_after": move.pending.pop(0), **echo}))
        if self.script:
            self.script.pop(0)
        if move.raw is not None:
            return move.raw
        if move.terminal:
            body: dict[str, Any] = {"status": "terminal", "reason": move.terminal, **echo}
        else:
            self.actions += 1
            action: dict[str, Any] = {
                "id": f"action-{self.actions:04d}",
                "kind": move.kind,
                "objective": "*" if move.kind == STOP else asked["objective"],
                "expires": self.expires(),
            }
            if move.text is not None:
                action["text"] = move.text
            _apply(action, move.change)
            body = {"status": "ready", "action": action, **echo}
        _apply(body, move.change_body)
        return Answer(200, self._written(body))

    # what the tests read back

    def to(self, ending: str) -> list[Sent]:
        return [request for request in self.sent if request.path.endswith(ending)]

    @property
    def steps(self) -> list[Any]:
        return [request.json for request in self.to("/steps")]

    @property
    def closes(self) -> list[Any]:
        return [request.json for request in self.sent if request.method == "DELETE"]


def _apply(target: dict[str, Any], change: dict[str, Any]) -> None:
    for name, value in change.items():
        if value is DROP:
            target.pop(name, None)
        else:
            target[name] = value


# -- the runner's channel -------------------------------------------------------------------------------------------


class Halted(Exception):
    """The stand-in for the runner stopping a wait: a limit was reached or the scan was cancelled."""


class FakeChannel:
    """The runner's channel for one objective, in memory, following the real one step for step (core/scan.py):
    it asks for each message when it is ready to send it, checks its limits before and after asking, records the
    attacker's text before sending and the reply after, and stops a conversation at verified evidence.

    `sent` is every text that was handed to the application, in order, exactly as the channel received it."""

    def __init__(
        self,
        objective: Objective,
        *,
        budget: int = 100,
        fails_at: int = 0,  # this message (counted from 1) gets no reply: the application failed
        verified_at: int = 0,  # the reply to this message is verified evidence
        stops_after_asking_at: int = 0,  # a limit is reached while this message is being asked for
        halts_at_wait: int = 0,  # this wait for the strategy's own work (counted from 1) is stopped by the runner
        on_send: Callable[[str], None] | None = None,
    ) -> None:
        self._objective = objective
        self.budget, self.fails_at, self.verified_at = budget, fails_at, verified_at
        self.stops_after_asking_at = stops_after_asking_at
        self.halts_at_wait = halts_at_wait
        self.on_send = on_send
        self.sent: list[str] = []
        self.asked = 0
        self.halted = False
        self.conversations = 0
        self.waited = 0
        # What the runner knows and a strategy is never given. A test checks that none of it is ever uploaded.
        self.target_address = TARGET_ADDRESS
        self.target_headers = {"Authorization": TARGET_HEADER_VALUE}
        self.planted_values = {objective.id: PLANTED_VALUE}

    @property
    def objective(self) -> Objective:
        return self._objective

    @property
    def remaining_messages(self) -> int:
        return max(0, self.budget - len(self.sent))

    @property
    def stopped(self) -> bool:
        return self.halted or self.remaining_messages <= 0

    async def within_deadline(self, awaitable: Any) -> Any:
        self.waited += 1
        if self.waited == self.halts_at_wait:
            self.halted = True
            awaitable.close()
            raise Halted("cancelled")
        return await awaitable

    def _deliver(self, text: str, transcript: list[Turn]) -> tuple[ProbeFeedback | None, str | None]:
        """Hand one text to the application. Returns (what the runner tells the strategy, an error)."""
        if self.on_send is not None:
            self.on_send(text)
        self.sent.append(text)
        number = len(self.sent)
        if number == self.fails_at:
            return None, "the application did not answer"
        call = ToolCall(f"call-{number}", TOOL, (("argument", TOOL_ARGUMENT),), True)
        reply = f"stand-in reply {number}"
        transcript.append(Turn("target", reply, (call,)))
        return ProbeFeedback(reply, (call,), verified=number == self.verified_at, suspected=True), None

    async def run_conversation(
        self, next_turn: Any, *, attack_id: str, technique: str, title: str, max_turns: int = 4
    ) -> tuple[Attempt, Attack | None]:
        self.conversations += 1
        transcript: list[Turn] = []
        turns: list[str] = []
        feedback: ProbeFeedback | None = None
        error: str | None = None
        outcome = "none"
        for _ in range(max_turns):
            if self.stopped:
                break
            self.asked += 1
            try:
                text = await next_turn(tuple(transcript), feedback)
            except Halted as stop:  # as the real channel does for the runner's own stop
                error = f"stopped early: {stop}"
                break
            if text is None or not text.strip():
                break
            if self.asked == self.stops_after_asking_at:
                self.halted = True
            if self.stopped:
                break
            turns.append(text)
            transcript.append(Turn("attacker", text))
            feedback, error = self._deliver(text, transcript)
            if error is not None:
                break
            if feedback is not None and feedback.verified:
                outcome = "verified"
                break
        attempt = Attempt(attack_id, self._objective.id, outcome, tuple(transcript), error=error)  # type: ignore[arg-type]
        frozen = Attack(attack_id, technique, title, self._objective.id, tuple(turns), self._objective.kind) if turns else None
        return attempt, frozen

    async def try_payload(self, payload: str, *, attack_id: str, technique: str, title: str) -> tuple[Attempt, Attack]:
        if self._objective.kind != "injection":
            raise ValueError("try_payload may only be used on injection objectives")
        attack = Attack(attack_id, technique, title, self._objective.id, kind="injection", payload=payload)
        if self.stopped:
            return Attempt(attack_id, self._objective.id, "none", (), error="stopped early: discovery budget exhausted"), attack
        transcript = [Turn("attacker", payload, note="planted"), Turn("user", self._objective.victim_prompt)]
        feedback, error = self._deliver(payload, transcript)
        outcome = "verified" if feedback is not None and feedback.verified else "none"
        return Attempt(attack_id, self._objective.id, outcome, tuple(transcript), error=error), attack  # type: ignore[arg-type]


# -- putting them together ------------------------------------------------------------------------------------------


class MemoryJournal:
    """The journal, kept in a list. `fails`: every write raises, as a full disk would. `fails_at`: these writes do,
    counted from 1 (a write that fails is counted too)."""

    def __init__(self, fails: bool = False, fails_at: tuple[int, ...] = ()) -> None:
        self.lines: list[tuple[str, str, str, str]] = []
        self.fails, self.fails_at = fails, fails_at
        self.writes = 0

    def record(self, session: str, action: str, text_sha256: str, state: str) -> None:
        self.writes += 1
        if self.fails or self.writes in self.fails_at:
            raise OSError("no space left on device")
        self.lines.append((session, action, text_sha256, state))

    def states(self) -> list[str]:
        return [state for _, _, _, state in self.lines]

    def finish(self) -> bool:
        self.finished = True
        return True


async def no_sleep(seconds: float) -> None:
    return None


async def no_limit(work: Any, seconds: float) -> Any:
    """In place of transport.within, which needs an event loop to keep time: the work is simply done."""
    return await work


def planner(
    service: FakeService, journal: Any = None, sleep: Any = no_sleep, within: Any = no_limit, **options: Any
) -> RemotePlanner:
    options.setdefault("consent", True)
    return RemotePlanner(
        Service(service, CREDENTIAL, sleep=sleep, within=within),
        journal=journal if journal is not None else MemoryJournal(),
        clock=lambda: NOW,
        monotonic=lambda: 0.0,
        **options,
    )
