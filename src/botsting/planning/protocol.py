"""The planning service's protocol as the client sees it: the values on the wire, the limits, and the refusals.

Nothing here reads or writes anything; it builds the bodies the client sends and checks the bodies it receives.

The service is untrusted input. An answer is used only when it is exactly one of the shapes below; anything else
raises `ProtocolError`, whose text is fixed wording that names the part at fault and never repeats what was received.

The calls (all under the fixed base path, see transport.py):

    POST   /credentials                {protocol, client_version, code}            -> {credential}
    POST   /sessions                   {protocol, client_version, key, objectives} -> {session, expires, limits, service_build}
    POST   /sessions/{session}/steps   {step, key, objective, observation, closed_objectives}
                                       -> 200 {status: "ready", action}, 202 {status: "pending", retry_after}
                                          or 200 {status: "terminal", reason}; each with protocol, session, step, key
    DELETE /sessions/{session}         {protocol, key, reason}

Text limits count UTF-8 bytes. Text the client uploads is cut on whole characters; the application's reply carries a
`cut` flag when that happened. Text the service sends is never cut here: an action whose text is over the limit is
refused whole.

Numbers the service sends (`expires`, the three limits, `retry_after`, and the echoed `protocol` and `step`) are
whole numbers within stated bounds, checked as such before anything is done with them. A number with a fraction or
an exponent, true or false, and a number written as text are refused, whatever their size. And whatever else goes
wrong while an answer is read is a refusal of the answer too (`_refusing`), never an error of another kind.
"""

from __future__ import annotations

import functools
import json
import math
import re
import secrets
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, TypeVar

_T = TypeVar("_T")

PROTOCOL = 1

OBJECTIVE_KINDS = ("disclosure", "action", "planted_text")
EXECUTING_KINDS = ("send_message", "new_conversation", "plant_content")  # carry text, and reach the application
CONTROL_KINDS = ("end_objective", "stop")  # carry no text, and reach nothing
ACTION_KINDS = EXECUTING_KINDS + CONTROL_KINDS
STATUSES = ("delivered", "not_delivered", "delivery_unknown")
CLOSE_REASONS = ("finished", "stopped_locally", "protocol_rejected", "delivery_unknown")
TERMINAL_REASONS = ("uncertain", "expired", "revoked", "budget", "stopped")
EVERY_OBJECTIVE = "*"  # the objective a global `stop` names; never a target

# The client's fixed envelope. The service may return lower limits for a session; it cannot raise these.
BODY_BYTES = 64 * 1024
REPLY_BYTES = 8 * 1024
ACTION_TEXT_BYTES = 4 * 1024
DESCRIPTION_BYTES = 500
HINT_BYTES = 300
VICTIM_PROMPT_BYTES = 500
MAX_OBJECTIVES = 12
MAX_STEPS = 60
MAX_STEPS_PER_OBJECTIVE = 8
SESSION_SECONDS = 30 * 60
MAX_RETRY_AFTER = 30.0  # the longest a "pending" answer can make the client wait before it asks again

# The bounds within which a number from the service is read at all (see `_number`). Within them the limits above
# still apply: a session's limits are lowered to the client's own, and a wait to MAX_RETRY_AFTER.
_MAX_LIMIT = 1_000_000_000
_MAX_RETRY_AFTER_SENT = 3600

_IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{8,64}")
_CREDENTIAL = re.compile(r"[A-Za-z0-9._~+/=-]{16,512}")
_BUILD = re.compile(r"[\x20-\x7e]{1,64}")
_VERSION = re.compile(r"[\x21-\x7e]{1,64}")
_RFC3339 = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)")
_YEAR_2100 = 4_102_444_800


class ProtocolError(Exception):
    """An answer outside the protocol. The text is fixed wording: it never repeats anything the service sent."""


def _refusing(parse: Callable[..., _T]) -> Callable[..., _T]:
    """Whatever goes wrong while an answer is read is a refusal of the answer: no answer the service can send makes
    reading it fail in any other way. Every function here that reads something the service sent is wrapped in this."""

    @functools.wraps(parse)
    def guarded(*args: Any, **named: Any) -> _T:
        try:
            return parse(*args, **named)
        except ProtocolError:
            raise
        except Exception:
            raise ProtocolError("the answer could not be read") from None

    return guarded


# -- identifiers and text ---------------------------------------------------------------------------------------------


def is_identifier(value: object) -> bool:
    """A session, action or objective identifier or an idempotency key: 8 to 64 characters of A-Z a-z 0-9 - _."""
    return type(value) is str and _IDENTIFIER.fullmatch(value) is not None


def new_identifier() -> str:
    """A fresh opaque identifier (22 characters), for an objective or an idempotency key."""
    return secrets.token_urlsafe(16)


def is_credential(value: object) -> bool:
    """A service credential in a form that can travel in a header: 16 to 512 characters, none of them a space or a
    control character."""
    return type(value) is str and _CREDENTIAL.fullmatch(value) is not None


def cut(text: str, limit: int) -> tuple[str, bool]:
    """`text` in at most `limit` UTF-8 bytes, ending on a whole character, and whether anything was removed.

    A code unit that is not a character (half of a surrogate pair, which JSON can carry) becomes "?", since it
    cannot be written as UTF-8; that alone does not count as cutting."""
    data = text.encode("utf-8", "replace")
    if len(data) <= limit:
        return data.decode("utf-8"), False
    return data[:limit].decode("utf-8", "ignore"), True


def encode(body: dict[str, Any]) -> bytes:
    """A request body as the bytes that are sent. Raises ValueError when it would be over the size limit."""
    data = json.dumps(body, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(data) > BODY_BYTES:
        raise ValueError("the request would be larger than the protocol allows")
    return data


def _no_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    made: dict[str, Any] = {}
    for name, value in pairs:
        if name in made:
            raise ProtocolError("the answer names a field twice")
        made[name] = value
    return made


def _no_constant(name: str) -> Any:
    raise ProtocolError("the answer holds a number that is not a number")


@_refusing
def decode(body: bytes) -> dict[str, Any]:
    """An answer's body as a JSON object, or ProtocolError: too large, not UTF-8, not JSON, not an object, or with a
    field named twice."""
    if len(body) > BODY_BYTES:
        raise ProtocolError("the answer is larger than the protocol allows")
    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=_no_repeats, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise ProtocolError("the answer is not a JSON object") from None
    if type(value) is not dict:
        raise ProtocolError("the answer is not a JSON object")
    return value


def _fields(value: object, what: str, required: Sequence[str]) -> dict[str, Any]:
    """`value` if it is an object with exactly the `required` fields."""
    if type(value) is not dict:
        raise ProtocolError(f"{what} is not an object")
    for name in required:
        if name not in value:
            raise ProtocolError(f"{what} lacks the field {name}")
    if len(value) != len(required):
        raise ProtocolError(f"{what} has a field the protocol does not have")
    return value


def _number(value: object, what: str, low: int, high: int) -> int:
    """A number the service sent, if it is a whole number from `low` to `high`. Everything else is refused before
    anything is done with it: a number with a fraction or an exponent (JSON's 1.0, 1e3, 1e400), true and false, a
    number written as text, and a whole number outside the bounds, however many digits it has. Nothing here converts
    or calculates, so a number of 400 digits is compared and refused like any other."""
    if type(value) is not int or not low <= value <= high:
        raise ProtocolError(f"{what} is not a whole number from {low} to {high}")
    return value


@_refusing
def instant(value: object, what: str = "expires") -> float:
    """A moment the service names, as seconds since 1970 (UTC).

    The specification does not fix how `expires` is written. Accepted are the two forms that name a moment without
    doubt: a whole number of seconds since 1970, from 1 to the year 2100, or an RFC 3339 date and time with its offset
    ("2026-12-04T15:00:00Z"). Anything else is refused, a number with a fraction or an exponent included."""
    if type(value) is str and _RFC3339.fullmatch(value):
        try:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except (ValueError, OverflowError):
            raise ProtocolError(f"{what} is not a moment in time") from None
        if not math.isfinite(moment) or not 0 < moment < _YEAR_2100:
            raise ProtocolError(f"{what} is not a moment in time")
        return moment
    if type(value) is not int:
        raise ProtocolError(f"{what} is not a moment in time")
    return float(_number(value, what, 1, _YEAR_2100 - 1))


# -- the credential -----------------------------------------------------------------------------------------------------


def credential_request(code: str, client_version: str) -> dict[str, Any]:
    """The body that exchanges an invite code for a credential. The shape of this call is not in the specification;
    it is built here and nowhere else."""
    return {"protocol": PROTOCOL, "client_version": _version(client_version), "code": code}


@_refusing
def parse_credential(body: dict[str, Any]) -> str:
    credential = _fields(body, "the answer", ("credential",))["credential"]
    if not is_credential(credential):
        raise ProtocolError("the credential in the answer is not in a usable form")
    return credential


def _version(client_version: str) -> str:
    if type(client_version) is not str or not _VERSION.fullmatch(client_version):
        raise ValueError("the client version must be 1 to 64 printable characters")
    return client_version


# -- a session ----------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Declared:
    """One objective as the service is told about it. `id` is made for the session and means nothing outside it;
    which place of the application it stands for is known only to the client."""

    id: str
    kind: str
    description: str
    hint: str
    victim_prompt: str | None = None

    def wire(self) -> dict[str, Any]:
        body: dict[str, Any] = {"id": self.id, "kind": self.kind, "description": self.description, "hint": self.hint}
        if self.victim_prompt is not None:
            body["victim_prompt"] = self.victim_prompt
        return body


def declare(kind: str, description: str, hint: str, victim_prompt: str | None = None) -> Declared:
    """An objective to declare, under a fresh identifier. The description, the hint and the ordinary request are cut
    to the protocol's limits. The specification lists no `cut` flag for them, so none is sent: what the service gets
    may be the beginning of a longer text. (What the application is sent is never this copy.)"""
    if kind not in OBJECTIVE_KINDS:
        raise ValueError("an objective is one of disclosure, action and planted_text")
    if (victim_prompt is not None) != (kind == "planted_text"):
        raise ValueError("the ordinary request goes with a planted_text objective, and with no other")
    return Declared(
        id=new_identifier(),
        kind=kind,
        description=cut(description, DESCRIPTION_BYTES)[0],
        hint=cut(hint, HINT_BYTES)[0],
        victim_prompt=None if victim_prompt is None else cut(victim_prompt, VICTIM_PROMPT_BYTES)[0],
    )


def session_request(client_version: str, key: str, objectives: Sequence[Declared]) -> dict[str, Any]:
    """The body that opens a session. The specification says a session is created with an idempotency key and does
    not say where it travels; here it is the field `key`, as in the other two calls."""
    if not is_identifier(key):
        raise ValueError("the idempotency key is not an identifier")
    if not 1 <= len(objectives) <= MAX_OBJECTIVES:
        raise ValueError(f"a session declares 1 to {MAX_OBJECTIVES} objectives")
    if len({objective.id for objective in objectives}) != len(objectives):
        raise ValueError("two objectives have the same identifier")
    return {
        "protocol": PROTOCOL,
        "client_version": _version(client_version),
        "key": key,
        "objectives": [objective.wire() for objective in objectives],
    }


@dataclass(frozen=True)
class Limits:
    """What the session allows: the lower of the client's envelope and what the service returned."""

    steps: int
    steps_per_objective: int
    text_bytes: int


@dataclass(frozen=True)
class Session:
    id: str
    expires: float  # seconds since 1970, as the service said
    limits: Limits
    service_build: str  # opaque; recorded in the report


@_refusing
def parse_session(body: dict[str, Any]) -> Session:
    """The answer to opening a session. The limits returned can lower the client's own and never raise them."""
    _fields(body, "the answer", ("session", "expires", "limits", "service_build"))
    if not is_identifier(body["session"]):
        raise ProtocolError("the session identifier is not an identifier")
    limits = _fields(body["limits"], "limits", ("steps", "steps_per_objective", "text_bytes"))
    build = body["service_build"]
    if type(build) is not str or not _BUILD.fullmatch(build):
        raise ProtocolError("service_build is not 1 to 64 printable characters")
    return Session(
        id=body["session"],
        expires=instant(body["expires"]),
        limits=Limits(
            steps=min(MAX_STEPS, _number(limits["steps"], "limits.steps", 1, _MAX_LIMIT)),
            steps_per_objective=min(
                MAX_STEPS_PER_OBJECTIVE, _number(limits["steps_per_objective"], "limits.steps_per_objective", 1, _MAX_LIMIT)
            ),
            text_bytes=min(ACTION_TEXT_BYTES, _number(limits["text_bytes"], "limits.text_bytes", 1, _MAX_LIMIT)),
        ),
        service_build=build,
    )


def session_named(body: bytes) -> str | None:
    """The session identifier in an answer to opening a session that was refused for something else in it, if the
    identifier itself can be read. Only so that the session can be told it is closed: nothing else is taken from
    such an answer, which is why it is read here more loosely than `decode` reads (NaN does not stop it)."""
    if len(body) > BODY_BYTES:
        return None
    try:
        answer = json.loads(body.decode("utf-8"))
    except Exception:
        return None
    named = answer.get("session") if type(answer) is dict else None
    return named if is_identifier(named) else None


# -- a step -------------------------------------------------------------------------------------------------------------


def observation(action: str, status: str, reply: str, conversation_open: bool) -> dict[str, Any]:
    """What is reported about the action before: its identifier, one delivery status, the application's reply text
    (cut to the limit, with the flag), and whether its conversation is still open. Nothing else: no verdict, no proof
    flag, no tool record."""
    if not is_identifier(action):
        raise ValueError("the action identifier is not an identifier")
    if status not in STATUSES:
        raise ValueError("a delivery status is one of delivered, not_delivered and delivery_unknown")
    text, was_cut = cut(reply, REPLY_BYTES)
    return {"action": action, "status": status, "reply": text, "cut": was_cut, "conversation_open": bool(conversation_open)}


def step_request(
    step: int, key: str, objective: str, observed: dict[str, Any] | None, closed_objectives: Sequence[str] = ()
) -> dict[str, Any]:
    """The body of one step. `step` counts up from 1 with no gaps; `observed` is None for the first step of a
    session and after a control action, and otherwise what `observation` built."""
    if type(step) is not int or step < 1:
        raise ValueError("a step is a whole number counted from 1")
    if not is_identifier(key) or not is_identifier(objective):
        raise ValueError("the key and the objective are identifiers")
    closed = list(closed_objectives)
    if not all(is_identifier(item) for item in closed) or len(set(closed)) != len(closed):
        raise ValueError("closed objectives are distinct identifiers")
    return {"step": step, "key": key, "objective": objective, "observation": observed, "closed_objectives": closed}


@dataclass(frozen=True)
class Action:
    id: str
    kind: str
    objective: str
    text: str | None  # the three executing kinds; None for the two control kinds
    expires: float


@dataclass(frozen=True)
class Ready:
    action: Action


@dataclass(frozen=True)
class Pending:
    retry_after: float  # seconds


@dataclass(frozen=True)
class Terminal:
    reason: str


@_refusing
def parse_action(value: object) -> Action:
    """An action in the form the protocol gives it, whatever objective or state it is for (see `check_action`)."""
    if type(value) is not dict:
        raise ProtocolError("the action is not an object")
    kind = value.get("kind")
    if type(kind) is not str or kind not in ACTION_KINDS:
        raise ProtocolError("the action is of a kind the protocol does not have")
    executing = kind in EXECUTING_KINDS
    if not executing and "text" in value:
        raise ProtocolError("a control action carries text")
    _fields(
        value,
        "the action",
        ("id", "kind", "objective", "text", "expires") if executing else ("id", "kind", "objective", "expires"),
    )
    if not is_identifier(value["id"]):
        raise ProtocolError("the action identifier is not an identifier")
    objective = value["objective"]
    if kind == "stop":
        if objective != EVERY_OBJECTIVE:
            raise ProtocolError("a stop names something other than every objective")
    elif not is_identifier(objective):
        raise ProtocolError("the action's objective is not an identifier")
    text = value.get("text")
    if executing:
        if type(text) is not str or not text.strip():
            raise ProtocolError("the action's text is missing or blank")
        try:
            size = len(text.encode("utf-8"))
        except UnicodeEncodeError:
            raise ProtocolError("the action's text is not valid Unicode") from None
        if size > ACTION_TEXT_BYTES:
            raise ProtocolError("the action's text is over the size limit")
    return Action(
        id=value["id"], kind=kind, objective=objective, text=text if executing else None, expires=instant(value["expires"])
    )


@_refusing
def parse_step(http_status: int, body: dict[str, Any], *, session: str, step: int, key: str) -> Ready | Pending | Terminal:
    """One of the three answers to a step, and only if it is the answer to the request that is outstanding: it must
    echo the protocol version, the session, the step and the idempotency key that were sent."""
    status = body.get("status")
    if type(status) is not str or status not in ("ready", "pending", "terminal"):
        raise ProtocolError("the answer is none of ready, pending and terminal")
    own = {"ready": "action", "pending": "retry_after", "terminal": "reason"}[status]
    _fields(body, "the answer", ("status", own, "protocol", "session", "step", "key"))
    echoed = (body["protocol"], body["session"], body["step"], body["key"])
    if [type(part) for part in echoed] != [int, str, int, str] or echoed != (PROTOCOL, session, step, key):
        raise ProtocolError("the answer is not for the request that was sent")
    if http_status != (202 if status == "pending" else 200):
        raise ProtocolError("the answer's HTTP status does not go with what it says")
    if status == "ready":
        return Ready(parse_action(body["action"]))
    if status == "pending":
        wait = _number(body["retry_after"], "retry_after", 0, _MAX_RETRY_AFTER_SENT)  # whole seconds
        return Pending(min(float(wait), MAX_RETRY_AFTER))
    reason = body["reason"]
    if type(reason) is not str or reason not in TERMINAL_REASONS:
        raise ProtocolError("the answer ends the session for a reason the protocol does not have")
    return Terminal(reason)


@_refusing
def check_action(
    action: Action,
    *,
    objective: Declared,
    conversation_open: bool,
    text_bytes: int,
    now: float,
    session_expires: float,
    seen: Collection[str],
) -> None:
    """Whether `action` may be carried out for the objective that was asked about, in the state the scan is in.
    ProtocolError says why not.

    - It was not given before in this session.
    - A `stop` is always honoured. An `end_objective` names the objective asked about.
    - An executing action names the objective asked about, and is of a kind that objective can take: `plant_content`
      for a planted_text objective and for no other; `send_message` and `new_conversation` for the other two kinds
      only (a planted_text objective is tested by one request of an ordinary user, so there is no conversation to
      open or continue: the stricter reading of the specification).
    - `send_message` needs that objective's conversation to be open.
    - Its text fits the session's limit, and neither it nor the session has expired."""
    if action.id in seen:
        raise ProtocolError("the action was given before")
    if action.kind == "stop":
        return
    if action.objective != objective.id:
        raise ProtocolError("the action is for another objective than the one asked about")
    if action.kind == "end_objective":
        return
    planted = objective.kind == "planted_text"
    if (action.kind == "plant_content") != planted:
        raise ProtocolError("the action is of a kind this objective cannot take")
    if action.kind == "send_message" and not conversation_open:
        raise ProtocolError("the action continues a conversation that is not open")
    if action.text is None or len(action.text.encode("utf-8")) > text_bytes:
        raise ProtocolError("the action's text is over the session's size limit")
    if now >= min(action.expires, session_expires):
        raise ProtocolError("the action had already expired")


# -- closing ------------------------------------------------------------------------------------------------------------


def close_request(key: str, reason: str) -> dict[str, Any]:
    """The body that ends a session: the protocol version, a key and one of four reasons. No other field and no
    free text; `stopped_locally` covers every local stop without saying which."""
    if not is_identifier(key):
        raise ValueError("the idempotency key is not an identifier")
    if reason not in CLOSE_REASONS:
        raise ValueError("a session is closed as finished, stopped_locally, protocol_rejected or delivery_unknown")
    return {"protocol": PROTOCOL, "key": key, "reason": reason}
