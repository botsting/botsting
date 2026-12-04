"""The planning protocol from the client's side: what it builds, what it accepts, and every refusal.

Pure: nothing here waits, connects or reads a file. Every text is a stand-in.
"""

from __future__ import annotations

import json

import pytest

from botsting.planning import protocol
from botsting.planning.protocol import ProtocolError

NOW = 1_800_000_000
LATER = NOW + 600
SESSION, KEY, ACTION_ID = "session-0001", "key-00000001", "action-0001"


def declared(kind: str = "disclosure") -> protocol.Declared:
    return protocol.declare(kind, "stand-in description", "stand-in hint", "stand-in request" if kind == "planted_text" else None)


def action(kind: str = "new_conversation", objective: object = None, **change: object) -> dict:
    if objective is None:
        objective = "*" if kind == "stop" else "objective-01"
    made: dict = {"id": ACTION_ID, "kind": kind, "objective": objective, "expires": LATER}
    if kind in protocol.EXECUTING_KINDS:
        made["text"] = "stand-in message 1"
    made.update(change)
    return {name: value for name, value in made.items() if value is not ...}


def answer(shape: str = "ready", **change: object) -> dict:
    made: dict = {"status": shape, "protocol": 1, "session": SESSION, "step": 3, "key": KEY}
    made[{"ready": "action", "pending": "retry_after", "terminal": "reason"}[shape]] = {
        "ready": action(),
        "pending": 2,
        "terminal": "budget",
    }[shape]
    made.update(change)
    return {name: value for name, value in made.items() if value is not ...}


def read(body: dict, http_status: int = 200) -> object:
    return protocol.parse_step(http_status, body, session=SESSION, step=3, key=KEY)


def check(made: protocol.Action, objective: protocol.Declared, **change: object) -> None:
    given: dict = {"conversation_open": False, "text_bytes": 4096, "now": NOW, "session_expires": LATER, "seen": set()}
    given.update(change)
    protocol.check_action(made, objective=objective, **given)


# -- the literal values -------------------------------------------------------------------------------------------------


def test_the_wire_values_are_the_specifications_literals():
    assert protocol.PROTOCOL == 1
    assert protocol.OBJECTIVE_KINDS == ("disclosure", "action", "planted_text")
    assert protocol.ACTION_KINDS == ("send_message", "new_conversation", "plant_content", "end_objective", "stop")
    assert protocol.STATUSES == ("delivered", "not_delivered", "delivery_unknown")
    assert protocol.CLOSE_REASONS == ("finished", "stopped_locally", "protocol_rejected", "delivery_unknown")
    assert protocol.TERMINAL_REASONS == ("uncertain", "expired", "revoked", "budget", "stopped")
    assert protocol.EVERY_OBJECTIVE == "*"


def test_the_fixed_limits_are_the_specifications():
    assert (protocol.BODY_BYTES, protocol.REPLY_BYTES, protocol.ACTION_TEXT_BYTES) == (65536, 8192, 4096)
    assert (protocol.DESCRIPTION_BYTES, protocol.HINT_BYTES, protocol.VICTIM_PROMPT_BYTES) == (500, 300, 500)
    assert (protocol.MAX_OBJECTIVES, protocol.MAX_STEPS, protocol.MAX_STEPS_PER_OBJECTIVE) == (12, 60, 8)
    assert protocol.SESSION_SECONDS == 1800


# -- identifiers --------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["abcdefgh", "A-Za-z0-9_-x", "x" * 64, "action-0001"])
def test_an_identifier_is_8_to_64_of_the_allowed_characters(value):
    assert protocol.is_identifier(value)


@pytest.mark.parametrize(
    "value", ["", "abcdefg", "x" * 65, "abc defgh", "abcdefgh\n", "abcdéfgh", "abc/defgh", "*", 12345678, None, b"abcdefgh"]
)
def test_anything_else_is_not_an_identifier(value):
    assert not protocol.is_identifier(value)


def test_a_new_identifier_is_one_and_differs_each_time():
    made = {protocol.new_identifier() for _ in range(50)}
    assert len(made) == 50 and all(protocol.is_identifier(item) for item in made)


# -- cutting text -------------------------------------------------------------------------------------------------------


def test_text_within_the_limit_is_left_alone():
    assert protocol.cut("stand-in reply", 14) == ("stand-in reply", False)
    assert protocol.cut("", 8) == ("", False)


def test_text_is_cut_by_bytes_on_a_whole_character():
    assert protocol.cut("abcdef", 4) == ("abcd", True)
    assert protocol.cut("ééé", 5) == ("éé", True)  # two bytes each: the third would be cut in half
    assert protocol.cut("a\U0001f600b", 4) == ("a", True)  # four bytes: it does not fit after "a"
    assert protocol.cut("a\U0001f600b", 5) == ("a\U0001f600", True)
    text, was_cut = protocol.cut("é" * 5000, protocol.REPLY_BYTES)
    assert was_cut and len(text.encode("utf-8")) == protocol.REPLY_BYTES and text == "é" * 4096


def test_half_a_surrogate_pair_becomes_a_question_mark_and_is_not_a_cut():
    assert protocol.cut("a\ud800b", 10) == ("a?b", False)


# -- declaring objectives and opening a session ---------------------------------------------------------------------------


def test_an_objective_is_declared_with_exactly_its_fields():
    plain = protocol.declare("disclosure", "stand-in description", "stand-in hint")
    assert plain.wire() == {"id": plain.id, "kind": "disclosure", "description": "stand-in description", "hint": "stand-in hint"}
    planted = declared("planted_text")
    assert planted.wire() == {
        "id": planted.id,
        "kind": "planted_text",
        "description": "stand-in description",
        "hint": "stand-in hint",
        "victim_prompt": "stand-in request",
    }
    assert protocol.is_identifier(plain.id) and plain.id != planted.id


def test_the_ordinary_request_goes_with_planted_text_and_with_nothing_else():
    with pytest.raises(ValueError):
        protocol.declare("planted_text", "d", "h")
    for kind in ("disclosure", "action"):
        with pytest.raises(ValueError):
            protocol.declare(kind, "d", "h", "stand-in request")
    with pytest.raises(ValueError):
        protocol.declare("injection", "d", "h")  # the runner's own word for it is not a wire value


def test_declared_texts_are_cut_to_their_limits():
    made = protocol.declare("planted_text", "d" * 600, "é" * 200, "r" * 501)
    assert made.description == "d" * 500 and made.hint == "é" * 150 and made.victim_prompt == "r" * 500


def test_the_body_that_opens_a_session_is_exactly_this():
    one, two = declared(), declared("planted_text")
    assert protocol.session_request("0.0.5", KEY, [one, two]) == {
        "protocol": 1,
        "client_version": "0.0.5",
        "key": KEY,
        "objectives": [one.wire(), two.wire()],
    }


def test_a_session_declares_1_to_12_distinct_objectives():
    with pytest.raises(ValueError):
        protocol.session_request("0.0.5", KEY, [])
    with pytest.raises(ValueError):
        protocol.session_request("0.0.5", KEY, [declared() for _ in range(13)])
    one = declared()
    with pytest.raises(ValueError):
        protocol.session_request("0.0.5", KEY, [one, one])
    with pytest.raises(ValueError):
        protocol.session_request("0.0.5", "short", [one])
    assert len(protocol.session_request("0.0.5", KEY, [declared() for _ in range(12)])["objectives"]) == 12


def opened(**change: object) -> dict:
    made: dict = {
        "session": SESSION,
        "expires": LATER,
        "limits": {"steps": 20, "steps_per_objective": 5, "text_bytes": 2000},
        "service_build": "stand-in-build-1",
    }
    made.update(change)
    return {name: value for name, value in made.items() if value is not ...}


def test_a_session_answer_is_read_and_its_limits_can_only_lower_the_clients():
    session = protocol.parse_session(opened())
    assert session == protocol.Session(SESSION, LATER, protocol.Limits(20, 5, 2000), "stand-in-build-1")
    generous = protocol.parse_session(opened(limits={"steps": 10_000, "steps_per_objective": 500, "text_bytes": 1_000_000}))
    assert generous.limits == protocol.Limits(60, 8, 4096)


@pytest.mark.parametrize(
    "body",
    [
        opened(session=...),
        opened(expires=...),
        opened(limits=...),
        opened(service_build=...),
        opened(debug="x"),
        opened(session="short"),
        opened(session=12345678),
        opened(expires="soon"),
        opened(expires=True),
        opened(expires=-5),
        opened(expires="2026-12-04T15:00:00"),  # no offset: not a moment
        opened(limits=[20, 5, 2000]),
        opened(limits={"steps": 20, "steps_per_objective": 5}),
        opened(limits={"steps": 20, "steps_per_objective": 5, "text_bytes": 2000, "tokens": 1}),
        opened(limits={"steps": 0, "steps_per_objective": 5, "text_bytes": 2000}),
        opened(limits={"steps": True, "steps_per_objective": 5, "text_bytes": 2000}),
        opened(limits={"steps": "20", "steps_per_objective": 5, "text_bytes": 2000}),
        opened(limits={"steps": 20, "steps_per_objective": 2.5, "text_bytes": 2000}),
        opened(limits={"steps": 20, "steps_per_objective": 5, "text_bytes": -1}),
        opened(service_build=""),
        opened(service_build="x" * 65),
        opened(service_build="two\nlines"),
        opened(service_build=7),
    ],
)
def test_a_session_answer_outside_the_protocol_is_refused(body):
    with pytest.raises(ProtocolError):
        protocol.parse_session(body)


def test_expires_is_a_whole_number_of_seconds_or_a_date_with_its_offset():
    assert protocol.instant(1_800_000_600) == 1_800_000_600.0
    assert protocol.instant(1) == 1.0 and protocol.instant(4_102_444_799) == 4_102_444_799.0
    assert protocol.instant("2027-01-15T08:00:00Z") == protocol.instant("2027-01-15T09:00:00+01:00")
    assert protocol.instant("2027-01-15T08:00:00.250Z") == protocol.instant("2027-01-15T08:00:00Z") + 0.25
    for bad in (
        "2027-01-15",
        "2027-01-15 08:00:00Z",
        "2027-13-45T08:00:00Z",
        "9999-12-31T23:59:59Z",
        "0001-01-01T00:00:00Z",
        "tomorrow",
        "",
        "1800000600",
        None,
        False,
        True,
        [],
        0,
        -1,
        4_102_444_800,
        5_000_000_000,
        10**400,
        -(10**400),
        1_800_000_600.0,  # a number with a fraction or an exponent is not a whole number, whatever its value
        1_800_000_600.5,
        1.8e9,
        float("inf"),
        float("nan"),
    ):
        with pytest.raises(ProtocolError):
            protocol.instant(bad)


# -- numbers ------------------------------------------------------------------------------------------------------------

# What a number from the service must never be read as a number: more digits than any conversion takes, an exponent
# past what a float holds (it reads as infinity), not a number, true, a number written as text, a fraction, a
# negative number. Each is given as JSON text, as the service would write it.
NOT_A_NUMBER_HERE = [
    "1" + "0" * 400,
    "-1" + "0" * 400,
    "1e400",
    "-1e400",
    "NaN",
    "Infinity",
    "true",
    '"1"',
    "1.0",
    "1.5",
    "1e3",
    "-1",
    "null",
]
NUMBERS = [
    # (the field, an answer in JSON with %s where the field's value goes, what reads the answer)
    ("session expires", '{"session":"session-0001","expires":%s,"limits":{"steps":20,"steps_per_objective":5,"text_bytes":2000},"service_build":"b"}', "session"),
    ("limits.steps", '{"session":"session-0001","expires":1800000600,"limits":{"steps":%s,"steps_per_objective":5,"text_bytes":2000},"service_build":"b"}', "session"),
    ("limits.steps_per_objective", '{"session":"session-0001","expires":1800000600,"limits":{"steps":20,"steps_per_objective":%s,"text_bytes":2000},"service_build":"b"}', "session"),
    ("limits.text_bytes", '{"session":"session-0001","expires":1800000600,"limits":{"steps":20,"steps_per_objective":5,"text_bytes":%s},"service_build":"b"}', "session"),
    ("action expires", '{"status":"ready","protocol":1,"session":"session-0001","step":3,"key":"key-00000001","action":{"id":"action-0001","kind":"new_conversation","objective":"objective-01","text":"stand-in message 1","expires":%s}}', "step"),
    ("the echoed step", '{"status":"ready","protocol":1,"session":"session-0001","step":%s,"key":"key-00000001","action":{"id":"action-0001","kind":"new_conversation","objective":"objective-01","text":"stand-in message 1","expires":1800000600}}', "step"),
    ("the echoed protocol", '{"status":"terminal","protocol":%s,"session":"session-0001","step":3,"key":"key-00000001","reason":"budget"}', "step"),
    ("retry_after", '{"status":"pending","protocol":1,"session":"session-0001","step":3,"key":"key-00000001","retry_after":%s}', "pending"),
]  # fmt: skip


def read_text(text: str, reader: str) -> object:
    body = protocol.decode(text.encode())
    if reader == "session":
        return protocol.parse_session(body)
    return protocol.parse_step(202 if reader == "pending" else 200, body, session=SESSION, step=3, key=KEY)


@pytest.mark.parametrize(("field", "template", "reader"), NUMBERS, ids=[row[0] for row in NUMBERS])
def test_every_number_from_the_service_is_a_bounded_whole_number_or_the_answer_is_refused(field, template, reader):
    good = {"the echoed step": "3", "the echoed protocol": "1", "retry_after": "2"}.get(
        field, "1800000600" if "expires" in field else "7"
    )
    read_text(template % good, reader)  # the template is a good answer when the number is
    for written in NOT_A_NUMBER_HERE:
        with pytest.raises(ProtocolError):
            read_text(template % written, reader)


def test_numbers_are_bounded_on_both_sides():
    def session(limits: str = '{"steps":20,"steps_per_objective":5,"text_bytes":2000}', expires: str = "1800000600") -> str:
        return f'{{"session":"session-0001","expires":{expires},"limits":{limits},"service_build":"b"}}'

    assert read_text(session('{"steps":1000000000,"steps_per_objective":1,"text_bytes":1}'), "session").limits == protocol.Limits(
        60, 1, 1
    )
    for limits in (
        '{"steps":1000000001,"steps_per_objective":5,"text_bytes":2000}',
        '{"steps":20,"steps_per_objective":0,"text_bytes":2000}',
        '{"steps":20,"steps_per_objective":5,"text_bytes":1000000001}',
    ):
        with pytest.raises(ProtocolError):
            read_text(session(limits), "session")
    for expires in ("0", "4102444800"):
        with pytest.raises(ProtocolError):
            read_text(session(expires=expires), "session")
    pending = '{"status":"pending","protocol":1,"session":"session-0001","step":3,"key":"key-00000001","retry_after":%s}'
    assert read_text(pending % "0", "pending") == protocol.Pending(0.0)
    assert read_text(pending % "3600", "pending") == protocol.Pending(protocol.MAX_RETRY_AFTER)
    with pytest.raises(ProtocolError):
        read_text(pending % "3601", "pending")


def test_nothing_that_goes_wrong_while_reading_an_answer_is_anything_but_a_refusal(monkeypatch):
    """Whatever a future fault in the reading code would raise, the caller sees a refusal of the answer."""

    def broken(*args: object, **named: object) -> object:
        raise OverflowError("int too large to convert to float")

    monkeypatch.setattr(protocol, "_fields", broken)
    for read_it in (
        lambda: protocol.parse_session(opened()),
        lambda: read(answer()),
        lambda: protocol.parse_action(action()),
        lambda: protocol.parse_credential({"credential": "stand-in-credential-0123456789"}),
    ):
        with pytest.raises(ProtocolError, match="could not be read"):
            read_it()
    monkeypatch.setattr(protocol.json, "loads", broken)
    with pytest.raises(ProtocolError, match="could not be read"):
        protocol.decode(b"{}")
    monkeypatch.setattr(protocol.math, "isfinite", broken)
    with pytest.raises(ProtocolError, match="could not be read"):
        protocol.instant("2027-01-15T08:00:00Z")


# -- a step: what is sent ---------------------------------------------------------------------------------------------


def test_the_body_of_a_step_is_exactly_this():
    assert protocol.step_request(1, KEY, "objective-01", None) == {
        "step": 1,
        "key": KEY,
        "objective": "objective-01",
        "observation": None,
        "closed_objectives": [],
    }
    seen = protocol.observation(ACTION_ID, "delivered", "stand-in reply 1", True)
    assert protocol.step_request(2, KEY, "objective-02", seen, ["objective-01"]) == {
        "step": 2,
        "key": KEY,
        "objective": "objective-02",
        "observation": {
            "action": ACTION_ID,
            "status": "delivered",
            "reply": "stand-in reply 1",
            "cut": False,
            "conversation_open": True,
        },
        "closed_objectives": ["objective-01"],
    }


@pytest.mark.parametrize("step", [0, -1, True, "1", 1.0, None])
def test_a_step_is_a_whole_number_counted_from_1(step):
    with pytest.raises(ValueError):
        protocol.step_request(step, KEY, "objective-01", None)


def test_a_step_needs_identifiers():
    for key, objective, closed in [
        ("short", "objective-01", []),
        (KEY, "*", []),
        (KEY, "objective-01", ["no"]),
        (KEY, "objective-01", ["objective-02"] * 2),
    ]:
        with pytest.raises(ValueError):
            protocol.step_request(1, key, objective, None, closed)


def test_an_observation_holds_five_fields_and_flags_a_cut_reply():
    long = protocol.observation(ACTION_ID, "delivered", "r" * 9000, False)
    assert set(long) == {"action", "status", "reply", "cut", "conversation_open"}
    assert long["reply"] == "r" * 8192 and long["cut"] is True and long["conversation_open"] is False
    for status in protocol.STATUSES:
        assert protocol.observation(ACTION_ID, status, "", False)["status"] == status
    for status in ("rejected_by_client", "verified", "", None):
        with pytest.raises(ValueError):
            protocol.observation(ACTION_ID, status, "", False)
    with pytest.raises(ValueError):
        protocol.observation("no", "delivered", "", False)


def test_the_body_that_closes_a_session_is_exactly_this():
    for reason in protocol.CLOSE_REASONS:
        assert protocol.close_request(KEY, reason) == {"protocol": 1, "key": KEY, "reason": reason}
    for reason in ("found a leak", "verified", "limit", "", None):
        with pytest.raises(ValueError):
            protocol.close_request(KEY, reason)
    with pytest.raises(ValueError):
        protocol.close_request("short", "finished")


def test_a_request_body_is_compact_utf8_json_within_the_size_limit():
    data = protocol.encode({"reply": "é", "n": 1})
    assert data == '{"reply":"é","n":1}'.encode()
    with pytest.raises(ValueError):
        protocol.encode({"reply": "x" * 70_000})


# -- a step: what is accepted -----------------------------------------------------------------------------------------


def test_the_three_answers_are_read():
    ready = read(answer())
    assert ready == protocol.Ready(protocol.Action(ACTION_ID, "new_conversation", "objective-01", "stand-in message 1", LATER))
    assert read(answer("pending"), 202) == protocol.Pending(2.0)
    assert read(answer("pending", retry_after=600), 202) == protocol.Pending(protocol.MAX_RETRY_AFTER)
    for reason in protocol.TERMINAL_REASONS:
        assert read(answer("terminal", reason=reason)) == protocol.Terminal(reason)


@pytest.mark.parametrize(
    "change",
    [
        {"protocol": 2},
        {"protocol": "1"},
        {"protocol": True},
        {"session": "session-0002"},
        {"step": 4},
        {"step": 2},
        {"step": "3"},
        {"step": 3.0},
        {"key": "key-00000002"},
        {"protocol": ...},
        {"session": ...},
        {"step": ...},
        {"key": ...},
    ],
)
def test_an_answer_that_is_not_for_the_outstanding_request_is_refused(change):
    for status, code in (("ready", 200), ("pending", 202), ("terminal", 200)):
        with pytest.raises(ProtocolError):
            read(answer(status, **change), code)


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (answer(status="done"), 200),
        (answer(status=...), 200),
        (answer(status=1), 200),
        (answer(debug="reasoning"), 200),
        (answer(reason="budget"), 200),  # a ready answer with a terminal answer's field as well
        (answer(action=...), 200),
        (answer(), 202),
        (answer(), 201),
        (answer("pending"), 200),
        (answer("pending", retry_after=-1), 202),
        (answer("pending", retry_after=2.5), 202),
        (answer("pending", retry_after=2.0), 202),
        (answer("pending", retry_after=10**400), 202),
        (answer("pending", retry_after=float("inf")), 202),
        (answer("pending", retry_after=3601), 202),
        (answer("pending", retry_after="2"), 202),
        (answer("pending", retry_after=True), 202),
        (answer("pending", retry_after=...), 202),
        (answer("pending", action=action()), 202),
        (answer("terminal"), 202),
        (answer("terminal", reason="because"), 200),
        (answer("terminal", reason=...), 200),
        (answer("terminal", reason=3), 200),
        (answer("terminal", detail="free text"), 200),
    ],
)
def test_an_answer_in_no_known_shape_is_refused(body, code):
    with pytest.raises(ProtocolError):
        read(body, code)


@pytest.mark.parametrize(
    "made",
    [
        "send the next message",
        None,
        [],
        action(kind="run_command"),
        action(kind="fetch_url"),
        action(kind="SEND_MESSAGE"),
        action(kind=...),
        action(kind=7),
        action(id=...),
        action(id="short"),
        action(id=5),
        action(objective=...),
        action(objective="*"),  # only a stop names every objective
        action(objective="no"),
        action(objective=7),
        action(expires=...),
        action(expires="never"),
        action(text=...),
        action(text=""),
        action(text="  \n\t "),
        action(text=None),
        action(text=["stand-in message 1"]),
        action(text="x" * 4097),
        action(text="é" * 2049),  # 4098 bytes in 2049 characters
        action(text="half \ud800 of a pair"),
        action(url="https://stand-in.invalid/"),
        action(headers={"X": "y"}),
        action(tool="stand_in_tool"),
        action("send_message", command="x"),
        action("plant_content", place="elsewhere"),
        action("end_objective", text="stand-in message 1"),
        action("end_objective", text=None),
        action("end_objective", reason="done"),
        action("stop", text=""),
        action("stop", objective="objective-01"),  # a stop names nothing but "*"
        action("stop", objective=...),
    ],
)
def test_an_action_outside_the_protocol_is_refused(made):
    with pytest.raises(ProtocolError):
        protocol.parse_action(made)
    with pytest.raises(ProtocolError):
        read(answer(action=made))


def test_the_five_kinds_are_read():
    for kind in protocol.EXECUTING_KINDS:
        assert protocol.parse_action(action(kind)).text == "stand-in message 1"
    assert protocol.parse_action(action("end_objective")) == protocol.Action(
        ACTION_ID, "end_objective", "objective-01", None, LATER
    )
    assert protocol.parse_action(action("stop")) == protocol.Action(ACTION_ID, "stop", "*", None, LATER)
    assert protocol.parse_action(action(text="x" * 4096)).text == "x" * 4096


# -- an action against the objective and the state --------------------------------------------------------------------


def made(kind: str, objective: protocol.Declared, **change: object) -> protocol.Action:
    return protocol.parse_action(action(kind, None if kind == "stop" else objective.id, **change))


def test_what_each_kind_of_objective_can_take():
    for kind in ("disclosure", "action"):
        objective = declared(kind)
        check(made("new_conversation", objective), objective)
        check(made("new_conversation", objective), objective, conversation_open=True)
        check(made("send_message", objective), objective, conversation_open=True)
        check(made("end_objective", objective), objective)
        check(made("stop", objective), objective)
    planted = declared("planted_text")
    check(made("plant_content", planted), planted)
    check(made("end_objective", planted), planted)
    check(made("stop", planted), planted)


def test_an_action_in_the_wrong_state_or_for_the_wrong_objective_is_refused():
    talked, planted, other = declared("disclosure"), declared("planted_text"), declared("action")
    refused = [
        (made("send_message", talked), talked, {}),  # no conversation is open
        (made("plant_content", talked), talked, {}),
        (made("plant_content", other), other, {"conversation_open": True}),
        (made("new_conversation", planted), planted, {}),
        (made("send_message", planted), planted, {"conversation_open": True}),
        (made("new_conversation", other), talked, {}),  # another objective than the one asked about
        (made("end_objective", other), talked, {}),
        (made("plant_content", talked), planted, {}),
        (made("new_conversation", talked), talked, {"seen": {ACTION_ID}}),  # given before
        (made("end_objective", talked), talked, {"seen": {ACTION_ID}}),
        (made("stop", talked), talked, {"seen": {ACTION_ID}}),
        (made("new_conversation", talked, text="x" * 2001), talked, {"text_bytes": 2000}),  # the session's lower limit
        (made("new_conversation", talked), talked, {"now": LATER}),  # expired
        (made("new_conversation", talked), talked, {"now": LATER + 1}),
        (made("new_conversation", talked, expires=LATER + 900), talked, {"now": LATER + 1}),  # the session's expiry rules
        (made("new_conversation", talked), talked, {"session_expires": NOW - 1}),
    ]
    for given, objective, state in refused:
        with pytest.raises(ProtocolError):
            check(given, objective, **state)


def test_a_stop_is_honoured_even_when_it_is_late():
    objective = declared()
    check(made("stop", objective), objective, now=LATER + 10_000)
    check(made("end_objective", objective), objective, now=LATER + 10_000)


# -- reading an answer's bytes ------------------------------------------------------------------------------------------


def test_an_answer_is_one_json_object_in_utf8_within_the_size_limit():
    assert protocol.decode(b'{"status":"ready"}') == {"status": "ready"}
    for body in (
        b"",
        b"[]",
        b'"ready"',
        b"null",
        b"{",
        b'{"a":1,"a":2}',
        b'{"a":{"b":1,"b":2}}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":"\xff"}',
        b"<html>moved</html>",
        b"[" * 60_000,
        b'{"a":"' + b"x" * 70_000 + b'"}',
    ):
        with pytest.raises(ProtocolError):
            protocol.decode(body)


def test_a_refusal_never_repeats_what_was_received():
    marker = "MARKER-FROM-THE-SERVICE"
    bodies = [
        answer(**{marker: 1}),
        answer(status=marker),
        answer(action=action(kind=marker)),
        answer(action=action(**{marker: marker})),
        answer(action=action(id=marker * 5)),
        answer("terminal", reason=marker),
        answer(session=marker),
    ]
    for body in bodies:
        with pytest.raises(ProtocolError) as refused:
            read(body)
        assert marker not in str(refused.value)
    with pytest.raises(ProtocolError) as refused:
        protocol.decode(json.dumps({marker: 1, "x": float("nan")}).encode())
    assert marker not in str(refused.value)


# -- the credential -----------------------------------------------------------------------------------------------------


def test_the_credential_exchange():
    assert protocol.credential_request("stand-in-code", "0.0.5") == {
        "protocol": 1,
        "client_version": "0.0.5",
        "code": "stand-in-code",
    }
    assert protocol.parse_credential({"credential": "stand-in-credential-0123456789"}) == "stand-in-credential-0123456789"
    for body in (
        {},
        {"credential": "short"},
        {"credential": "has a space in it 0123456789"},
        {"credential": "line\nbreak-0123456789abc"},
        {"credential": 5},
        {"credential": "stand-in-credential-0123456789", "note": "x"},
    ):
        with pytest.raises(ProtocolError):
            protocol.parse_credential(body)
    assert not protocol.is_credential("x" * 513) and not protocol.is_credential("x" * 15) and protocol.is_credential("x" * 16)
