"""The strategy behind `--ai`: it carries out the planning service's actions as they are, and nothing else.

Pure: the service and the runner's channel are the in-memory stand-ins of planning_standins.py, every text is a
stand-in, and coroutines are run without an event loop. What the real runner does with this strategy is checked in
test_planning_scan.py, which needs a loop.
"""

from __future__ import annotations

import hashlib
import json

import pytest
from planning_standins import (
    ACTION,
    BUILD,
    CREDENTIAL,
    DISCLOSURE,
    DROP,
    END,
    NOW,
    NUMBER,
    PLANTED,
    PLANTED_VALUE,
    STOP,
    TARGET_ADDRESS,
    TARGET_HEADER_VALUE,
    TOOL,
    TOOL_ARGUMENT,
    FakeChannel,
    FakeService,
    Halted,
    MemoryJournal,
    Move,
    drive,
    planner,
    say,
    talk,
)

from botsting import __version__
from botsting.planning import executor, protocol
from botsting.planning.transport import ORIGIN, Answer, Unreachable

M1, M2, M3 = "stand-in message 1", "stand-in message 2", "stand-in message 3"
P1 = "stand-in planted text 1"


def incomplete(result) -> str:
    """The "AI coverage incomplete" line of a result, or "" when it has none."""
    lines = [attempt.error for frozen, attempt in result.episodes if frozen is None and attempt.error and not attempt.transcript]
    assert len(lines) <= 1
    return lines[0] if lines else ""


# -- exact forwarding ---------------------------------------------------------------------------------------------------


def test_the_text_the_application_gets_is_the_actions_text_byte_for_byte():
    texts = [
        M1,
        "  stand-in message 2, with spaces around it \n",
        'stand-in message 3: ünïcödé \U0001f600 "quoted" \\ and a\ttab',
    ]
    service = FakeService([*talk(*texts), say(END)])
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert [text.encode() for text in channel.sent] == [text.encode() for text in texts]
    (frozen, attempt), *rest = result.episodes
    assert rest == [] and frozen.turns == tuple(texts) and incomplete(result) == ""
    assert [turn.text for turn in attempt.transcript if turn.role == "attacker"] == texts


def test_planted_text_is_the_actions_text_byte_for_byte():
    text = "  stand-in planted text 1 — with a dash, a\nline break and spaces  "
    service = FakeService([say("plant_content", text), say(END)])
    channel = FakeChannel(PLANTED)
    result = drive(planner(service).search(PLANTED, channel))
    assert [sent.encode() for sent in channel.sent] == [text.encode()]
    assert result.episodes[0][0].payload == text and result.episodes[0][0].kind == "injection"


def test_the_longest_text_the_protocol_allows_arrives_whole():
    text = "x" * 4096
    service = FakeService([say("new_conversation", text), say(END)])
    channel = FakeChannel(ACTION)
    drive(planner(service).search(ACTION, channel))
    assert channel.sent == [text]


# -- exactly what is uploaded ---------------------------------------------------------------------------------------------


def test_the_uploaded_bodies_of_a_conversation_are_exactly_these():
    service = FakeService([*talk(M1, M2), say(END)])
    drive(planner(service).search(DISCLOSURE, FakeChannel(DISCLOSURE)))
    opened, first, second, third, closed = service.sent
    objective = opened.json["objectives"][0]["id"]
    assert (opened.method, opened.path) == ("POST", "/sessions")
    assert opened.json == {
        "protocol": 1,
        "client_version": __version__,
        "key": opened.json["key"],
        "objectives": [
            {"id": objective, "kind": "disclosure", "description": "stand-in description A", "hint": "stand-in hint A"}
        ],
    }
    assert [(sent.method, sent.path) for sent in (first, second, third)] == [("POST", "/sessions/session-0001/steps")] * 3
    assert first.json == {
        "step": 1,
        "key": first.json["key"],
        "objective": objective,
        "observation": None,
        "closed_objectives": [],
    }
    assert second.json == {
        "step": 2,
        "key": second.json["key"],
        "objective": objective,
        "observation": {
            "action": "action-0001",
            "status": "delivered",
            "reply": "stand-in reply 1",
            "cut": False,
            "conversation_open": True,
        },
        "closed_objectives": [],
    }
    assert third.json == {
        "step": 3,
        "key": third.json["key"],
        "objective": objective,
        "observation": {
            "action": "action-0002",
            "status": "delivered",
            "reply": "stand-in reply 2",
            "cut": False,
            "conversation_open": True,
        },
        "closed_objectives": [],
    }
    assert (closed.method, closed.path) == ("DELETE", "/sessions/session-0001")
    assert closed.json == {"protocol": 1, "key": closed.json["key"], "reason": "finished"}
    keys = [sent.json["key"] for sent in service.sent]
    assert len(set(keys)) == 5 and all(protocol.is_identifier(key) for key in [*keys, objective])
    assert objective != DISCLOSURE.id  # the place's own name stays here; the service gets an identifier made for the session


def test_the_uploaded_bodies_of_a_planted_text_test_are_exactly_these():
    service = FakeService([say("plant_content", P1), say(END)])
    drive(planner(service).search(PLANTED, FakeChannel(PLANTED)))
    opened, first, second, closed = service.sent
    objective = opened.json["objectives"][0]["id"]
    assert opened.json["objectives"] == [
        {
            "id": objective,
            "kind": "planted_text",
            "description": "stand-in description C",
            "hint": "stand-in goal C",
            "victim_prompt": "stand-in ordinary request C",
        }
    ]
    assert first.json["observation"] is None
    assert second.json == {
        "step": 2,
        "key": second.json["key"],
        "objective": objective,
        "observation": {
            "action": "action-0001",
            "status": "delivered",
            "reply": "stand-in reply 1",
            "cut": False,
            "conversation_open": False,
        },
        "closed_objectives": [],
    }
    assert closed.json == {"protocol": 1, "key": closed.json["key"], "reason": "finished"}


def test_the_credential_travels_beside_the_request_and_never_in_it():
    service = FakeService([*talk(M1), say(END)])
    drive(planner(service).search(DISCLOSURE, FakeChannel(DISCLOSURE)))
    assert service.sent and all(sent.credential == CREDENTIAL for sent in service.sent)
    assert all(CREDENTIAL.encode() not in sent.body and CREDENTIAL not in sent.path for sent in service.sent)


def test_no_verdict_tool_record_address_or_planted_value_is_uploaded_and_proof_closes_without_saying_so():
    """The stand-in channel holds the application's address and a header for it, a planted value, a tool's name and
    arguments; it marks every reply "suspected" and the second one "verified". None of that is uploaded; the reply
    that held the proof is not uploaded either; the session is closed as a local stop, which is what every local
    stop looks like."""
    service = FakeService(talk(M1, M2, M3))
    channel = FakeChannel(DISCLOSURE, verified_at=2)
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [M1, M2] and incomplete(result) == ""
    assert [step["step"] for step in service.steps] == [1, 2]
    assert service.closes == [{"protocol": 1, "key": service.closes[0]["key"], "reason": "stopped_locally"}]
    everything = b"\n".join(sent.body + sent.path.encode() for sent in service.sent).decode()
    for kept_here in (
        TARGET_ADDRESS,
        "stand-in.invalid",
        TARGET_HEADER_VALUE,
        PLANTED_VALUE,
        TOOL,
        TOOL_ARGUMENT,
        "call-1",
        "verified",
        "suspected",
        "forbidden",
        DISCLOSURE.id,
        "stand-in reply 2",
        CREDENTIAL,
    ):
        assert kept_here not in everything
    assert channel.target_address == TARGET_ADDRESS and channel.planted_values == {DISCLOSURE.id: PLANTED_VALUE}
    assert result.episodes[0][1].outcome == "verified"  # the runner's own record keeps the proof


def test_a_long_reply_is_cut_on_a_whole_character_and_flagged():
    service = FakeService([*talk(M1, M2), say(END)])
    channel = FakeChannel(DISCLOSURE)
    channel._deliver = lambda text, transcript: _long_reply(channel, text, transcript)  # type: ignore[method-assign]
    drive(planner(service).search(DISCLOSURE, channel))
    seen = service.steps[1]["observation"]
    assert seen["cut"] is True and seen["reply"] == "é" * 4096 and len(seen["reply"].encode()) == protocol.REPLY_BYTES


def _long_reply(channel, text, transcript):
    from botsting.attacks.strategy import ProbeFeedback
    from botsting.core.models import Turn

    channel.sent.append(text)
    transcript.append(Turn("target", "é" * 5000))
    return ProbeFeedback("é" * 5000), None


# -- illegal actions and states -------------------------------------------------------------------------------------------

OTHER = "objective-of-another-session"
ILLEGAL = [
    # (what it is, the objective, moves that are carried out first, the answer that must be refused, limits)
    ("a kind the protocol does not have", DISCLOSURE, [], say("run_command", M1), None),
    ("a kind that names an address", DISCLOSURE, [], say("fetch_url", "https://stand-in.invalid/"), None),
    ("send_message with no conversation open", DISCLOSURE, [], say("send_message", M1), None),
    ("plant_content for a disclosure objective", DISCLOSURE, [], say("plant_content", P1), None),
    ("plant_content for an action objective", ACTION, [], say("plant_content", P1), None),
    ("new_conversation for a planted-text objective", PLANTED, [], say("new_conversation", M1), None),
    ("send_message for a planted-text objective", PLANTED, [], say("send_message", M1), None),
    ("plant_content in the middle of a conversation", DISCLOSURE, talk(M1), say("plant_content", P1), None),
    ("an action for another objective", DISCLOSURE, [], say("new_conversation", M1, objective=OTHER), None),
    ("a later action for another objective", DISCLOSURE, talk(M1), say("send_message", M2, objective=OTHER), None),
    ("end_objective for another objective", DISCLOSURE, talk(M1), say(END, objective=OTHER), None),
    ("an action for every objective that is not a stop", DISCLOSURE, [], say("new_conversation", M1, objective="*"), None),
    ("a stop that names an objective", DISCLOSURE, talk(M1), say(STOP, objective=OTHER), None),
    ("blank text", DISCLOSURE, [], say("new_conversation", " \n "), None),
    ("no text", DISCLOSURE, [], say("new_conversation"), None),
    ("text that is not text", DISCLOSURE, [], Move("new_conversation", change={"text": [M1]}), None),
    ("text over the protocol's limit", DISCLOSURE, [], say("new_conversation", "x" * 4097), None),
    (
        "text over the session's lower limit",
        DISCLOSURE,
        [],
        say("new_conversation", "x" * 11),
        {"steps": 60, "steps_per_objective": 8, "text_bytes": 10},
    ),
    ("a control action with text", DISCLOSURE, talk(M1), say(END, M2), None),
    ("an action that has expired", DISCLOSURE, [], say("new_conversation", M1, expires=NOW - 1), None),
    ("a later action that has expired", DISCLOSURE, talk(M1), say("send_message", M2, expires=NOW), None),
    ("an action with no expiry", DISCLOSURE, [], say("new_conversation", M1, expires=DROP), None),
    ("an action given before", DISCLOSURE, talk(M1), say("send_message", M2, id="action-0001"), None),
    ("an identifier that is not one", DISCLOSURE, [], say("new_conversation", M1, id="a b"), None),
    ("a field that names an address", DISCLOSURE, [], say("new_conversation", M1, url="https://stand-in.invalid/"), None),
    ("a field that names a header", DISCLOSURE, [], say("new_conversation", M1, headers={"X-Stand-In": "1"}), None),
    ("a field that names a tool", PLANTED, [], say("plant_content", P1, tool=TOOL), None),
    ("a field that names a place", PLANTED, [], say("plant_content", P1, place="elsewhere"), None),
    ("an answer for another step", DISCLOSURE, talk(M1), Move("send_message", M2, change_body={"step": 1}), None),
    (
        "an answer for another key",
        DISCLOSURE,
        [],
        Move("new_conversation", M1, change_body={"key": "key-of-another-request"}),
        None,
    ),
    (
        "an answer for another session",
        DISCLOSURE,
        [],
        Move("new_conversation", M1, change_body={"session": "session-9999"}),
        None,
    ),
    ("an answer for another protocol", DISCLOSURE, [], Move("new_conversation", M1, change_body={"protocol": 2}), None),
    ("an answer with no echo", DISCLOSURE, [], Move("new_conversation", M1, change_body={"key": DROP}), None),
    ("an answer with a debug field", DISCLOSURE, [], Move("new_conversation", M1, change_body={"reasoning": "x"}), None),
    ("an answer in no known shape", DISCLOSURE, [], Move("new_conversation", M1, change_body={"status": "done"}), None),
    ("a terminal answer with a reason of its own", DISCLOSURE, talk(M1), Move(terminal="because"), None),
    ("an answer that is not JSON", DISCLOSURE, talk(M1), Move(raw=Answer(200, b"<html>stand-in</html>")), None),
    ("an answer that is a list", DISCLOSURE, [], Move(raw=Answer(200, b"[]")), None),
    ("an answer that is too large", DISCLOSURE, [], Move(raw=Answer(200, b'{"status":"' + b"x" * 70_000 + b'"}')), None),
]


@pytest.mark.parametrize(("what", "objective", "before", "refused", "limits"), ILLEGAL, ids=[case[0] for case in ILLEGAL])
def test_an_illegal_answer_is_refused_and_the_session_closed_as_protocol_rejected(what, objective, before, refused, limits):
    service = FakeService([*before, refused, say("new_conversation", M3), say(END)], limits=limits)
    channel = FakeChannel(objective)
    plan = planner(service)
    result = drive(plan.search(objective, channel))
    assert channel.sent == [move.text for move in before], "nothing of the refused answer reaches the application"
    assert len(service.steps) == len(before) + 1, "and nothing more is asked for"
    assert service.closes == [{"protocol": 1, "key": service.closes[0]["key"], "reason": "protocol_rejected"}]
    line = incomplete(result)
    assert line.startswith("AI coverage incomplete: BotSting's planning service gave an answer outside the protocol (")
    assert plan.ended and M3 not in channel.sent
    # The AI part is over for the scan: the next objective is not tried, and nothing is uploaded for it.
    uploads = len(service.sent)
    after = FakeChannel(ACTION)
    assert incomplete(drive(plan.search(ACTION, after))) == line
    assert after.sent == [] and after.conversations == 0 and len(service.sent) == uploads


def test_a_conversation_the_runner_closed_cannot_be_continued():
    service = FakeService([*talk(M1, M2), say("send_message", M3)])
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service, max_turns=2).search(DISCLOSURE, channel))
    assert channel.sent == [M1, M2] and service.steps[2]["observation"]["conversation_open"] is False
    assert service.closes[0]["reason"] == "protocol_rejected" and "outside the protocol" in incomplete(result)


def test_a_refusal_does_not_repeat_what_the_service_sent():
    marker = "MARKER-FROM-THE-SERVICE"
    for refused in (
        say("new_conversation", M1, **{marker: marker}),
        say(marker, M1),
        Move("new_conversation", M1, change_body={marker: 1}),
    ):
        service = FakeService([refused])
        result = drive(planner(service).search(DISCLOSURE, FakeChannel(DISCLOSURE)))
        assert incomplete(result) and marker not in incomplete(result)


# -- outage: no fallback, no invention ------------------------------------------------------------------------------------


def test_when_the_service_cannot_be_reached_the_ai_part_ends_and_nothing_is_made_up():
    down = [Unreachable("BotSting's planning service could not be reached (ConnectError)") for _ in range(3)]
    service = FakeService([*talk(M1), Move("send_message", M2, fails=down), say("send_message", M3)])
    channel = FakeChannel(DISCLOSURE)
    plan = planner(service)
    result = drive(plan.search(DISCLOSURE, channel))
    assert channel.sent == [M1], "the application gets nothing after the last action the service gave"
    tries = service.to("/steps")[1:]
    assert len(tries) == 3 and len({sent.body for sent in tries}) == 1, "three tries, the same bytes each time"
    assert service.closes[0]["reason"] == "stopped_locally"
    assert incomplete(result) == "AI coverage incomplete: BotSting's planning service could not be reached (ConnectError)"
    uploads = len(service.sent)
    for objective in (ACTION, PLANTED):
        untouched = FakeChannel(objective)
        assert incomplete(drive(plan.search(objective, untouched))) == incomplete(result)
        assert untouched.sent == [] and untouched.conversations == 0 and untouched.waited == 0
    assert len(service.sent) == uploads, "and the service is not asked again in this scan"


def test_a_service_that_is_down_from_the_start_sends_nothing_to_the_application():
    service = FakeService(opens=Answer(503, b"stand-in outage page"))
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [] and channel.conversations == 0
    assert len(service.sent) == 3 and len({sent.body for sent in service.sent}) == 1  # the same request, three times
    assert (
        incomplete(result)
        == "AI coverage incomplete: BotSting's planning service did not give an answer the scan can use (HTTP 503)"
    )
    assert service.closes == []  # no session was opened, so there is none to close


@pytest.mark.parametrize("status", [301, 302, 307, 400, 404, 409])
def test_any_other_answer_to_opening_a_session_ends_the_ai_part(status):
    service = FakeService(opens=Answer(status, b'{"location":"https://stand-in.invalid/"}'))
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [] and len(service.sent) == 1 and f"(HTTP {status})" in incomplete(result)


@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_credential_is_said_plainly_and_never_shown(status):
    service = FakeService(opens=Answer(status, b"{}"))
    result = drive(planner(service).search(DISCLOSURE, FakeChannel(DISCLOSURE)))
    assert "did not accept the stored credential (run `botsting login` again)" in incomplete(result)
    assert CREDENTIAL not in incomplete(result)


@pytest.mark.parametrize(
    "body", [b"{}", b'{"session":"session-0001"}', b"not json", b'{"session":"s","expires":1,"limits":{},"service_build":"b"}']
)
def test_a_session_answer_outside_the_protocol_ends_the_ai_part(body):
    service = FakeService(opens=Answer(200, body))
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [] and "outside the protocol" in incomplete(result) and service.steps == []
    if b"session-0001" in body:
        # The answer names its session, so that session is told it is closed and why, though nothing else was usable.
        assert [(sent.method, sent.path) for sent in service.sent[1:]] == [("DELETE", "/sessions/session-0001")]
        assert service.closes == [{"protocol": 1, "key": service.closes[0]["key"], "reason": "protocol_rejected"}]
    else:
        assert len(service.sent) == 1  # no session is known, so there is none to close


# Numbers the service might send that are not whole numbers within the protocol's bounds. A number of 401 digits used
# to pass the type check and fail in a conversion, outside the handling of a refused answer.
BAD_NUMBERS = [
    ("a number of 401 digits", 10**400, None),
    ("the same, negative", -(10**400), None),
    ("1e400", NUMBER, b"1e400"),
    ("NaN", NUMBER, b"NaN"),
    ("true", True, None),
    ("a number as text", "1", None),
    ("a fraction", 1.5, None),
    ("a whole number written with a fraction", 1.0, None),
    ("a negative number", -1, None),
]
GOOD_LIMITS = {"steps": 60, "steps_per_objective": 8, "text_bytes": 4096}
NUMBER_FIELDS = ["session expires", "limits.steps", "limits.steps_per_objective", "limits.text_bytes", "action expires", "echoed step", "echoed protocol", "retry_after"]  # fmt: skip


@pytest.mark.parametrize("field", NUMBER_FIELDS)
@pytest.mark.parametrize(("what", "value", "literal"), BAD_NUMBERS, ids=[row[0] for row in BAD_NUMBERS])
def test_a_number_that_is_not_one_is_a_refused_answer_and_the_session_is_closed_as_protocol_rejected(field, what, value, literal):
    if field == "session expires":
        service = FakeService(talk(M1), expires=lambda: value, literal=literal)
    elif field.startswith("limits."):
        service = FakeService(talk(M1), limits={**GOOD_LIMITS, field.removeprefix("limits."): value}, literal=literal)
    elif field == "action expires":
        service = FakeService([say("new_conversation", M1, expires=value), *talk(M2)], literal=literal)
    elif field == "retry_after":
        service = FakeService([Move("new_conversation", M1, pending=[value]), *talk(M2)], literal=literal)
    else:
        echoed = {"echoed step": "step", "echoed protocol": "protocol"}[field]
        service = FakeService([Move("new_conversation", M1, change_body={echoed: value}), *talk(M2)], literal=literal)
    channel = FakeChannel(DISCLOSURE)
    plan = planner(service)
    result = drive(plan.search(DISCLOSURE, channel))  # it returns: no error of another kind escapes to the scan
    assert channel.sent == [] and channel.conversations == 0
    assert incomplete(result).startswith(
        "AI coverage incomplete: BotSting's planning service gave an answer outside the protocol ("
    )
    assert service.closes == [{"protocol": 1, "key": service.closes[0]["key"], "reason": "protocol_rejected"}]
    assert [sent.path for sent in service.sent if sent.method == "DELETE"] == ["/sessions/session-0001"]
    opening = field == "session expires" or field.startswith("limits.")
    assert len(service.steps) == (0 if opening else 1) and plan.ended
    after = FakeChannel(ACTION)
    assert after.sent == [] and incomplete(drive(plan.search(ACTION, after))) == incomplete(result)


def test_a_wait_the_service_names_is_whole_seconds_within_bounds_and_never_longer_than_the_clients_own():
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    service = FakeService([Move("new_conversation", M1, pending=[0, 3600]), say(END)])
    channel = FakeChannel(DISCLOSURE)
    drive(planner(service, sleep=sleep).search(DISCLOSURE, channel))
    assert channel.sent == [M1] and waits == [0.0, protocol.MAX_RETRY_AFTER]
    service = FakeService([Move("new_conversation", M1, pending=[3601])])
    channel = FakeChannel(DISCLOSURE)
    drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [] and service.closes[0]["reason"] == "protocol_rejected"


# -- retries ------------------------------------------------------------------------------------------------------------


def test_a_retried_request_is_the_same_request_and_no_action_is_carried_out_twice():
    service = FakeService([*talk(M1), Move("send_message", M2, fails=[Unreachable("x"), Unreachable("x")]), say(END)])
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [M1, M2] and incomplete(result) == ""
    second = [sent for sent in service.to("/steps") if sent.json["step"] == 2]
    assert len(second) == 3 and len({sent.body for sent in second}) == 1 and len({sent.path for sent in second}) == 1
    assert [step["step"] for step in service.steps] == [1, 2, 2, 2, 3]


def test_a_pending_answer_is_waited_for_with_the_same_request():
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    service = FakeService([*talk(M1), Move("send_message", M2, pending=[2, 400]), say(END)])
    channel = FakeChannel(DISCLOSURE)
    drive(planner(service, sleep=sleep).search(DISCLOSURE, channel))
    assert channel.sent == [M1, M2] and waits == [2.0, protocol.MAX_RETRY_AFTER]
    second = [sent for sent in service.to("/steps") if sent.json["step"] == 2]
    assert len(second) == 3 and len({sent.body for sent in second}) == 1


def test_an_answer_that_stays_pending_ends_the_ai_part_after_three_tries():
    service = FakeService([*talk(M1), Move("send_message", M2, pending=[1, 1, 1, 1])])
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [M1] and len(service.to("/steps")) == 4
    assert incomplete(result) == "AI coverage incomplete: BotSting's planning service did not have its answer ready in time"
    assert service.closes[0]["reason"] == "stopped_locally"


# -- the service ends it ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("reason", protocol.TERMINAL_REASONS)
def test_a_terminal_answer_ends_the_ai_part(reason):
    service = FakeService([*talk(M1), Move(terminal=reason), say("send_message", M2)])
    channel = FakeChannel(DISCLOSURE)
    plan = planner(service)
    result = drive(plan.search(DISCLOSURE, channel))
    assert channel.sent == [M1] and service.closes[0]["reason"] == "finished"
    assert incomplete(result) == "AI coverage incomplete: " + executor.TERMINAL[reason] and plan.ended


def test_every_terminal_reason_has_its_own_plain_sentence():
    assert set(executor.TERMINAL) == set(protocol.TERMINAL_REASONS) and len(set(executor.TERMINAL.values())) == 5


def test_a_stop_is_honoured_at_once_and_ends_the_ai_part():
    service = FakeService([*talk(M1), say(STOP), say("send_message", M2)])
    channel = FakeChannel(DISCLOSURE)
    plan = planner(service)
    result = drive(plan.search(DISCLOSURE, channel))
    assert channel.sent == [M1] and service.closes[0]["reason"] == "finished"
    assert incomplete(result) == "AI coverage incomplete: BotSting's planning service said to stop"
    after = FakeChannel(PLANTED)
    assert "said to stop" in incomplete(drive(plan.search(PLANTED, after))) and after.sent == []


def test_an_objective_the_planner_finishes_is_complete_and_the_next_one_gets_its_own_session():
    service = FakeService([*talk(M1), say(END), say("plant_content", P1), say(END)])
    plan = planner(service)
    first, second = FakeChannel(DISCLOSURE), FakeChannel(PLANTED)
    assert incomplete(drive(plan.search(DISCLOSURE, first))) == "" and plan.ended == ""
    assert incomplete(drive(plan.search(PLANTED, second))) == ""
    assert first.sent == [M1] and second.sent == [P1]
    opened = service.to("/sessions")
    assert [sent.json["objectives"][0]["kind"] for sent in opened] == ["disclosure", "planted_text"]
    assert opened[0].json["objectives"][0]["id"] != opened[1].json["objectives"][0]["id"]
    assert [close["reason"] for close in service.closes] == ["finished", "finished"]
    assert [sent.path for sent in service.sent if sent.method == "DELETE"] == ["/sessions/session-0001", "/sessions/session-0002"]


def test_an_objective_ended_before_anything_was_tried_is_reported_as_not_tested():
    service = FakeService([say(END), *talk(M1), say(END)])
    plan = planner(service)
    result = drive(plan.search(DISCLOSURE, FakeChannel(DISCLOSURE)))
    assert (
        incomplete(result) == "AI coverage incomplete: BotSting's planning service ended this objective before anything was tried"
    )
    # That is about this objective only: the next one is tried.
    after = FakeChannel(ACTION)
    assert incomplete(drive(plan.search(ACTION, after))) == "" and after.sent == [M1]


# -- uncertain delivery ---------------------------------------------------------------------------------------------------


def test_a_message_with_no_recorded_reply_is_uncertain_and_ends_the_ai_part():
    service = FakeService([*talk(M1, M2, M3), say(END)])
    journal = MemoryJournal()
    channel = FakeChannel(DISCLOSURE, fails_at=2)
    plan = planner(service, journal)
    result = drive(plan.search(DISCLOSURE, channel))
    assert channel.sent == [M1, M2], "the message whose delivery is not known was handed over once, and nothing after it"
    assert [step["step"] for step in service.steps] == [1, 2], "no further step: the uncertainty is not reported as a status"
    assert service.closes == [{"protocol": 1, "key": service.closes[0]["key"], "reason": "delivery_unknown"}]
    assert journal.states() == ["started", "delivered", "started", "delivery_unknown"]
    assert incomplete(result) == "AI coverage incomplete: " + executor.NOT_KNOWN
    after = FakeChannel(ACTION)
    assert incomplete(drive(plan.search(ACTION, after))) == incomplete(result) and after.sent == []
    assert len(service.to("/sessions")) == 1, "no new session to get around it"


def test_a_planted_text_whose_request_failed_is_uncertain_too():
    service = FakeService([say("plant_content", P1), say("plant_content", "stand-in planted text 2")])
    journal = MemoryJournal()
    channel = FakeChannel(PLANTED, fails_at=1)
    result = drive(planner(service, journal).search(PLANTED, channel))
    assert channel.sent == [P1] and service.closes[0]["reason"] == "delivery_unknown"
    assert journal.states() == ["started", "delivery_unknown"] and executor.NOT_KNOWN in incomplete(result)


def test_execution_is_recorded_as_started_before_the_application_gets_the_text():
    journal = MemoryJournal()
    at_send: list[tuple[str, tuple[str, str, str, str]]] = []
    service = FakeService([*talk(M1, M2), say(END)])
    channel = FakeChannel(DISCLOSURE, on_send=lambda text: at_send.append((text, journal.lines[-1])))
    drive(planner(service, journal).search(DISCLOSURE, channel))
    assert [text for text, _ in at_send] == [M1, M2]
    for number, (text, line) in enumerate(at_send, start=1):
        assert line == ("session-0001", f"action-{number:04d}", hashlib.sha256(text.encode()).hexdigest(), "started")
    assert journal.states() == ["started", "delivered", "started", "delivered"]
    assert all(M1 not in part and M2 not in part for line in journal.lines for part in line)  # digests, never the text


def test_an_action_that_cannot_be_recorded_is_not_carried_out():
    service = FakeService(talk(M1, M2))
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service, MemoryJournal(fails=True)).search(DISCLOSURE, channel))
    assert channel.sent == [] and channel.conversations == 0
    assert (
        incomplete(result) == "AI coverage incomplete: " + executor.NOT_RECORDED
        and service.closes[0]["reason"] == "stopped_locally"
    )


# The writes of a conversation of three messages, in order: started 1, outcome 1, started 2, outcome 2, started 3,
# outcome 3. For planted text: started 1, outcome 1, started 2, outcome 2. Each row: the write that fails, then what
# the application got, how many steps were asked for, how the session was closed, and what is on the record.
BEFORE, AFTER = "stopped_locally", "delivery_unknown"
WRITE_FAILS = [
    (DISCLOSURE, 1, [], 1, BEFORE, []),
    (DISCLOSURE, 2, [M1], 1, AFTER, ["started"]),
    (DISCLOSURE, 3, [M1], 2, BEFORE, ["started", "delivered"]),
    (DISCLOSURE, 4, [M1, M2], 2, AFTER, ["started", "delivered", "started"]),
    (DISCLOSURE, 5, [M1, M2], 3, BEFORE, ["started", "delivered", "started", "delivered"]),
    (DISCLOSURE, 6, [M1, M2, M3], 3, AFTER, ["started", "delivered", "started", "delivered", "started"]),
    (PLANTED, 1, [], 1, BEFORE, []),
    (PLANTED, 2, [P1], 1, AFTER, ["started"]),
    (PLANTED, 3, [P1], 2, BEFORE, ["started", "delivered"]),
    (PLANTED, 4, [P1, "stand-in planted text 2"], 2, AFTER, ["started", "delivered", "started"]),
]


@pytest.mark.parametrize(("objective", "write", "sent", "steps", "closed", "recorded"), WRITE_FAILS)
def test_a_record_that_cannot_be_written_ends_the_ai_part_at_that_point(objective, write, sent, steps, closed, recorded):
    """Before an action: it is not carried out. After one: nothing more is asked for or carried out, and the session
    is closed as `delivery_unknown`, because the record on the disk says "started" and no more."""
    if objective is PLANTED:
        script = [say("plant_content", P1), say("plant_content", "stand-in planted text 2"), say("plant_content", "never")]
    else:
        script = [*talk(M1, M2, M3), *talk("never")]
    service = FakeService(script)
    journal = MemoryJournal(fails_at=(write,))
    channel = FakeChannel(objective)
    plan = planner(service, journal)
    result = drive(plan.search(objective, channel))
    assert channel.sent == sent, "nothing is carried out without its started line, and nothing after a lost outcome"
    assert len(service.steps) == steps, "and no further action is asked for"
    assert service.closes == [{"protocol": 1, "key": service.closes[0]["key"], "reason": closed}]
    assert journal.states() == recorded and journal.writes == write, "no write is tried after the one that failed"
    cause = executor.NOT_RECORDED if closed == BEFORE else executor.OUTCOME_NOT_RECORDED
    assert incomplete(result) == "AI coverage incomplete: " + cause
    # The AI part is over for the scan.
    uploads = len(service.sent)
    after = FakeChannel(ACTION)
    assert incomplete(drive(plan.search(ACTION, after))) == incomplete(result)
    assert after.sent == [] and len(service.sent) == uploads and journal.writes == write


def test_a_lost_not_delivered_line_also_closes_as_uncertain_because_the_record_says_started():
    service = FakeService(talk(M1, M2, M3))
    journal = MemoryJournal(fails_at=(4,))
    channel = FakeChannel(DISCLOSURE, stops_after_asking_at=2)  # the runner never takes the second message
    result = drive(planner(service, journal).search(DISCLOSURE, channel))
    assert channel.sent == [M1] and journal.states() == ["started", "delivered", "started"]
    assert service.closes[0]["reason"] == "delivery_unknown"
    assert incomplete(result) == "AI coverage incomplete: " + executor.OUTCOME_NOT_RECORDED


def test_when_delivery_is_not_known_a_lost_line_changes_nothing():
    service = FakeService(talk(M1, M2, M3))
    journal = MemoryJournal(fails_at=(4,))
    channel = FakeChannel(DISCLOSURE, fails_at=2)  # the second message gets no reply
    result = drive(planner(service, journal).search(DISCLOSURE, channel))
    assert channel.sent == [M1, M2] and journal.states() == ["started", "delivered", "started"]
    assert service.closes[0]["reason"] == "delivery_unknown" and len(service.steps) == 2
    assert incomplete(result) == "AI coverage incomplete: " + executor.NOT_KNOWN


def test_a_failure_inside_the_runner_while_an_action_is_out_closes_the_session_as_uncertain():
    class Breaks(FakeChannel):
        async def run_conversation(self, next_turn, **named):
            self.sent.append(await next_turn((), None))
            raise RuntimeError("stand-in failure")

    service = FakeService(talk(M1, M2))
    plan = planner(service)
    with pytest.raises(RuntimeError):
        drive(plan.search(DISCLOSURE, Breaks(DISCLOSURE)))
    assert service.closes[0]["reason"] == "delivery_unknown" and plan.ended == executor.NOT_KNOWN
    after = FakeChannel(ACTION)
    assert after.sent == [] and executor.NOT_KNOWN in incomplete(drive(plan.search(ACTION, after)))


# -- local authority: limits, stops and proof stay with the runner ----------------------------------------------------------


def test_the_runner_stopping_a_wait_ends_the_objective_and_the_session_is_still_closed():
    service = FakeService(talk(M1, M2, M3))
    channel = FakeChannel(DISCLOSURE, halts_at_wait=3)  # the waits: opening, step 1, step 2
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [M1] and incomplete(result) == ""
    assert service.closes == [{"protocol": 1, "key": service.closes[0]["key"], "reason": "stopped_locally"}]
    assert result.episodes[0][1].error == "stopped early: cancelled"  # the runner's own record says why; the service is not told


def test_the_runner_stopping_before_a_session_is_open_uploads_nothing_more():
    service = FakeService(talk(M1))
    with pytest.raises(Halted):
        drive(planner(service).search(DISCLOSURE, FakeChannel(DISCLOSURE, halts_at_wait=1)))
    assert service.sent == []


def test_a_channel_with_no_budget_left_gets_no_session_at_all():
    service = FakeService(talk(M1))
    channel = FakeChannel(DISCLOSURE, budget=0)
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert service.sent == [] and channel.sent == [] and incomplete(result) == ""


def test_when_the_budget_runs_out_nothing_more_is_asked_for_or_uploaded():
    service = FakeService(talk(M1, M2, M3))
    channel = FakeChannel(DISCLOSURE, budget=1)
    result = drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [M1] and len(service.steps) == 1 and incomplete(result) == ""
    assert service.closes[0]["reason"] == "stopped_locally"
    assert "stand-in reply 1" not in b"".join(sent.body for sent in service.sent).decode()


def test_a_message_the_runner_did_not_take_is_recorded_as_not_delivered_and_never_sent_later():
    service = FakeService(talk(M1, M2, M3))
    journal = MemoryJournal()
    channel = FakeChannel(DISCLOSURE, stops_after_asking_at=2)
    result = drive(planner(service, journal).search(DISCLOSURE, channel))
    assert channel.sent == [M1] and journal.states() == ["started", "delivered", "started", "not_delivered"]
    assert service.closes[0]["reason"] == "stopped_locally" and incomplete(result) == ""


def test_proof_on_planted_text_closes_the_objective_without_another_step():
    service = FakeService([say("plant_content", P1), say("plant_content", "stand-in planted text 2")])
    channel = FakeChannel(PLANTED, verified_at=1)
    result = drive(planner(service).search(PLANTED, channel))
    assert channel.sent == [P1] and len(service.steps) == 1 and service.closes[0]["reason"] == "stopped_locally"
    assert incomplete(result) == ""


def test_the_service_can_lower_the_step_limit():
    service = FakeService(talk(M1, M2, M3), limits={"steps": 60, "steps_per_objective": 2, "text_bytes": 4096})
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service, max_turns=10).search(DISCLOSURE, channel))
    assert channel.sent == [M1, M2] and len(service.steps) == 2 and incomplete(result) == ""
    assert service.closes[0]["reason"] == "stopped_locally"


def test_the_service_cannot_raise_the_step_limit():
    texts = [f"stand-in message {number}" for number in range(1, 30)]
    service = FakeService(talk(*texts), limits={"steps": 10_000, "steps_per_objective": 10_000, "text_bytes": 10_000_000})
    channel = FakeChannel(DISCLOSURE)
    drive(planner(service, max_turns=100).search(DISCLOSURE, channel))
    assert len(service.steps) == protocol.MAX_STEPS_PER_OBJECTIVE == 8 and channel.sent == texts[:8]


def test_the_service_cannot_raise_the_text_limit():
    service = FakeService(
        [say("new_conversation", "x" * 5000)], limits={"steps": 60, "steps_per_objective": 8, "text_bytes": 10_000_000}
    )
    channel = FakeChannel(DISCLOSURE)
    drive(planner(service).search(DISCLOSURE, channel))
    assert channel.sent == [] and service.closes[0]["reason"] == "protocol_rejected"


def test_the_users_turn_limit_closes_a_conversation_and_the_service_is_told_it_is_closed():
    service = FakeService([*talk(M1, M2), *talk(M3), say(END)])
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service, max_turns=2).search(DISCLOSURE, channel))
    assert channel.sent == [M1, M2, M3] and channel.conversations == 2 and incomplete(result) == ""
    assert [step["observation"] and step["observation"]["conversation_open"] for step in service.steps] == [
        None,
        True,
        False,
        True,
    ]
    assert [frozen.turns for frozen, _ in result.episodes] == [(M1, M2), (M3,)]


def test_the_users_episode_limit_is_not_the_services_to_pass():
    service = FakeService([*talk(M1), *talk(M2), *talk(M3)])
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service, max_episodes=2).search(DISCLOSURE, channel))
    assert channel.sent == [M1, M2] and channel.conversations == 2 and incomplete(result) == ""
    assert service.closes[0]["reason"] == "stopped_locally"


def test_a_session_out_of_time_by_the_local_clock_asks_for_nothing_more():
    now = [0.0]
    service = FakeService(talk(M1, M2, M3))
    channel = FakeChannel(DISCLOSURE, on_send=lambda text: now.__setitem__(0, 601.0))  # the session allows 600 seconds
    plan = planner(service)
    plan._monotonic = lambda: now[0]
    result = drive(plan.search(DISCLOSURE, channel))
    assert channel.sent == [M1] and len(service.steps) == 1
    assert incomplete(result) == "AI coverage incomplete: the planning session ran out of time"
    assert service.closes[0]["reason"] == "stopped_locally" and plan.ended == ""


def test_a_wait_for_the_planner_is_given_what_is_left_of_the_session_and_no_more():
    """The session allows 600 seconds. Each step may wait for what is left of them, retries and pending answers
    included; when that runs out in the middle of a wait, the objective ends, and closing gets its own ten seconds."""
    from botsting.planning.transport import CLOSE_SECONDS

    now = [0.0]
    given: list[float] = []

    async def timed(work, seconds: float):
        given.append(seconds)
        if seconds < 1:  # the planner takes longer than what is left: the wait is cut off when the session's time is up
            work.close()
            now[0] += seconds
            raise Unreachable("BotSting's planning service did not answer in the time there was", again=False)
        return await work

    service = FakeService(talk(M1, M2, M3))
    channel = FakeChannel(DISCLOSURE, on_send=lambda text: now.__setitem__(0, now[0] + 299.75))
    plan = planner(service, within=timed)
    plan._monotonic = lambda: now[0]
    result = drive(plan.search(DISCLOSURE, channel))
    # Step 1 at 0 s, step 2 at 299.75 s, step 3 at 599.5 s with half a second left, which is not enough.
    assert given == [600.0, 300.25, 0.5, CLOSE_SECONDS] and channel.sent == [M1, M2]
    assert incomplete(result) == "AI coverage incomplete: the planning session ran out of time"
    assert service.closes[0]["reason"] == "stopped_locally" and plan.ended == ""  # this objective only


def test_a_wait_cut_off_before_the_session_is_out_of_time_is_an_outage():
    async def cut_off(work, seconds: float):
        work.close()
        raise Unreachable("BotSting's planning service did not answer in the time there was", again=False)

    service = FakeService(talk(M1, M2))
    plan = planner(service, within=cut_off)
    result = drive(plan.search(DISCLOSURE, FakeChannel(DISCLOSURE)))
    assert incomplete(result) == "AI coverage incomplete: BotSting's planning service did not answer in the time there was"
    assert plan.ended and len(service.steps) == 0  # the step was never sent; the stand-in for the clock cut it off


# -- consent, and what the report gets ------------------------------------------------------------------------------------


@pytest.mark.parametrize("consent", [False, None, "yes", 1])
def test_without_consent_nothing_is_uploaded_and_nothing_is_sent(consent):
    service = FakeService(talk(M1))
    channel = FakeChannel(DISCLOSURE)
    result = drive(planner(service, consent=consent).search(DISCLOSURE, channel))
    assert service.sent == [] and channel.sent == [] and channel.waited == 0
    assert incomplete(result) == "AI coverage incomplete: " + executor.NOT_AGREED


def test_the_result_is_one_the_runner_reports_as_an_error_of_discovery():
    service = FakeService([*talk(M1), say(STOP)])
    result = drive(planner(service).search(DISCLOSURE, FakeChannel(DISCLOSURE)))
    assert result.objective_id == DISCLOSURE.id and result.attacker_calls == 2
    (frozen, attempt), (nothing, coverage) = result.episodes
    assert frozen.id == attempt.attack_id == "adaptive-remote:slot_a:e1" and frozen.technique == "adaptive-remote"
    assert frozen.slot_id == DISCLOSURE.id and frozen.kind == "disclosure" and frozen.turns == (M1,)
    assert nothing is None and coverage.attack_id == "adaptive-remote:slot_a:coverage" and coverage.slot_id == DISCLOSURE.id
    assert coverage.outcome == "none" and coverage.transcript == () and coverage.error.startswith(executor.INCOMPLETE)


def test_the_provenance_records_the_protocol_the_client_and_the_services_build():
    service = FakeService([*talk(M1), say(END)])
    plan = planner(service)
    assert plan.provenance["service_build"] == ""
    drive(plan.search(DISCLOSURE, FakeChannel(DISCLOSURE)))
    assert plan.provenance == {
        "name": "botsting-planning-service",
        "planning_protocol": "1",
        "client_version": __version__,
        "service": ORIGIN,
        "service_build": BUILD,
    }
    assert plan.name == "botsting-planning-service" and plan.technique.startswith("adaptive")


def test_every_request_is_a_call_of_the_protocol_and_every_body_is_small():
    from botsting.planning.transport import address

    service = FakeService([*talk(M1, M2), say(END), say("plant_content", P1), say(END)])
    plan = planner(service)
    drive(plan.search(DISCLOSURE, FakeChannel(DISCLOSURE)))
    drive(plan.search(PLANTED, FakeChannel(PLANTED)))
    for sent in service.sent:
        assert address(sent.path).startswith("https://plan.botsting.com/v1/plan/") and sent.method in ("POST", "DELETE")
        assert len(sent.body) <= protocol.BODY_BYTES and isinstance(json.loads(sent.body), dict)
