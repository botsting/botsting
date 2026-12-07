"""The transport to the planning service: one origin, no redirects, the same bytes on every retry, three tries.

Pure: no connection is opened. The parts that touch httpx are run with an in-memory httpx transport in
test_planning_scan.py, which needs an event loop.
"""

from __future__ import annotations

import inspect
from urllib.parse import urlsplit

import pytest
from planning_standins import CREDENTIAL, drive, no_limit

from botsting import __version__
from botsting.planning import transport
from botsting.planning.protocol import BODY_BYTES
from botsting.planning.transport import Answer, HttpsTransport, Service, Unreachable, address, headers, send

PATHS = [
    "/credentials",
    "/sessions",
    "/sessions/session-0001",
    "/sessions/session-0001/steps",
    "/sessions/" + "x" * 64 + "/steps",
]


def test_the_origin_is_written_in_the_code():
    assert transport.ORIGIN == "https://plan.botsting.com"
    assert transport.BASE_PATH == "/v1/plan"
    # The report service (`botsting conclusion`) is another service at another name; this client never uses it.
    from botsting.conclusion import CONCLUSION_URL

    assert urlsplit(CONCLUSION_URL).hostname == "api.botsting.com" != urlsplit(transport.ORIGIN).hostname
    assert transport.TRIES == 3


@pytest.mark.parametrize("path", PATHS)
def test_every_call_goes_to_the_one_origin(path):
    parts = urlsplit(address(path))
    assert address(path) == "https://plan.botsting.com/v1/plan" + path
    assert (parts.scheme, parts.netloc, parts.query, parts.fragment) == ("https", "plan.botsting.com", "", "")
    assert parts.hostname == "plan.botsting.com" and parts.username is None and parts.port is None


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/",
        "sessions",
        "/sessions/",
        "/sessions/short",
        "/sessions/" + "x" * 65,
        "/sessions/session-0001/",
        "/sessions/session-0001/steps/",
        "/sessions/session-0001/steps?to=stand-in.invalid",
        "/sessions/session-0001/steps#x",
        "/sessions/session-0001/other",
        "/sessions/../../conclusion",
        "/sessions/session%2F0001",
        "/sessions/session-0001\n",
        "/sessions/session 0001",
        "/credentials/x",
        "/reports",
        "//stand-in.invalid/sessions",
        "@stand-in.invalid/sessions",
        "/sessions@stand-in.invalid",
        ".stand-in.invalid/sessions",
        ":8443/sessions",
        "https://stand-in.invalid/v1/plan/sessions",
    ],
)
def test_nothing_but_the_four_calls_can_be_addressed(path):
    with pytest.raises(ValueError):
        address(path)
    with pytest.raises(ValueError):
        drive(HttpsTransport().exchange("POST", path, b"{}", CREDENTIAL))


@pytest.mark.parametrize("method", ["GET", "PUT", "PATCH", "post", "CONNECT"])
def test_only_post_and_delete_are_sent(method):
    with pytest.raises(ValueError):
        drive(HttpsTransport().exchange(method, "/sessions", b"{}", CREDENTIAL))


def test_a_request_over_the_size_limit_is_not_sent():
    with pytest.raises(ValueError):
        drive(HttpsTransport().exchange("POST", "/sessions", b"x" * (BODY_BYTES + 1), CREDENTIAL))


def test_nothing_can_be_given_to_the_transport_that_changes_where_it_connects():
    assert list(inspect.signature(HttpsTransport.__init__).parameters) == ["self", "inner", "seconds"]
    assert list(inspect.signature(Service.__init__).parameters) == ["self", "transport", "credential", "sleep", "within"]
    assert list(inspect.signature(address).parameters) == ["path"]


def test_the_credential_is_in_one_header_and_nowhere_else():
    made = headers(CREDENTIAL)
    assert made == {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Accept-Encoding": "identity",
        "User-Agent": f"botsting/{__version__}",
        "Authorization": f"Bearer {CREDENTIAL}",
    }
    assert "Authorization" not in headers(None) and headers(None)["Accept-Encoding"] == "identity"
    assert all(CREDENTIAL not in address(path) for path in PATHS)


# -- an answer is read only while it is small, and a redirect is not followed -------------------------------------------


class Response:
    """What _bounded reads of an httpx response: the status, the headers, and the body as it came off the wire, a
    piece at a time. `read` counts the pieces that were taken. Reading through a decoder is a failure of the test."""

    def __init__(
        self,
        status: int,
        chunks: list[bytes],
        declared: str | None = None,
        location: str | None = None,
        encoding: str | None = None,
    ) -> None:
        self.status_code = status
        given = (("content-length", declared), ("location", location), ("content-encoding", encoding))
        self.headers = {name: value for name, value in given if value is not None}
        self._chunks = chunks
        self.read = 0

    async def aiter_raw(self):
        for chunk in self._chunks:
            self.read += 1
            yield chunk

    def _decoded(self, *args: object, **named: object):
        raise AssertionError("the body must never be read through a decoder")

    aiter_bytes = aiter_text = aiter_lines = aread = _decoded


ENCODINGS = [
    "gzip",
    "GZIP",
    " gzip ",
    "deflate",
    "br",
    "zstd",
    "compress",
    "x-gzip",
    "gzip, identity",
    "identity, gzip",
    "stand-in",
]


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_an_encoded_answer_is_refused_before_a_byte_of_it_is_read(encoding):
    """A few kilobytes of gzip can decode to gigabytes. The body is small here; what matters is that it is not read
    and nothing is decoded."""
    import gzip

    small = gzip.compress(b"\0" * 5_000_000)
    assert len(small) < 6_000
    response = Response(200, [small], declared=str(len(small)), encoding=encoding)
    with pytest.raises(Unreachable) as refused:
        drive(transport._bounded(response))
    assert response.read == 0 and refused.value.again is False and "encoded answer" in str(refused.value)


@pytest.mark.parametrize("encoding", [None, "", "identity", "Identity", " identity "])
def test_an_answer_that_is_not_encoded_is_read_as_it_came(encoding):
    import gzip

    assert drive(transport._bounded(Response(200, [b'{"a":1}'], encoding=encoding))) == b'{"a":1}'
    # Compressed bytes that do not say so are just bytes: they are handed on as they are, never expanded.
    small = gzip.compress(b"\0" * 5_000_000)
    assert drive(transport._bounded(Response(200, [small], encoding=encoding))) == small


def test_one_piece_over_the_limit_is_refused_and_not_kept():
    response = Response(200, [b"x" * (BODY_BYTES + 1), b"y"])
    with pytest.raises(Unreachable) as refused:
        drive(transport._bounded(response))
    assert response.read == 1 and refused.value.again is False


def test_the_piece_that_would_pass_the_limit_stops_the_reading():
    response = Response(200, [b"x" * BODY_BYTES, b"y", b"z"])
    with pytest.raises(Unreachable):
        drive(transport._bounded(response))
    assert response.read == 2  # the one byte too many was seen and not added; the piece after it was never taken


@pytest.mark.parametrize("declared", ["65537", "100000", "9" * 10, "9" * 5000, "0" * 20 + "1"])
def test_an_absurd_declared_length_is_refused_without_reading(declared):
    response = Response(200, [b"x"], declared=declared)
    with pytest.raises(Unreachable):
        drive(transport._bounded(response))
    assert response.read == 0


@pytest.mark.parametrize("declared", ["", "seven", "-1", "²", "7.0", "0x7"])
def test_a_declared_length_that_is_not_a_number_is_not_trusted_and_the_body_is_still_bounded(declared):
    assert drive(transport._bounded(Response(200, [b'{"a":1}'], declared=declared))) == b'{"a":1}'
    with pytest.raises(Unreachable):
        drive(transport._bounded(Response(200, [b"x" * 40_000] * 3, declared=declared)))


def test_an_answer_already_in_memory_is_bounded_too():
    class Ready(Response):
        is_stream_consumed = True

        def __init__(self, content: bytes, encoding: str | None = None) -> None:
            super().__init__(200, [], encoding=encoding)
            self.content = content

    assert drive(transport._bounded(Ready(b'{"a":1}'))) == b'{"a":1}'
    with pytest.raises(Unreachable):
        drive(transport._bounded(Ready(b"x" * (BODY_BYTES + 1))))
    with pytest.raises(Unreachable):
        drive(transport._bounded(Ready(b'{"a":1}', encoding="gzip")))


@pytest.mark.parametrize("status", [300, 301, 302, 303, 307, 308, 399])
def test_a_redirect_is_refused_and_not_read(status):
    response = Response(status, [b"moved"], location="https://stand-in.invalid/v1/plan/sessions")
    with pytest.raises(Unreachable) as refused:
        drive(transport._bounded(response))
    assert refused.value.again is False and response.read == 0
    assert "redirect" in str(refused.value) and "stand-in.invalid" not in str(refused.value)


def test_an_answer_is_read_whole_when_it_fits():
    assert drive(transport._bounded(Response(200, [b'{"a":', b"1}"], declared="7"))) == b'{"a":1}'
    assert drive(transport._bounded(Response(200, [b"x" * BODY_BYTES]))) == b"x" * BODY_BYTES
    assert drive(transport._bounded(Response(503, []))) == b""


def test_an_answer_that_declares_too_much_is_not_read_at_all():
    response = Response(200, [b"x"], declared=str(BODY_BYTES + 1))
    with pytest.raises(Unreachable) as refused:
        drive(transport._bounded(response))
    assert response.read == 0 and refused.value.again is False


def test_an_answer_that_turns_out_too_large_is_dropped_part_way():
    response = Response(200, [b"x" * 40_000] * 10)
    with pytest.raises(Unreachable):
        drive(transport._bounded(response))
    assert response.read == 2  # 80,000 bytes are over the limit; the other eight parts are never read


# -- retries ------------------------------------------------------------------------------------------------------------


class Scripted:
    """A transport that plays a list: an Answer is returned, an exception is raised."""

    def __init__(self, *plays: object) -> None:
        self.plays = list(plays)
        self.sent: list[tuple[str, str, bytes, str | None]] = []

    async def exchange(self, method: str, path: str, body: bytes, credential: str | None) -> Answer:
        self.sent.append((method, path, body, credential))
        play = self.plays.pop(0)
        if isinstance(play, Exception):
            raise play
        return play  # type: ignore[return-value]


def sleeper() -> tuple[list[float], object]:
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    return waits, sleep


OK, BUSY, DOWN = Answer(200, b"{}"), Answer(503, b""), Unreachable("no answer")
BODY = b'{"step":1}'


def test_a_request_that_is_answered_is_sent_once():
    waits, sleep = sleeper()
    wire = Scripted(OK)
    assert drive(send(wire, "POST", "/sessions", BODY, CREDENTIAL, sleep=sleep)) == OK
    assert wire.sent == [("POST", "/sessions", BODY, CREDENTIAL)] and waits == []


@pytest.mark.parametrize("first", [DOWN, BUSY, Answer(429, b""), Answer(500, b""), Answer(502, b""), Answer(504, b"")])
def test_a_retry_sends_the_same_bytes_to_the_same_path(first):
    waits, sleep = sleeper()
    wire = Scripted(first, first, OK)
    assert drive(send(wire, "POST", "/sessions/session-0001/steps", BODY, CREDENTIAL, sleep=sleep)) == OK
    assert wire.sent == [("POST", "/sessions/session-0001/steps", BODY, CREDENTIAL)] * 3
    assert waits == list(transport.PAUSES)


@pytest.mark.parametrize("asked_for", [3, 4, 10, 1000])
def test_there_are_never_more_than_three_tries(asked_for):
    waits, sleep = sleeper()
    wire = Scripted(*[DOWN] * 20)
    with pytest.raises(Unreachable):
        drive(send(wire, "POST", "/sessions", BODY, CREDENTIAL, tries=asked_for, sleep=sleep))
    assert len(wire.sent) == 3 and len(set(wire.sent)) == 1
    busy = Scripted(*[BUSY] * 20)
    assert drive(send(busy, "POST", "/sessions", BODY, CREDENTIAL, tries=asked_for, sleep=sleep)) == BUSY
    assert len(busy.sent) == 3


@pytest.mark.parametrize("status", [200, 201, 202, 400, 401, 403, 404, 409, 410, 422])
def test_any_other_answer_is_final(status):
    waits, sleep = sleeper()
    wire = Scripted(Answer(status, b"x"), OK)
    assert drive(send(wire, "POST", "/sessions", BODY, CREDENTIAL, sleep=sleep)).status == status
    assert len(wire.sent) == 1 and waits == []


def test_a_failure_that_trying_again_cannot_help_is_not_retried():
    waits, sleep = sleeper()
    wire = Scripted(Unreachable("answered with a redirect", again=False), OK)
    with pytest.raises(Unreachable):
        drive(send(wire, "POST", "/sessions", BODY, CREDENTIAL, sleep=sleep))
    assert len(wire.sent) == 1 and waits == []


def test_a_pending_answer_is_asked_for_again_after_the_wait_it_names():
    waits, sleep = sleeper()
    pending = Answer(202, b"pending")
    wire = Scripted(pending, pending, pending, OK)
    not_yet = lambda answer: 7.5 if answer.status == 202 else None
    assert drive(send(wire, "POST", "/sessions/session-0001/steps", BODY, CREDENTIAL, not_yet=not_yet, sleep=sleep)) == pending
    assert len(wire.sent) == 3 and len(set(wire.sent)) == 1 and waits == [7.5, 7.5]


# -- the four calls -------------------------------------------------------------------------------------------------------


def test_the_service_makes_exactly_the_four_calls():
    waits, sleep = sleeper()
    wire = Scripted(OK, OK, OK, OK)
    service = Service(wire, CREDENTIAL, sleep=sleep, within=no_limit)
    drive(service.credentials(b"c"))
    drive(service.open(b"o"))
    drive(service.step("session-0001", b"s", lambda answer: None))
    drive(service.close("session-0001", b"d"))
    assert wire.sent == [
        ("POST", "/credentials", b"c", None),  # an invite code is exchanged without a credential
        ("POST", "/sessions", b"o", CREDENTIAL),
        ("POST", "/sessions/session-0001/steps", b"s", CREDENTIAL),
        ("DELETE", "/sessions/session-0001", b"d", CREDENTIAL),
    ]
    assert sorted(name for name in vars(Service) if not name.startswith("_")) == ["close", "credentials", "open", "step"]


def test_closing_has_ten_seconds_in_all_and_a_step_has_what_is_left_of_its_session():
    given: list[float] = []

    async def timed(work, seconds: float):
        given.append(seconds)
        return await work

    waits, sleep = sleeper()
    wire = Scripted(DOWN, BUSY, OK, OK, DOWN, OK)
    service = Service(wire, CREDENTIAL, sleep=sleep, within=timed)
    assert drive(service.close("session-0001", b"d")) == OK  # three tries, under the one budget
    assert given == [transport.CLOSE_SECONDS] == [10.0] and len(wire.sent) == 3
    assert drive(service.step("session-0001", b"s", lambda answer: None)) == OK  # no time named: only each exchange's own
    assert given == [10.0]
    assert drive(service.step("session-0001", b"s", lambda answer: None, seconds=12.5)) == OK  # a retry inside it
    assert given == [10.0, 12.5] and len(wire.sent) == 6
    drive(Service(Scripted(OK), CREDENTIAL, sleep=sleep, within=timed).close("session-0001", b"d", tries=1))
    assert given == [10.0, 12.5, 10.0]


def test_an_invite_code_is_sent_once_whatever_happens():
    for play in (DOWN, BUSY, Answer(429, b"")):
        waits, sleep = sleeper()
        wire = Scripted(play, OK)
        try:
            drive(Service(wire, None, sleep=sleep).credentials(b"c"))
        except Unreachable:
            pass
        assert len(wire.sent) == 1 and waits == []
