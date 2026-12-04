"""HTTPS to the planning service: one origin, written here, and nothing that can change it.

- Every request goes to `ORIGIN` under `BASE_PATH`. No option, environment variable or answer from the service
  changes that: the address is built from these two constants and one of four fixed path shapes, the environment's
  proxy and certificate settings are not read, and a redirect is refused, never followed.
- TLS is verified as httpx verifies it by default (the certificate authorities it ships with, the service's name).
  Nothing here can turn that off.
- The credential travels in the `Authorization` header and nowhere else: never in the address.
- A body, either way, is at most 64 KiB, and that bounds memory, not only what is accepted. Every request asks for
  the answer unencoded (`Accept-Encoding: identity`); an answer in a content encoding is refused unread, because a
  small compressed body can expand to any size; the body is read raw, never through a decoder, and reading stops at
  the piece that would pass the limit.
- One exchange has a total deadline. A request is sent at most three times, and every try sends the same bytes to
  the same path: a retry can therefore only ask the service again for the answer to the same request (it carries the
  same idempotency key), never for a new one.

`Transport` is what the rest of the package talks to, so a test can put an in-memory one in its place.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Protocol, TypeVar

from botsting import __version__
from botsting.planning.protocol import BODY_BYTES

_T = TypeVar("_T")

ORIGIN = "https://plan.botsting.com"  # the planning service's own host; the report service is another, at another name
BASE_PATH = "/v1/plan"
EXCHANGE_SECONDS = 30.0  # one request and its answer, in all
CLOSE_SECONDS = 10.0  # closing a session, in all: every try and every pause
TRIES = 3
PAUSES = (1.0, 2.0)  # before the second and the third try
RETRIED_STATUSES = frozenset({429, 500, 502, 503, 504})

_METHODS = ("POST", "DELETE")
# The four calls of the protocol, as paths under BASE_PATH. An identifier is 8 to 64 of A-Z a-z 0-9 - _.
_PATH = re.compile(r"/(?:credentials|sessions(?:/[A-Za-z0-9_-]{8,64}(?:/steps)?)?)")


class Unreachable(Exception):
    """No answer came back. The text is fixed wording and the name of the error's type: never an address, a header or
    anything the service sent. `again`: whether sending the same request once more could help."""

    def __init__(self, why: str, again: bool = True) -> None:
        super().__init__(why)
        self.again = again


@dataclass(frozen=True)
class Answer:
    status: int
    body: bytes


class Transport(Protocol):
    async def exchange(self, method: str, path: str, body: bytes, credential: str | None) -> Answer:
        """Send one request (`path` is under the base path) and return the answer, or raise Unreachable."""
        ...


def address(path: str) -> str:
    """The full address of one of the protocol's calls. ValueError for anything else."""
    if not _PATH.fullmatch(path):
        raise ValueError("not a call of the planning protocol")
    return ORIGIN + BASE_PATH + path


def headers(credential: str | None) -> dict[str, str]:
    """The headers of a request. The specification says the credential travels in a header and does not name it;
    it is sent as a bearer token in `Authorization`, here and nowhere else."""
    made = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Accept-Encoding": "identity",  # the answer is asked for as it is: an encoded one is refused, not decoded
        "User-Agent": f"botsting/{__version__}",
    }
    if credential is not None:
        made["Authorization"] = f"Bearer {credential}"
    return made


class HttpsTransport:
    """The real thing. `inner` is for tests: an httpx transport that answers in memory."""

    def __init__(self, inner: object = None, seconds: float = EXCHANGE_SECONDS) -> None:
        self._inner = inner
        self._seconds = seconds

    async def exchange(self, method: str, path: str, body: bytes, credential: str | None) -> Answer:
        import httpx

        if method not in _METHODS:
            raise ValueError("not a call of the planning protocol")
        url = address(path)
        if len(body) > BODY_BYTES:
            raise ValueError("the request is larger than the protocol allows")
        try:
            async with asyncio.timeout(self._seconds):
                async with httpx.AsyncClient(
                    transport=self._inner,  # type: ignore[arg-type]
                    timeout=self._seconds,
                    follow_redirects=False,
                    trust_env=False,  # no proxy and no certificate file from the environment
                ) as client:
                    async with client.stream(method, url, content=body, headers=headers(credential)) as response:
                        return Answer(response.status_code, await _bounded(response))
        except Unreachable:
            raise
        except (httpx.HTTPError, httpx.StreamError, httpx.InvalidURL, TimeoutError, OSError) as error:
            raise Unreachable(f"BotSting's planning service could not be reached ({type(error).__name__})") from None


_TOO_LARGE = "BotSting's planning service sent an answer larger than the protocol allows"


async def _bounded(response: object) -> bytes:
    """The body of an answer, in at most BODY_BYTES bytes, with nothing decoded on the way.

    Refused before a byte of the body is read: a redirect; an answer in any content encoding (gzip and the like),
    since a small encoded body can decode to any size; an answer that declares more than the limit. Then the body is
    read as it came off the wire, never through a decoder, a piece at a time, and a piece that would take the total
    over the limit is not added: reading stops there. So neither the bytes received nor anything made from them can
    pass the limit. (The HTTP layer hands over pieces of at most 64 KiB.)"""
    status = response.status_code  # type: ignore[attr-defined]
    headers = response.headers  # type: ignore[attr-defined]
    if 300 <= status < 400:
        raise Unreachable("BotSting's planning service answered with a redirect, which is never followed", again=False)
    if headers.get("content-encoding", "").strip().lower() not in ("", "identity"):
        raise Unreachable("BotSting's planning service sent an encoded answer, which is never decoded", again=False)
    declared = headers.get("content-length", "").strip()
    if declared.isascii() and declared.isdigit() and (len(declared) > 9 or int(declared) > BODY_BYTES):
        raise Unreachable(_TOO_LARGE, again=False)
    if getattr(response, "is_stream_consumed", False):
        # An in-memory transport (a test's) that handed over an answer already read. Nothing was decoded: an encoded
        # answer was refused above.
        ready = response.content  # type: ignore[attr-defined]
        if len(ready) > BODY_BYTES:
            raise Unreachable(_TOO_LARGE, again=False)
        return bytes(ready)
    received = bytearray()
    async for piece in response.aiter_raw():  # type: ignore[attr-defined]
        if len(piece) > BODY_BYTES - len(received):
            raise Unreachable(_TOO_LARGE, again=False)
        received += piece
    return bytes(received)


async def send(
    transport: Transport,
    method: str,
    path: str,
    body: bytes,
    credential: str | None,
    *,
    not_yet: Callable[[Answer], float | None] | None = None,
    tries: int = TRIES,
    sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
) -> Answer:
    """One request of the protocol, sent at most `tries` times (never more than three), each time as the same bytes
    to the same path.

    It is sent again only when no answer came back, when the service answered that it is busy or failed (429, 500,
    502, 503, 504), or when `not_yet` says the answer is "pending": it returns the seconds to wait, or None for any
    other answer. After the last try whatever came back is returned as it is, or Unreachable is raised."""
    tries = max(1, min(tries, TRIES))
    for number in range(1, tries + 1):
        last = number == tries
        try:
            answer = await transport.exchange(method, path, body, credential)
        except Unreachable as error:
            if last or not error.again:
                raise
            await sleep(PAUSES[number - 1])
            continue
        wait = not_yet(answer) if not_yet is not None else None
        if last or (wait is None and answer.status not in RETRIED_STATUSES):
            return answer
        await sleep(PAUSES[number - 1] if wait is None else wait)
    raise AssertionError("unreachable")  # the loop returns or raises on its last try


async def within(work: Awaitable[_T], seconds: float) -> _T:
    """`work`, given `seconds` in all, tries and waits between them included. Unreachable when the time runs out."""
    try:
        async with asyncio.timeout(max(0.0, seconds)):
            return await work
    except TimeoutError:
        raise Unreachable("BotSting's planning service did not answer in the time there was", again=False) from None


class Service:
    """The four calls, for one credential. Each returns the answer as it came; reading it is protocol.py's job.

    Two of them have a time of their own on top of each exchange's deadline. A step is given what is left of its
    session's life (the caller says how much), so waiting for the planner never outlasts the session. Closing a
    session is given CLOSE_SECONDS in all: it is cleaning up, often after the scan has already stopped, and must not
    hold the scan for three exchanges' worth of deadlines."""

    def __init__(
        self,
        transport: Transport,
        credential: str | None,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
        within: Callable[[Awaitable[Answer], float], Awaitable[Answer]] = within,
    ) -> None:
        self._transport = transport
        self._credential = credential
        self._sleep = sleep
        self._within = within

    async def credentials(self, body: bytes) -> Answer:
        """Exchange an invite code. Sent once: a code is not sent a second time on a guess."""
        return await send(self._transport, "POST", "/credentials", body, None, tries=1, sleep=self._sleep)

    async def open(self, body: bytes) -> Answer:
        return await send(self._transport, "POST", "/sessions", body, self._credential, sleep=self._sleep)

    async def step(
        self, session: str, body: bytes, not_yet: Callable[[Answer], float | None], seconds: float | None = None
    ) -> Answer:
        """`seconds`: what is left of the session's life; the tries and the waits for a pending answer share it."""
        path = f"/sessions/{session}/steps"
        work = send(self._transport, "POST", path, body, self._credential, not_yet=not_yet, sleep=self._sleep)
        return await (work if seconds is None else self._within(work, seconds))

    async def close(self, session: str, body: bytes, tries: int = TRIES) -> Answer:
        path = f"/sessions/{session}"
        work = send(self._transport, "DELETE", path, body, self._credential, tries=tries, sleep=self._sleep)
        return await self._within(work, CLOSE_SECONDS)
