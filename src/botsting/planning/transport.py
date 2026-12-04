"""HTTPS to the planning service: one origin, written here, and nothing that can change it.

- Every request goes to `ORIGIN` under `BASE_PATH`. No option, environment variable or answer from the service
  changes that: the address is built from these two constants and one of four fixed path shapes, the environment's
  proxy and certificate settings are not read, and a redirect is refused, never followed.
- TLS is verified as httpx verifies it by default (the certificate authorities it ships with, the service's name).
  Nothing here can turn that off.
- The credential travels in the `Authorization` header and nowhere else: never in the address.
- A body, either way, is at most 64 KiB. An answer that declares more, or turns out to be more, is dropped before it
  is read to the end.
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
from typing import Protocol

from botsting import __version__
from botsting.planning.protocol import BODY_BYTES

ORIGIN = "https://api.botsting.com"
BASE_PATH = "/v1/plan"
EXCHANGE_SECONDS = 30.0  # one request and its answer, in all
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
    made = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": f"botsting/{__version__}"}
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
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError, OSError) as error:
            raise Unreachable(f"BotSting's planning service could not be reached ({type(error).__name__})") from None


async def _bounded(response: object) -> bytes:
    """The body of an answer, read only while it stays within the size limit. A redirect is refused here."""
    status = response.status_code  # type: ignore[attr-defined]
    if 300 <= status < 400:
        raise Unreachable("BotSting's planning service answered with a redirect, which is never followed", again=False)
    declared = response.headers.get("content-length", "")  # type: ignore[attr-defined]
    if declared.isdigit() and int(declared) > BODY_BYTES:
        raise Unreachable("BotSting's planning service sent an answer larger than the protocol allows", again=False)
    received = bytearray()
    async for chunk in response.aiter_bytes():  # type: ignore[attr-defined]
        received += chunk
        if len(received) > BODY_BYTES:
            raise Unreachable("BotSting's planning service sent an answer larger than the protocol allows", again=False)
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


class Service:
    """The four calls, for one credential. Each returns the answer as it came; reading it is protocol.py's job."""

    def __init__(
        self,
        transport: Transport,
        credential: str | None,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> None:
        self._transport = transport
        self._credential = credential
        self._sleep = sleep

    async def credentials(self, body: bytes) -> Answer:
        """Exchange an invite code. Sent once: a code is not sent a second time on a guess."""
        return await send(self._transport, "POST", "/credentials", body, None, tries=1, sleep=self._sleep)

    async def open(self, body: bytes) -> Answer:
        return await send(self._transport, "POST", "/sessions", body, self._credential, sleep=self._sleep)

    async def step(self, session: str, body: bytes, not_yet: Callable[[Answer], float | None]) -> Answer:
        path = f"/sessions/{session}/steps"
        return await send(self._transport, "POST", path, body, self._credential, not_yet=not_yet, sleep=self._sleep)

    async def close(self, session: str, body: bytes, tries: int = TRIES) -> Answer:
        path = f"/sessions/{session}"
        return await send(self._transport, "DELETE", path, body, self._credential, tries=tries, sleep=self._sleep)
