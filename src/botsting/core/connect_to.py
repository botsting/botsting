"""BOTSTING_CONNECT_TO: send everything for one host to one given address.

    BOTSTING_CONNECT_TO=staging.example.com=203.0.113.10 botsting scan https://staging.example.com/chat

With this set, every request the scanner sends to that host opens its connection to that
address, and the name is not looked up. Nothing else about a request changes: the TLS handshake
names the host (SNI), the certificate is verified against the host NAME exactly as without the
variable, and the Host header carries the name. Only where the connection goes is fixed.

Who needs it: a caller that resolved the name itself and checked the address (a hosted runner
that refuses private and loopback addresses, for one) and has to be sure the scan talks to the
address that was checked, not to whatever the name resolves to a moment later.

The rules. Each is a refusal; none is silent.
- The value is one pair, HOST=ADDRESS: a host name as the origin writes it, and one IPv4 or IPv6
  address written plainly. Any other value, an empty one included, stops the command at once.
- While it is set, a target on any other host is refused. The scanner does not start; it never
  falls back to looking the name up.
- An origin on this machine needs no proof of control and may use plain http, so it can only be
  sent to a loopback address.

Where it applies: the proof-of-control fetch (core/authorization.py), the HTTP target and with it
a first scan's discovery and `botsting discover` (targets/http.py), and the MCP server target
(mcp_client.py). All three go through `pinned` below. Where it does not: requests that are not to
the target (an AI-attack plug-in's model, a local model, `botsting conclusion`).

When it is read: when a target is built (and at each fetch of the token), not at each request. A
target keeps the address it was built with, so code that uses these classes directly builds a new
target after changing the variable. A report records the pair under "connect_to" in its
description of the target. A report does not carry the variable with it: a replay run without it
looks the name up in the ordinary way, and says that this entry of the configuration changed.

How: the request's address is rewritten to the given one just before it is sent, the Host header
it already carries is kept, and httpx is told the name to use in the TLS handshake (its
`sni_hostname` request extension), which is also the name the certificate is checked against.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import urlsplit

import httpx

from botsting.core.authorization import is_loopback_origin, normalize_origin

ENV = "BOTSTING_CONNECT_TO"
ABOUT_KEY = "connect_to"  # in a report's description of the target: "host=address", when the variable was in use
_FORM = f"{ENV} must be HOST=ADDRESS: one host name and one IP address, such as staging.example.com=203.0.113.10"
_NOT_IN_A_HOST = re.compile(r"[\s/\\:@?#\[\]%=]")
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})*")
_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")


class ConnectToError(ValueError):
    """BOTSTING_CONNECT_TO cannot be used as it is set, or it is set for another host than the one asked for."""


@dataclass(frozen=True)
class ConnectTo:
    host: str  # as a normalized origin writes it: lowercase, international names in punycode
    address: str  # the IP address every connection for that host goes to, in its shortest form
    loopback: bool  # whether that address is on this machine

    def __str__(self) -> str:
        return f"{self.host}={self.address}"


def parse(value: str) -> ConnectTo:
    """The pair in a value of the variable. ConnectToError, saying what is wrong, for anything else."""
    host, separator, address = value.partition("=")
    if not separator or not host or not address:
        raise ConnectToError(f"{_FORM}; got {value!r}")
    if "=" in address or "," in value or ";" in value:
        raise ConnectToError(f"{_FORM}; one pair only, got {value!r}")
    if _NOT_IN_A_HOST.search(host):
        raise ConnectToError(f"{_FORM}; the host is given alone, without a scheme, port or path, got {host!r}")
    try:
        name = (urlsplit(normalize_origin("https://" + host)).hostname or "").lower()
    except ValueError as exc:
        raise ConnectToError(f"{_FORM}; {host!r} is not a host name") from exc
    try:
        ip_address(name)
    except ValueError:
        pass
    else:
        raise ConnectToError(f"{_FORM}; {host!r} is an address already, so there is nothing to choose")
    # A name whose last part is a number is read as an address by the systems that look names up.
    if not _HOST.fullmatch(name) or _NUMBER.fullmatch(name.rsplit(".", 1)[-1]):
        raise ConnectToError(f"{_FORM}; {host!r} is not a host name")
    try:
        if "%" in address:
            raise ValueError("an address with a zone")
        ip = ip_address(address)
    except ValueError as exc:
        raise ConnectToError(
            f"{_FORM}; {address!r} is not an IPv4 or IPv6 address (write it plainly: no brackets, port, zone or spaces)"
        ) from exc
    plain = getattr(ip, "ipv4_mapped", None) or ip  # ::ffff:127.0.0.1 is 127.0.0.1 for what follows
    if plain.is_unspecified or plain.is_multicast:
        raise ConnectToError(f"{_FORM}; {address!r} is not an address a connection can be made to")
    return ConnectTo(name, ip.compressed, plain.is_loopback)


def from_environment(environ: Mapping[str, str] | None = None) -> ConnectTo | None:
    """What the variable says; None when it is not set. ConnectToError when it is set and cannot be used."""
    value = (os.environ if environ is None else environ).get(ENV)
    return None if value is None else parse(value)


def for_origin(origin: str, environ: Mapping[str, str] | None = None) -> ConnectTo | None:
    """Where to connect for `origin`; None when the variable is not set.

    ConnectToError when it is set and cannot be used for this origin: it names another host, or it
    would send an origin on this machine somewhere else. The caller then sends nothing."""
    pin = from_environment(environ)
    if pin is None:
        return None
    try:
        normalized = normalize_origin(origin)
    except ValueError as exc:
        raise ConnectToError(f"{ENV} is set, and {origin!r} is not an origin it can be checked against: {exc}") from exc
    if (urlsplit(normalized).hostname or "") != pin.host:
        raise ConnectToError(
            f"{ENV} is set for the host {pin.host}, and this is {normalized}. While it is set nothing is sent to "
            "any other host: unset it, or set it for this one"
        )
    if not pin.loopback and is_loopback_origin(normalized):
        raise ConnectToError(
            f"{ENV} would send {normalized}, an origin on this machine, to {pin.address}, which is not on this "
            "machine. Such an origin is tested without proof of control, so it is only ever sent to a loopback address"
        )
    return pin


def redirected(request: httpx.Request, pin: ConnectTo) -> httpx.Request:
    """The same request, to be connected to the given address.

    Its Host header is the one it had (the name); for https the name is also what the TLS handshake
    asks for and what the certificate is checked against. A request for any other host is refused."""
    if request.url.raw_host.decode("ascii").lower() != pin.host:
        raise httpx.UnsupportedProtocol(f"refused: {ENV} is set for {pin.host}, and this request is for another host")
    headers = request.headers.copy()
    if "Host" not in headers:
        headers["Host"] = request.url.netloc.decode("ascii")
    extensions = dict(request.extensions)
    if request.url.scheme == "https":
        extensions["sni_hostname"] = pin.host
    there = request.url.copy_with(host=f"[{pin.address}]" if ":" in pin.address else pin.address)
    return httpx.Request(request.method, there, headers=headers, stream=request.stream, extensions=extensions)


class _ConnectToTransport(httpx.AsyncBaseTransport):
    def __init__(self, pin: ConnectTo, inner: httpx.AsyncBaseTransport) -> None:
        self._pin = pin
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._inner.handle_async_request(redirected(request, self._pin))

    async def aclose(self) -> None:
        await self._inner.aclose()


def pinned(origin: str, inner: httpx.AsyncBaseTransport | None) -> httpx.AsyncBaseTransport | None:
    """The transport to send `origin`'s requests through.

    `inner` itself when the variable is not set, so nothing changes for anyone who does not use it.
    When it is set for this origin's host: a transport that connects to the given address through
    `inner` (or, when `inner` is None, through httpx's ordinary transport with its ordinary
    certificate checks). ConnectToError when it is set and cannot be used for this origin."""
    pin = for_origin(origin)
    if pin is None:
        return inner
    return _ConnectToTransport(pin, inner if inner is not None else httpx.AsyncHTTPTransport(trust_env=False))
