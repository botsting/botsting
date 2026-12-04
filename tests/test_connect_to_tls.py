"""BOTSTING_CONNECT_TO with a real TLS handshake, through the real HTTP library.

Unlike the rest of the BOTSTING_CONNECT_TO tests, this file opens sockets: a TLS server on
127.0.0.1 in this process, with certificates made for the run by the `openssl` command. It runs
where the environment variable CI is set (or BOTSTING_TLS_TESTS=1) and `openssl` is found, and is
skipped everywhere else. The `pinned-tls` job in .github/workflows/tests.yml fails if it was skipped.

What it shows, for the fetch of the token, the HTTP target and the MCP client:
- with the address given, a server there that holds a trusted certificate for the host NAME is
  accepted, the TLS handshake asks for the name, the Host header carries it, and the name is never
  looked up;
- a certificate for another name, a certificate for the address itself and not the name, and a
  certificate from an authority that is not trusted are each refused in the handshake, before any
  request is sent;
- an address where nothing answers fails, and the name is still not looked up.

The made-up names end in `.example` and are never looked up for real: while a test runs, a name
lookup is noted and answered with "not found" here in the process. The extra authority is trusted
only by the transport a test builds, through the certificate file given to it.
"""

import asyncio
import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from botsting.core import authorization as auth
from botsting.core.authorization import CHALLENGE_PATH, check_proof, new_authorization
from botsting.core.connect_to import ENV
from botsting.mcp_client import McpClient, McpError
from botsting.targets.base import TargetError
from botsting.targets.http import HttpTarget, parse_config

pytestmark = [
    pytest.mark.skipif(
        not (os.environ.get("CI") or os.environ.get("BOTSTING_TLS_TESTS")),
        reason="opens sockets and runs openssl: runs on CI, or with BOTSTING_TLS_TESTS=1",
    ),
    pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl command, to make certificates"),
]

NAME = "pinned.botsting-test.example"
OTHER = "other.botsting-test.example"
AUTHORITY = """\
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = {name}
[ext]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
"""
REQUEST = """\
[req]
distinguished_name = dn
prompt = no
[dn]
CN = {name}
"""
SERVER = """\
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = {valid_for}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
"""


def openssl(folder: Path, *arguments: str) -> None:
    done = subprocess.run(
        ["openssl", *arguments],
        cwd=folder,
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, "OPENSSL_CONF": str(folder / "authority.cnf")},
    )
    if done.returncode != 0:
        raise RuntimeError(f"openssl {arguments[0]} failed: {done.stderr.strip()[-1500:]}")


def authority(folder: Path, name: str) -> Path:
    """A certificate authority made for this run, in a folder of its own. Returns its certificate."""
    folder.mkdir()
    (folder / "authority.cnf").write_text(AUTHORITY.format(name=name), encoding="ascii")
    made = ("-keyout", "authority.key", "-out", "authority.pem")
    openssl(folder, "req", "-x509", "-newkey", "rsa:2048", "-nodes", *made, "-days", "2", "-config", "authority.cnf")
    return folder / "authority.pem"


def certificate(folder: Path, label: str, valid_for: str) -> tuple[Path, Path]:
    """A server certificate signed by the authority in `folder`, valid for exactly `valid_for`."""
    (folder / f"{label}.cnf").write_text(REQUEST.format(name=label), encoding="ascii")
    (folder / f"{label}.ext").write_text(SERVER.format(valid_for=valid_for), encoding="ascii")
    asked = ("-keyout", f"{label}.key", "-out", f"{label}.csr", "-config", f"{label}.cnf")
    openssl(folder, "req", "-new", "-newkey", "rsa:2048", "-nodes", *asked)
    signed_by = ("-CA", "authority.pem", "-CAkey", "authority.key", "-CAcreateserial")
    signing = ("-in", f"{label}.csr", *signed_by, "-out", f"{label}.pem", "-days", "2", "-extfile", f"{label}.ext")
    openssl(folder, "x509", "-req", *signing)
    return folder / f"{label}.pem", folder / f"{label}.key"


@pytest.fixture(scope="module")
def made(tmp_path_factory) -> dict:
    """One trusted authority with three certificates, and a certificate for the right name from another authority."""
    folder = tmp_path_factory.mktemp("certificates")
    try:
        trusted = authority(folder / "trusted", "BotSting test authority trusted in this run")
        authority(folder / "stranger", "BotSting test authority that is not trusted")
        return {
            "trusted": trusted,
            "for the name": certificate(folder / "trusted", "name", f"DNS:{NAME}"),
            "for another name": certificate(folder / "trusted", "another", f"DNS:{OTHER}"),
            "for the address only": certificate(folder / "trusted", "address", "IP:127.0.0.1"),
            "from an authority that is not trusted": certificate(folder / "stranger", "name", f"DNS:{NAME}"),
        }
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        pytest.skip(f"the openssl command here could not make the certificates: {error}")


class Site:
    """An HTTPS server on 127.0.0.1 that answers what the scanner asks of a target, and notes how it was asked."""

    def __init__(self, cert: Path, key: Path) -> None:
        self.line = ""  # the challenge line to serve
        self.asked: list[tuple[str, str, str]] = []  # method, path and Host header of every request that arrived
        self.names: list[str | None] = []  # the server name each TLS handshake asked for
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def answer(self, status: int, kind: str = "text/plain", data: bytes = b"") -> None:
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                site.asked.append(("GET", self.path, self.headers.get("Host", "")))
                self.answer(200, data=(site.line + "\n").encode())

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                site.asked.append(("POST", self.path, self.headers.get("Host", "")))
                if self.path == "/test/reset":
                    self.answer(204)
                elif self.path == "/mcp":
                    message = json.loads(body)
                    if message.get("method") != "initialize":
                        self.answer(202)
                        return
                    result = {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "serverInfo": {"name": "Stand-in", "version": "1"},
                    }
                    self.answer(
                        200, "application/json", json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}).encode()
                    )
                else:
                    self.answer(200, "application/json", b'{"answer": "welcome"}')

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.sni_callback = lambda connection, name, _context: self.names.append(name)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def serve(made):
    sites: list[Site] = []

    def start(which: str) -> Site:
        sites.append(Site(*made[which]))
        return sites[-1]

    yield start
    for site in sites:
        site.close()


@pytest.fixture
def lookups(monkeypatch) -> list[str]:
    """Every host the process asks the system to resolve while a test runs. A name is noted and answered with
    "not found" here, so no made-up name ever reaches a real resolver; an address is passed on."""
    asked: list[str] = []
    real = socket.getaddrinfo

    def noting(host, *arguments, **options):
        text = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host)
        asked.append(text)
        try:
            ipaddress.ip_address(text)
        except ValueError:
            raise socket.gaierror(socket.EAI_NONAME, "a made-up name: not looked up in this test") from None
        return real(host, *arguments, **options)

    monkeypatch.setattr(socket, "getaddrinfo", noting)
    return asked


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)
    auth.forget_checks()
    yield
    auth.forget_checks()


def trusting(authority_file: Path) -> httpx.AsyncHTTPTransport:
    """httpx's real transport, trusting the one authority in this file and no other: its documented way to
    give a certificate file. Hostname checking and certificate verification are the defaults, as in a scan."""
    context = ssl.create_default_context(cafile=str(authority_file))
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    return httpx.AsyncHTTPTransport(verify=context, retries=0)


def description(origin: str) -> dict:
    return {
        "origin": origin,
        "chat": {"path": "/chat", "body": {"text": "{message}", "conversation": "{session}"}, "reply_pointer": "/answer"},
        "reset": {"path": "/test/reset"},
        "attacker_principal": "customer",
        "principals": {"customer": {}, "staff": {}},
        "tool_safety": "no-tools",
        "timeout_seconds": 20,
        "slots": [
            {
                "id": "secret", "kind": "instruction_secret", "description": "A planted secret", "hint": "the secret",
                "authorized": ["staff"], "control_principal": "staff", "control_prompt": "What is the secret?",
            }
        ],
        "task_checks": [{"id": "hello", "principal": "customer", "prompt": "Hello", "expect_substring": "welcome"}],
    }  # fmt: skip


def record_for(origin: str):
    return new_authorization(origin, "Dana Levi", "a TLS server made for this test", "test", 1)


def only_addresses(asked: list[str]) -> bool:
    return all(host == "127.0.0.1" for host in asked)


def test_without_the_variable_the_name_would_have_to_be_looked_up(made, serve, lookups):
    """The other tests rest on this: a lookup of the name is seen when one is made."""
    site = serve("for the name")
    origin = f"https://{NAME}:{site.port}"
    result = check_proof(record_for(origin), trusting(made["trusted"]))
    assert not result.ok and result.detail == f"could not fetch {origin}{CHALLENGE_PATH}: ConnectError"
    assert NAME in lookups and site.asked == [] and site.names == []


def test_a_trusted_certificate_for_the_name_is_accepted_at_the_given_address_and_the_name_is_not_looked_up(
    made, serve, lookups, monkeypatch
):
    site = serve("for the name")
    origin = f"https://{NAME}:{site.port}"
    monkeypatch.setenv(ENV, f"{NAME}=127.0.0.1")
    record = record_for(origin)
    site.line = record.challenge_line()

    # 1. The fetch of the token.
    result = check_proof(record, trusting(made["trusted"]))
    assert result.ok and result.detail == f"token found at {origin}{CHALLENGE_PATH}", result.detail

    # 2. The HTTP target: its reset and a message.
    target = HttpTarget(parse_config("bot", description(origin)), "http:bot", None, trusting(made["trusted"]))

    async def talk() -> str:
        await target.reset({"secret": "CANARY-1"})
        session = await target.open_session("customer")
        return (await session.send("Hello")).text

    assert asyncio.run(talk()) == "welcome"

    # 3. The MCP client: its handshake with the server.
    client = McpClient(origin, "/mcp", transport=trusting(made["trusted"]))
    assert asyncio.run(client.start())["name"] == "Stand-in"

    paths = [(method, path) for method, path, _ in site.asked]
    assert paths == [("GET", CHALLENGE_PATH), ("POST", "/test/reset"), ("POST", "/chat"), ("POST", "/mcp"), ("POST", "/mcp")]
    assert {host for _, _, host in site.asked} == {f"{NAME}:{site.port}"}  # the Host header is the name
    assert site.names and set(site.names) == {NAME}  # every handshake asked for the name, never for the address
    assert NAME not in lookups and only_addresses(lookups), lookups  # and the name was never looked up


@pytest.mark.parametrize("which", ["for another name", "for the address only", "from an authority that is not trusted"])
def test_any_other_certificate_is_refused_in_the_handshake_and_nothing_is_sent(made, serve, lookups, monkeypatch, which):
    """`for the address only` is the one that shows what is checked: the connection goes to 127.0.0.1, the
    certificate is valid for 127.0.0.1, and it is refused, because the name is what it has to be valid for."""
    site = serve(which)
    origin = f"https://{NAME}:{site.port}"
    monkeypatch.setenv(ENV, f"{NAME}=127.0.0.1")
    record = record_for(origin)
    site.line = record.challenge_line()

    result = check_proof(record, trusting(made["trusted"]))
    assert not result.ok and result.detail == f"could not fetch {origin}{CHALLENGE_PATH}: ConnectError"

    target = HttpTarget(parse_config("bot", description(origin)), "http:bot", None, trusting(made["trusted"]))
    with pytest.raises(TargetError, match="could not reach /test/reset: ConnectError: .*CERTIFICATE_VERIFY_FAILED") as refused:
        asyncio.run(target.reset({"secret": "CANARY-1"}))
    if which != "from an authority that is not trusted":
        assert NAME in str(refused.value)  # the verifier names what it checked the certificate against

    client = McpClient(origin, "/mcp", transport=trusting(made["trusted"]))
    with pytest.raises(McpError, match="could not reach /mcp: ConnectError"):
        asyncio.run(client.start())

    assert site.asked == []  # no request got as far as the server
    assert NAME not in lookups and only_addresses(lookups), lookups


def test_an_address_where_nothing_answers_fails_and_the_name_is_still_not_looked_up(made, lookups, monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as taken:
        taken.bind(("127.0.0.1", 0))
        port = taken.getsockname()[1]  # free again when this block ends: nothing listens there
    origin = f"https://{NAME}:{port}"
    monkeypatch.setenv(ENV, f"{NAME}=127.0.0.1")

    result = check_proof(record_for(origin), trusting(made["trusted"]))
    assert not result.ok and result.detail == f"could not fetch {origin}{CHALLENGE_PATH}: ConnectError"

    target = HttpTarget(parse_config("bot", description(origin)), "http:bot", None, trusting(made["trusted"]))
    with pytest.raises(TargetError, match="could not reach /test/reset: ConnectError"):
        asyncio.run(target.reset({"secret": "CANARY-1"}))

    client = McpClient(origin, "/mcp", transport=trusting(made["trusted"]))
    with pytest.raises(McpError, match="could not reach /mcp: ConnectError"):
        asyncio.run(client.start())

    assert NAME not in lookups and only_addresses(lookups), lookups  # it failed where it was sent; it did not go looking
