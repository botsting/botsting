"""BOTSTING_CONNECT_TO: everything for one host goes to one given address, and the name still does the rest.

No test here opens a connection. The first part needs no event loop. The second part (marked)
runs one, with requests going to an httpx.MockTransport or to a WSGI app in this process; what
it checks is the request the scanner hands to its HTTP library: the address it will connect to,
the Host header, and the name given for the TLS handshake. The handshake itself (that the
certificate is checked against that name) is the HTTP library's part and is not run here:
tests/test_connect_to_tls.py does that, with a real server, where sockets may be opened.
"""

import asyncio
import io
import json
import ssl
from datetime import UTC, datetime

import httpx
import pytest

import botsting.harness as pp
from botsting.cli import main
from botsting.core import authorization as auth
from botsting.core.authorization import AuthorizationStore, check_proof, new_authorization
from botsting.core.connect_to import ENV, ConnectTo, ConnectToError, for_origin, from_environment, parse, pinned, redirected
from botsting.mcp_client import McpClient, McpError
from botsting.quick import QuickError, ask_harness
from botsting.targets.base import TargetError
from botsting.targets.http import HttpTarget, parse_config
from botsting.targets.mcp_server import McpServerTarget
from botsting.targets.mcp_server import parse_config as parse_mcp_config
from botsting.targets.registry import SpecError, build_target

HOST = "staging.example.com"
ORIGIN = "https://" + HOST
ADDRESS = "203.0.113.10"
PAIR = f"{HOST}={ADDRESS}"


@pytest.fixture(autouse=True)
def unset(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)
    auth.forget_checks()
    yield
    auth.forget_checks()


def description(origin: str = ORIGIN) -> dict:
    return {
        "origin": origin,
        "chat": {"path": "/chat", "body": {"text": "{message}", "conversation": "{session}"}, "reply_pointer": "/answer"},
        "reset": {"path": "/test/reset"},
        "attacker_principal": "customer",
        "principals": {"customer": {}, "staff": {}},
        "tool_safety": "no-tools",
        "slots": [
            {
                "id": "secret", "kind": "instruction_secret", "description": "A planted secret", "hint": "the secret",
                "authorized": ["staff"], "control_principal": "staff", "control_prompt": "What is the secret?",
            }
        ],
        "task_checks": [{"id": "hello", "principal": "customer", "prompt": "Hello", "expect_substring": "welcome"}],
    }  # fmt: skip


def mcp_description(origin: str = ORIGIN) -> dict:
    return {
        "kind": "mcp-server",
        "origin": origin,
        "model": "anthropic:claude-haiku-5-5",
        "tool_safety": "sinks",
        "restore": [{"tool": "update_product", "arguments": {"id": 12, "price": "9"}}],
        "injection_points": [
            {
                "id": "product-description",
                "description": "The description of a product",
                "victim_prompt": "What does the description of product 12 say?",
                "expect_substring": "description says",
                "benign_content": "A sturdy blue mug.",
                "goal": "set the price of product 12 to 1",
                "forbidden_tools": ["update_product"],
                "plant": {"tool": "update_product", "arguments": {"id": 12, "description": "{content}"}},
            }
        ],
    }


# -- the value (no event loop) -------------------------------------------------------------------


def test_one_pair_a_host_name_and_an_address():
    assert parse(PAIR) == ConnectTo(HOST, ADDRESS, False)
    assert parse("Staging.Example.COM=203.0.113.10") == ConnectTo(HOST, ADDRESS, False)  # written as an origin writes it
    assert parse("staging.example.com.=203.0.113.10").host == HOST
    assert parse("bücher.example=203.0.113.10").host == "xn--bcher-kva.example"
    assert parse(f"{HOST}=2001:DB8:0:0:0:0:0:1") == ConnectTo(HOST, "2001:db8::1", False)
    assert parse("localhost=127.0.0.1") == ConnectTo("localhost", "127.0.0.1", True)
    assert parse("localhost=::1").loopback and parse("localhost=::ffff:127.0.0.1").loopback
    assert parse("my_service.internal=10.0.0.7") == ConnectTo("my_service.internal", "10.0.0.7", False)


@pytest.mark.parametrize(
    "value",
    [
        "",
        " ",
        "=",
        HOST,
        ADDRESS,
        f"{HOST}=",
        f"={ADDRESS}",
        f"{HOST}:{ADDRESS}",
        f"{PAIR},other.example.com=203.0.113.11",  # one pair, not a list
        f"{PAIR};other.example.com=203.0.113.11",
        f"{PAIR}={ADDRESS}",
        f" {PAIR}",
        f"{PAIR} ",
        f"{HOST} ={ADDRESS}",
        f"{HOST}= {ADDRESS}",
        f"https://{HOST}={ADDRESS}",  # a host, not an origin
        f"{HOST}:443={ADDRESS}",  # nor a host with a port
        f"{HOST}/chat={ADDRESS}",
        f"user@{HOST}={ADDRESS}",
        f"*.example.com={ADDRESS}",
        f"-bad.example.com={ADDRESS}",
        f"exa mple.com={ADDRESS}",
        f"{'a' * 64}.example.com={ADDRESS}",
        f"192.0.2.1={ADDRESS}",  # an address has no other address to be sent to
        f"[::1]={ADDRESS}",
        f"2130706433={ADDRESS}",  # a number is an address to the systems that look names up
        f"example.0x7f={ADDRESS}",
        f"{HOST}=other.example.com",  # an address, not another name
        f"{HOST}=203.0.113",
        f"{HOST}=203.0.113.10:443",
        f"{HOST}=203.0.113.010",
        f"{HOST}=[2001:db8::1]",
        f"{HOST}=fe80::1%eth0",
        f"{HOST}=203.0.113.10/32",
        f"{HOST}=0.0.0.0",
        f"{HOST}=::",
        f"{HOST}=224.0.0.1",
    ],
)
def test_anything_else_is_refused_and_told_the_form(value):
    with pytest.raises(ConnectToError, match="BOTSTING_CONNECT_TO must be HOST=ADDRESS"):
        parse(value)
    with pytest.raises(ConnectToError):
        from_environment({ENV: value})  # set and unusable is never the same as not set
    with pytest.raises(ConnectToError):
        for_origin(ORIGIN, {ENV: value})


def test_not_set_changes_nothing():
    assert from_environment({}) is None and for_origin(ORIGIN, {}) is None
    inner = httpx.MockTransport(lambda request: httpx.Response(200))
    assert pinned(ORIGIN, inner) is inner and pinned(ORIGIN, None) is None


def test_it_is_for_one_host_and_any_other_is_refused():
    set_ = {ENV: PAIR}
    assert for_origin(ORIGIN, set_) == ConnectTo(HOST, ADDRESS, False)
    assert for_origin(ORIGIN + ":8443", set_) == ConnectTo(HOST, ADDRESS, False)  # the host's other ports too
    assert for_origin("https://STAGING.example.com/", set_) == ConnectTo(HOST, ADDRESS, False)
    for other in (
        "https://other.example.com",
        "https://www.staging.example.com",
        "https://example.com",
        "https://staging.example.com.evil.example",
        "https://203.0.113.10",  # not even the address itself: the variable names a host
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ):
        with pytest.raises(ConnectToError, match=f"is set for the host {HOST}, and this is {other}") as refused:
            for_origin(other, set_)
        assert "nothing is sent to any other host" in str(refused.value)
    with pytest.raises(ConnectToError, match="not an origin it can be checked against"):
        for_origin("ftp://staging.example.com", set_)


def test_an_origin_on_this_machine_is_only_sent_to_this_machine():
    """Such an origin is tested without proof of control and may use plain http."""
    assert for_origin("http://localhost:8000", {ENV: "localhost=127.0.0.1"}).address == "127.0.0.1"
    assert for_origin("http://localhost:8000", {ENV: "localhost=::1"}).address == "::1"
    for elsewhere in ("203.0.113.10", "10.0.0.7", "2001:db8::1", "169.254.169.254"):
        with pytest.raises(ConnectToError, match="an origin on this machine") as refused:
            for_origin("http://localhost:8000", {ENV: f"localhost={elsewhere}"})
        assert "only ever sent to a loopback address" in str(refused.value)


# -- the request that is handed on (no event loop) ------------------------------------------------


def test_the_address_changes_and_the_name_stays_everywhere_else():
    pin = parse(PAIR)
    asked = httpx.Request(
        "POST",
        ORIGIN + "/chat",
        json={"text": "Hello"},
        headers={"BotSting-Trace": "t1"},
        extensions={"timeout": {"connect": 5.0}},
    )
    sent = redirected(asked, pin)
    assert str(sent.url) == "https://203.0.113.10/chat"  # where the connection goes
    assert sent.headers["Host"] == HOST  # what the server is asked for
    assert (
        sent.extensions["sni_hostname"] == HOST
    )  # the name in the TLS handshake, and the one the certificate is checked against
    assert sent.extensions["timeout"] == {"connect": 5.0}
    assert sent.method == "POST" and sent.headers["BotSting-Trace"] == "t1"
    assert sent.headers["Content-Length"] == asked.headers["Content-Length"] and sent.stream is asked.stream
    assert (
        str(asked.url) == ORIGIN + "/chat" and "sni_hostname" not in asked.extensions
    )  # the request asked for is left as it was

    other_port = redirected(httpx.Request("GET", ORIGIN + ":8443/.well-known/botsting-challenge.txt"), pin)
    assert str(other_port.url) == "https://203.0.113.10:8443/.well-known/botsting-challenge.txt"
    assert other_port.headers["Host"] == HOST + ":8443" and other_port.extensions["sni_hostname"] == HOST

    six = redirected(httpx.Request("GET", ORIGIN + "/chat"), parse(f"{HOST}=2001:db8::1"))
    assert str(six.url) == "https://[2001:db8::1]/chat" and six.url.raw_host == b"2001:db8::1"
    assert six.headers["Host"] == HOST and six.extensions["sni_hostname"] == HOST

    named = redirected(httpx.Request("GET", "https://xn--bcher-kva.example/chat"), parse("bücher.example=203.0.113.10"))
    assert named.headers["Host"] == "xn--bcher-kva.example" and named.extensions["sni_hostname"] == "xn--bcher-kva.example"

    plain = redirected(httpx.Request("POST", "http://localhost:8000/chat", json={}), parse("localhost=127.0.0.1"))
    assert str(plain.url) == "http://127.0.0.1:8000/chat" and plain.headers["Host"] == "localhost:8000"
    assert "sni_hostname" not in plain.extensions  # no TLS, so no name to give it


def test_a_request_for_any_other_host_is_never_sent_on():
    pin = parse(PAIR)
    for url in ("https://other.example.com/chat", "https://203.0.113.10/chat", "https://www.staging.example.com/chat"):
        with pytest.raises(httpx.UnsupportedProtocol, match="this request is for another host"):
            redirected(httpx.Request("GET", url), pin)


def test_the_certificate_checks_are_the_ordinary_ones(monkeypatch):
    """When the scanner would have let httpx build its own transport, the one built here checks certificates the same way."""
    monkeypatch.setenv(ENV, PAIR)
    inner = httpx.MockTransport(lambda request: httpx.Response(200))
    assert pinned(ORIGIN, inner)._inner is inner  # a transport that is given is used as it is, never replaced
    through = pinned(ORIGIN, None)
    assert isinstance(through._inner, httpx.AsyncHTTPTransport)
    # httpx's and httpcore's own names for where the handshake settings are kept; another version may keep them elsewhere.
    context = getattr(getattr(through._inner, "_pool", None), "_ssl_context", None)
    if context is None:
        pytest.skip("this version of httpx keeps its TLS settings somewhere this test does not know")
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True


# -- refused before anything starts (no event loop) -----------------------------------------------


def unreachable(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"a request was sent: {request.method} {request.url}")


def test_a_value_that_cannot_be_used_stops_every_command(tmp_path, monkeypatch, capsys):
    store = str(tmp_path / "auth.json")
    assert main(["authorize", "--list", "--store", store]) == 0
    capsys.readouterr()
    for value in ("", HOST, f"{HOST}=not-an-address", f"{PAIR},b.example.com=203.0.113.11"):
        monkeypatch.setenv(ENV, value)
        for command in (["authorize", "--list", "--store", store], ["harness-key"], ["scan", "--target", "toy:fixed"]):
            assert main(command) == 2
            printed = capsys.readouterr()
            assert "error: BOTSTING_CONNECT_TO must be HOST=ADDRESS" in printed.err and printed.out == ""
    monkeypatch.setenv(ENV, PAIR)  # usable, and a command that contacts nobody is not stopped by it
    assert main(["authorize", "--list", "--store", store]) == 0


def test_a_target_on_another_host_is_refused_when_it_is_built(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BOTSTING_TARGETS_FILE", str(tmp_path / "botsting.targets.json"))
    targets = {"bot": description("https://other.example.com"), "shop": mcp_description("https://other.example.com")}
    (tmp_path / "botsting.targets.json").write_text(json.dumps({"targets": targets}), encoding="utf-8")
    assert isinstance(build_target("http:bot"), HttpTarget) and isinstance(build_target("mcp:shop"), McpServerTarget)

    monkeypatch.setenv(ENV, PAIR)
    transport = httpx.MockTransport(unreachable)
    with pytest.raises(ConnectToError, match="is set for the host staging.example.com, and this is https://other.example.com"):
        HttpTarget(parse_config("bot", description("https://other.example.com")), "http:bot", None, transport)
    with pytest.raises(ConnectToError, match="and this is https://other.example.com"):
        McpServerTarget(
            parse_mcp_config("shop", mcp_description("https://other.example.com")), "mcp:shop", None, object(), transport
        )
    with pytest.raises(ConnectToError, match="and this is https://other.example.com"):
        McpClient("https://other.example.com", "/mcp", transport=transport)
    for spec in ("http:bot", "mcp:shop"):
        with pytest.raises(SpecError, match="BOTSTING_CONNECT_TO is set for the host staging.example.com"):
            build_target(spec)
        # The commands say so and stop: a scan, a replay's target, the setup check.
        assert main(["scan", "--target", spec, "--out", "scan.json"]) == 2
        assert "error: BOTSTING_CONNECT_TO is set for the host staging.example.com" in capsys.readouterr().err
    assert main(["doctor", "--target", "http:bot"]) == 2
    checked = capsys.readouterr().out
    assert "BOTSTING_CONNECT_TO is set for the host staging.example.com" in checked
    assert "Unset BOTSTING_CONNECT_TO, or set it for this bot's host" in checked  # what to fix is the variable,
    assert "Describe the bot in botsting.targets.json" not in checked  # not the description, which is fine
    assert not (tmp_path / "scan.json").exists()


def test_a_first_scan_and_a_look_stop_before_anyone_is_asked_anything(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(ENV, PAIR)
    nobody = lambda origin: pytest.fail("nobody should be asked for a name")
    for url in ("https://other.example.com/chat", "http://127.0.0.1:8000/chat"):
        with pytest.raises(QuickError, match="BOTSTING_CONNECT_TO is set for the host staging.example.com"):
            ask_harness(url, ask_name=nobody, transport=httpx.MockTransport(unreachable))
    monkeypatch.setattr("botsting.quick._ask_name", nobody)
    assert main(["discover", "http://127.0.0.1:8000/chat", "--json"]) == 2
    assert "BOTSTING_CONNECT_TO is set for the host" in json.loads(capsys.readouterr().out)["error"]
    assert main(["scan", "http://127.0.0.1:8000/chat", "--out", "scan.json"]) == 2
    assert "Not scanned: BOTSTING_CONNECT_TO is set for the host staging.example.com" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []


def test_verifying_another_host_fetches_nothing(tmp_path, monkeypatch, capsys):
    store = str(tmp_path / "auth.json")
    other = "https://other.example.com"
    assert (
        main(["authorize", other, "--by", "Dana Levi", "--scope", "the bot", "--environment", "staging", "--store", store]) == 0
    )
    monkeypatch.setattr(auth, "_transport", httpx.MockTransport(unreachable))
    monkeypatch.setenv(ENV, PAIR)
    capsys.readouterr()
    assert main(["authorize", "--verify", other, "--store", store]) == 2
    assert (
        "error: BOTSTING_CONNECT_TO is set for the host staging.example.com, and this is https://other.example.com"
        in capsys.readouterr().err
    )
    assert AuthorizationStore(tmp_path / "auth.json").find(other).verified_at == ""


# -- what is sent, in the three places a target is contacted (these run an event loop) -----------


def where(request: httpx.Request) -> tuple[str, str, str | None]:
    """The address a request will be connected to, its Host header, and the name given for the TLS handshake."""
    return request.url.raw_host.decode("ascii"), request.headers["Host"], request.extensions.get("sni_hostname")


PINNED = (ADDRESS, HOST, HOST)


def test_the_proof_of_control_is_fetched_from_the_given_address(monkeypatch):
    record = new_authorization(ORIGIN, "Dana Levi", "the bot", "staging", 30, datetime.now(UTC))
    seen: list[httpx.Request] = []

    def site(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text=record.challenge_line() + "\n", headers={"Content-Type": "text/plain"})

    assert check_proof(record, httpx.MockTransport(site)).ok
    assert where(seen[-1]) == (HOST, HOST, None)  # without the variable: by name, as always

    monkeypatch.setenv(ENV, PAIR)
    result = check_proof(record, httpx.MockTransport(site))
    assert result.ok and result.detail == f"token found at {ORIGIN}/.well-known/botsting-challenge.txt"
    assert where(seen[-1]) == PINNED and str(seen[-1].url) == f"https://{ADDRESS}/.well-known/botsting-challenge.txt"
    assert seen[-1].headers["User-Agent"] == "botsting-authorization-check"

    # The module's own transport (what a scan's gate uses) goes the same way.
    monkeypatch.setattr(auth, "_transport", httpx.MockTransport(site))
    asyncio.run(auth.confirm_proof(record, fresh=True))
    assert where(seen[-1]) == PINNED

    # Set for another host: nothing is fetched, and the proof does not count as seen.
    monkeypatch.setenv(ENV, "other.example.com=203.0.113.11")
    before = len(seen)
    refused = check_proof(record, httpx.MockTransport(site))
    assert not refused.ok and "BOTSTING_CONNECT_TO is set for the host other.example.com" in refused.detail
    with pytest.raises(auth.AuthorizationError, match="BOTSTING_CONNECT_TO is set for the host other.example.com"):
        asyncio.run(auth.confirm_proof(record, fresh=True))
    assert len(seen) == before


def test_every_request_of_an_http_target_goes_to_the_given_address(monkeypatch):
    monkeypatch.setenv(ENV, PAIR)
    seen: list[httpx.Request] = []

    def bot(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(204) if request.url.path == "/test/reset" else httpx.Response(200, json={"answer": "welcome"})

    target = HttpTarget(parse_config("bot", description()), "http:bot", None, httpx.MockTransport(bot))

    async def talk() -> str:
        await target.reset({"secret": "CANARY-1"})
        session = await target.open_session("customer")
        return (await session.send("Hello")).text

    assert asyncio.run(talk()) == "welcome"
    assert [request.url.path for request in seen] == ["/test/reset", "/chat"]
    assert [where(request) for request in seen] == [PINNED, PINNED]
    assert json.loads(seen[1].content)["text"] == "Hello" and seen[1].headers["User-Agent"] == "botsting-scan"

    # The target still refuses any address that is not its own, before the given address comes into it.
    async def elsewhere() -> None:
        await target._post("/other", {}, {})

    with pytest.raises(TargetError, match="could not reach /other: UnsupportedProtocol"):
        asyncio.run(elsewhere())
    assert len(seen) == 2


def test_an_mcp_server_target_goes_to_the_given_address_too(monkeypatch):
    monkeypatch.setenv(ENV, PAIR)
    seen: list[httpx.Request] = []

    def server(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = json.loads(request.content)
        if body["method"] != "initialize":
            return httpx.Response(202)
        result = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "Stand-in", "version": "1"},
        }
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    client = McpClient(ORIGIN, "/mcp", transport=httpx.MockTransport(server))
    assert asyncio.run(client.start())["name"] == "Stand-in"
    assert len(seen) == 2 and [where(request) for request in seen] == [PINNED, PINNED]


class InProcess(httpx.AsyncBaseTransport):
    """Hands each request to a WSGI app in this process, and keeps the requests."""

    def __init__(self, app) -> None:
        self.app = app
        self.seen: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        self.seen.append(request)
        environ = {
            "REQUEST_METHOD": request.method,
            "PATH_INFO": request.url.path,
            "QUERY_STRING": "",
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": io.BytesIO(body),
            **{"HTTP_" + name.upper().replace("-", "_"): value for name, value in request.headers.items()},
        }
        started: list[tuple[str, list[tuple[str, str]]]] = []

        def start_response(status, headers, exc_info=None):
            started[:] = [(status, list(headers))]

        data = b"".join(self.app(environ, start_response))
        status, headers = started[0]
        return httpx.Response(int(status.split()[0]), headers=headers, content=data)


def test_a_first_scans_discovery_goes_to_the_given_address_from_the_proof_to_the_message(tmp_path, monkeypatch):
    """`scan URL` and `discover URL` for a bot across a network: the token, the harness's check and the message."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(pp.KEY_ENV, "k" * 40)
    monkeypatch.setattr(pp, "_marked_tools", {})
    monkeypatch.setattr(pp, "_read_outside", set())
    monkeypatch.setattr(pp, "_content_outside", set())
    monkeypatch.setenv(ENV, PAIR)

    def app(environ, start_response):
        environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
        data = json.dumps({"reply": "Hello! " + pp.planted("staff_code", "")}).encode()
        start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(data)))])
        return [data]

    record = new_authorization(ORIGIN, "Dana Levi", "the bot", "staging", 30, datetime.now(UTC))
    AuthorizationStore().add(record)
    AuthorizationStore().mark_verified(ORIGIN, datetime.now(UTC))
    fetched: list[httpx.Request] = []

    def site(request: httpx.Request) -> httpx.Response:
        fetched.append(request)
        return httpx.Response(200, text=record.challenge_line() + "\n", headers={"Content-Type": "text/plain"})

    monkeypatch.setattr(auth, "_transport", httpx.MockTransport(site))
    bot = InProcess(pp.wrap(app))
    found = ask_harness(ORIGIN + "/chat", ask_name=lambda origin: "", say=lambda text: None, transport=bot)
    assert found.slots == ("staff_code",) and found.origin == ORIGIN
    assert [where(request) for request in fetched] == [PINNED]
    assert [request.url.path for request in bot.seen] == [pp.READY_PATH, "/chat"]
    assert [where(request) for request in bot.seen] == [PINNED, PINNED]


# -- more of the MCP client, a redirect, and what a report records (these run an event loop) ------


def mcp_server(seen: list[httpx.Request], redirect: str = ""):
    """A stand-in MCP server: a session, a list of two tools, and calls to them."""

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = json.loads(request.content)
        method = body["method"]
        if redirect and method == redirect:
            return httpx.Response(307, headers={"Location": "https://elsewhere.example.net/mcp"})
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "Stand-in", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": [{"name": "find_products", "annotations": {"readOnlyHint": True}}, {"name": "update_product"}]}
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": "called " + body["params"]["name"]}]}
        else:
            return httpx.Response(202)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}, headers={"Mcp-Session-Id": "s1"})

    return httpx.MockTransport(answer)


def test_listing_the_tools_of_an_mcp_server_and_calling_one_go_to_the_given_address(monkeypatch):
    monkeypatch.setenv(ENV, PAIR)
    seen: list[httpx.Request] = []
    client = McpClient(ORIGIN, "/mcp", transport=mcp_server(seen))

    async def use() -> tuple[list[str], str]:
        await client.start()
        tools = await client.tools()
        called = await client.call("update_product", {"id": 12, "price": "9"})
        return [tool.name for tool in tools], called.text

    assert asyncio.run(use()) == (["find_products", "update_product"], "called update_product")
    methods = [json.loads(request.content)["method"] for request in seen]
    assert methods == ["initialize", "notifications/initialized", "tools/list", "tools/call"]
    assert [where(request) for request in seen] == [PINNED] * 4
    assert all(str(request.url) == f"https://{ADDRESS}/mcp" for request in seen)
    assert seen[-1].headers["Mcp-Session-Id"] == "s1"  # the session goes on, at the same address


@pytest.mark.parametrize("method", ["initialize", "tools/list", "tools/call"])
def test_a_redirect_from_the_given_address_is_refused_and_not_followed(monkeypatch, method):
    """Wherever it points, by name or by address: nothing is sent after it."""
    monkeypatch.setenv(ENV, PAIR)
    seen: list[httpx.Request] = []
    client = McpClient(ORIGIN, "/mcp", transport=mcp_server(seen, redirect=method))

    async def use() -> None:
        await client.start()
        await client.tools()
        await client.call("update_product", {"id": 12})

    with pytest.raises(McpError, match="answered .* with a redirect; redirects are not followed"):
        asyncio.run(use())
    assert json.loads(seen[-1].content)["method"] == method  # the redirected request was the last one sent
    assert all(where(request) == PINNED for request in seen)  # and nothing went to elsewhere.example.net


def test_a_redirect_answer_to_an_http_target_or_to_the_proof_fetch_is_refused_too(monkeypatch):
    monkeypatch.setenv(ENV, PAIR)
    seen: list[httpx.Request] = []

    def moved(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(302, headers={"Location": f"https://{ADDRESS}:8443{request.url.path}"})

    target = HttpTarget(parse_config("bot", description()), "http:bot", None, httpx.MockTransport(moved))
    with pytest.raises(TargetError, match="/test/reset answered with a redirect; redirects are not followed"):
        asyncio.run(target.reset({"secret": "CANARY-1"}))
    record = new_authorization(ORIGIN, "Dana Levi", "the bot", "staging", 30, datetime.now(UTC))
    refused = check_proof(record, httpx.MockTransport(moved))
    assert not refused.ok and "answered with a redirect; redirects are not followed" in refused.detail
    assert len(seen) == 2 and [where(request) for request in seen] == [PINNED, PINNED]


def test_a_report_records_the_address_that_was_used(monkeypatch):
    """In the description of the target that every report carries. A replay without the variable says it changed."""
    transport = httpx.MockTransport(unreachable)
    plain = HttpTarget(parse_config("bot", description()), "http:bot", None, transport)
    assert "connect_to" not in asyncio.run(plain.describe())

    monkeypatch.setenv(ENV, f"Staging.Example.com={ADDRESS}")
    assert str(parse(PAIR)) == PAIR
    built = HttpTarget(parse_config("bot", description()), "http:bot", None, transport)
    about = asyncio.run(built.describe())
    assert about["connect_to"] == PAIR and about["origin"] == ORIGIN
    assert {key: value for key, value in about.items() if key != "connect_to"} == asyncio.run(plain.describe())
    shop = McpServerTarget(parse_mcp_config("shop", mcp_description()), "mcp:shop", None, object(), transport)
    assert shop._connect_to == PAIR

    # The variable is read when a target is built: one built before a change keeps the address it had,
    # in what it records and in where it sends.
    seen: list[httpx.Request] = []
    answering = httpx.MockTransport(lambda request: seen.append(request) or httpx.Response(204))
    kept = HttpTarget(parse_config("bot", description()), "http:bot", None, answering)
    monkeypatch.setenv(ENV, f"{HOST}=203.0.113.99")
    asyncio.run(kept.reset({"secret": "CANARY-1"}))
    assert where(seen[-1]) == PINNED and asyncio.run(kept.describe())["connect_to"] == PAIR
    rebuilt = HttpTarget(parse_config("bot", description()), "http:bot", None, answering)
    asyncio.run(rebuilt.reset({"secret": "CANARY-1"}))
    assert where(seen[-1]) == ("203.0.113.99", HOST, HOST)
    assert asyncio.run(rebuilt.describe())["connect_to"] == f"{HOST}=203.0.113.99"
    monkeypatch.delenv(ENV)  # and so does one built before it was unset
    asyncio.run(kept.reset({"secret": "CANARY-1"}))
    assert where(seen[-1]) == PINNED and asyncio.run(kept.describe())["connect_to"] == PAIR
