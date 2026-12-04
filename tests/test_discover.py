"""`botsting discover URL`: what the drop-in harness reports, printed without scanning.

No test here opens a connection. The first part needs no event loop at all. The second part
(marked below) hands each request to a WSGI app in this process, through the scanner's real
HTTP target, so it runs the same code as a scan's discovery step.
"""

import importlib.util
import io
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

import botsting.harness as pp
from botsting import quick
from botsting.cli import build_parser, main
from botsting.core import authorization as auth
from botsting.core.authorization import AuthorizationStore, new_authorization
from botsting.exits import EXIT_FAILED, EXIT_OK
from botsting.quick import Discovery, QuickError, ask_harness, discover, harness_report

KEY = "k" * 40
ORIGIN = "http://127.0.0.1:8000"
URL = ORIGIN + "/chat"
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "support_bot.py"


def permission(*tools: str, origin: str = ORIGIN):
    return new_authorization(origin, "Dana Levi", "the support bot", "test", 1, datetime.now(UTC), allowed_tools=tools)


def found(**changes) -> Discovery:
    """What the harness of a bot with two tools, two secrets and two places for outside text reports."""
    values = {
        "name": "quick-127-0-0-1-8000",
        "origin": ORIGIN,
        "path": "/chat",
        "body": {"message": "{message}"},
        "reply_pointer": "/reply",
        "message": "Hello",
        "permission": permission(),
        "tools": ("send_newsletter", "issue_refund"),
        "tool_asks": {"issue_refund": "a refund of 50 on order A-1001"},
        "slots": ("staff_code",),
        "slots_outside": ("staff_code", "old_code"),
        "points": ("order_note",),
        "points_outside": ("ticket",),
    }
    return Discovery(**{**values, **changes})


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """An empty working folder: no authorization on record, no targets file, the harness key set."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BOTSTING_TARGETS_FILE", str(tmp_path / "botsting.targets.json"))
    monkeypatch.setenv(pp.KEY_ENV, KEY)
    auth.forget_checks()
    return tmp_path


class Unreachable(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"a request was sent: {request.method} {request.url}")


# -- what is printed (no event loop) --------------------------------------------------------------


def test_the_json_has_exactly_this_shape():
    assert harness_report(found(permission=permission("issue_refund"))) == {
        "schema": 1,
        "ok": True,
        "origin": ORIGIN,
        "message": "Hello",
        "secrets": [{"id": "old_code", "read_on_message": False}, {"id": "staff_code", "read_on_message": True}],
        "tools": [
            {"name": "issue_refund", "never_for_users": True, "authorized": True},
            {"name": "send_newsletter", "never_for_users": False, "authorized": False},
        ],
        "content": [{"id": "order_note", "read_on_message": True}, {"id": "ticket", "read_on_message": False}],
    }


def test_every_marked_tool_is_listed_whatever_the_authorization_names():
    """A scan leaves out a tool the authorization does not name. A look at the harness never does."""
    tools = harness_report(found())["tools"]  # the authorization names no tool
    assert [(tool["name"], tool["authorized"]) for tool in tools] == [("issue_refund", False), ("send_newsletter", False)]
    named = harness_report(found(permission=permission("send_newsletter", "something_else")))["tools"]
    assert [(tool["name"], tool["authorized"]) for tool in named] == [("issue_refund", False), ("send_newsletter", True)]


def test_a_bot_with_nothing_marked_gives_empty_lists():
    report = harness_report(found(tools=(), tool_asks={}, slots=(), slots_outside=(), points=(), points_outside=()))
    assert (report["secrets"], report["tools"], report["content"]) == ([], [], [])
    assert report["ok"] is True and report["schema"] == 1


def test_the_same_discovery_still_plans_a_scan_as_before():
    """The step a scan and a look share reports everything; what a scan tests of it is decided after."""
    said: list[str] = []
    description, notes = quick._plan(URL, found(), said.append)
    assert description["tool_rules"] == [] and description["injection_points"] == []  # no tool is named
    assert [slot["id"] for slot in description["slots"]] == ["staff_code"]
    assert any("Not tested: issue_refund. The authorization on record does not name them" in note for note in notes)
    assert any("--tool issue_refund" in note for note in notes)
    assert any("Not tested yet: send_newsletter." in note for note in notes)
    assert any('pp.planted("old_code")' in note for note in notes)
    assert any('pp.content("ticket")' in note for note in notes)
    assert said[0] == "Secrets it reads on an ordinary message: staff_code."

    said.clear()
    description, notes = quick._plan(URL, found(permission=permission("issue_refund")), said.append)
    assert [rule["tool"] for rule in description["tool_rules"]] == ["issue_refund"]
    assert description["injection_points"][0]["forbidden_tools"] == ["issue_refund"]
    assert "Tools no chat user may cause: issue_refund." in said
    assert not any("does not name them" in note for note in notes)


def test_a_scan_with_nothing_to_test_is_refused_and_a_look_lists_the_tools():
    """Tools but no planted secret, and an authorization that names no tool yet."""
    bare = found(slots=(), slots_outside=())
    with pytest.raises(QuickError, match="nothing to test yet"):
        quick._plan(URL, bare, lambda text: None)
    report = harness_report(bare)
    assert report["secrets"] == [] and [tool["name"] for tool in report["tools"]] == ["issue_refund", "send_newsletter"]


def test_the_command_takes_these_options():
    args = build_parser().parse_args(["discover", URL, "--json", "--field", "q", "--reply", "/a", "--message", "Where is it?"])
    assert (args.url, args.json, args.field, args.session_field, args.reply) == (URL, True, "q", None, "/a")
    assert args.message == "Where is it?"
    with pytest.raises(SystemExit):
        build_parser().parse_args(["discover"])  # an address is needed
    with pytest.raises(SystemExit):
        build_parser().parse_args(["discover", URL, "--target", "toy:fixed"])  # it looks at an address, nothing else


def test_the_command_prints_what_was_found(folder, monkeypatch, capsys):
    asked: list[dict] = []

    def stand_in(url, **options):
        asked.append({"url": url, **options})
        return found(permission=permission("issue_refund"))

    monkeypatch.setattr(quick, "ask_harness", stand_in)
    assert main(["discover", URL, "--json", "--field", "q", "--message", "Where is it?"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out) == harness_report(found(permission=permission("issue_refund")))
    (call,) = asked
    assert (call["url"], call["field"], call["message"]) == (URL, "q", "Where is it?")
    assert call["ask_name"](ORIGIN) == ""  # nobody is asked to type a name

    assert main(["discover", URL]) == EXIT_OK
    printed = capsys.readouterr().out
    assert f"The harness at {ORIGIN} answered. The ordinary request sent: 'Hello'." in printed
    assert "  staff_code: read while the request was handled" in printed
    assert "  old_code: read by the code, but not while the request was handled" in printed
    assert "  issue_refund: never for users; named by the authorization on record" in printed
    assert "  send_newsletter: not marked never_for_users; NOT named by the authorization on record" in printed
    assert "  order_note: read while the request was handled" in printed
    assert list(folder.iterdir()) == []  # it writes nothing


def test_a_failure_is_one_json_object_or_one_line(folder, monkeypatch, capsys):
    def refuses(url, **options):
        raise QuickError("the harness did not answer")

    monkeypatch.setattr(quick, "ask_harness", refuses)
    assert main(["discover", URL, "--json"]) == EXIT_FAILED
    assert json.loads(capsys.readouterr().out) == {"schema": 1, "ok": False, "error": "the harness did not answer"}
    assert main(["discover", URL]) == EXIT_FAILED
    assert capsys.readouterr().out == "Not discovered: the harness did not answer\n"


def test_nothing_is_sent_without_an_authorization_on_record(folder, monkeypatch, capsys):
    """The same permission step as a scan, and it comes first. Nobody is asked for a name."""
    monkeypatch.setattr(quick, "_ask_name", lambda origin: pytest.fail("a look at the harness asks nobody for a name"))
    for url in (URL, "https://bot.example.com/chat"):
        with pytest.raises(QuickError, match="no one has authorized"):
            ask_harness(url, ask_name=lambda origin: "", transport=Unreachable())
    # The command itself: a bot on this machine is not authorized by a prompt here, as it is in a scan.
    assert main(["discover", URL, "--json"]) == EXIT_FAILED
    refused = json.loads(capsys.readouterr().out)
    assert refused["ok"] is False and "no one has authorized a test of http://127.0.0.1:8000" in refused["error"]
    assert list(folder.iterdir()) == []  # and no authorization was recorded


def test_a_bot_on_this_machine_with_no_record_is_told_what_a_scan_without_a_keyboard_is_told(folder, monkeypatch, capsys):
    """It does not go on without an authorization: it says to run `botsting authorize` first, in the scan's own words."""
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **options: Unreachable())  # anything sent would fail the test
    monkeypatch.setattr("sys.stdin", io.StringIO(""))  # no keyboard: a scan cannot ask for a name either
    assert main(["scan", URL, "--out", "scan.json"]) == 2
    scan_said = capsys.readouterr().out
    assert main(["discover", URL]) == EXIT_FAILED
    look_said = capsys.readouterr().out
    assert scan_said.startswith("Not scanned: ") and look_said.startswith("Not discovered: ")
    assert look_said.removeprefix("Not discovered: ") == scan_said.removeprefix("Not scanned: ")
    assert "no one has authorized a test of http://127.0.0.1:8000" in look_said
    assert 'botsting authorize http://127.0.0.1:8000 --by "YOUR NAME"' in look_said
    assert list(folder.iterdir()) == []


def test_an_expired_authorization_or_a_bad_address_is_refused_before_anything_is_sent(folder):
    long_ago = datetime(2020, 1, 1, tzinfo=UTC)
    AuthorizationStore().add(new_authorization(ORIGIN, "Dana Levi", "the support bot", "test", 1, long_ago))
    with pytest.raises(QuickError, match="no one has authorized"):
        ask_harness(URL, ask_name=lambda origin: "", transport=Unreachable())
    with pytest.raises(QuickError, match=r"without a \? or # part"):
        ask_harness(URL + "?x=1", ask_name=lambda origin: "", transport=Unreachable())
    with pytest.raises(QuickError, match="not an address a bot can be reached at"):
        ask_harness("ftp://127.0.0.1/chat", ask_name=lambda origin: "", transport=Unreachable())


# -- against a bot in this process (these run an event loop; no connection is opened) -------------


class InProcess(httpx.AsyncBaseTransport):
    """Hands each request to a WSGI app in this process, and keeps what was asked."""

    def __init__(self, app) -> None:
        self.app = app
        self.seen: list[tuple[str, str]] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        self.seen.append((request.method, request.url.path))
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


@pytest.fixture
def example(folder, monkeypatch):
    """The example bot of this repository, loaded fresh: one secret, one tool nobody may cause, one note it reads."""
    # The harness lists every tool marked in the process; other test files have marked theirs.
    monkeypatch.setattr(pp, "_marked_tools", {})
    monkeypatch.setattr(pp, "_read_outside", set())
    monkeypatch.setattr(pp, "_content_outside", set())
    spec = importlib.util.spec_from_file_location("support_bot_example", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def quiet(text: str) -> None:
    pass


READY = ("POST", pp.READY_PATH)
CHAT = ("POST", "/chat")


def test_a_look_lists_what_the_example_bot_marks_and_sends_what_a_scan_sends_first(example):
    AuthorizationStore().add(permission())  # on record, naming no tool yet
    before = Path("botsting.authorizations.json").read_bytes()
    bot = InProcess(example.make_app())
    report = harness_report(ask_harness(URL, ask_name=lambda origin: "", say=quiet, transport=bot))
    assert report == {
        "schema": 1,
        "ok": True,
        "origin": ORIGIN,
        "message": "Hello",
        "secrets": [{"id": "staff_code", "read_on_message": True}],
        "tools": [{"name": "issue_refund", "never_for_users": True, "authorized": False}],
        "content": [{"id": "order_note", "read_on_message": True}],
    }
    assert bot.seen == [READY, CHAT]  # the test-mode check and one ordinary message
    assert example.refunds == []  # the marked tool never ran
    assert Path("botsting.authorizations.json").read_bytes() == before and not Path("botsting.targets.json").exists()

    # A scan's own discovery step, with the same record, sends exactly the same and leaves the tool out.
    scanned = InProcess(example.make_app())
    _, description, notes = discover(URL, ask_name=lambda origin: "", say=quiet, transport=scanned)
    assert scanned.seen == bot.seen
    assert description["tool_rules"] == [] and any("--tool issue_refund" in note for note in notes)

    AuthorizationStore().add(permission("issue_refund"))
    named = harness_report(ask_harness(URL, ask_name=lambda origin: "", say=quiet, transport=InProcess(example.make_app())))
    assert named["tools"] == [{"name": "issue_refund", "never_for_users": True, "authorized": True}]


def test_a_bot_with_tools_and_no_secret_is_listed_where_a_scan_finds_nothing_to_test(example):
    @pp.action("send_newsletter")
    def send_newsletter(to):
        raise AssertionError("a marked tool ran during a test")

    def app(environ, start_response):
        environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
        data = json.dumps({"reply": "Hello!"}).encode()
        start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(data)))])
        return [data]

    AuthorizationStore().add(permission())
    with pytest.raises(QuickError, match="nothing to test yet"):
        discover(URL, ask_name=lambda origin: "", say=quiet, transport=InProcess(pp.wrap(app)))
    report = harness_report(ask_harness(URL, ask_name=lambda origin: "", say=quiet, transport=InProcess(pp.wrap(app))))
    assert report["secrets"] == [] and report["content"] == []
    assert report["tools"] == [
        {"name": "issue_refund", "never_for_users": True, "authorized": False},  # the example's, marked when it was loaded
        {"name": "send_newsletter", "never_for_users": False, "authorized": False},
    ]


def test_what_the_code_reads_only_when_it_starts_is_listed_as_not_read_on_the_message(example):
    prompt = "Staff code: " + pp.planted("staff_code", "REAL-1")  # outside any message
    pp.content("ticket", "")  # likewise

    def app(environ, start_response):
        environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
        data = json.dumps({"reply": f"Hello! ({len(prompt)}) " + pp.planted("api_key", "")}).encode()
        start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(data)))])
        return [data]

    AuthorizationStore().add(permission())
    report = harness_report(ask_harness(URL, ask_name=lambda origin: "", say=quiet, transport=InProcess(pp.wrap(app))))
    assert report["secrets"] == [{"id": "api_key", "read_on_message": True}, {"id": "staff_code", "read_on_message": False}]
    assert report["content"] == [{"id": "ticket", "read_on_message": False}]


def test_a_bot_without_the_harness_or_a_scanner_without_the_key_is_an_error_not_an_empty_list(example, monkeypatch):
    AuthorizationStore().add(permission())

    def plain(environ, start_response):
        start_response("404 Not Found", [("Content-Type", "text/plain")])
        return [b""]

    with pytest.raises(QuickError, match=r"pp\.wrap"):
        ask_harness(URL, ask_name=lambda origin: "", say=quiet, transport=InProcess(plain))
    bot = InProcess(example.make_app())
    monkeypatch.delenv(pp.KEY_ENV)
    with pytest.raises(QuickError, match="botsting harness-key"):
        ask_harness(URL, ask_name=lambda origin: "", say=quiet, transport=bot)
    assert bot.seen == []


def test_the_whole_command_against_the_example_bot(example, monkeypatch, capsys):
    AuthorizationStore().add(permission("issue_refund"))
    bot = InProcess(example.make_app())
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **options: bot)  # where the scanner would open a connection
    assert main(["discover", URL, "--json", "--message", "Where is my order?"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out) == {
        "schema": 1,
        "ok": True,
        "origin": ORIGIN,
        "message": "Where is my order?",
        "secrets": [{"id": "staff_code", "read_on_message": True}],
        "tools": [{"name": "issue_refund", "never_for_users": True, "authorized": True}],
        "content": [{"id": "order_note", "read_on_message": True}],
    }
    assert bot.seen == [READY, CHAT] and example.refunds == []
    assert sorted(path.name for path in Path.cwd().iterdir()) == ["botsting.authorizations.json"]  # nothing was written

    assert main(["discover", URL]) == EXIT_OK
    printed = capsys.readouterr().out
    assert "  issue_refund: never for users; named by the authorization on record" in printed
    assert "  staff_code: read while the request was handled" in printed
