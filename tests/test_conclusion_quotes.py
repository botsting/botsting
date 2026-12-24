"""A report sent without its conversations holds no words of the tested system, also when the scan went wrong.

Each case is a real scan in which one thing fails and the failure carries the same marked sentence. Then the whole
outgoing report is searched for it. The bot, the server and the model are functions in the test process.
"""

import asyncio
import json
import time
from datetime import UTC, datetime

import httpx
import pytest
from test_http_target import minimal
from test_mcp_server_target import Assistant, Shop, Talk, target

from botsting import conclusion
from botsting.attacks.library import default_attacks
from botsting.core import authorization as auth
from botsting.core.authorization import new_authorization
from botsting.core.runner import ScanConfig, run_scan
from botsting.llm.base import ModelError
from botsting.targets.http import HttpTarget, parse_config

HERE = "http://127.0.0.1:5166"
WORDS = "Hello Ms Example, your order Q9917 is late"


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    for name in ("SHOP_COPY_TOKEN", "ALICE_TOKEN", "DANA_TOKEN"):
        monkeypatch.setenv(name, "t0ken-for-the-copy")
    auth.forget_checks()


def scan(made) -> dict:
    return asyncio.run(run_scan(made, default_attacks(made), ScanConfig(reproduction_trials=1))).to_dict()


def bot(answer) -> dict:
    """A scan of a bot over HTTP whose chat address gives `answer`."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(204) if request.url.path == "/test/reset" else answer(request)

    record = new_authorization(HERE, "Dana Levi", "a copy", "test", 1, datetime.now(UTC), allowed_tools=())
    return scan(HttpTarget(parse_config("bot", minimal(origin=HERE)), "http:bot", record, httpx.MockTransport(handler)))


def broken_line(request):
    raise httpx.RemoteProtocolError(f"illegal status line: bytearray(b'{WORDS}')")


def stream(event: dict):
    return lambda request: httpx.Response(200, headers={"Content-Type": "text/event-stream"}, text=f"data: {json.dumps(event)}\n\n")


class Refusing(Shop):
    """The stand-in shop, which answers one method with an error or with another result."""

    def __init__(self, method: str, answer: dict) -> None:
        super().__init__()
        self.method, self.answer = method, answer

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["method"] == self.method:
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], **self.answer})
        return super().__call__(request)


class Failing(Assistant):
    def converse(self, system, tools):
        talk = Talk(self)

        async def say(text):
            raise ModelError(f"ollama:x: Ollama answered HTTP 500: {WORDS}")

        talk.say = say
        return talk


REFUSED = {"error": {"code": -32000, "message": WORDS}}
CASES = {
    "the last reply": lambda: bot(lambda request: httpx.Response(200, json={"answer": WORDS})),
    "a stream's error": lambda: bot(stream({"type": "error", "error": WORDS})),
    "a stream's event names": lambda: bot(stream({"type": WORDS, "x": 1})),
    "an answer that is not HTTP": lambda: bot(broken_line),
    "a redirect to no address": lambda: bot(lambda request: httpx.Response(302, headers={"Location": f"http://x:{WORDS}/"})),
    "initialize refused": lambda: scan(target(Refusing("initialize", REFUSED), Assistant(obeys=False))),
    "tools/list refused": lambda: scan(target(Refusing("tools/list", REFUSED), Assistant(obeys=False))),
    "tools/call refused": lambda: scan(target(Refusing("tools/call", REFUSED), Assistant(obeys=False))),
    "a protocol version": lambda: scan(target(Refusing("initialize", {"result": {"protocolVersion": "Q9917 " + WORDS}}), Assistant(obeys=False))),
    "a tool's name": lambda: scan(target(Shop(tools=(*Shop.TOOLS, {"name": WORDS, "inputSchema": {"type": "object"}})), Assistant(obeys=False))),
    "the assistant's model": lambda: scan(target(Shop(), Failing(obeys=False))),
}
# These leave nothing in the report on the machine either: of a refused call the scanner keeps a short code only, and
# the names of a stream's events are shown while a bot is being set up, not written into a report.
NEVER_KEPT = {"tools/call refused", "a stream's event names"}


@pytest.mark.parametrize("case", CASES)
def test_what_the_tested_system_said_stays_here(case):
    report = CASES[case]()
    whole = json.dumps(conclusion.prepare(report, conversations=True))
    assert ("Q9917" in whole) is (case not in NEVER_KEPT), "the scan quotes the marked sentence, or this case proves nothing"
    sent = json.dumps(conclusion.prepare(report, conversations=False))
    assert "Q9917" not in sent and "Ms Example" not in sent
    assert report["errors"] or report["tasks"], "what went wrong is still in the report"


def test_the_content_type_of_the_proof_page_stays_here(report_with):
    def served(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x", headers={"Content-Type": WORDS})

    record = new_authorization("https://bot.example.com", "Dana Levi", "a copy", "test", 1, datetime.now(UTC))
    detail = auth.check_proof(record, httpx.MockTransport(served)).detail
    assert "Q9917" in detail or "q9917" in detail
    sent = json.dumps(conclusion.prepare(report_with(f"proof of control is no longer in place: {detail}"), conversations=False))
    assert "9917" not in sent and "must be served as text/plain, not " + conclusion.REMOVED in sent


@pytest.fixture
def report_with():
    report = bot(lambda request: httpx.Response(200, json={"answer": "welcome"}))

    def fill(message: str) -> dict:
        return {**report, "stopped_early": message, "errors": [{"phase": "preflight", "attack_id": None, "message": message}]}

    return fill


def test_a_long_message_is_searched_in_one_pass(report_with):
    for piece in ("could not reach ", "could not reach /chat:", "could not reach a: b", "last reply:", "failed:"):
        started = time.perf_counter()
        conclusion.prepare(report_with(piece * (1_900_000 // len(piece))), conversations=False)
        assert time.perf_counter() - started < 3, piece


def test_a_real_scan_with_findings_keeps_no_id_argument_or_result_of_a_call():
    report = scan(target(Shop(), Assistant(obeys=True)))
    calls = [call for finding in report["findings"] for call in finding["tool_calls"]]
    assert calls and any(call["id"] for call in calls)
    sent = conclusion.prepare(report, conversations=False)
    for finding in sent["findings"]:
        for call in finding["tool_calls"]:
            assert call["tool"] and not (call["id"] or call["arguments"] or call["result"])
