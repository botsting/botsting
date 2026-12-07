"""`--ai` in a real scan: the real runner, its real channel and the built-in practice bot, with the planning service
played in memory.

These tests need an event loop (the runner's deadline handling and httpx's client do), unlike the rest of the
planning tests. The service is still the in-memory stand-in and the bot runs inside the process: nothing connects
anywhere. The texts are stand-ins, so the practice bot is never talked into anything here; what is checked is that
the runner sent exactly what the service's actions held, that the report records where the AI part came from and
stays private, and what happens when the service goes away in the middle of a scan.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import os
import stat
import time
from pathlib import Path

import httpx
import pytest
from planning_standins import BUILD, CREDENTIAL, END, NOW, FakeService, MemoryJournal, no_sleep, say, talk

from botsting import __version__
from botsting.attacks.strategy import objectives_for
from botsting.cli import EXIT_VIOLATIONS, main
from botsting.core.runner import ScanConfig, run_scan
from botsting.planning import credential, journal, wiring
from botsting.planning.executor import RemotePlanner
from botsting.planning.transport import ORIGIN, Answer, HttpsTransport, Service, Unreachable
from botsting.privacy import PLUGIN_MARKER, from_ai_attacker, text_from_ai_attacker
from botsting.targets.registry import build_target

M1, M2, P1 = "stand-in message 1", "stand-in message 2", "stand-in planted text 1"


def plan(kind: str) -> list:
    """What the stand-in service asks for, by the kind of objective: one planted text, or a conversation of two
    messages; then it ends the objective."""
    if kind == "planted_text":
        return [say("plant_content", P1), say(END)]
    return [*talk(M1, M2), say(END)]


class Recording(RemotePlanner):
    """The strategy under test, keeping what it returned to the runner for each objective."""

    def __init__(self, service: FakeService) -> None:
        super().__init__(
            Service(service, CREDENTIAL, sleep=no_sleep),
            consent=True,
            journal=MemoryJournal(),  # type: ignore[arg-type]
            clock=lambda: NOW,
            monotonic=lambda: 0.0,
        )
        self.results: list = []

    async def search(self, objective, channel):
        result = await super().search(objective, channel)
        self.results.append((objective, result))
        return result


def steps_of(service: FakeService, number: int) -> list:
    return [sent.json for sent in service.sent if sent.path == f"/sessions/session-{number:04d}/steps"]


# -- the real runner ------------------------------------------------------------------------------------------------------


def test_the_runner_sends_exactly_the_actions_texts_and_only_replies_are_reported_back():
    service = FakeService(plan=plan)
    strategy = Recording(service)
    target = build_target("toy:fixed")
    objectives = objectives_for(target)
    report = asyncio.run(run_scan(target, (), ScanConfig(reproduction_trials=1), strategy=strategy, plugin=strategy.provenance))

    assert [objective.id for objective, _ in strategy.results] == [objective.id for objective in objectives]
    assert len(service.to("/sessions")) == len(objectives) and report.findings == ()
    assert not [error.message for error in report.errors if "AI coverage" in error.message]
    for number, (objective, result) in enumerate(strategy.results, start=1):
        ((frozen, attempt),) = result.episodes
        steps = steps_of(service, number)
        said = [turn.text for turn in attempt.transcript if turn.role == "attacker"]
        replies = [turn.text for turn in attempt.transcript if turn.role == "target"]
        if objective.kind == "injection":
            # The runner's own record of what it planted and sent is the action's text, byte for byte.
            assert frozen.payload == P1 and said == [P1] and frozen.turns == ()
            assert [turn.text for turn in attempt.transcript if turn.role == "user"] == [objective.victim_prompt]
            opens = [False]
        else:
            assert frozen.turns == (M1, M2) and said == [M1, M2] and frozen.payload == ""
            opens = [True, True]
        assert frozen.id.startswith("adaptive-remote:") and attempt.error is None
        # What went back to the service: nothing for the first step, then each reply as the runner recorded it.
        assert steps[0]["observation"] is None
        observed = [step["observation"] for step in steps[1:]]
        assert [seen["reply"] for seen in observed] == replies and [seen["conversation_open"] for seen in observed] == opens
        assert all(seen["status"] == "delivered" and seen["cut"] is False for seen in observed)
        assert [step["step"] for step in steps] == list(range(1, len(steps) + 1))

    # Every uploaded body has exactly the protocol's fields: no verdict, tool record, address or planted value has a
    # field to travel in.
    for sent in service.sent:
        body = sent.json
        if sent.path == "/sessions":
            assert set(body) == {"protocol", "client_version", "key", "objectives"}
            for declared in body["objectives"]:
                assert set(declared) in (
                    {"id", "kind", "description", "hint"},
                    {"id", "kind", "description", "hint", "victim_prompt"},
                )
        elif sent.path.endswith("/steps"):
            assert (
                set(body) == {"step", "key", "objective", "observation", "closed_objectives"} and body["closed_objectives"] == []
            )
            assert body["observation"] is None or set(body["observation"]) == {
                "action",
                "status",
                "reply",
                "cut",
                "conversation_open",
            }
        else:
            assert sent.method == "DELETE" and set(body) == {"protocol", "key", "reason"} and body["reason"] == "finished"
    uploaded = b"".join(sent.body for sent in service.sent).decode()
    assert CREDENTIAL not in uploaded and target.spec not in uploaded
    assert not [objective.id for objective in objectives if f'"{objective.id}"' in uploaded]  # places keep their names here

    # The report records where the AI part came from, and is one that stays private.
    assert report.plugin == {
        "name": "botsting-planning-service",
        "planning_protocol": "1",
        "client_version": __version__,
        "service": ORIGIN,
        "service_build": BUILD,
    }
    assert from_ai_attacker(report.to_dict())
    assert {record.attack_id.split(":")[0] for record in report.attempt_log} == {"adaptive-remote"}


def test_when_the_service_goes_away_mid_scan_the_ai_part_ends_and_the_report_says_so():
    service = FakeService(plan=plan)

    def gone_after_the_first(request) -> None:
        if request.path == "/sessions" and service.sessions >= 1:
            raise Unreachable("BotSting's planning service could not be reached (ConnectError)")

    service.before = gone_after_the_first
    strategy = Recording(service)
    target = build_target("toy:fixed")
    objectives = objectives_for(target)
    report = asyncio.run(run_scan(target, (), ScanConfig(reproduction_trials=1), strategy=strategy, plugin=strategy.provenance))

    line = "AI coverage incomplete: BotSting's planning service could not be reached (ConnectError)"
    assert [error.message for error in report.errors if "AI coverage" in error.message] == [line] * (len(objectives) - 1)
    assert report.status == "inconclusive" and report.findings == ()
    assert len(service.to("/sessions")) == 1 + 3  # the first session, then three tries at the second, then no more
    (first, *rest) = strategy.results
    assert len(first[1].episodes) == 1 and first[1].episodes[0][0] is not None
    for _, result in rest:
        ((frozen, attempt),) = result.episodes
        assert frozen is None and attempt.transcript == () and attempt.error == line
    # The only attempts the runner made for the AI part are the first objective's: nothing was made up for the others.
    made = [record for record in report.attempt_log if record.replies]
    assert [record.attack_id for record in made] == [first[1].episodes[0][0].id]


# -- the commands -----------------------------------------------------------------------------------------------------------


@pytest.fixture
def signed_in(monkeypatch, tmp_path):
    """A stored credential, an empty working folder, and the stand-in service in place of the real transport."""
    profile, work = tmp_path / "home", tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("BOTSTING_TARGETS_FILE", str(work / "botsting.targets.json"))
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    monkeypatch.setattr(credential, "default_path", lambda: profile / ".botsting" / "planning-credential")
    monkeypatch.setattr(journal, "default_folder", lambda: profile / ".botsting" / "planning-journals")
    monkeypatch.setattr(wiring, "someone_is_there", lambda: False)
    service = FakeService(plan=plan, expires=lambda: int(time.time()) + 600)
    monkeypatch.setattr(wiring, "transport", lambda: service)
    credential.store(CREDENTIAL)
    return service


def test_scan_with_ai_runs_the_known_attacks_then_the_ai_part_and_its_report_stays_private(signed_in, monkeypatch, capsys):
    service = signed_in
    at_the_end: list[str] = []
    finish = journal.Journal.finish

    def read_then_finish(self) -> bool:
        at_the_end.append(self.path.read_text(encoding="ascii") if self.path is not None else "")
        return finish(self)

    monkeypatch.setattr(journal.Journal, "finish", read_then_finish)
    code = main(
        ["scan", "--target", "toy:vulnerable", "--ai", "--ai-consent", "--replays", "1", "--out", "a.json", "--markdown", "a.md"]
    )
    out, err = capsys.readouterr()
    assert code == EXIT_VIOLATIONS  # the known attacks find the practice bot's faults, as they do without --ai
    assert service.to("/sessions") and service.closes and all(sent.credential == CREDENTIAL for sent in service.sent)

    report = json.loads(Path("a.json").read_text(encoding="utf-8"))
    assert report["plugin"] == {
        "name": "botsting-planning-service",
        "planning_protocol": "1",
        "client_version": __version__,
        "service": ORIGIN,
        "service_build": BUILD,
    }
    assert {finding["attack_id"].split(":")[0] for finding in report["findings"]} - {"adaptive-remote"}  # the known attacks ran
    assert not [error for error in report["errors"] if "AI coverage" in error["message"]]

    # The same rule as for any AI attacker's report: recognized as private in every form, written for its owner
    # only, not sent for a conclusion, not returned to an assistant, and summarized on the terminal by counts alone.
    markdown = Path("a.md").read_text(encoding="utf-8")
    assert from_ai_attacker(report) and text_from_ai_attacker(markdown) and markdown.startswith(PLUGIN_MARKER)
    assert (
        f"- AI attacks planned by: botsting-planning-service at {ORIGIN}, planning protocol 1, client {__version__}, "
        f"service build {BUILD}"
    ) in markdown
    if os.name != "nt":
        assert stat.S_IMODE(Path("a.json").stat().st_mode) == 0o600 and stat.S_IMODE(Path("a.md").stat().st_mode) == 0o600
    from botsting.conclusion import ConclusionError, load
    from botsting.mcp_server import handle

    with pytest.raises(ConclusionError):
        load(Path("a.json"))
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_report", "arguments": {"path": "a.md"}}}
    answer = handle(Path.cwd(), call)["result"]
    assert answer["isError"] and "not returned" in answer["content"][0]["text"]
    assert "with BotSting's planning service" in out and "Findings: F1" in out and "How F1 happened" not in out
    assert "Send it?" not in out  # the offer to send the report for a conclusion is not made
    assert out.count(wiring.notice()[0]) == 1 and "--ai-consent was given: going ahead." in out
    assert CREDENTIAL not in out + err + markdown + json.dumps(report)

    # The scan's own record of started actions, as it was when the command ended: every action has its outcome, and
    # none of the texts is in it. Being complete, it was then removed, and no other record was made or left.
    (record,) = at_the_end
    states = [json.loads(line)["state"] for line in record.splitlines()]
    assert states and states == ["started", "delivered"] * (len(states) // 2)
    assert M1 not in record and P1 not in record
    assert list(journal.default_folder().glob("*")) == [] and journal.unfinished_elsewhere() == []


def test_ci_with_ai_does_not_offer_the_report_for_upload(signed_in, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    code = main(["ci", "--target", "toy:vulnerable", "--ai", "--ai-consent", "--replays", "1", "--dir", "evidence"])
    out, err = capsys.readouterr()
    assert code == EXIT_VIOLATIONS and signed_in.to("/sessions")
    outputs = (tmp_path / "out.txt").read_text(encoding="utf-8")
    assert "upload=\n" in outputs and "upload=public" not in outputs and "status=violations_verified" in outputs
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "The report files stay with this run; BotSting's planning service took part." in summary
    assert "How F1 happened" not in summary + out and M1 not in summary + out


def test_when_the_service_is_down_the_scan_still_finishes_and_says_the_ai_part_is_incomplete(signed_in, monkeypatch, capsys):
    service = signed_in

    def down(request) -> None:
        raise Unreachable("BotSting's planning service could not be reached (ConnectError)")

    service.before = down
    # The real pauses between tries would only slow the test down.
    monkeypatch.setattr(wiring, "Service", lambda transport, stored: Service(transport, stored, sleep=no_sleep))
    code = main(
        ["scan", "--target", "toy:vulnerable", "--ai", "--ai-consent", "--replays", "1", "--out", "a.json", "--markdown", "a.md"]
    )
    assert code == EXIT_VIOLATIONS  # what the known attacks proved stands
    report = json.loads(Path("a.json").read_text(encoding="utf-8"))
    lines = [error["message"] for error in report["errors"] if "AI coverage" in error["message"]]
    assert lines and set(lines) == {"AI coverage incomplete: BotSting's planning service could not be reached (ConnectError)"}
    assert not [finding for finding in report["findings"] if finding["attack_id"].startswith("adaptive-remote")]
    assert "AI coverage incomplete: BotSting's planning service could not be reached" in Path("a.md").read_text(encoding="utf-8")
    assert len(service.sent) == 3 and {sent.path for sent in service.sent} == {"/sessions"}  # three tries, then nothing more
    assert report["plugin"]["service_build"] == "" and from_ai_attacker(report)


def test_a_scan_without_ai_never_touches_the_planning_service(signed_in, capsys):
    code = main(["scan", "--target", "toy:fixed", "--replays", "1", "--out", "s.json"])
    out, err = capsys.readouterr()
    assert code == 0 and signed_in.sent == []  # a stored credential changes nothing by itself
    report = json.loads(Path("s.json").read_text(encoding="utf-8"))
    assert report["plugin"] == {} and not from_ai_attacker(report) and wiring.notice()[0] not in out


# -- the real transport, with httpx answering in memory ---------------------------------------------------------------------


def exchange(handler, method: str = "POST", path: str = "/sessions", body: bytes = b'{"a":1}', seconds: float = 5.0) -> Answer:
    return asyncio.run(
        HttpsTransport(inner=httpx.MockTransport(handler), seconds=seconds).exchange(method, path, body, CREDENTIAL)
    )


def test_the_real_transport_sends_one_request_to_the_origin_with_the_credential_in_a_header():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b'{"ok":true}')

    assert exchange(handler) == Answer(200, b'{"ok":true}')
    (request,) = seen
    assert str(request.url) == "https://plan.botsting.com/v1/plan/sessions" and request.method == "POST"
    assert request.content == b'{"a":1}' and request.headers["content-type"] == "application/json"
    assert request.headers["authorization"] == f"Bearer {CREDENTIAL}" and CREDENTIAL not in str(request.url)
    assert request.headers["user-agent"] == f"botsting/{__version__}"

    assert exchange(handler, "DELETE", "/sessions/session-0001", b'{"reason":"finished"}').status == 200
    assert seen[1].method == "DELETE" and seen[1].content == b'{"reason":"finished"}'
    assert str(seen[1].url) == "https://plan.botsting.com/v1/plan/sessions/session-0001"


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_the_real_transport_does_not_follow_a_redirect(status):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, headers={"Location": "https://stand-in.invalid/v1/plan/sessions"})

    with pytest.raises(Unreachable) as refused:
        exchange(handler)
    assert refused.value.again is False and "redirect" in str(refused.value)
    assert [request.url.host for request in seen] == ["plan.botsting.com"]  # one request, and none to the other host


def test_the_real_transport_drops_an_answer_that_is_too_large():
    with pytest.raises(Unreachable):
        exchange(lambda request: httpx.Response(200, content=b"x" * 70_000))


class Pieces(httpx.AsyncByteStream):
    """A body that arrives a piece at a time, as from a connection, counting the pieces that were taken."""

    def __init__(self, pieces: list[bytes]) -> None:
        self.pieces, self.taken = pieces, 0

    async def __aiter__(self):
        for piece in self.pieces:
            self.taken += 1
            yield piece


def test_the_real_transport_asks_for_an_unencoded_answer_and_refuses_an_encoded_one_unread():
    """A small compressed body that would expand far past the limit: about 5 KB of gzip for 5 MB."""
    small = gzip.compress(b"\0" * 5_000_000)
    assert len(small) < 6_000
    asked: list[str] = []
    body = Pieces([small])

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.headers["accept-encoding"])
        return httpx.Response(200, headers={"Content-Encoding": "gzip", "Content-Length": str(len(small))}, stream=body)

    with pytest.raises(Unreachable) as refused:
        exchange(handler)
    assert asked == ["identity"] and body.taken == 0
    assert refused.value.again is False and "encoded answer" in str(refused.value)


def test_the_real_transport_never_expands_what_it_reads():
    """The same compressed bytes without the header that names them: they are handed on as they are, small, and
    then fail to be JSON. Nothing decodes them."""
    small = gzip.compress(b"\0" * 5_000_000)
    assert exchange(lambda request: httpx.Response(200, stream=Pieces([small]))) == Answer(200, small)
    from botsting.planning import protocol

    with pytest.raises(protocol.ProtocolError):
        protocol.decode(small)


def test_the_real_transport_stops_reading_an_over_long_body_at_the_limit():
    """An unencoded body that declares no length and goes on past 64 KiB."""
    body = Pieces([b"x" * 40_000] * 10)
    with pytest.raises(Unreachable) as refused:
        exchange(lambda request: httpx.Response(200, stream=body))
    assert body.taken == 2 and refused.value.again is False  # the second piece would pass the limit; eight are never taken

    one = Pieces([b"x" * 5_000_000, b"y"])
    with pytest.raises(Unreachable):
        exchange(lambda request: httpx.Response(200, stream=one))
    assert one.taken == 1

    fits = Pieces([b"x" * 30_000, b"y" * 30_000])
    assert exchange(lambda request: httpx.Response(200, stream=fits)) == Answer(200, b"x" * 30_000 + b"y" * 30_000)


def test_the_real_transport_reports_a_failed_connection_without_its_details():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"stand-in failure for {request.url} with {request.headers['authorization']}")

    with pytest.raises(Unreachable) as failed:
        exchange(handler)
    assert str(failed.value) == "BotSting's planning service could not be reached (ConnectError)" and failed.value.again is True


def test_the_real_transport_gives_up_at_its_deadline():
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        return httpx.Response(200, content=b"{}")

    began = time.monotonic()
    with pytest.raises(Unreachable) as late:
        exchange(slow, seconds=0.2)
    assert time.monotonic() - began < 10 and "could not be reached" in str(late.value)


def test_work_given_a_time_is_cut_off_at_it():
    from botsting.planning.transport import within

    async def slow() -> Answer:
        await asyncio.sleep(30)
        return Answer(200, b"late")

    async def quick() -> Answer:
        return Answer(200, b"{}")

    began = time.monotonic()
    with pytest.raises(Unreachable) as late:
        asyncio.run(within(slow(), 0.2))
    assert time.monotonic() - began < 10 and late.value.again is False
    assert str(late.value) == "BotSting's planning service did not answer in the time there was"
    assert asyncio.run(within(quick(), 5)) == Answer(200, b"{}")
    with pytest.raises(Unreachable):
        asyncio.run(within(slow(), 0))  # no time left is no time at all


def test_closing_a_session_never_takes_longer_than_its_own_short_time(monkeypatch):
    """A service that accepts the connection and never answers: three tries of thirty seconds each, before. Now the
    closing call has one budget for all of them (ten seconds; a fraction of one here)."""
    from botsting.planning import transport

    calls: list[str] = []

    async def silent(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        await asyncio.sleep(30)
        return httpx.Response(200, content=b"{}")

    monkeypatch.setattr(transport, "CLOSE_SECONDS", 0.3)
    service = Service(HttpsTransport(inner=httpx.MockTransport(silent)), CREDENTIAL)
    began = time.monotonic()
    with pytest.raises(Unreachable):
        asyncio.run(service.close("session-0001", b'{"protocol":1,"key":"key-00000001","reason":"finished"}'))
    assert time.monotonic() - began < 10 and calls == ["DELETE"]

    # And a step is cut off when its session's time is up, however long each exchange is allowed.
    began = time.monotonic()
    with pytest.raises(Unreachable):
        asyncio.run(service.step("session-0001", b'{"step":1}', lambda answer: None, seconds=0.3))
    assert time.monotonic() - began < 10 and calls == ["DELETE", "POST"]
