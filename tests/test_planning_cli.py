"""`--ai`, `botsting login` and `botsting logout`: the credential, the notice, the question, and the refusals.

Pure: no scan runs here and nothing connects. A scan that does run with `--ai` is in test_planning_scan.py.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from planning_standins import CREDENTIAL, drive

from botsting import __version__
from botsting.cli import EXIT_INCONCLUSIVE, build_parser, main
from botsting.exits import EXIT_FAILED, EXIT_OK
from botsting.planning import credential, journal, wiring
from botsting.planning.executor import RemotePlanner
from botsting.planning.transport import ORIGIN, Answer, Unreachable

CODE = "stand-in-invite-code"


@pytest.fixture
def home(monkeypatch, tmp_path):
    """An empty profile and an empty working folder; every target built and every transport made is recorded."""
    import botsting.cli as cli

    profile, work = tmp_path / "home", tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setattr(credential, "default_path", lambda: profile / ".botsting" / "planning-credential")
    monkeypatch.setattr(journal, "default_path", lambda: profile / ".botsting" / "planning-journal.jsonl")
    monkeypatch.setattr(wiring, "someone_is_there", lambda: False)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    seen = type("Seen", (), {"profile": profile, "work": work, "built": [], "transports": []})()
    real = cli.build_target
    monkeypatch.setattr(cli, "build_target", lambda spec: seen.built.append(spec) or real(spec))
    monkeypatch.setattr(wiring, "transport", lambda: seen.transports.append("made") or Never())
    return seen


class Never:
    """A transport no test in this file is allowed to use."""

    async def exchange(self, method, path, body, credential):
        raise AssertionError("nothing may be sent to the planning service here")


class Once:
    """A transport that gives one answer (or raises one error) and records what it was sent."""

    def __init__(self, play: object) -> None:
        self.play = play
        self.sent: list[tuple[str, str, bytes, str | None]] = []

    async def exchange(self, method, path, body, credential):
        self.sent.append((method, path, body, credential))
        if isinstance(self.play, Exception):
            raise self.play
        return self.play


def scan_arguments(*more: str):
    return build_parser().parse_args(["scan", "--target", "toy:vulnerable", *more])


# -- the options ----------------------------------------------------------------------------------------------------------


def test_ai_is_an_option_of_scan_and_ci_and_is_off_unless_given():
    for command in (["scan", "--target", "toy:fixed"], ["ci", "--target", "toy:fixed"]):
        plain = build_parser().parse_args(command)
        assert plain.ai is False and plain.ai_consent is False and plain.strategy == "static"
        asked = build_parser().parse_args([*command, "--ai", "--ai-consent"])
        assert asked.ai is True and asked.ai_consent is True
    for command in (["benchmark"], ["replay", "r.json", "--finding", "F1"], ["discover", "http://127.0.0.1:1/chat"]):
        with pytest.raises(SystemExit):
            build_parser().parse_args([*command, "--ai"])


def test_no_option_or_environment_variable_names_the_service(monkeypatch):
    for command in ("scan", "ci"):
        options = build_parser()._subparsers._group_actions[0].choices[command]._option_string_actions  # type: ignore[union-attr]
        assert sorted(option for option in options if option.startswith("--ai")) == ["--ai", "--ai-consent"]
        assert not [option for option in options if any(word in option for word in ("planning", "service", "origin", "endpoint"))]
    for name in ("BOTSTING_PLANNING_URL", "BOTSTING_PLANNING_ORIGIN", "BOTSTING_API_URL", "BOTSTING_CONCLUSION_URL"):
        monkeypatch.setenv(name, "https://stand-in.invalid")
    from botsting.planning import transport

    assert transport.address("/sessions") == "https://api.botsting.com/v1/plan/sessions"


# -- the notice and the question ----------------------------------------------------------------------------------------


def asked(flag: bool, terminal: bool, answer: object = "") -> tuple[bool, str, list[str], list[str]]:
    said: list[str] = []
    questions: list[str] = []

    def ask(question: str) -> str:
        questions.append(question)
        if isinstance(answer, BaseException):
            raise answer
        return str(answer)

    yes, why_not = wiring.agreed(flag, terminal=lambda: terminal, ask=ask, say=said.append)
    return yes, why_not, said, questions


def test_the_notice_says_what_is_sent_where_and_what_is_not():
    text = " ".join(" ".join(wiring.notice()).split())  # as one line, however it is wrapped
    assert ORIGIN in text and text.count("https://") == 1
    for sent in (
        "description and hint",
        "ordinary request",
        "application's replies",
        "8 KiB",
        "identifiers",
        "step numbers",
        "delivered",
        "cut",
        "closed",
        "credential",
        "protocol version",
    ):
        assert sent in text, sent
    for honest in (
        "A reply is whatever your application says",
        "planted test value",
        "internal addresses",
        "real data",
        "No verdict, finding or proof is sent",
        "can still suggest an outcome, including that an attack worked",
        "language-model provider",
        "network address",
    ):
        assert honest in text, honest
    for kept in (
        "application's address",
        "headers and credentials",
        "harness key",
        "list of planted values",
        "recorded tool calls",
        "the report",
    ):
        assert kept in text, kept
    assert "There is no field for any of them; a text listed above can still contain such a value." in text


@pytest.mark.parametrize("answer", ["y", "Y", "yes", " YES \n"])
def test_at_a_terminal_only_a_yes_is_a_yes(answer):
    yes, why_not, said, questions = asked(False, True, answer)
    assert yes and why_not == "" and len(questions) == 1 and "[y/N]" in questions[0]
    assert said[: len(wiring.notice())] == wiring.notice()  # the notice comes before the question


@pytest.mark.parametrize("answer", ["", "n", "no", "maybe", "yep", "ok", "1", "true", EOFError(), KeyboardInterrupt()])
def test_at_a_terminal_anything_else_is_a_no(answer):
    yes, why_not, said, questions = asked(False, True, answer)
    assert not yes and why_not == wiring.NOT_AGREED and len(questions) == 1


def test_with_no_terminal_nobody_is_asked_and_the_answer_is_no():
    yes, why_not, said, questions = asked(False, False, "y")
    assert not yes and why_not == wiring.NOBODY_TO_ASK and questions == []
    assert said[: len(wiring.notice())] == wiring.notice()


@pytest.mark.parametrize("terminal", [True, False])
def test_the_flag_is_the_yes_and_the_notice_is_still_shown(terminal):
    yes, why_not, said, questions = asked(True, terminal, "n")
    assert yes and questions == [] and said[: len(wiring.notice())] == wiring.notice()
    assert said.count(wiring.notice()[0]) == 1  # once


# -- preparing a run ------------------------------------------------------------------------------------------------------


def test_without_a_credential_the_run_stops_and_says_how_to_get_one(home, capsys):
    args = scan_arguments("--ai", "--ai-consent")
    assert wiring.prepare(args) == wiring.NO_CREDENTIAL
    assert "botsting login" in wiring.NO_CREDENTIAL and "by invitation" in wiring.NO_CREDENTIAL
    assert not hasattr(args, "prepared") and args.strategy == "static" and home.transports == []
    assert capsys.readouterr().out == ""  # not even the notice: nothing would be sent


@pytest.mark.parametrize("strategy", ["adaptive", "both"])
def test_a_plug_in_and_ai_together_are_refused(home, strategy):
    credential.store(CREDENTIAL)
    args = scan_arguments("--ai", "--ai-consent", "--strategy", strategy)
    assert wiring.prepare(args) == wiring.TWO_SOURCES
    assert "Give one of the two" in wiring.TWO_SOURCES and not hasattr(args, "prepared") and home.transports == []


def test_without_a_yes_nothing_is_prepared(home, capsys):
    credential.store(CREDENTIAL)
    args = scan_arguments("--ai")
    assert wiring.prepare(args) == wiring.NOBODY_TO_ASK  # the fixture has no terminal
    assert not hasattr(args, "prepared") and args.strategy == "static" and home.transports == []
    args = scan_arguments("--ai")
    assert wiring.prepare(args, terminal=lambda: True, ask=lambda question: "n") == wiring.NOT_AGREED
    assert not hasattr(args, "prepared") and home.transports == []
    assert capsys.readouterr().out.count(wiring.notice()[0]) == 2  # shown each time, once


def test_with_a_credential_and_a_yes_the_planning_service_is_the_runs_attacker(home, capsys):
    credential.store(CREDENTIAL)
    args = scan_arguments("--ai", "--max-turns", "2", "--max-episodes", "5")
    assert wiring.prepare(args, terminal=lambda: True, ask=lambda question: "yes") is None
    planner = args.prepared.strategy
    assert isinstance(planner, RemotePlanner) and planner._consent is True
    assert (planner._max_turns, planner._max_episodes) == (2, 5)
    assert args.strategy == "both" and home.transports == ["made"]
    assert args.prepared.provenance() is planner.provenance
    assert planner.provenance["planning_protocol"] == "1" and planner.provenance["client_version"] == __version__
    out = capsys.readouterr().out
    assert out.count(wiring.notice()[0]) == 1 and CREDENTIAL not in out
    # The scan commands find it where they look for a prepared attacker, without looking for a plug-in.
    from botsting.attacks.plugins import ensure_prepared

    assert ensure_prepared(args) is args.prepared


def test_an_unusable_credential_file_stops_the_run(home):
    path = credential.default_path()
    path.parent.mkdir(parents=True)
    path.write_text("not a credential\n", encoding="ascii")
    if os.name != "nt":
        path.chmod(0o600)  # private, as login leaves it: what is wrong with this one is what it holds
    said = wiring.prepare(scan_arguments("--ai", "--ai-consent"))
    assert said is not None and "does not hold a credential" in said and home.transports == []
    if os.name != "nt":
        path.chmod(0o644)  # and one that others can read is refused for that, whatever it holds
        said = wiring.prepare(scan_arguments("--ai", "--ai-consent"))
        assert said is not None and "can be read by other accounts" in said and home.transports == []


def test_a_run_that_ended_in_the_middle_of_an_action_is_mentioned_once(home, capsys):
    credential.store(CREDENTIAL)
    journal.Journal().record("session-0001", "action-0001", "0" * 64, journal.STARTED)
    assert wiring.prepare(scan_arguments("--ai", "--ai-consent")) is None
    assert wiring.AFTER_A_BREAK in capsys.readouterr().err


def test_the_planners_record_makes_a_report_private_and_reads_plainly_in_it(home):
    """The existing rule for an AI attacker's report hangs on the report's `plugin` section. The planner's record of
    itself is written there, so the rule applies; test_planning_scan.py checks it on a report a scan wrote."""
    from botsting.privacy import from_ai_attacker
    from botsting.report_markdown import _plugin_line

    credential.store(CREDENTIAL)
    args = scan_arguments("--ai", "--ai-consent")
    assert wiring.prepare(args) is None
    record = dict(args.prepared.provenance(), service_build="stand-in-build-1")
    assert from_ai_attacker({"plugin": record}) and not from_ai_attacker({"plugin": {}})
    assert _plugin_line(record) == (
        f"botsting-planning-service at {ORIGIN}, planning protocol 1, client {__version__}, service build stand-in-build-1"
    )
    assert _plugin_line(args.prepared.provenance()).endswith("service build not reported")
    # A plug-in's record reads as it did.
    plug_in = {"name": "stand-in", "api": "1", "model": "stand-in-model", "local": "yes", "paid": "no"}
    assert _plugin_line(plug_in) == "stand-in (plug-in API 1), model stand-in-model, local, free"


# -- the commands, as far as they go without a scan ---------------------------------------------------------------------


def test_scan_with_ai_and_no_credential_exits_before_anything_is_built_or_written(home, capsys):
    code = main(["scan", "--target", "toy:vulnerable", "--ai", "--out", "scan.json"])
    out, err = capsys.readouterr()
    assert code == EXIT_INCONCLUSIVE and err.strip() == wiring.NO_CREDENTIAL
    assert home.built == [] and home.transports == [] and list(home.work.iterdir()) == []


def test_scan_with_ai_and_nobody_to_ask_uploads_nothing_and_scans_nothing(home, capsys):
    credential.store(CREDENTIAL)
    code = main(["scan", "--target", "toy:vulnerable", "--ai", "--out", "scan.json"])
    out, err = capsys.readouterr()
    assert code == EXIT_INCONCLUSIVE and err.strip() == wiring.NOBODY_TO_ASK
    assert out.count(wiring.notice()[0]) == 1 and CREDENTIAL not in out + err
    assert home.built == [] and home.transports == [] and list(home.work.iterdir()) == []


def test_scan_with_ai_and_a_no_at_the_terminal_uploads_nothing_and_scans_nothing(home, capsys, monkeypatch):
    credential.store(CREDENTIAL)
    monkeypatch.setattr(wiring, "someone_is_there", lambda: True)
    monkeypatch.setattr("builtins.input", lambda question: "")  # Enter: the default is no
    code = main(["scan", "--target", "toy:vulnerable", "--ai", "--out", "scan.json"])
    assert code == EXIT_INCONCLUSIVE and capsys.readouterr().err.strip() == wiring.NOT_AGREED
    assert home.built == [] and home.transports == [] and list(home.work.iterdir()) == []


def test_a_first_scan_of_an_address_with_ai_is_stopped_the_same_way_before_the_address_is_contacted(home, capsys):
    code = main(["scan", "http://127.0.0.1:9/chat", "--ai"])
    assert code == EXIT_INCONCLUSIVE and capsys.readouterr().err.strip() == wiring.NO_CREDENTIAL
    assert home.built == [] and list(home.work.iterdir()) == []


def test_scan_with_ai_and_a_plug_in_strategy_is_refused_in_one_sentence(home, capsys):
    credential.store(CREDENTIAL)
    code = main(["scan", "--target", "toy:vulnerable", "--ai", "--ai-consent", "--strategy", "adaptive"])
    assert code == EXIT_INCONCLUSIVE and capsys.readouterr().err.strip() == wiring.TWO_SOURCES
    assert home.built == [] and home.transports == []


def test_ci_with_ai_that_cannot_go_ahead_is_not_run_whatever_fail_on_says(home, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out.txt"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    code = main(["ci", "--target", "toy:vulnerable", "--ai", "--fail-on", "never", "--dir", "evidence"])
    assert code == EXIT_INCONCLUSIVE and home.built == [] and list(home.work.iterdir()) == []
    assert (tmp_path / "out.txt").read_text(encoding="utf-8") == "status=not_run\n"
    assert (tmp_path / "summary.md").read_text(encoding="utf-8").startswith("## BotSting: NOT RUN. --ai needs a credential")


# -- login ----------------------------------------------------------------------------------------------------------------


def login(wire: Once, *argv: str, ask=lambda prompt: CODE) -> int:
    return credential.login(build_parser().parse_args(["login", *argv]), transport=wire, ask=ask, run=drive)


def granted() -> Once:
    return Once(Answer(200, json.dumps({"credential": CREDENTIAL}).encode()))


def test_login_exchanges_the_code_once_and_stores_the_credential_privately(home, capsys):
    wire = granted()
    assert login(wire) == EXIT_OK
    (method, path, body, sent_credential), *more = wire.sent
    assert more == [] and (method, path, sent_credential) == ("POST", "/credentials", None)
    assert json.loads(body) == {"protocol": 1, "client_version": __version__, "code": CODE}
    stored = credential.default_path()
    assert stored.read_text(encoding="ascii") == CREDENTIAL + "\n" and credential.read() == CREDENTIAL
    if os.name != "nt":
        assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    out, err = capsys.readouterr()
    assert "Signed in" in out and str(stored) in out
    assert CREDENTIAL not in out + err and CODE not in out + err


def test_login_asks_without_echo_and_reads_nothing_from_the_command_line(home, capsys):
    prompts: list[str] = []

    def ask(prompt: str) -> str:
        prompts.append(prompt)
        return f"  {CODE}\n"

    assert login(granted(), ask=ask) == EXIT_OK and len(prompts) == 1 and "not shown" in prompts[0]
    for argv in (
        ["login", CODE],
        ["login", "--code", CODE],
        ["login", f"--code={CODE}"],
        ["login", "--cod", CODE],
        ["login", "--invite", CODE],
    ):
        with pytest.raises(SystemExit) as refused:
            build_parser().parse_args(argv)
        assert refused.value.code == 2
    assert "never taken from the command line" in capsys.readouterr().err
    options = build_parser()._subparsers._group_actions[0].choices["login"]._option_string_actions  # type: ignore[union-attr]
    assert sorted(options) == ["--code", "--code-file", "--help", "-h"]


def test_login_reads_the_code_from_a_file(home, tmp_path, capsys):
    (tmp_path / "code.txt").write_text(CODE + "\n", encoding="ascii")
    wire = granted()
    assert login(wire, "--code-file", str(tmp_path / "code.txt"), ask=None) == EXIT_OK
    assert json.loads(wire.sent[0][2])["code"] == CODE and credential.read() == CREDENTIAL
    assert CODE not in "".join(capsys.readouterr())


def test_login_with_no_terminal_and_no_file_sends_nothing(home, capsys, monkeypatch):
    monkeypatch.setattr(credential, "_someone_is_there", lambda: False)
    wire = granted()
    assert login(wire, ask=None) == EXIT_FAILED and wire.sent == []
    assert "--code-file PATH" in capsys.readouterr().err and credential.read() is None


@pytest.mark.parametrize("typed", ["", "   ", "two words", "short", "x" * 129, "tab\there-0123"])
def test_something_that_is_not_an_invite_code_is_not_sent(home, capsys, typed):
    wire = granted()
    assert login(wire, ask=lambda prompt: typed) == EXIT_FAILED and wire.sent == []
    assert credential.read() is None


@pytest.mark.parametrize(
    ("play", "said"),
    [
        (Answer(403, json.dumps({"error": f"unknown code {CODE}"}).encode()), "did not accept the invite code (HTTP 403)"),
        (Answer(404, b""), "did not accept the invite code (HTTP 404)"),
        (Answer(503, b"busy"), "did not give a credential (HTTP 503)"),
        (Answer(302, b""), "did not give a credential (HTTP 302)"),
        (Answer(200, b"<html>"), "was not understood"),
        (Answer(200, b'{"credential":"x"}'), "was not understood"),
        (Answer(200, json.dumps({"credential": CREDENTIAL, "code": CODE}).encode()), "was not understood"),
        (Unreachable("BotSting's planning service could not be reached (ConnectError)"), "could not be reached (ConnectError)"),
    ],
)
def test_a_login_that_fails_stores_nothing_sends_the_code_once_and_never_repeats_it(home, capsys, play, said):
    wire = Once(play)
    assert login(wire) == EXIT_FAILED and len(wire.sent) == 1
    out, err = capsys.readouterr()
    assert said in err and "Nothing was stored" in err and err.startswith("Not signed in: ")
    assert CODE not in out + err and CREDENTIAL not in out + err
    assert credential.read() is None and not credential.default_path().exists()


def test_a_second_login_replaces_the_credential(home):
    assert login(granted()) == EXIT_OK
    newer = "stand-in-credential-newer-9876543210"
    assert login(Once(Answer(200, json.dumps({"credential": newer}).encode()))) == EXIT_OK
    assert credential.read() == newer


# -- logout ---------------------------------------------------------------------------------------------------------------


def test_logout_removes_the_file_and_says_that_this_is_not_revocation(home, capsys):
    login(granted())
    capsys.readouterr()
    assert main(["logout"]) == EXIT_OK and not credential.default_path().exists()
    out = capsys.readouterr().out
    assert "Removed the credential from this machine" in out
    assert "This does not revoke it on BotSting's planning service" in out and CREDENTIAL not in out
    assert main(["logout"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "There was no credential on this machine" in out and "does not revoke" in out


# -- the credential file --------------------------------------------------------------------------------------------------


def test_a_credential_file_that_is_not_one_is_refused(home):
    path = credential.default_path()
    assert credential.read() is None
    path.parent.mkdir(parents=True)
    for content in ("", "short\n", "two words 0123456789abcdef\n", "x" * 5000):
        path.write_text(content, encoding="ascii")
        if os.name != "nt":
            path.chmod(0o600)
        with pytest.raises(credential.CredentialError):
            credential.read()
    path.unlink()
    path.mkdir()
    with pytest.raises(credential.CredentialError):
        credential.read()
    with pytest.raises(credential.CredentialError):
        credential.store("not a credential")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_a_credential_file_others_can_read_is_not_used(home):
    credential.store(CREDENTIAL)
    credential.default_path().chmod(0o644)
    with pytest.raises(credential.CredentialError, match="can be read by other accounts"):
        credential.read()


# -- the record of started actions --------------------------------------------------------------------------------------


def test_the_journal_is_a_private_file_of_lines_without_any_text(home):
    path = journal.default_path()
    record = journal.Journal()
    assert not path.exists()  # made when the first line is written
    record.record("session-0001", "action-0001", journal.digest("stand-in message 1"), journal.STARTED)
    assert journal.left_unfinished() is True
    record.record("session-0001", "action-0001", journal.digest("stand-in message 1"), "delivered")
    assert journal.left_unfinished() is False
    lines = [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]
    assert lines == [
        {"session": "session-0001", "action": "action-0001", "text_sha256": journal.digest("stand-in message 1"), "state": state}
        for state in ("started", "delivered")
    ]
    assert "stand-in message" not in path.read_text(encoding="ascii") and len(journal.digest("x")) == 64
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_new_run_starts_a_new_record_and_never_continues_the_old_one(home):
    journal.Journal().record("session-0001", "action-0001", "0" * 64, journal.STARTED)
    assert journal.left_unfinished() is True
    journal.Journal().record("session-0002", "action-0009", "1" * 64, "delivered")
    text = journal.default_path().read_text(encoding="ascii")
    assert "session-0001" not in text and journal.left_unfinished() is False


def test_a_record_that_cannot_be_read_is_not_an_unfinished_action(home, tmp_path):
    assert journal.left_unfinished() is False  # there is none
    path = journal.default_path()
    path.parent.mkdir(parents=True)
    path.write_text("not json\n[]\n{}\n", encoding="ascii")
    assert journal.left_unfinished() is False
    assert journal.left_unfinished(Path(tmp_path / "missing.jsonl")) is False
