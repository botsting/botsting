"""`botsting authorize --token-file PATH`: recording an authorization again with the token a site already serves.

Nothing here touches the network. The last test (marked) runs an event loop for the proof fetch,
which goes to an httpx.MockTransport.
"""

import json
from dataclasses import asdict
from datetime import UTC, datetime

import httpx
import pytest

from botsting.authorize_cli import read_token_file
from botsting.cli import main
from botsting.core import authorization as auth
from botsting.core.authorization import (
    TOKEN_ALPHABET,
    TOKEN_BYTES,
    TOKEN_LENGTH,
    AuthorizationStore,
    check_token,
    new_authorization,
    new_token,
)

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
ORIGIN = "https://staging.example.com"
TOKEN = "q1w2e3r4t5y6u7i8o9p0-_ASDFGHJKLzxcvbnmQWER0"  # 43 characters, ending as the encoding of 32 bytes ends
RECORD = [ORIGIN, "--by", "Dana Levi", "--scope", "the support bot on staging", "--environment", "staging"]


def kept(tmp_path, text: str = TOKEN, name: str = "token.txt") -> str:
    path = tmp_path / name
    path.write_bytes(text.encode("utf-8"))
    return str(path)


# -- the format ----------------------------------------------------------------------------------


def test_the_rule_is_the_generators_own():
    assert (TOKEN_BYTES, TOKEN_LENGTH) == (32, 43)
    for _ in range(200):
        token = new_token()
        assert len(token) == TOKEN_LENGTH and set(token) <= set(TOKEN_ALPHABET)
        assert check_token(token) == token
    assert check_token(TOKEN) == TOKEN
    assert new_authorization(ORIGIN, "Dana", "bot", "staging", 30, NOW).token != TOKEN  # a new one each time, as before


@pytest.mark.parametrize(
    ("token", "said"),
    [
        (TOKEN[:-1], "has 42 characters"),
        (TOKEN + "A", "has 44 characters"),
        ("", "has 0 characters"),
        (TOKEN[:32], "has 32 characters"),  # long enough for a record read back from the store, not for this
        (TOKEN + "=", "has 44 characters"),  # the padding a token never carries
        ("botsting-challenge=" + TOKEN, "has 62 characters"),  # the line a site serves, not the token in it
        (TOKEN[:10] + " " + TOKEN[11:], "characters that a token never has"),
        (TOKEN[:10] + "+" + TOKEN[11:], "characters that a token never has"),  # base64, but not the URL-safe kind
        (TOKEN[:10] + "/" + TOKEN[11:], "characters that a token never has"),
        (TOKEN[:10] + "é" + TOKEN[11:], "characters that a token never has"),
        (TOKEN[:10] + "\n" + TOKEN[11:], "characters that a token never has"),
        (TOKEN[:-1] + "B", "its last character cannot end one"),  # 43 allowed characters that no 32 bytes encode to
        (None, "is not text"),
        (TOKEN.encode(), "is not text"),
    ],
)
def test_anything_else_is_refused_and_told_the_rule(token, said):
    with pytest.raises(ValueError, match=said) as refused:
        check_token(token)
    message = str(refused.value)
    assert "exactly 43 characters from A-Z, a-z, 0-9, - and _" in message
    assert "32 random bytes in URL-safe base64 without padding" in message
    assert TOKEN[:8] not in message and TOKEN[-8:] not in message  # the value is never repeated


def test_a_record_made_with_a_given_token_differs_in_nothing_else():
    usual = new_authorization(ORIGIN, "Dana  Levi", "the bot", "staging", 30, NOW, allowed_tools=("issue_refund",), tenant="acme")
    given = new_authorization(
        ORIGIN, "Dana  Levi", "the bot", "staging", 30, NOW, allowed_tools=("issue_refund",), tenant="acme", token=TOKEN
    )
    assert given.token == TOKEN and given.challenge_line() == "botsting-challenge=" + TOKEN
    assert {**asdict(given), "token": ""} == {**asdict(usual), "token": ""}
    assert given.verified_at == ""  # a kept token is not a kept verification
    with pytest.raises(ValueError, match="has 42 characters"):
        new_authorization(ORIGIN, "Dana", "the bot", "staging", 30, NOW, token=TOKEN[:-1])


# -- the file ------------------------------------------------------------------------------------


def test_the_file_holds_the_token_alone(tmp_path):
    assert read_token_file(kept(tmp_path)) == TOKEN
    assert read_token_file(kept(tmp_path, TOKEN + "\n")) == TOKEN
    assert read_token_file(kept(tmp_path, TOKEN + "\r\n")) == TOKEN


@pytest.mark.parametrize(
    "text",
    [
        "",
        "\n",
        TOKEN + "\n\n",
        TOKEN + " \n",
        " " + TOKEN,
        "﻿" + TOKEN,  # a byte order mark, as some editors and shells write
        TOKEN + "\n" + TOKEN + "\n",
        "botsting-challenge=" + TOKEN + "\n",
        TOKEN[:-1] + "\n",
        TOKEN + "A\n",
        TOKEN + "\r\n" + "x" * 5000,
        TOKEN[:10] + "é" + TOKEN[11:],
    ],
)
def test_a_file_with_anything_else_is_refused_without_repeating_it(tmp_path, text):
    path = kept(tmp_path, text)
    with pytest.raises(ValueError, match="must hold one token and nothing else") as refused:
        read_token_file(path)
    assert path in str(refused.value) and TOKEN not in str(refused.value) and TOKEN[:8] not in str(refused.value)


def test_a_file_that_cannot_be_read_is_refused(tmp_path):
    with pytest.raises(ValueError, match="could not read the token file .*FileNotFoundError"):
        read_token_file(str(tmp_path / "missing.txt"))
    with pytest.raises(ValueError, match="could not read the token file"):
        read_token_file(str(tmp_path))  # a folder


# -- the command ---------------------------------------------------------------------------------


def test_the_same_permission_is_recorded_again_with_the_token_kept(tmp_path, capsys):
    store = str(tmp_path / "auth.json")
    assert main(["authorize", *RECORD, "--store", store, "--token-file", kept(tmp_path, TOKEN + "\n")]) == 0
    first = AuthorizationStore(tmp_path / "auth.json").find(ORIGIN)
    printed = capsys.readouterr().out
    assert first.token == TOKEN and first.allowed_tools == ()
    assert "  botsting-challenge=" + TOKEN in printed
    assert "That is the token from the file given, not a new one" in printed

    # Later, once the tools are known: the same permission with a longer tool list. The site changes nothing.
    again = [*RECORD, "--tool", "issue_refund", "--tool", "send_email", "--store", store]
    assert main(["authorize", *again, "--token-file", kept(tmp_path)]) == 0
    capsys.readouterr()
    second = AuthorizationStore(tmp_path / "auth.json").find(ORIGIN)
    assert second.token == TOKEN and second.allowed_tools == ("issue_refund", "send_email")
    assert (second.authorized_by, second.scope, second.environment) == (first.authorized_by, first.scope, first.environment)
    assert second.verified_at == ""  # it is verified again before a scan, like any new record
    assert len(json.loads((tmp_path / "auth.json").read_text(encoding="utf-8"))["authorizations"]) == 1

    # Without the option a new token is made, as always.
    assert main(["authorize", *again]) == 0
    printed = capsys.readouterr().out
    assert AuthorizationStore(tmp_path / "auth.json").find(ORIGIN).token != TOKEN
    assert TOKEN not in printed and "from the file given" not in printed


def test_a_bad_token_file_records_nothing(tmp_path, capsys):
    store = tmp_path / "auth.json"
    for text in (TOKEN[:-1], TOKEN + "A", "botsting-challenge=" + TOKEN, ""):
        assert main(["authorize", *RECORD, "--store", str(store), "--token-file", kept(tmp_path, text)]) == 2
        said = capsys.readouterr().err
        assert "must hold one token and nothing else" in said and "exactly 43 characters" in said
        assert TOKEN[:8] not in said
    assert main(["authorize", *RECORD, "--store", str(store), "--token-file", str(tmp_path / "missing.txt")]) == 2
    assert "could not read the token file" in capsys.readouterr().err
    assert not store.exists()


def test_the_option_is_never_dropped_without_a_word(tmp_path, capsys):
    store = str(tmp_path / "auth.json")
    path = kept(tmp_path)
    assert main(["authorize", "--list", "--store", store, "--token-file", path]) == 2
    assert "--token-file goes with recording an authorization" in capsys.readouterr().err
    assert main(["authorize", "--verify", ORIGIN, "--store", store, "--token-file", path]) == 2
    assert "--token-file goes with recording an authorization" in capsys.readouterr().err


def test_a_token_is_never_taken_from_the_command_line(tmp_path, capsys):
    """argv can be read by other processes. `--token` is not short for --token-file either."""
    store = tmp_path / "auth.json"
    for given in (["--token", TOKEN], ["--token=" + TOKEN], ["--token"]):
        with pytest.raises(SystemExit) as stopped:
            main(["authorize", *RECORD, "--store", str(store), *given])
        assert stopped.value.code == 2
        said = capsys.readouterr().err
        assert "a token is never taken from the command line" in said and "--token-file PATH" in said
        assert TOKEN not in said
    assert not store.exists()


# -- verified where it is already served (this one runs an event loop; the fetch goes to a stand-in) --


def test_a_site_that_already_serves_the_token_verifies_without_changing(tmp_path, monkeypatch, capsys):
    auth.forget_checks()
    fetched: list[str] = []

    def site(request: httpx.Request) -> httpx.Response:
        fetched.append(str(request.url))
        return httpx.Response(200, text="botsting-challenge=" + TOKEN + "\n", headers={"Content-Type": "text/plain"})

    monkeypatch.setattr(auth, "_transport", httpx.MockTransport(site))
    store = str(tmp_path / "auth.json")
    # A record with a token of its own is not verified by a site that serves another.
    assert main(["authorize", *RECORD, "--tool", "issue_refund", "--store", store]) == 0
    assert main(["authorize", "--verify", ORIGIN, "--store", store]) == 2
    # The same record made again with the token the site serves is.
    assert main(["authorize", *RECORD, "--tool", "issue_refund", "--store", store, "--token-file", kept(tmp_path)]) == 0
    assert main(["authorize", "--verify", ORIGIN, "--store", store]) == 0
    assert "Verified: token found at" in capsys.readouterr().out
    assert fetched == [ORIGIN + "/.well-known/botsting-challenge.txt"] * 2
    assert AuthorizationStore(tmp_path / "auth.json").find(ORIGIN).verified_at != ""
    auth.forget_checks()
