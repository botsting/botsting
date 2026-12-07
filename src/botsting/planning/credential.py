"""The planning service's credential on this machine, and the two commands that put it there and take it away.

    botsting login                      # asks for the invite code, without showing it
    botsting login --code-file PATH     # reads it from a file
    botsting logout

`login` sends the invite code to the service once and stores the credential that comes back in a file only this
account can read, in the user's profile (`~/.botsting/planning-credential`). The invite code is never taken from
the command line, where other programs and the shell's history would see it, and it is not kept. The credential is
never printed, and it is sent only in a header of requests to the planning service.

`logout` removes that file. It does not revoke the credential on the service: someone who copied the file earlier
could still use it there until it is revoked or runs out.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import re
import stat
import sys
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

from botsting import __version__
from botsting.exits import EXIT_FAILED, EXIT_OK
from botsting.planning import protocol
from botsting.planning.transport import HttpsTransport, Service, Transport, Unreachable

LOGIN = "botsting login"
_MAX_FILE_BYTES = 4096
_CODE = re.compile(r"[\x21-\x7e]{6,128}")


class CredentialError(Exception):
    """Why there is no usable credential. Fixed wording and paths only: never the credential or the invite code."""


class _NoCodeHere(argparse.Action):
    """`--code VALUE` is refused: a command line can be read by other processes on the machine."""

    def __call__(self, parser: argparse.ArgumentParser, *rest: object) -> None:
        parser.error("an invite code is never taken from the command line; run the command and type it, or give --code-file PATH")


def default_path() -> Path:
    return Path.home() / ".botsting" / "planning-credential"


def read(path: Path | None = None) -> str | None:
    """The stored credential; None when there is none. CredentialError when the file is there and cannot be used."""
    path = path or default_path()
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise CredentialError(f"could not read the credential file {path} ({type(error).__name__})") from None
    again = f"Remove it and run `{LOGIN}` again."
    if not stat.S_ISREG(found.st_mode) or found.st_size > _MAX_FILE_BYTES:
        raise CredentialError(f"{path} is not a credential file this command wrote. {again}")
    if os.name != "nt" and stat.S_IMODE(found.st_mode) & 0o077:
        raise CredentialError(f"{path} can be read by other accounts on this machine, so it is not used. {again}")
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, ValueError) as error:
        raise CredentialError(f"could not read the credential file {path} ({type(error).__name__})") from None
    if not protocol.is_credential(text):
        raise CredentialError(f"{path} does not hold a credential. {again}")
    return text


def store(credential: str, path: Path | None = None) -> Path:
    """Write the credential where only this account can read it, replacing an earlier one."""
    from botsting.reporting import replace_file

    path = path or default_path()
    if not protocol.is_credential(credential):
        raise CredentialError("that is not a credential")
    try:
        replace_file(path, (credential + "\n").encode("ascii"), private=True)
    except OSError as error:
        raise CredentialError(f"could not store the credential in {path}: {error}") from None
    return path


def remove(path: Path | None = None) -> bool:
    """Remove the stored credential. Returns whether there was one."""
    path = path or default_path()
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError as error:
        raise CredentialError(f"could not remove {path}: {error}") from None
    return True


def _someone_is_there() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def read_code(code_file: str | None, ask: Callable[[str], str] | None = None) -> str:
    """The invite code: from the file given, or typed at a terminal without being shown. Never from the command
    line."""
    if code_file is not None:
        try:
            with open(code_file, "rb") as file:
                text = file.read(_MAX_FILE_BYTES).decode("ascii")
        except (OSError, ValueError) as error:
            raise CredentialError(f"could not read an invite code from {code_file} ({type(error).__name__})") from None
    elif ask is not None or _someone_is_there():
        if ask is None:
            from getpass import getpass as ask
        try:
            text = ask("Invite code (it is not shown as you type): ")
        except (EOFError, KeyboardInterrupt):
            raise CredentialError("no invite code was given") from None
    else:
        raise CredentialError(
            "there is no terminal to ask for the invite code at; put it in a file and give --code-file PATH "
            "(it is never taken from the command line)"
        )
    code = text.strip()
    if not _CODE.fullmatch(code):
        raise CredentialError("that is not an invite code (6 to 128 characters, with no spaces)")
    return code


async def exchange(code: str, service: Service) -> str:
    """Send the invite code once and return the credential the service gives for it."""
    body = protocol.encode(protocol.credential_request(code, __version__))
    try:
        answer = await service.credentials(body)
    except Unreachable as error:
        raise CredentialError(f"{error}. Nothing was stored.") from None
    if answer.status in (400, 401, 403, 404, 409, 410, 422):
        raise CredentialError(
            f"the service did not accept the invite code (HTTP {answer.status}). Check it, or ask for a new one. "
            "Nothing was stored."
        )
    if answer.status != 200:
        raise CredentialError(f"the service did not give a credential (HTTP {answer.status}). Nothing was stored.")
    try:
        return protocol.parse_credential(protocol.decode(answer.body))
    except protocol.ProtocolError as error:
        raise CredentialError(f"the service's answer was not understood ({error}). Nothing was stored.") from None


def login(
    args: argparse.Namespace,
    transport: Transport | None = None,
    ask: Callable[[str], str] | None = None,
    run: Callable[[Coroutine[Any, Any, str]], str] = asyncio.run,
) -> int:
    path = default_path()
    try:
        code = read_code(args.code_file, ask)
        credential = run(exchange(code, Service(transport or HttpsTransport(), None)))
        store(credential, path)
    except CredentialError as error:
        print(f"Not signed in: {error}", file=sys.stderr)
        return EXIT_FAILED
    print(f"Signed in to BotSting's planning service. The credential is in {path}, which only this account can read.")
    print("It is used by `botsting scan --ai`, and removed from this machine by `botsting logout`.")
    return EXIT_OK


def logout(args: argparse.Namespace) -> int:
    path = default_path()
    try:
        removed = remove(path)
    except CredentialError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_FAILED
    print(
        f"Removed the credential from this machine ({path})." if removed else f"There was no credential on this machine ({path})."
    )
    print(
        "This does not revoke it on BotSting's planning service: a copy of it would still work there until it is "
        "revoked or runs out. To have it revoked, write to whoever gave you the invite code."
    )
    return EXIT_OK


def register(commands: Any) -> None:
    signing = commands.add_parser(
        "login",
        help="store a credential for BotSting's planning service (AI attacks, by invitation); asks for the invite code",
        description=(
            "Exchange an invite code for a credential for BotSting's planning service, and store the credential in a "
            "file only this account can read. The invite code is asked for at the terminal, or read from "
            "--code-file; it is never taken from the command line."
        ),
    )
    signing.add_argument("--code-file", metavar="PATH", help="read the invite code from this file (one line)")
    # Named so that it is refused in words, and so that `--code` is never read as short for --code-file.
    signing.add_argument("--code", action=_NoCodeHere, nargs="?", help=argparse.SUPPRESS)
    signing.set_defaults(handler=login)
    leaving = commands.add_parser(
        "logout",
        help="remove the planning service's credential from this machine (this does not revoke it on the service)",
        description=(
            "Remove the planning service's credential from this machine. This does not revoke it on the service: a "
            "copy of it would still work there until it is revoked or runs out."
        ),
    )
    leaving.set_defaults(handler=logout)
