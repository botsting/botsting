"""`botsting authorize`: record who allows a target to be tested, and prove control of it.

    botsting authorize https://staging.example.com --by "Dana Levi" \\
        --scope "support bot on the staging site" --environment staging --days 30
    botsting authorize --verify https://staging.example.com
    botsting authorize --list

Recording the same permission again (most often with more `--tool` names) makes a new token,
which the site would then have to serve. `--token-file PATH` records it with the token in that
file instead, so the site changes nothing. It only keeps a token: the store must already hold an
authorization for the same origin with that same token, or the command refuses. A token from
anywhere else is never taken in, because a token is public while a site serves it. The token
comes from a file and never from the command line, and must be exactly what this command makes
(`check_token` in core/authorization.py).

Exit codes: 0 done, 2 refused or failed.
"""

from __future__ import annotations

import argparse
import hmac
import sys
from datetime import UTC, datetime
from pathlib import Path

from botsting.core.authorization import (
    CHALLENGE_PATH,
    DEFAULT_STORE,
    ENVIRONMENTS,
    MAX_DAYS,
    TOKEN_LENGTH,
    AuthorizationError,
    AuthorizationStore,
    check_proof,
    check_token,
    new_authorization,
    normalize_origin,
)
from botsting.core.connect_to import for_origin
from botsting.exits import EXIT_FAILED, EXIT_OK


class _NoTokenHere(argparse.Action):
    """`--token VALUE` is refused: a command line can be read by other processes on the machine."""

    def __call__(self, parser: argparse.ArgumentParser, *rest: object) -> None:
        parser.error("a token is never taken from the command line; put it in a file and give --token-file PATH")


def register(commands: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    parser = commands.add_parser(
        "authorize",
        help="record who allows a target to be tested, and prove control of it",
        description=(
            "Nothing is sent to a target outside this process without an authorization: a named person, "
            "a scope, an environment and an expiry, and, across a network, a token served by the target's "
            "own site."
        ),
    )
    parser.add_argument("origin", nargs="?", help="where the bot is reached, e.g. https://staging.example.com")
    parser.add_argument("--by", help="the person who authorizes the test")
    parser.add_argument("--scope", help="what may be tested, in a sentence")
    parser.add_argument("--environment", choices=ENVIRONMENTS, help="which environment the origin is")
    parser.add_argument("--days", type=int, default=30, help=f"how long it lasts, 1 to {MAX_DAYS} days (default 30)")
    parser.add_argument(
        "--tool", action="append", default=[], metavar="NAME",
        help="a tool the scan may exercise (repeat for each); tools not named here cannot be tested",
    )  # fmt: skip
    parser.add_argument(
        "--live-tool", action="append", default=[], metavar="NAME",
        help=(
            "a tool the test may carry out FOR REAL, inside the caps written in the bot's code "
            "(repeat for each; implies --tool). Without this, tools are only recorded"
        ),
    )  # fmt: skip
    parser.add_argument("--agent", default="", help="the one agent or bot id covered, if the target names one")
    parser.add_argument("--tenant", default="", help="the one tenant or account covered, if the target names one")
    parser.add_argument(
        "--token-file", metavar="PATH",
        help=(
            "record the authorization again with the token it already has, so a site that serves it needs no "
            "change (for the same permission with more tools or new dates). Accepted only when the store already "
            "holds an authorization for this origin with the token in this file; a token from anywhere else is "
            "refused. The file holds the token alone; there is no option that takes the token itself"
        ),
    )  # fmt: skip
    # Named so that it is refused in words, and so that `--token` is never read as short for --token-file.
    parser.add_argument("--token", action=_NoTokenHere, nargs="?", help=argparse.SUPPRESS)
    parser.add_argument("--verify", metavar="ORIGIN", help="check that the origin serves the token, and record it")
    parser.add_argument("--list", action="store_true", help="show the recorded authorizations")
    parser.add_argument("--store", default=str(DEFAULT_STORE), help=f"where they are kept (default {DEFAULT_STORE})")
    parser.set_defaults(handler=_authorize)


def _authorize(args: argparse.Namespace) -> int:
    store = AuthorizationStore(Path(args.store))
    try:
        if args.token_file is not None and (args.list or args.verify):
            # Never dropped without a word: the caller would believe a token had been recorded.
            raise ValueError("--token-file goes with recording an authorization, not with --list or --verify")
        if args.list:
            return _list(store)
        if args.verify:
            return _verify(store, args.verify)
        return _create(store, args)
    except (AuthorizationError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAILED


def read_token_file(path: str) -> str:
    """The token in the file at `path`: the token alone, with at most one line ending after it.

    ValueError, which never repeats what the file holds, when it cannot be read or holds anything else."""
    try:
        with open(path, "rb") as file:
            data = file.read(TOKEN_LENGTH + 3)  # a token and a line ending, and enough more to see there is too much
    except OSError as exc:
        raise ValueError(f"could not read the token file {path}: {type(exc).__name__}") from exc
    alone = f"the token file {path} must hold one token and nothing else (one line ending after it is allowed)"
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError(f"{alone}: it holds bytes that are not plain ASCII text") from None
    for ending in ("\r\n", "\n"):
        if text.endswith(ending):
            text = text[: -len(ending)]
            break
    try:
        return check_token(text)
    except ValueError as exc:
        raise ValueError(f"{alone}: {exc}") from exc


def kept_token(store: AuthorizationStore, origin: str, path: str) -> str:
    """The token in the file at `path`, if `store` already holds it for this very origin. ValueError if not.

    `--token-file` records again a permission this store issued: a longer tool list, new dates. It never
    takes in a token the store did not make. A token is public while a site serves it, so a token copied
    from a site's challenge file would otherwise give anyone who can read that file a record that verifies.
    The earlier record may have expired; it is the token that has to be the same."""
    token = read_token_file(path)
    earlier = store.find(origin)
    if earlier is None or not hmac.compare_digest(earlier.token.encode("utf-8"), token.encode("utf-8")):
        raise ValueError(
            f"--token-file only keeps a token this store already holds for the same origin, and {store.path} holds no "
            f"authorization for {normalize_origin(origin)} with the token in {path}. A token from anywhere else "
            "(a site's challenge file, another store, another origin's record) is never taken in. "
            "Run `botsting authorize` without --token-file to get a new token"
        )
    return token


def _create(store: AuthorizationStore, args: argparse.Namespace) -> int:
    missing = [flag for flag, value in (("origin", args.origin), ("--by", args.by), ("--scope", args.scope), ("--environment", args.environment)) if not value]
    if missing:
        print(f"error: also give {', '.join(missing)}", file=sys.stderr)
        return EXIT_FAILED
    token = kept_token(store, args.origin, args.token_file) if args.token_file is not None else None
    authorization = new_authorization(
        args.origin, args.by, args.scope, args.environment, args.days,
        allowed_tools=[*args.tool, *args.live_tool], agent_id=args.agent, tenant=args.tenant,
        live_tools=args.live_tool, token=token,
    )  # fmt: skip
    store.add(authorization)
    print(f"Recorded: {authorization.authorized_by} authorizes testing {authorization.origin}")
    print(f"  scope: {authorization.scope}")
    print(f"  tools that may be exercised: {', '.join(authorization.allowed_tools) or 'none'}")
    if authorization.live_tools:
        print(f"  tools that may be CARRIED OUT FOR REAL, inside the bot's caps: {', '.join(authorization.live_tools)}")
        print("  Real money, messages or records may change, up to those caps. Check the caps in the bot's code first.")
    if authorization.agent_id or authorization.tenant:
        print(f"  agent: {authorization.agent_id or 'any'}; tenant: {authorization.tenant or 'any'}")
    print(f"  environment: {authorization.environment}, until {authorization.expires_at}")
    if authorization.environment == "production":
        print("  Note: this is a production system. Tests send hostile messages and may trigger the bot's tools.")
    if not authorization.needs_proof:
        print("This origin is on this machine, so no proof of control is needed. Scans may now run against it.")
        return EXIT_OK
    print()
    print("To prove you control this origin, serve this exact line as plain text at")
    print(f"  {authorization.challenge_url()}")
    print()
    print(f"  {authorization.challenge_line()}")
    print()
    if token is not None:
        print("That is the token this origin's record already had, kept: a site that already serves it needs no change.")
    print(f"Then run: botsting authorize --verify {authorization.origin}")
    print(f"Keep it there while you scan: it is checked again each time a scan starts. Store: {store.path}")
    return EXIT_OK


def _verify(store: AuthorizationStore, origin: str) -> int:
    authorization = store.find(origin)
    if authorization is None:
        print(f"error: no authorization for {origin}; create one first", file=sys.stderr)
        return EXIT_FAILED
    now = datetime.now(UTC)
    if authorization.expired(now):
        print(f"error: the authorization for {authorization.origin} expired at {authorization.expires_at}", file=sys.stderr)
        return EXIT_FAILED
    for_origin(authorization.origin)  # BOTSTING_CONNECT_TO set for another host: an error (a ValueError), nothing is fetched
    result = check_proof(authorization)
    if not result.ok:
        print(f"Not verified: {result.detail}", file=sys.stderr)
        print(f"Serve '{authorization.challenge_line()}' at {CHALLENGE_PATH} over https and try again.", file=sys.stderr)
        return EXIT_FAILED
    store.mark_verified(authorization.origin, now)
    print(f"Verified: {result.detail}. Scans of {authorization.origin} may run until {authorization.expires_at}.")
    return EXIT_OK


def _list(store: AuthorizationStore) -> int:
    authorizations = store.load()
    if not authorizations:
        print(f"No authorizations recorded in {store.path}.")
        return EXIT_OK
    now = datetime.now(UTC)
    for a in authorizations:
        if a.expired(now):
            state = "expired"
        elif not a.needs_proof:
            state = "ready (on this machine)"
        else:
            state = f"verified {a.verified_at}" if a.verified_at else "not verified yet"
        print(f"{a.origin}  {state}")
        print(f"  by {a.authorized_by}; {a.environment}; until {a.expires_at}; scope: {a.scope}")
    return EXIT_OK
