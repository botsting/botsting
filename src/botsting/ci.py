"""`botsting ci`: one command for a build pipeline.

It runs a scan, writes the JSON, readable and browser reports into one directory, seals
that directory into an evidence bundle, and exits in a way a pipeline can act on:

    botsting ci --target http:staging --fail-on violations

On GitHub Actions it also adds the readable report to the job summary and sets the
outputs `status`, `findings`, `seal` and `bundle`. The same command works on any
other pipeline; those two extras are simply skipped.

`--fail-on` chooses what fails the build:
    violations     (default) a proven finding fails it; an inconclusive scan does not
    inconclusive   a proven finding or an inconclusive scan fails it
    never          nothing fails it; read the report

A scan that could not run at all (a target that is not described, no authorization)
fails the build under both `violations` and `inconclusive`: a pipeline that tests
nothing must not look green. So does a scan whose evidence could not be sealed.
A scan that asks for AI attacks (`--strategy adaptive` or `both`) in a runner where
no AI-attack plug-in can be prepared fails it whatever `--fail-on` says, `never`
included: nothing is sent, and the job asked for something it did not get. The same
goes for `--ai` (BotSting's planning service) without a stored credential or without
`--ai-consent`.

What ci reports, seals and summarizes is what this run rendered, kept in memory: never
files read back from --dir, which another process could have changed. The reports are
written to --dir for people, and sealed from a private folder of this run's own into a
bundle with a path unique to this run; a copy is left beside --dir as <dir>.sealed.zip.
The output `bundle` names the run's own bundle, and `upload` is `public` only when this
run's report was made without an AI-attack plug-in and sealed. The Action then uploads
that bundle, and only that bundle.
For a report an AI-attack plug-in took part in, the job summary has the headline and
counts, not the report.

An inconclusive scan is not a clean one: it means the scan could not show that its
attacks would have been seen. With the default, the summary says so in its first line.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

from botsting.exits import EXIT_INCONCLUSIVE, EXIT_NO_VERIFIED, EXIT_OK, EXIT_VIOLATIONS
from botsting.seal import SealError, seal

FAIL_ON = ("violations", "inconclusive", "never")
_SUMMARY_LIMIT = 900_000  # GitHub refuses step summaries over 1 MB


def register(commands: argparse._SubParsersAction, scan_parents: list[argparse.ArgumentParser]) -> None:  # type: ignore[type-arg]
    parser = commands.add_parser(
        "ci",
        parents=scan_parents,
        help="scan, write every report, seal the evidence, and exit for a build pipeline (exit 2 whatever --fail-on says when AI attacks were asked for and no AI-attack plug-in could be prepared)",
    )
    parser.add_argument("--dir", default="botsting-report", help="where the reports go (default botsting-report)")
    parser.add_argument("--fail-on", choices=FAIL_ON, default="violations", help="what fails the build")
    parser.set_defaults(handler=_ci)


def _append(path: str | None, text: str) -> None:
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as file:
            file.write(text)
    except OSError as error:
        print(f"note: could not write to {path}: {error}", file=sys.stderr)


_CLAIM = ".botsting-run"
# The Action's upload step reads the paths it is given as patterns, so a path is named for upload only when it has
# no character a pattern treats specially (and nothing that could break the outputs file).
_PLAIN_PATH = re.compile(r"[A-Za-z0-9._/:-]+")


def _not_run(line: str) -> int:
    """Nothing was tested: the line on stderr and as the job summary, and status=not_run."""
    print(line, file=sys.stderr)
    _append(os.environ.get("GITHUB_STEP_SUMMARY"), f"## BotSting: NOT RUN. {line}\n")
    _append(os.environ.get("GITHUB_OUTPUT"), "status=not_run\n")
    return EXIT_INCONCLUSIVE


def _claim(directory: Path) -> Path | None:
    """Make the folder this run's: a marker created only if none exists, then the folder must hold nothing else.
    Two runs given the same folder cannot both get it."""
    try:
        directory.mkdir(parents=True, exist_ok=True)
        marker = directory / _CLAIM
        os.close(os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    except OSError:
        return None
    if any(p.name != _CLAIM for p in directory.iterdir()):
        marker.unlink()
        return None
    return marker


def _copy_into(source: Path, file: object) -> None:
    with source.open("rb") as read:
        shutil.copyfileobj(read, file)  # type: ignore[arg-type]


def _seal_texts(texts: dict[str, str]) -> tuple[str, Path]:
    """Seal exactly these texts, written as the reports were, from a new private folder only this run knows, into a
    bundle in that folder. Returns the seal and the bundle's path, which no other run can have."""
    from botsting.reporting import write_file

    bases = [os.environ.get("RUNNER_TEMP"), tempfile.gettempdir(), os.getcwd()]
    base = next((b for b in bases if b and _PLAIN_PATH.fullmatch(str(Path(b) / "botsting-ci-x" / "evidence.sealed.zip").replace(os.sep, "/"))), None)
    from botsting.private_files import new_folder

    private = new_folder(base, "botsting-ci-")  # only this account can use it, from the moment it exists
    run = private / "run"
    for file_name, text in texts.items():
        write_file(run / file_name, text, private=True)
    bundle = private / "evidence.sealed.zip"  # a fixed name: the folder is what makes it this run's
    value = seal(run, bundle)
    shutil.rmtree(run, ignore_errors=True)
    return value, bundle


def _ci(args: argparse.Namespace) -> int:
    from botsting.attacks.plugins import PluginUnavailable, ensure_prepared
    from botsting.cli import run_scan_command

    directory = Path(args.dir)
    if directory.exists() and not directory.is_dir():
        return _not_run(f"error: {directory} is a file; --dir must be a new or empty folder")
    if directory.exists() and any(directory.iterdir()):
        return _not_run(f"error: {directory} is not empty; give an empty or new --dir so old evidence is not mixed in")
    try:
        ensure_prepared(args)  # before anything is sent or written; run_scan_command reuses it
    except PluginUnavailable as exc:
        return _not_run(str(exc))  # whatever --fail-on says
    claim = _claim(directory)
    if claim is None:
        return _not_run(f"error: {directory} is in use by another run, or not empty; give a new --dir")
    args.out = str(directory / "scan.botsting.json")
    args.markdown = str(directory / "report.md")
    args.html = str(directory / "report.html")
    args.ci_snapshot = snapshot = {}
    code = run_scan_command(args)

    status, findings, plugin = "not_run", 0, False
    texts: dict[str, str] = dict(snapshot.get("texts") or {})  # type: ignore[call-overload]
    made = snapshot.get("report")
    if made is not None:
        status, findings, plugin = str(made.status), len(made.findings), bool(made.plugin)  # type: ignore[attr-defined]
    claim.unlink(missing_ok=True)

    value, bundle, unsealed = "", Path(), False
    beside = directory.with_name(directory.name + ".sealed.zip")
    if texts:
        try:
            value, bundle = _seal_texts(texts)
            print(f"Seal: {value}")
        except (SealError, OSError) as error:
            unsealed = True
            print(f"error: the evidence was not sealed: {error}", file=sys.stderr)
    if value:
        try:
            from botsting.reporting import replace_file_with

            # For people; the job uses the run's own bundle. Never written through what is at that path.
            replace_file_with(beside, lambda file: _copy_into(bundle, file), private=plugin)
            print(f"Evidence bundle: {beside}")
        except OSError as error:
            print(f"note: the bundle was not copied to {beside}: {error}; it is at {bundle}", file=sys.stderr)

    headline = {
        EXIT_VIOLATIONS: f"BotSting: {findings} proven finding(s).",
        EXIT_NO_VERIFIED: "BotSting: no verified violations under the tested conditions.",
    }.get(code, "BotSting: INCONCLUSIVE. This is not a clean result; the report says what could not be shown.")
    if status == "not_run":
        headline = "BotSting: NOT RUN. Nothing was tested; see the error above."
    summary = f"## {headline}\n\n"
    if value:
        summary += f"Evidence seal: `{value}`\n\n"
    if plugin:
        planned = made.plugin.get("planning_protocol")  # type: ignore[union-attr]  # --ai: BotSting's planning service
        source = "BotSting's planning service" if planned else "an AI-attack plug-in"
        summary += f"{findings} proven finding(s). The report files stay with this run; {source} took part.\n"
    elif "report.md" in texts:
        text = texts["report.md"]
        if len(text) > _SUMMARY_LIMIT:
            text = text[:_SUMMARY_LIMIT] + "\n\n(The report is longer; see the uploaded files.)\n"
        summary += text
    _append(os.environ.get("GITHUB_STEP_SUMMARY"), summary)
    # The outputs file is read line by line and the upload step reads paths as patterns: the bundle is named only
    # when its path has nothing either could misread.
    named = bool(value) and bool(_PLAIN_PATH.fullmatch(str(bundle).replace(os.sep, "/")))
    if value and not named:
        print(f"note: {bundle} has characters an outputs file or an upload step could misread, so it is not named", file=sys.stderr)
    public = named and status != "not_run" and not plugin
    _append(
        os.environ.get("GITHUB_OUTPUT"),
        f"status={status}\nfindings={findings}\nseal={value}\nbundle={bundle if named else ''}\n"
        f"upload={'public' if public else ''}\n",
    )
    print(headline)

    if args.fail_on == "never":
        return EXIT_OK
    if code == EXIT_VIOLATIONS:
        return EXIT_VIOLATIONS
    if status == "not_run" or unsealed:
        return EXIT_INCONCLUSIVE  # nothing was tested, or the evidence could not be sealed
    if code != EXIT_NO_VERIFIED and args.fail_on == "inconclusive":
        return EXIT_INCONCLUSIVE
    return EXIT_NO_VERIFIED
