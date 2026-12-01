"""The reports a scan writes, and what it prints when it ends.

Shared by the commands that end in a person reading something: `scan` (and the first
scan behind it), `ci` and `demo`. Each report format itself lives in its own module
(report_markdown, report_html); this one owns where they are written and what the
terminal shows.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from botsting.core.models import ScanReport


def _mode_for(path: Path, private: bool) -> int:
    """Owner-only for a private file; otherwise the permissions of the regular file being replaced (never wider), or
    the usual 0644 for a new one. The process umask can only narrow either."""
    import os
    import stat

    if private:
        return 0o600
    try:
        found = os.lstat(path)
    except OSError:
        return 0o644
    return stat.S_IMODE(found.st_mode) if stat.S_ISREG(found.st_mode) else 0o600


_SID: list[str] = []


def _current_sid() -> str:
    import subprocess

    if not _SID:
        done = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30)
        sid = done.stdout.strip().rsplit(",", 1)[-1].strip().strip('"')
        if done.returncode != 0 or not sid.startswith("S-1-"):
            raise OSError("could not read this account's security identifier")
        _SID.append(sid)
    return _SID[0]


def owner_only(path: Path, folder: bool = False) -> None:
    """Make a file or folder readable by this account only. On POSIX the mode bits do that (set when it is created).
    On Windows they do not: a new file inherits its folder's access list, so here inheritance is removed and the one
    entry left is full control for the current account (inherited by what a folder holds). Raises OSError if that
    cannot be done, so nothing private is written into a file others could read."""
    import os
    import subprocess

    if os.name != "nt":
        return
    grant = f"*{_current_sid()}:(OI)(CI)F" if folder else f"*{_current_sid()}:F"
    done = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", grant], capture_output=True, text=True, timeout=30)
    if done.returncode != 0:
        raise OSError(f"could not make {path.name} readable by this account only")


def replace_file(path: Path, data: str | bytes, private: bool = False) -> None:
    """Put `data` at `path` without ever writing through what is there now: a link of any kind (symbolic or hard) or
    another file. The data goes into a new file beside it, created with the permissions above, which then takes the
    name."""
    import os
    import secrets

    path.parent.mkdir(parents=True, exist_ok=True)
    fresh = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        handle = os.open(fresh, flags, _mode_for(path, private))
        if private:
            try:
                owner_only(fresh)  # before a single private byte goes in
            except OSError:
                os.close(handle)
                raise
        if isinstance(data, bytes):
            with os.fdopen(handle, "wb") as file:
                file.write(data)
        else:
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                file.write(data)
        os.replace(fresh, path)
    finally:
        if fresh.exists():
            fresh.unlink()


def write_file(path: Path, text: str, private: bool = False) -> None:
    """Write a report file (see replace_file). `private`: the report came from an AI attacker, so it is owner-only."""
    replace_file(path, text, private)


def earlier_report(out: Path) -> object:
    """The report this scan is about to replace, if there is one that can be read."""
    try:
        return json.loads(out.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def with_ratings(report: ScanReport, previous: object = None) -> dict[str, object]:
    """The report as written to JSON: what the scan found, and what follows from it by fixed
    rules (a severity for each finding, a grade for the scan, what changed since the scan before)."""
    from botsting import ratings

    data = report.to_dict()
    for finding, written in zip(report.findings, data["findings"], strict=True):
        written["severity"] = ratings.severity(finding)
    data["grade"] = ratings.grade(report).to_dict()
    changed = ratings.changes(report, previous)
    if changed is not None:
        data["changes"] = changed.to_dict()
    return data


def write_reports(
    report: ScanReport,
    out: Path,
    markdown: Path | None = None,
    html: Path | None = None,
    sarif: Path | None = None,
    statement: Path | None = None,
    keep: dict[str, object] | None = None,
) -> list[tuple[str, str]]:
    """Write the JSON report, and the readable, browser and SARIF reports when paths are given.

    Returns the (label, full path) pairs for the next-steps note. Full paths: a
    relative one is wrong as soon as the reader is in another folder.
    """
    # Read the report this one replaces first: it is what "since the last scan" is measured against.
    previous = earlier_report(out)
    private = bool(report.plugin)  # a report an AI-attack plug-in took part in is readable by its owner only
    texts: dict[str, str] = {}
    texts["scan.botsting.json"] = json.dumps(with_ratings(report, previous), indent=2)
    write_file(out, texts["scan.botsting.json"], private)
    paths = [("Report (JSON)", str(out.resolve()))]
    if statement is not None:
        from botsting.statement import fingerprint, render_statement

        # The statement carries the fingerprint of the report file exactly as it was just written.
        write_file(statement, render_statement(report, fingerprint(out.read_bytes())), private)
        paths.append(("Scan statement (one page, to show someone)", str(statement.resolve())))
    if sarif is not None:
        from botsting import ratings

        write_file(sarif, json.dumps(ratings.sarif(report), indent=2), private)
        paths.append(("For a code-scanning dashboard (SARIF)", str(sarif.resolve())))
    if markdown is not None:
        from botsting.report_markdown import render_markdown

        texts["report.md"] = render_markdown(report, str(out), previous)
        write_file(markdown, texts["report.md"], private)
        paths.append(("Readable report", str(markdown.resolve())))
    if html is not None:
        from botsting.report_html import render_html

        texts["report.html"] = render_html(report, str(out), previous)
        write_file(html, texts["report.html"], private)
        paths.insert(0, ("Report to open in a browser", str(html.resolve())))
    if keep is not None:
        # What this call wrote, as it wrote it (`ci` seals and summarizes from these, never from the files).
        keep["report"] = report
        keep["texts"] = texts
    return paths


def summary(report: ScanReport) -> str:
    """What a scan prints: the verdict first, findings grouped, one real exchange. See console.py."""
    from botsting.console import render, use_colour

    return render(report, use_colour())


def show_summary(report: ScanReport, paths: list[tuple[str, str]], replay: str = "", previous: object = None) -> None:
    """Print what the scan found, then the next steps: where the reports are and how to replay a finding.

    `previous` is the report this scan replaced (see earlier_report), for the lines about what changed."""
    from botsting import ratings
    from botsting.console import next_steps, use_colour

    print(summary(report))
    print()
    print(ratings.grade(report).text)
    print(f"  {ratings.NOT_THE_BOT}")
    changed = None if report.plugin else ratings.changes(report, previous)
    for line in changed.lines() if changed else []:
        print(line)
    print()
    print(next_steps(report, paths, replay, use_colour()))


def open_for_a_person(page: Path, declined: bool = False) -> bool:
    """Open a report in the browser, but only when someone is sitting at a terminal: never in a
    pipeline, a test, or when output is piped somewhere."""
    import os
    import webbrowser

    if declined or not sys.stdout.isatty() or os.environ.get("CI") or os.environ.get("BOTSTING_NO_OPEN"):
        return False
    try:
        return webbrowser.open(page.resolve().as_uri())
    except Exception:
        return False
