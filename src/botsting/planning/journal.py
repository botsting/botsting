"""A record, kept on this machine, of which of the service's actions a scan started and how each ended.

Before an action is carried out, one line is written and flushed to the disk: the session, the action's identifier,
the SHA-256 of its text, and "started". When the outcome is known a second line gives it. The text itself is not
kept here, and neither is a reply.

Why: an action that was started and has no outcome line is one whose delivery is not known (the scan was killed, the
machine went down). Such an action is never carried out again.

Every scan has a record of its own:

- It is a new file in `~/.botsting/planning-journals/`, named for the moment, the process and 16 random characters,
  created only if no file of that name exists and readable by this account only. Two scans running at once under one
  account therefore never write to, replace or remove each other's record.
- A scan never reads a record as its own state: it starts with none, and nothing is ever resumed from one.
- At the end of a scan its record is removed, if every action in it has its outcome on the disk. A record with an
  action left "started", or one that could not be written, is kept: it is the only trace that a message may have
  reached the application. Such records are never removed here. The next scan with `--ai` says that they exist and
  where; deleting them is the user's to do.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from pathlib import Path

STARTED = "started"
_MAX_BYTES = 1_000_000
_MAX_RECORDS_READ = 200


def default_folder() -> Path:
    return Path.home() / ".botsting" / "planning-journals"


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _write_all(handle: int, data: bytes) -> None:
    """Write every byte, however many calls that takes. OSError when the system takes none."""
    view = memoryview(data)
    while view:
        written = os.write(handle, view)
        if written <= 0:
            raise OSError("the record could not be written")
        view = view[written:]


def _flush_folder(folder: Path) -> None:
    """Have a new or removed name in `folder` on the disk too (POSIX; Windows keeps its own journal of names)."""
    if os.name == "nt":
        return
    handle = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


class Journal:
    """One scan's record. Its file is made when the first line is written."""

    def __init__(self, folder: Path | None = None) -> None:
        self.folder = folder or default_folder()
        self.path: Path | None = None
        self._open: set[tuple[str, str]] = set()  # started, with no outcome on the disk yet
        self._failed = False

    def _create(self) -> int:
        from botsting.private_files import open_new

        self.folder.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.folder, 0o700)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        path = self.folder / f"run-{stamp}-{os.getpid()}-{secrets.token_hex(8)}.jsonl"
        handle = open_new(path)  # fails if the name exists; readable by this account only from the moment it exists
        self.path = path
        if os.name == "nt":
            import msvcrt

            msvcrt.setmode(handle, os.O_BINARY)
        return handle

    def record(self, session: str, action: str, text_sha256: str, state: str) -> None:
        """Write one line and have it on the disk before returning. OSError when that cannot be done."""
        line = json.dumps({"session": session, "action": action, "text_sha256": text_sha256, "state": state}) + "\n"
        try:
            created = self.path is None
            if self.path is None:
                handle = self._create()
            else:
                flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                handle = os.open(self.path, flags)
            try:
                _write_all(handle, line.encode("ascii"))
                os.fsync(handle)
            finally:
                os.close(handle)
            if created:
                _flush_folder(self.folder)
        except OSError:
            self._failed = True
            raise
        if state == STARTED:
            self._open.add((session, action))
        else:
            self._open.discard((session, action))

    def finish(self) -> bool:
        """At the end of the scan: remove this scan's record if every action in it has its outcome on the disk.
        Returns whether nothing is left behind. Never raises."""
        if self.path is None:
            return True
        if self._open or self._failed:
            return False
        try:
            self.path.unlink(missing_ok=True)
            _flush_folder(self.folder)
        except OSError:
            return False
        self.path = None
        return True


def unfinished_elsewhere(folder: Path | None = None) -> list[Path]:
    """The records of other scans (ended badly, or still running) that hold an action started and without an
    outcome. They are only counted, to tell the user: nothing in them is used by this scan."""
    folder = folder or default_folder()
    try:
        names = sorted(folder.glob("run-*.jsonl"))[:_MAX_RECORDS_READ]
    except OSError:
        return []
    found: list[Path] = []
    for path in names:
        try:
            if path.stat().st_size > _MAX_BYTES:
                continue
            lines = path.read_text(encoding="ascii").splitlines()
        except (OSError, ValueError):
            continue
        last: dict[tuple[str, str], str] = {}
        for line in lines:
            try:
                entry = json.loads(line)
                last[(str(entry["session"]), str(entry["action"]))] = str(entry["state"])
            except (ValueError, KeyError, TypeError):
                continue
        if STARTED in last.values():
            found.append(path)
    return found
