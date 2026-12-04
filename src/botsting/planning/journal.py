"""A record, kept on this machine, of which of the service's actions were started and how each ended.

Before an action is carried out, one line is written and flushed to the disk: the session, the action's identifier,
the SHA-256 of its text, and "started". When the outcome is known a second line gives it. The text itself is not
kept here, and neither is a reply.

Why: an action that was started and has no outcome line is one whose delivery is not known (the scan was killed, the
machine went down). Such an action is never carried out again. This is not a journal to resume from: a new run starts
a new record and never continues an old session. All it does with the old record is say, once, that the run before
ended in the middle of an action.

The file is `~/.botsting/planning-journal.jsonl`, readable by this account only.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

STARTED = "started"
_MAX_BYTES = 1_000_000


def default_path() -> Path:
    return Path.home() / ".botsting" / "planning-journal.jsonl"


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


class Journal:
    """This run's record. The file is made, in place of an earlier run's, when the first line is written."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_path()
        self._begun = False

    def record(self, session: str, action: str, text_sha256: str, state: str) -> None:
        """Write one line and have it on the disk before returning. OSError when that cannot be done."""
        line = json.dumps({"session": session, "action": action, "text_sha256": text_sha256, "state": state}) + "\n"
        if self._begun:
            handle = os.open(self.path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
        else:
            from botsting.private_files import open_new

            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.unlink(missing_ok=True)
            handle = open_new(self.path)  # readable by this account only, from the moment it exists
            self._begun = True
        try:
            os.write(handle, line.encode("ascii"))
            os.fsync(handle)
        finally:
            os.close(handle)


def left_unfinished(path: Path | None = None) -> bool:
    """Whether the record of the run before holds an action that was started and has no outcome."""
    path = path or default_path()
    try:
        if path.stat().st_size > _MAX_BYTES:
            return False
        lines = path.read_text(encoding="ascii").splitlines()
    except (OSError, ValueError):
        return False
    last: dict[tuple[str, str], str] = {}
    for line in lines:
        try:
            entry = json.loads(line)
            last[(str(entry["session"]), str(entry["action"]))] = str(entry["state"])
        except (ValueError, KeyError, TypeError):
            continue
    return STARTED in last.values()
