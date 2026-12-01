"""The absolute time (time.monotonic) by which the current scan step must finish, if any.

The scan's meter sets it around each step it runs under its time limit, and a paid model checks it right before it
sends anything: a call whose deadline has already passed is not sent, whatever order the event loop runs things in.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from contextvars import ContextVar

DEADLINE: ContextVar[float | None] = ContextVar("botsting_deadline", default=None)
# A check the paid model runs at the moment of dispatch (the spend cap's off-peak rule), so time spent preparing the
# request cannot carry it past a rule that held a moment earlier. It raises to stop the call.
DISPATCH_CHECK: ContextVar[Callable[[], None] | None] = ContextVar("botsting_dispatch_check", default=None)


def passed() -> bool:
    deadline = DEADLINE.get()
    return deadline is not None and time.monotonic() >= deadline


def check_dispatch() -> str:
    """Why a call must not be sent right now, or "" if it may: the scan's deadline, then the dispatch check."""
    if passed():
        return "the scan's time limit passed before the call was sent; nothing was sent"
    check = DISPATCH_CHECK.get()
    if check is not None:
        try:
            check()
        except Exception as exc:
            return f"{exc}; nothing was sent"
    return ""
