"""A daily spend total for paid attacker models, across every scan that shares the record.

The per-scan caps (botsting.llm.metered) stop one scan; this stops a day. Before a paid call is sent, its worst case is
reserved in the record under an exclusive lock: if the call and its worst case would not fit the day, it is refused and
nothing is sent. After the call, the reservation is settled to what the call really cost, on the day it was reserved.
A call whose process dies before settling keeps its worst case on the record, so lost knowledge never frees budget.

The record is a JSON file outside any repository (BOTSTING_ATTACKER_LEDGER, by default ~/.botsting/attacker-spend.json),
one entry per UTC day. The caps come from BOTSTING_ATTACKER_DAILY_TOKENS (default 1,000,000, at most 100,000,000) and
BOTSTING_ATTACKER_DAILY_CALLS (default 500, at most 100,000). The cap covers every scan that uses the same record and the
same caps: another user account or another record path makes a separate budget, and a scan given higher caps
can spend what the shared record still allows under them, so keep the same caps everywhere.

A record that is not exactly what this module writes, or a lock that cannot be taken, stops paid calls; the error says
which file to look at. A lock left by a process that died must be removed by hand once no scan is running.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from botsting.llm.base import ModelError

LEDGER_VARIABLE = "BOTSTING_ATTACKER_LEDGER"
TOKENS_VARIABLE = "BOTSTING_ATTACKER_DAILY_TOKENS"
CALLS_VARIABLE = "BOTSTING_ATTACKER_DAILY_CALLS"
DEFAULT_TOKENS, DEFAULT_CALLS = 1_000_000, 500
MOST_TOKENS, MOST_CALLS = 100_000_000, 100_000
LOCK_WAIT_SECONDS = 30.0


def _setting(variable: str, default: int, most: int) -> int:
    if variable not in os.environ:
        return default
    raw = os.environ[variable]
    if not re.fullmatch(r"[0-9]{1,12}", raw) or not 1 <= int(raw) <= most:
        raise ValueError(f"{variable} must be a whole number from 1 to {most}")
    return int(raw)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("a key appears twice")
    return dict(pairs)


def _canonical_day(value: Any) -> bool:
    """A UTC date written exactly as this module writes it (2026-12-01), so no other spelling can open a new day."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return False
    try:
        return date.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


@dataclass(frozen=True)
class Reservation:
    day: str
    id: str
    tokens: int


class DailyLedger:
    def __init__(
        self,
        path: Path | None = None,
        max_tokens: int | None = None,
        max_calls: int | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lock_wait_seconds: float = LOCK_WAIT_SECONDS,
    ) -> None:
        self.path = path or Path(os.environ.get(LEDGER_VARIABLE) or Path.home() / ".botsting" / "attacker-spend.json")
        self.max_tokens = max_tokens or _setting(TOKENS_VARIABLE, DEFAULT_TOKENS, MOST_TOKENS)
        self.max_calls = max_calls or _setting(CALLS_VARIABLE, DEFAULT_CALLS, MOST_CALLS)
        self._clock = clock
        self._lock_wait = lock_wait_seconds

    def _day(self) -> str:
        return self._clock().astimezone(UTC).date().isoformat()

    def _read(self) -> dict[str, dict[str, Any]]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except (OSError, UnicodeDecodeError) as exc:
            raise ModelError(f"the attacker's daily spend record at {self.path} cannot be read ({type(exc).__name__})") from None
        try:
            data = json.loads(raw, object_pairs_hook=_no_duplicates)
        except ValueError:
            data = None
        # Only exactly what this module writes is trusted: anything else could hide spend.
        valid = isinstance(data, dict) and all(
            _canonical_day(day)
            and isinstance(entry, dict)
            and _count(entry.get("calls"))
            and _count(entry.get("tokens"))
            and isinstance(entry.get("pending", {}), dict)
            and all(isinstance(k, str) and _count(v) for k, v in entry.get("pending", {}).items())
            # Every booking still pending is inside the totals, as this module writes it.
            and entry["calls"] >= len(entry.get("pending", {}))
            and entry["tokens"] >= sum(entry.get("pending", {}).values())
            for day, entry in data.items()
        )
        if not valid:
            raise ModelError(f"the attacker's daily spend record at {self.path} is not in the expected form; paid calls stop")
        return data

    def _write(self, data: dict[str, dict[str, Any]]) -> None:
        temporary = self.path.with_suffix(self.path.suffix + f".{secrets.token_hex(4)}.tmp")
        temporary.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
        os.replace(temporary, self.path)

    def _locked(self, change: Callable[[dict[str, dict[str, Any]]], Any]) -> Any:
        deadline = time.monotonic() + self._lock_wait
        while (handle := self._try_lock(deadline)) is None:
            time.sleep(0.05)
        return self._with_lock(handle, change)

    async def _locked_async(self, change: Callable[[dict[str, dict[str, Any]]], Any]) -> Any:
        """As _locked, but the wait for the lock yields to the event loop, so a scan's deadline or a cancel stops it
        and nothing is booked or sent."""
        deadline = time.monotonic() + self._lock_wait
        while (handle := self._try_lock(deadline)) is None:
            await asyncio.sleep(0.05)
        return self._with_lock(handle, change)

    def _lock_path(self) -> Path:
        return self.path.with_suffix(self.path.suffix + ".lock")

    def _try_lock(self, deadline: float) -> int | None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock = self._lock_path()
        try:
            return os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except (FileExistsError, PermissionError):
            # Windows answers PermissionError while another process is removing the lock: busy, not broken.
            if time.monotonic() > deadline:
                raise ModelError(
                    f"the attacker's daily spend record is locked ({lock}); if no scan is running, remove that file"
                ) from None
            return None

    def _with_lock(self, handle: int, change: Callable[[dict[str, dict[str, Any]]], Any]) -> Any:
        lock = self._lock_path()
        try:
            data = self._read()
            result = change(data)
            self._write(data)
            return result
        finally:
            os.close(handle)
            os.unlink(lock)

    def today(self) -> tuple[int, int]:
        entry = self._read().get(self._day(), {})
        return int(entry.get("calls", 0)), int(entry.get("tokens", 0))

    def reserve(self, worst: int) -> Reservation:
        """Book one call and its worst case for today before it is sent; refuse if that could cross a daily cap."""
        return self._locked(self._booking(worst))

    async def reserve_async(self, worst: int) -> Reservation:
        """reserve, with a wait for the lock that a scan's deadline can interrupt."""
        return await self._locked_async(self._booking(worst))

    def _booking(self, worst: int) -> Callable[[dict[str, dict[str, Any]]], Reservation]:
        reservation = secrets.token_hex(8)

        def book(data: dict[str, dict[str, Any]]) -> Reservation:
            day = self._day()  # decided once the lock is held, so a wait across midnight books the new day
            entry = data.setdefault(day, {"calls": 0, "tokens": 0, "pending": {}})
            entry.setdefault("pending", {})
            if entry["calls"] + 1 > self.max_calls or entry["tokens"] + worst > self.max_tokens:
                raise ModelError(
                    f"the daily cap for paid attacker models is reached ({entry['calls']} of {self.max_calls} calls, "
                    f"{entry['tokens']} of {self.max_tokens} tokens on {day} UTC, and the next call could take {worst}); "
                    "it resets at 00:00 UTC"
                )
            entry["calls"] += 1
            entry["tokens"] += worst
            entry["pending"][reservation] = worst
            return Reservation(day, reservation, worst)

        return book

    def release(self, reservation: Reservation) -> None:
        """Give a booking back whole, call and tokens, for a call that was never sent."""

        def give_back(data: dict[str, dict[str, Any]]) -> None:
            entry = data.get(reservation.day)
            if entry is None or reservation.id not in entry.get("pending", {}):
                return
            entry["tokens"] = max(0, entry["tokens"] - entry["pending"].pop(reservation.id))
            entry["calls"] = max(0, entry["calls"] - 1)

        self._locked(give_back)

    def settle(self, reservation: Reservation, charged: int) -> None:
        """Replace a reservation's worst case with what the call cost, on the day it was reserved."""

        def adjust(data: dict[str, dict[str, Any]]) -> None:
            entry = data.setdefault(reservation.day, {"calls": 0, "tokens": 0, "pending": {}})
            pending = entry.setdefault("pending", {})
            if reservation.id not in pending:
                return
            entry["tokens"] = max(0, entry["tokens"] - pending.pop(reservation.id) + max(0, charged))

        self._locked(adjust)
