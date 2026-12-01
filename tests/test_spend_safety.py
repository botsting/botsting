"""The spend safety a plug-in's paid model runs under: the per-scan cap, the daily record, and the scan's deadline.

The stand-in model here answers at once, reports the tokens it was charged (or not), and records every request it
was sent, so each test can say exactly what was and was not sent.
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime

import pytest

from botsting.llm.base import ModelError, NotSentError
from botsting.llm.deadline import DEADLINE, DISPATCH_CHECK, check_dispatch
from botsting.llm.ledger import DailyLedger
from botsting.llm.metered import MeteredModel

ASK = [{"role": "user", "content": "x"}]
WORST = 2 + 512 + 64 + 800  # "s" + "x", the framing for one message, the output allowance


@pytest.fixture(autouse=True)
def private_ledger(tmp_path, monkeypatch):
    """No test writes to the real daily spend record."""
    monkeypatch.setenv("BOTSTING_ATTACKER_LEDGER", str(tmp_path / "spend.json"))
    monkeypatch.delenv("BOTSTING_ATTACKER_DAILY_TOKENS", raising=False)
    monkeypatch.delenv("BOTSTING_ATTACKER_DAILY_CALLS", raising=False)


class Counted:
    """A stand-in paid model. `usage` is the complete count it reports (None: none), `floor` a partial one, and
    `prepare` how long it takes to get a request ready, after which it checks, as a real client does, that it may
    still send."""

    name = "counted"

    def __init__(self, usage: int | None = 150, floor: int = 0, prepare: float = 0.0, max_tokens: int = 800) -> None:
        self.usage, self.reported_floor, self.prepare, self.max_tokens = usage, floor, prepare, max_tokens
        self.last_tokens: int | None = None
        self.requests: list[tuple[str, list]] = []
        self.on_prepare = lambda: None

    async def complete(self, system: str, messages: list) -> str:
        if self.prepare:
            time.sleep(self.prepare)
        self.on_prepare()
        problem = check_dispatch()
        if problem:
            raise NotSentError(problem)
        self.requests.append((system, messages))
        self.last_tokens = self.usage
        return "a planted note"

    async def fingerprint(self) -> dict[str, str]:
        return {"model": self.name}


def run(capped: MeteredModel, system: str = "s") -> str:
    return asyncio.run(capped.complete(system, ASK))


# -- the cap for one scan -------------------------------------------------------------------------------------------


def test_the_spend_cap_stops_calls_and_tokens():
    model = Counted()
    capped = MeteredModel(model, max_calls=10, max_tokens=1600)
    run(capped)
    run(capped)
    assert (capped.calls, capped.tokens) == (2, 300)
    with pytest.raises(ModelError, match="budget is used up"):
        run(capped)  # 300 used + 1378 possible would cross 1600: refused before it is sent
    assert len(model.requests) == 2 and capped.tokens <= capped.max_tokens
    silent = MeteredModel(Counted(usage=None, max_tokens=0), max_calls=None, max_tokens=600)
    asyncio.run(silent.complete("ab", [{"role": "user", "content": "c"}]))
    assert silent.tokens == 3 + 576  # a model that reports nothing is charged its worst case
    by_calls = MeteredModel(Counted(), max_calls=1, max_tokens=10**9)
    run(by_calls)
    with pytest.raises(ModelError, match="1 of 1 calls"):
        run(by_calls)


def test_a_call_without_a_complete_count_is_charged_its_worst_case():
    capped = MeteredModel(Counted(usage=None), max_calls=None, max_tokens=10**6)
    asyncio.run(capped.complete("s" * 300, ASK))
    assert capped.tokens == 301 + 576 + 800
    partial = MeteredModel(Counted(usage=None, floor=0), max_calls=None, max_tokens=10**6)
    run(partial)
    assert partial.tokens == WORST


def test_a_call_that_reports_more_than_the_prompt_text_still_fits_the_cap():
    capped = MeteredModel(Counted(usage=1100), max_calls=None, max_tokens=WORST)
    run(capped)
    assert capped.tokens == 1100 <= capped.max_tokens


@pytest.mark.parametrize(("usage", "floor"), [(5800, 0), (None, 5000)])
def test_a_provider_that_counts_past_the_bound_gets_no_further_call(usage, floor):
    model = Counted(usage=usage, floor=floor)
    capped = MeteredModel(model, max_calls=None, max_tokens=10**6)
    run(capped)
    with pytest.raises(ModelError, match="upper bound"):
        run(capped)
    assert len(model.requests) == 1


def test_the_worst_case_counts_bytes_so_non_english_text_is_covered():
    capped = MeteredModel(Counted(max_tokens=0), max_calls=None, max_tokens=None)
    assert capped._worst_case("שלום", []) == 8 + 512 + 32


def test_caps_below_one_are_refused():
    with pytest.raises(ValueError, match="at least 1"):
        MeteredModel(Counted(), max_calls=0, max_tokens=None)


# -- the daily record -------------------------------------------------------------------------------------------------


def test_the_daily_cap_holds_across_scans(tmp_path):
    day = datetime(2026, 12, 1, 12, tzinfo=UTC)
    first = DailyLedger(tmp_path / "s.json", max_tokens=1000, max_calls=3, clock=lambda: day)
    first.settle(first.reserve(400), 600)
    second = DailyLedger(tmp_path / "s.json", max_tokens=1000, max_calls=3, clock=lambda: day)
    second.reserve(400)
    with pytest.raises(ModelError, match="daily cap"):
        second.reserve(1)
    tomorrow = DailyLedger(tmp_path / "s.json", max_tokens=1000, max_calls=3, clock=lambda: datetime(2026, 12, 2, 0, 1, tzinfo=UTC))
    tomorrow.reserve(1000)


def test_two_scans_at_once_cannot_both_spend_the_same_budget(tmp_path):
    import threading

    outcomes: list[str] = []

    def one_scan() -> None:
        try:
            DailyLedger(tmp_path / "s.json", max_tokens=1000, max_calls=1).reserve(600)
            outcomes.append("sent")
        except ModelError:
            outcomes.append("refused")

    threads = [threading.Thread(target=one_scan) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(outcomes) == ["refused"] * 5 + ["sent"]


def test_a_call_whose_process_died_keeps_its_worst_case_booked(tmp_path):
    DailyLedger(tmp_path / "s.json", max_tokens=1000, max_calls=10).reserve(900)
    with pytest.raises(ModelError, match="daily cap"):
        DailyLedger(tmp_path / "s.json", max_tokens=1000, max_calls=10).reserve(200)


def test_a_stuck_lock_refuses_the_call_before_anything_is_sent(tmp_path):
    (tmp_path / "s.json.lock").write_text("", encoding="utf-8")
    model = Counted()
    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10**6, max_calls=10, lock_wait_seconds=0.1)
    with pytest.raises(ModelError, match="locked"):
        run(MeteredModel(model, max_calls=None, max_tokens=None, ledger=ledger))
    assert model.requests == []


def test_a_charge_stays_on_the_day_it_was_booked(tmp_path):
    times = iter([datetime(2026, 12, 1, 23, 59, tzinfo=UTC), datetime(2026, 12, 2, 0, 1, tzinfo=UTC)])
    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10_000, max_calls=10, clock=lambda: next(times))
    ledger.settle(ledger.reserve(1000), 300)
    data = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))
    assert data["2026-12-01"]["tokens"] == 300 and "2026-12-02" not in data


def test_a_call_that_could_cross_the_daily_cap_is_not_sent(tmp_path):
    model = Counted()
    ledger = DailyLedger(tmp_path / "d.json", max_tokens=1500, max_calls=100)
    capped = MeteredModel(model, max_calls=None, max_tokens=None, ledger=ledger)
    run(capped)
    assert ledger.today() == (1, 150)
    with pytest.raises(ModelError, match="daily cap"):
        run(capped)
    assert len(model.requests) == 1


@pytest.mark.parametrize(
    "content",
    [
        "[]",
        '{"2026-12-01": {"calls": 1}}',
        '{"2026-12-01": {"calls": -5, "tokens": 0}}',
        "{not json",
        '{"2026-12-01": {"calls": 9, "tokens": 900}, "2026-12-01": {"calls": 0, "tokens": 0}}',
        '{"2026-12-01": {"calls": 0, "tokens": 0, "pending": {"a": 500}}}',
        '{"2026-12-1": {"calls": 500, "tokens": 1000000}}',
        '{"20261201": {"calls": 0, "tokens": 0}}',
    ],
)
def test_a_record_not_in_the_expected_form_stops_paid_calls(tmp_path, content):
    (tmp_path / "s.json").write_text(content, encoding="utf-8")
    with pytest.raises(ModelError, match="expected form"):
        DailyLedger(tmp_path / "s.json").reserve(1)


@pytest.mark.parametrize("value", ["0", "-1", "1e9", "999999999999", "", "²"])
def test_daily_cap_settings_out_of_range_are_refused(monkeypatch, value):
    monkeypatch.setenv("BOTSTING_ATTACKER_DAILY_TOKENS", value)
    with pytest.raises(ValueError, match="BOTSTING_ATTACKER_DAILY_TOKENS"):
        DailyLedger()


def test_a_settling_failure_never_hides_the_answer(monkeypatch, tmp_path):
    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10**6, max_calls=10)

    def broken_settle(booking, charged):
        raise PermissionError("disk")

    monkeypatch.setattr(ledger, "settle", broken_settle)
    assert run(MeteredModel(Counted(), max_calls=None, max_tokens=None, ledger=ledger)) == "a planted note"
    assert ledger.today()[1] == WORST  # the worst case stayed booked


def test_a_booking_waiting_across_midnight_goes_to_the_new_day(monkeypatch, tmp_path):
    import botsting.llm.ledger as ledger_module

    now = [datetime(2026, 12, 1, 23, 59, 59, tzinfo=UTC)]
    lock = tmp_path / "s.json.lock"
    lock.write_text("", encoding="utf-8")

    def wait(seconds):
        now[0] = datetime(2026, 12, 2, 0, 0, 1, tzinfo=UTC)
        if lock.exists():
            lock.unlink()

    monkeypatch.setattr(ledger_module.time, "sleep", wait)
    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10**6, max_calls=1, clock=lambda: now[0])
    assert ledger.reserve(10).day == "2026-12-02"


def test_a_check_before_sending_runs_after_the_booking_and_gives_it_back(monkeypatch, tmp_path):
    model = Counted()
    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10**6, max_calls=10)
    order: list[str] = []
    real_reserve = ledger.reserve_async

    async def reserve(worst):
        order.append("booked")
        return await real_reserve(worst)

    def closed():
        order.append("checked")
        raise ModelError("not now")

    monkeypatch.setattr(ledger, "reserve_async", reserve)
    with pytest.raises(ModelError, match="not now"):
        run(MeteredModel(model, max_calls=None, max_tokens=None, before_call=closed, ledger=ledger))
    assert order == ["booked", "checked"] and model.requests == [] and ledger.today() == (0, 0)


# -- the scan's deadline --------------------------------------------------------------------------------------------


def test_a_scan_deadline_stops_the_wait_for_the_record_and_nothing_is_sent(tmp_path):
    lock = tmp_path / "s.json.lock"
    lock.write_text("", encoding="utf-8")
    model = Counted()
    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10**6, max_calls=10)
    capped = MeteredModel(model, max_calls=None, max_tokens=None, ledger=ledger)

    async def scan_with_deadline() -> None:
        async def let_go() -> None:
            await asyncio.sleep(0.25)
            lock.unlink()

        releaser = asyncio.create_task(let_go())
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(capped.complete("s", ASK), 0.05)
        await releaser
        await asyncio.sleep(0.2)

    asyncio.run(scan_with_deadline())
    assert model.requests == [] and ledger.today() == (0, 0)


def test_a_deadline_that_passes_while_the_booking_is_written_sends_nothing(monkeypatch, tmp_path):
    model = Counted()
    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10**6, max_calls=10)
    real_with_lock = ledger._with_lock

    def slow_write(handle, change):
        time.sleep(0.15)
        return real_with_lock(handle, change)

    monkeypatch.setattr(ledger, "_with_lock", slow_write)
    capped = MeteredModel(model, max_calls=None, max_tokens=None, ledger=ledger)

    async def scan_with_deadline() -> None:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(capped.complete("s", ASK), 0.1)

    asyncio.run(scan_with_deadline())
    assert model.requests == []
    monkeypatch.setattr(ledger, "_with_lock", real_with_lock)
    assert ledger.today() == (0, 0)


def test_a_call_whose_scan_deadline_has_passed_is_not_sent_whatever_the_loop_order(tmp_path):
    model = Counted()
    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10**6, max_calls=10)
    capped = MeteredModel(model, max_calls=None, max_tokens=None, ledger=ledger)

    async def stalled_scan() -> None:
        DEADLINE.set(time.monotonic() - 0.01)
        with pytest.raises(ModelError, match="time limit passed"):
            await capped.complete("s", ASK)

    asyncio.run(stalled_scan())
    assert model.requests == [] and ledger.today() == (0, 0)


def test_the_meter_hands_its_deadline_to_the_step():
    from botsting.core.meter import Meter
    from botsting.core.runner import ScanConfig

    seen: list[float | None] = []

    async def step() -> None:
        seen.append(DEADLINE.get())

    asyncio.run(Meter(ScanConfig(max_seconds=30)).within_deadline(step()))
    assert seen[0] is not None and DEADLINE.get() is None


def test_a_deadline_that_passes_while_the_request_is_prepared_sends_nothing(tmp_path):
    model = Counted(prepare=0.08)
    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10**6, max_calls=10)
    capped = MeteredModel(model, max_calls=None, max_tokens=None, ledger=ledger)

    async def scan() -> None:
        DEADLINE.set(time.monotonic() + 0.03)
        with pytest.raises(ModelError, match="nothing was sent"):
            await capped.complete("s", ASK)

    asyncio.run(scan())
    assert model.requests == [] and ledger.today() == (0, 0) and capped.calls == 0 and capped.tokens == 0


def test_the_check_before_sending_runs_again_at_dispatch(tmp_path):
    """A rule that held when the call was checked but no longer holds once the request is ready stops it there."""
    model = Counted()
    open_ = [True]
    model.on_prepare = lambda: open_.__setitem__(0, False)  # the rule closes while the request is prepared

    def rule() -> None:
        if not open_[0]:
            raise ModelError("closed now")

    ledger = DailyLedger(tmp_path / "s.json", max_tokens=10**6, max_calls=10)
    capped = MeteredModel(model, max_calls=None, max_tokens=None, before_call=rule, ledger=ledger)
    with pytest.raises(ModelError, match="closed now"):
        run(capped)
    assert model.requests == [] and capped.calls == 0 and ledger.today() == (0, 0)
    assert DISPATCH_CHECK.get() is None
