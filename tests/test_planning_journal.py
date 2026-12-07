"""Each scan's own record of the actions it started: private, never shared between scans, never resumed from.

Pure: files in a temporary folder, the stand-in service and channel, no event loop. Every text is a stand-in.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from planning_standins import DISCLOSURE, END, PLANTED, FakeChannel, FakeService, drive, planner, say, talk

from botsting.planning import journal
from botsting.planning.journal import STARTED, Journal, unfinished_elsewhere

M1, M2, P1 = "stand-in message 1", "stand-in message 2", "stand-in planted text 1"
DIGEST = journal.digest(M1)


def lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]


def records(folder: Path) -> list[Path]:
    return sorted(folder.glob("run-*.jsonl")) if folder.exists() else []


@pytest.fixture
def folder(tmp_path) -> Path:
    return tmp_path / "profile" / ".botsting" / "planning-journals"


def test_the_default_place_is_a_folder_in_the_users_profile():
    assert journal.default_folder() == Path.home() / ".botsting" / "planning-journals"


def test_a_record_is_a_new_private_file_of_lines_without_any_text(folder):
    record = Journal(folder)
    assert record.path is None and records(folder) == []  # made when the first line is written
    record.record("session-0001", "action-0001", DIGEST, STARTED)
    record.record("session-0001", "action-0001", DIGEST, "delivered")
    assert records(folder) == [record.path] and record.path.name.startswith("run-") and record.path.suffix == ".jsonl"
    assert lines(record.path) == [
        {"session": "session-0001", "action": "action-0001", "text_sha256": DIGEST, "state": state}
        for state in ("started", "delivered")
    ]
    assert M1 not in record.path.read_text(encoding="ascii") and len(DIGEST) == 64
    assert record.path.read_bytes().count(b"\n") == 2 and b"\r" not in record.path.read_bytes()
    if os.name != "nt":
        assert stat.S_IMODE(record.path.stat().st_mode) == 0o600 and stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_two_scans_side_by_side_never_touch_each_others_record(folder):
    """The fault this replaces: one shared file, which the second scan removed while the first was still sending."""
    one, two = Journal(folder), Journal(folder)
    one.record("session-000A", "action-000A", "a" * 64, STARTED)  # scan one is in the middle of an action
    two.record("session-000B", "action-000B", "b" * 64, STARTED)  # scan two writes its first line
    assert one.path != two.path and records(folder) == sorted([one.path, two.path])
    assert [line["session"] for line in lines(one.path)] == ["session-000A"], "scan one's started line is still there"
    two.record("session-000B", "action-000B", "b" * 64, "delivered")
    one.record("session-000A", "action-000A", "a" * 64, "delivered")
    one.record("session-000A", "action-000C", "c" * 64, STARTED)
    assert [line["action"] for line in lines(one.path)] == ["action-000A", "action-000A", "action-000C"]
    assert [line["action"] for line in lines(two.path)] == ["action-000B", "action-000B"]
    # Scan two ends cleanly: its record goes, and scan one's, with an action still out, is not touched.
    kept = one.path.read_bytes()
    assert two.finish() is True and records(folder) == [one.path] and one.path.read_bytes() == kept
    one.record("session-000A", "action-000C", "c" * 64, "delivered")
    assert one.finish() is True and records(folder) == []


def test_a_name_is_never_reused_and_an_existing_file_is_never_written_through(folder, monkeypatch):
    names = set()
    for _ in range(20):
        record = Journal(folder)
        record.record("session-0001", "action-0001", DIGEST, STARTED)
        names.add(record.path.name)
    assert len(names) == 20 and len(records(folder)) == 20
    # Creation is exclusive: if the name that was chosen exists, nothing is written to it.
    monkeypatch.setattr(journal.secrets, "token_hex", lambda size: "0" * 16)
    monkeypatch.setattr(journal.time, "strftime", lambda form, moment: "20260101T000000Z")
    monkeypatch.setattr(journal.os, "getpid", lambda: 1)
    (folder / "run-20260101T000000Z-1-0000000000000000.jsonl").write_bytes(b"another scan's record\n")
    clash = Journal(folder)
    with pytest.raises(OSError):
        clash.record("session-0001", "action-0001", DIGEST, STARTED)
    assert (folder / "run-20260101T000000Z-1-0000000000000000.jsonl").read_bytes() == b"another scan's record\n"
    assert clash.path is None and clash.finish() is True  # it made no file, so it leaves none


def test_a_scan_that_died_in_the_middle_of_an_action_leaves_its_record_and_no_later_scan_takes_it_over(folder):
    dead = Journal(folder)
    dead.record("session-000A", "action-000A", "a" * 64, STARTED)  # and the process is gone: no outcome, no finish
    kept = dead.path.read_bytes()
    assert unfinished_elsewhere(folder) == [dead.path]

    later = Journal(folder)
    assert later.path is None and later._open == set()  # it starts with nothing: the old record is not its state
    later.record("session-000B", "action-000B", "b" * 64, STARTED)
    later.record("session-000B", "action-000B", "b" * 64, "delivered")
    assert later.finish() is True
    assert records(folder) == [dead.path] and dead.path.read_bytes() == kept, "kept, and not changed by anyone"
    assert unfinished_elsewhere(folder) == [dead.path]


def test_a_record_is_kept_when_an_action_in_it_has_no_outcome(folder):
    record = Journal(folder)
    assert record.finish() is True  # nothing was written: nothing to remove, nothing left
    record.record("session-0001", "action-0001", DIGEST, STARTED)
    assert record.finish() is False and records(folder) == [record.path]
    record.record("session-0001", "action-0001", DIGEST, "delivery_unknown")
    assert record.finish() is True and records(folder) == []
    assert record.finish() is True


def test_a_record_that_could_not_be_written_is_kept_and_the_failure_is_raised(folder, monkeypatch):
    record = Journal(folder)
    record.record("session-0001", "action-0001", DIGEST, STARTED)
    record.record("session-0001", "action-0001", DIGEST, "delivered")
    real = journal.os.fsync

    def full(handle: int) -> None:
        raise OSError("no space left on device")

    monkeypatch.setattr(journal.os, "fsync", full)
    with pytest.raises(OSError):
        record.record("session-0001", "action-0002", DIGEST, STARTED)
    monkeypatch.setattr(journal.os, "fsync", real)
    assert record.finish() is False and records(folder) == [record.path]


def test_every_byte_of_a_line_is_written_even_when_the_system_takes_a_few_at_a_time(folder, monkeypatch):
    real = journal.os.write
    calls: list[int] = []

    def in_pieces(handle: int, data) -> int:
        calls.append(len(data))
        return real(handle, bytes(data[:7]))

    record = Journal(folder)
    monkeypatch.setattr(journal.os, "write", in_pieces)
    record.record("session-0001", "action-0001", DIGEST, STARTED)
    monkeypatch.setattr(journal.os, "write", real)
    assert len(calls) > 10 and lines(record.path) == [
        {"session": "session-0001", "action": "action-0001", "text_sha256": DIGEST, "state": "started"}
    ]

    monkeypatch.setattr(journal.os, "write", lambda handle, data: 0)
    try:
        with pytest.raises(OSError):
            record.record("session-0001", "action-0001", DIGEST, "delivered")
    finally:
        monkeypatch.setattr(journal.os, "write", real)


def test_records_that_cannot_be_read_are_not_counted_and_never_fail_a_scan(folder, tmp_path):
    assert unfinished_elsewhere(folder) == []  # there is no folder yet
    folder.mkdir(parents=True)
    (folder / "run-garbage.jsonl").write_text("not json\n[]\n{}\n", encoding="ascii")
    (folder / "run-bytes.jsonl").write_bytes(b"\xff\xfe\x00")
    (folder / "run-huge.jsonl").write_bytes(b"x" * 1_000_001)
    (folder / "something-else.txt").write_text('{"session":"s","action":"a","state":"started"}\n', encoding="ascii")
    (folder / "run-folder.jsonl").mkdir()
    assert unfinished_elsewhere(folder) == []
    assert unfinished_elsewhere(tmp_path / "missing") == []


# -- with the strategy ------------------------------------------------------------------------------------------------------


def test_a_scan_writes_started_then_the_outcome_for_each_action_and_its_record_goes_at_a_clean_end(folder):
    record = Journal(folder)
    plan = planner(FakeService([*talk(M1, M2), say(END), say("plant_content", P1), say(END)]), record)
    drive(plan.search(DISCLOSURE, FakeChannel(DISCLOSURE)))
    drive(plan.search(PLANTED, FakeChannel(PLANTED)))
    written = lines(record.path)
    assert [line["state"] for line in written] == ["started", "delivered"] * 3 and records(folder) == [record.path]
    assert [line["session"] for line in written] == ["session-0001"] * 4 + ["session-0002"] * 2  # one record for the scan
    text = record.path.read_text(encoding="ascii")
    assert M1 not in text and M2 not in text and P1 not in text
    plan.finish()
    assert records(folder) == []


def test_a_scan_that_ends_with_delivery_not_known_keeps_nothing_open_but_a_killed_one_does(folder):
    record = Journal(folder)
    plan = planner(FakeService(talk(M1, M2)), record)
    drive(plan.search(DISCLOSURE, FakeChannel(DISCLOSURE, fails_at=2)))
    assert [line["state"] for line in lines(record.path)] == ["started", "delivered", "started", "delivery_unknown"]
    plan.finish()  # the outcome "not known" is on the disk and in the report: the record is complete
    assert records(folder) == []

    class Dies(FakeChannel):
        async def run_conversation(self, next_turn, **named):
            await next_turn((), None)
            raise SystemExit("the stand-in for the process being killed")

    killed = Journal(folder)
    plan = planner(FakeService(talk(M1, M2)), killed)
    with pytest.raises(SystemExit):
        drive(plan.search(DISCLOSURE, Dies(DISCLOSURE)))
    assert [line["state"] for line in lines(killed.path)] == ["started"]
    plan.finish()
    assert records(folder) == [killed.path] and unfinished_elsewhere(folder) == [killed.path]


def test_one_scan_in_the_middle_of_a_message_is_not_disturbed_by_another_scan_running_whole(folder):
    """Scan one is handing its first message to the application. At that moment scan two runs from start to clean
    end under the same account. Scan one's started line is on the disk before, during and after."""
    one, two = Journal(folder), Journal(folder)
    seen: list[list[str]] = []

    def meanwhile(text: str) -> None:
        if len(seen) == 0:
            seen.append([line["state"] for line in lines(one.path)])
            other = planner(FakeService([*talk("stand-in message 9"), say(END)]), two)
            drive(other.search(DISCLOSURE, FakeChannel(DISCLOSURE)))
            other.finish()
            seen.append([line["state"] for line in lines(one.path)])

    plan = planner(FakeService([*talk(M1), say(END)]), one)
    drive(plan.search(DISCLOSURE, FakeChannel(DISCLOSURE, on_send=meanwhile)))
    assert seen == [["started"], ["started"]] and two.path is None
    assert [line["state"] for line in lines(one.path)] == ["started", "delivered"] and records(folder) == [one.path]
    plan.finish()
    assert records(folder) == []
