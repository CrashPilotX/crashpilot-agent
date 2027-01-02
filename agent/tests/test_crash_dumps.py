"""Reading the kernel log a machine saved as it crashed."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from crashpilot.collectors.crash_dumps import (
    CrashDumpCollector,
    join_parts,
    last_uptime,
    nvme_drives,
)

from .crash_dump_samples import DISK_LOSS, DRIVER_PANIC, as_pstore

PANIC_AT = 1_800_000_000  # 2027-01-15T08:00:00Z


def collect(tmp_path: Path) -> dict:
    return asyncio.run(CrashDumpCollector(
        tmp_path / "systemd", tmp_path / "raw", tmp_path / "crash", tmp_path / "nvme",
    ).collect())


def systemd_dump(tmp_path: Path, log: str, *, nested: bool = True, parts: bool = True, when: int = PANIC_AT) -> Path:
    folder = tmp_path / "systemd" / str(when)
    folder = folder / "001" if nested else folder
    folder.mkdir(parents=True)
    joined = folder / "dmesg.txt"
    joined.write_text(as_pstore(log))
    if parts:
        part = folder / "dmesg-efi_pstore-1"
        part.write_text("Panic#1 Part1\n")
        os.utime(part, (when, when))
    return joined


def test_parts_are_put_back_in_reading_order_without_levels():
    text = as_pstore(DISK_LOSS)
    assert text.startswith("Panic#1 Part4\n<4>")
    assert join_parts(text) == [("Panic", DISK_LOSS)]


def test_parts_are_ordered_even_when_the_file_is_not():
    chunks = as_pstore(DISK_LOSS).split("Panic#1 ")[1:]
    shuffled = "".join(f"Panic#1 {chunk}" for chunk in reversed(chunks))
    assert join_parts(shuffled) == [("Panic", DISK_LOSS)]


def test_an_oops_and_the_panic_after_it_stay_separate():
    text = as_pstore("[  1.000000] first", kind="Oops", count=1) + as_pstore("[  2.000000] second", count=2)
    assert join_parts(text) == [("Oops", "[  1.000000] first"), ("Panic", "[  2.000000] second")]


def test_text_without_part_headers_is_one_record():
    assert join_parts("<0>[  9.000000] Kernel panic - not syncing: x\n") == [("", "[  9.000000] Kernel panic - not syncing: x")]
    assert join_parts(" \n\x00") == []


def test_last_uptime():
    assert last_uptime(DISK_LOSS) == pytest.approx(7381.20002)
    assert last_uptime("no stamps") is None


@pytest.mark.parametrize("nested", [True, False])
def test_reads_what_systemd_saved_in_either_layout(tmp_path, nested):
    systemd_dump(tmp_path, DISK_LOSS, nested=nested)
    [dump] = collect(tmp_path)["dumps"]
    assert dump["kind"] == "panic" and dump["source"] == "pstore"
    assert dump["saved_at"] == "2027-01-15T08:00:00Z"
    assert dump["log"] == DISK_LOSS


@pytest.mark.parametrize("nested", [True, False])
def test_the_time_is_the_crash_not_when_systemd_joined_the_file(tmp_path, nested):
    # The joined file is written at the next boot, which was days later here. With the chunks
    # gone, the folder name still says when.
    joined = systemd_dump(tmp_path, DISK_LOSS, nested=nested, parts=False)
    os.utime(joined, (PANIC_AT + 500_000, PANIC_AT + 500_000))
    assert collect(tmp_path)["dumps"][0]["saved_at"] == "2027-01-15T08:00:00Z"


def test_reads_dumps_still_in_the_firmware_and_keeps_two_crashes_apart(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    for start, log in ((PANIC_AT, DISK_LOSS), (PANIC_AT + 3600, DRIVER_PANIC)):
        for index, chunk in enumerate(as_pstore(log).split("Panic#1 ")[1:]):
            path = raw / f"dmesg-efi_pstore-{start}{index:02d}"
            path.write_text(f"Panic#1 {chunk}")
            os.utime(path, (start, start))
    (raw / "dmesg-efi_pstore-9.enc.z").write_bytes(b"\x00compressed")
    assert [dump["log"] for dump in collect(tmp_path)["dumps"]] == [DRIVER_PANIC, DISK_LOSS]


def test_reads_a_kdump_log_from_its_end(tmp_path):
    folder = tmp_path / "crash" / "202701150800"
    folder.mkdir(parents=True)
    path = folder / "dmesg.202701150800"
    path.write_text("[    1.000000] filler line\n" * 20_000 + DRIVER_PANIC)
    os.utime(path, (PANIC_AT, PANIC_AT))
    [dump] = collect(tmp_path)["dumps"]
    assert dump["source"] == "kdump" and dump["kind"] == "panic"
    assert dump["log"].endswith("Fatal exception in interrupt")
    assert len(dump["log"]) == 60_000


def test_nothing_saved_is_not_the_same_as_not_allowed_to_look(tmp_path, monkeypatch):
    (tmp_path / "systemd").mkdir()
    empty = collect(tmp_path)
    assert empty["dumps"] == [] and empty["searched"] == ["pstore"]

    real = Path.iterdir

    def denied(self):
        if self.name == "systemd":
            raise PermissionError(13, "denied")
        return real(self)

    monkeypatch.setattr(Path, "iterdir", denied)
    assert collect(tmp_path)["searched"] == []


def test_a_folder_that_is_not_there_was_not_searched(tmp_path):
    # A container without the host's folder mounted.
    assert collect(tmp_path) == {"dumps": [], "searched": [], "drives": []}


def test_only_the_newest_dumps_are_kept(tmp_path):
    for index in range(7):
        systemd_dump(tmp_path, DISK_LOSS, when=PANIC_AT + index * 1000)
    dumps = collect(tmp_path)["dumps"]
    assert len(dumps) == 5
    assert dumps[0]["saved_at"] == "2027-01-15T09:40:00Z"


def test_drives_are_named_without_their_serial_number(tmp_path):
    drive = tmp_path / "nvme" / "nvme0"
    drive.mkdir(parents=True)
    for name, value in (("model", "Example SSD 4TB   "), ("firmware_rev", "1.0A"), ("address", "0000:04:00.0"), ("serial", "SECRET1")):
        (drive / name).write_text(value + "\n")
    assert nvme_drives(tmp_path / "nvme") == [
        {"name": "nvme0", "model": "Example SSD 4TB", "firmware": "1.0A", "address": "0000:04:00.0"},
    ]
    assert nvme_drives(tmp_path / "missing") == []
