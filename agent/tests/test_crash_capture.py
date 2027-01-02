"""Whether a machine could have recorded a crash, and what it is missing."""

from __future__ import annotations

from pathlib import Path

from crashpilot.collectors.crash_capture import (
    can_save_panic,
    capture_gaps,
    capture_status,
    read_crash_capture,
    stays_down_after_panic,
)


def machine(root: Path, *, backend: str | None = "efi_pstore", efi=True, kdump="0", panic="0", watchdog=None, journal=True) -> Path:
    def put(path: str, text: str) -> None:
        file = root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text + "\n")

    if backend is not None:
        put("sys/module/pstore/parameters/backend", backend)
    if efi:
        (root / "sys/firmware/efi").mkdir(parents=True)
    put("sys/kernel/kexec_crash_loaded", kdump)
    put("proc/sys/kernel/panic", panic)
    if watchdog:
        put("sys/class/watchdog/watchdog0/state", watchdog)
    if journal:
        (root / "var/log/journal").mkdir(parents=True)
    return root


def keys(capture: dict) -> list[str]:
    return [gap["key"] for gap in capture_gaps(capture)]


def test_a_uefi_machine_can_save_a_panic_but_stays_down_after_it(tmp_path):
    capture = read_crash_capture(machine(tmp_path))
    assert capture["panic_storage"] == "efi_pstore" and capture["firmware"] == "uefi"
    assert can_save_panic(capture) and stays_down_after_panic(capture)
    assert keys(capture) == ["panic_reboot", "watchdog"]


def test_a_legacy_bios_machine_has_nowhere_to_save_one(tmp_path):
    # The kernel prints "(null)" here, which must not be read as the name of a backend.
    capture = read_crash_capture(machine(tmp_path, backend="(null)", efi=False))
    assert capture["panic_storage"] is None and capture["firmware"] == "legacy_bios"
    assert not can_save_panic(capture)
    assert keys(capture) == ["panic_reboot", "panic_storage", "watchdog"]
    assert "legacy BIOS" in capture_gaps(capture)[1]["problem"]


def test_kdump_also_counts_as_able_to_save(tmp_path):
    assert can_save_panic(read_crash_capture(machine(tmp_path, backend=None, efi=False, kdump="1")))


def test_a_fully_set_up_machine_has_no_gaps(tmp_path):
    capture = read_crash_capture(machine(tmp_path, panic="30", watchdog="active"))
    assert keys(capture) == []
    assert capture_status(capture)["can_save_panic"] is True and capture_status(capture)["gaps"] == []


def test_an_idle_watchdog_and_an_unsaved_journal_are_gaps(tmp_path):
    assert keys(read_crash_capture(machine(tmp_path, panic="-1", watchdog="inactive", journal=False))) == ["watchdog", "journal"]


def test_an_unreadable_setting_is_not_reported_as_wrong(tmp_path):
    capture = read_crash_capture(tmp_path)
    assert capture["panic_reboot_s"] is None
    assert "panic_reboot" not in keys(capture)
