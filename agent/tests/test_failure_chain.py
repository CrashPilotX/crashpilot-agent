"""Finding what failed first, and not blaming a disk or a dump that had nothing to do with it."""

from __future__ import annotations

import pytest

from crashpilot.analyzers.abrupt_end import analyze_abrupt_end, confidence, describe
from crashpilot.analyzers.ai_analyzer import _no_api_key_result
from crashpilot.analyzers.crash_detector import CrashType, Severity, detect_crash_type
from crashpilot.analyzers.failure_chain import (
    analyze_disk_loss,
    assign_dumps,
    describe_panic,
    disk_warnings,
)
from crashpilot.analyzers.forensic_snapshot import build_forensic_snapshot
from crashpilot.analyzers.timeline import build_timeline
from crashpilot.cloud_push import _build_telemetry_summary, _is_critical_line
from crashpilot.monitor import _extract_boot_context, _headline

from .crash_dump_samples import DISK_LOSS, DRIVER_PANIC, DRIVES, dump

# The machine came up at 08:00:00, its journal stops at 09:59:40, it panicked at 10:03:01 with
# 7381 seconds on the clock, and someone restarted it at 14:00.
PREVIOUS = {"boot_id": "a", "first_entry": "2027-01-15T08:00:00Z", "last_entry": "2027-01-15T09:59:40Z"}
CURRENT = {"boot_id": "b", "first_entry": "2027-01-15T14:00:00Z", "last_entry": "2027-01-15T14:05:00Z"}
LOSS_DUMP = dump(DISK_LOSS, "2027-01-15T10:03:01Z", 7381.20002)
CAN_SAVE = {"panic_storage": "efi_pstore", "firmware": "uefi", "kdump_loaded": False, "panic_reboot_s": 0,
            "watchdog_armed": False, "journal_persistent": True}
CANNOT_SAVE = {**CAN_SAVE, "panic_storage": None, "firmware": "legacy_bios"}
TAIL = "2027-01-15T09:59:40+00:00 host app[1]: working"
CLEAN_TAIL = "2027-01-15T09:59:40+00:00 host systemd[1]: Reached target reboot.target - System Reboot."


def telemetry(dumps=(), *, boots=(PREVIOUS, CURRENT), tail=TAIL, capture=None, endings=0, disk_events="", searched=("pstore",)):
    result = {
        "journal": {
            "boots": list(boots), "previous_boot_logs_tail": tail, "disk_events": disk_events,
            "boot_endings": [{"boot_id": str(n), "ended_cleanly": False} for n in range(endings)],
        },
        "crash_dump": {"dumps": list(dumps), "searched": list(searched), "drives": DRIVES},
    }
    if capture is not None:
        result["crash_capture"] = capture
    result["crash_dump"] = assign_dumps(result)
    return result


def report(data: dict) -> dict:
    found = detect_crash_type(data)
    return _no_api_key_result({
        "crash_type": found.crash_type.value, "severity": found.severity.value, "confidence": found.confidence,
        "evidence": found.evidence, "evidence_sources": found.evidence_sources, "signals": found.signals,
        "alternatives": found.alternatives,
    })


# ---- the chain itself


def test_a_lost_system_disk_is_followed_step_by_step():
    chain = analyze_disk_loss(DISK_LOSS, saved_at="2027-01-15T10:03:01Z", uptime_s=7381.20002, drives=DRIVES)
    assert [step["key"] for step in chain["steps"]] == [
        "disk_timeout", "disk_reset_failed", "disk_lost", "filesystem_failed", "swap_failed", "init_died",
    ]
    # Sent 30 seconds before the kernel reported it: 7200.7 - 30 is 210.5 s before the end.
    assert chain["steps"][0]["at"] == "2027-01-15T09:59:30Z"
    assert chain["steps"][-1]["at"] == "2027-01-15T10:03:00Z"
    assert chain["lasted_s"] == 210
    assert chain["ended_in_panic"] and chain["system_disk"] and chain["still_on_bus"] is True
    assert chain["drive"] == {"name": "nvme0", "model": "Example SSD 4TB", "firmware": "1.0A", "kind": "nvme"}
    for step in chain["steps"]:
        assert step["line"] in DISK_LOSS


def test_the_drive_is_matched_by_address_when_the_kernel_renumbered_it():
    renumbered = [{**DRIVES[0], "name": "nvme1"}, {**DRIVES[1], "name": "nvme0"}]
    assert analyze_disk_loss(DISK_LOSS, drives=renumbered)["drive"]["model"] == "Example SSD 4TB"
    # An address nothing answers to any more: say which drive the kernel meant, guess no model.
    gone = analyze_disk_loss(DISK_LOSS, drives=[{**DRIVES[1], "name": "nvme0"}])["drive"]
    assert gone["name"] == "nvme0" and gone["model"] == ""


def test_a_drive_that_fell_off_the_bus_is_told_apart():
    log = DISK_LOSS.replace("CSTS=0x1", "CSTS=0xffffffff")
    assert analyze_disk_loss(log)["still_on_bus"] is False
    assert analyze_disk_loss(DISK_LOSS.replace(", CSTS=0x1", ""))["still_on_bus"] is None


def test_a_sata_disk_works_the_same_way():
    chain = analyze_disk_loss("\n".join([
        "[  100.000000] ata3.00: failed command: READ FPDMA QUEUED",
        "[  160.000000] ata3: hardreset failed, giving up",
        "[  160.100000] ata3.00: disable device",
        "[  160.200000] Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000007",
    ]))
    assert [step["key"] for step in chain["steps"]] == ["disk_timeout", "disk_reset_failed", "disk_lost", "init_died"]
    assert chain["drive"]["kind"] == "sata" and chain["drive"]["name"] == "ata3"


@pytest.mark.parametrize("log", [
    # It dropped out, came back, and the machine panicked for another reason.
    "[  10.0] nvme nvme0: controller is down; will reset: CSTS=0xffffffff\n" + DRIVER_PANIC,
    "[  10.0] nvme nvme0: I/O tag 1 (1001) opcode 0x2 (I/O Cmd) QID 1 timeout, aborting\n" + DRIVER_PANIC,
    # The line every boot prints about a healthy drive.
    "[   1.0] nvme nvme0: Shutdown timeout set to 10 seconds\n" + DRIVER_PANIC,
    # A data disk was lost hours before.
    "[  10.0] nvme nvme1: Disabling device after reset failure: -19\n" + DRIVER_PANIC.replace("[  500.", "[ 9500."),
    DRIVER_PANIC,
    "",
])
def test_a_disk_is_not_blamed_without_proof(log):
    assert analyze_disk_loss(log) is None


def test_a_panic_explains_itself():
    assert describe_panic(DRIVER_PANIC) == {
        "reason": "Fatal exception in interrupt",
        "panic_line": "[  500.100000] Kernel panic - not syncing: Fatal exception in interrupt",
        "fault_line": "[  500.000000] BUG: unable to handle page fault for address: ffffffffc0aa0000",
        "function": "widget_poll", "module": "widget", "process": "kworker/2:1", "taint": "POE",
        "init_killed": False, "init_signal": None,
    }
    assert describe_panic("[ 1.0] nothing here") is None


def test_a_bystander_in_an_earlier_warning_is_not_named():
    panic = describe_panic(DISK_LOSS)
    assert panic["process"] == "systemd" and panic["function"] is None
    assert panic["init_killed"] and panic["init_signal"] == "a segmentation fault"


# ---- which dump belongs to this stop


def test_an_old_dump_is_not_blamed_for_a_later_stop():
    later = ({"boot_id": "b", "first_entry": "2027-01-15T14:00:00Z", "last_entry": "2027-01-16T01:00:00Z"},
             {"boot_id": "c", "first_entry": "2027-01-16T02:00:00Z", "last_entry": ""})
    dumps = assign_dumps(telemetry([], boots=later) | {"crash_dump": {"dumps": [LOSS_DUMP], "drives": DRIVES}})
    assert dumps["this_stop"] is None
    assert dumps["earlier"][0]["cause"] == "disk_lost"
    assert dumps["earlier"][0]["drive"]["model"] == "Example SSD 4TB"


@pytest.mark.parametrize(("saved_at", "mine"), [
    ("2027-01-15T10:03:01Z", True),
    ("2027-01-15T07:30:00Z", False),  # before that boot started
    ("2027-01-15T14:30:00Z", False),  # after this one did
    ("2027-01-15T07:58:00Z", True),   # the clock was two minutes off at boot
])
def test_a_dump_with_no_uptime_is_placed_by_its_time_alone(saved_at, mine):
    only = dump("Kernel panic - not syncing: x", saved_at, None)
    assert (telemetry([only])["crash_dump"]["this_stop"] is only) is mine


def test_two_crashes_minutes_apart_are_told_apart_by_how_long_the_machine_was_up():
    first = dump(DRIVER_PANIC, "2027-01-15T10:00:00Z", 9000.0)
    second = dump(DRIVER_PANIC, "2027-01-15T10:03:00Z", 60.0)
    boots = ({"boot_id": "b", "first_entry": "2027-01-15T10:02:00Z", "last_entry": "2027-01-15T10:02:50Z"},
             {"boot_id": "c", "first_entry": "2027-01-15T10:04:00Z", "last_entry": ""})
    assert telemetry([first, second], boots=boots)["crash_dump"]["this_stop"] is second


def test_a_panic_is_preferred_to_the_oops_before_it():
    oops = dump(DRIVER_PANIC, "2027-01-15T10:03:02Z", 7382.0, kind="oops")
    assert telemetry([oops, LOSS_DUMP])["crash_dump"]["this_stop"] is LOSS_DUMP


def test_without_a_previous_boot_nothing_is_assigned():
    assert telemetry([LOSS_DUMP], boots=(CURRENT,))["crash_dump"]["this_stop"] is None


# ---- the report


def test_a_lost_disk_is_the_cause_and_the_panic_its_result():
    data = telemetry([LOSS_DUMP])
    found = detect_crash_type(data)
    assert (found.crash_type, found.severity, found.confidence) == (CrashType.DISK_ERROR, Severity.CRITICAL, 0.95)
    assert "Disabling device after reset failure" in " ".join(found.evidence)
    assert "Attempted to kill init" in " ".join(found.evidence)
    assert found.evidence_sources == ["crash_dump"] * len(found.evidence) and len(found.evidence) == 5
    assert _headline(found) == "Disk stopped responding (Example SSD 4TB), which led to a kernel panic (95% confidence)"
    text = report(data)
    assert "Example SSD 4TB, firmware 1.0A" in text["root_cause"] and "09:59:30 UTC" in text["root_cause"]
    assert "The kernel panic is the result, not the cause." in text["root_cause"]
    actions = [step["action"] for step in text["remediation"]]
    assert actions[0].startswith("Back up") and "firmware" in actions[1]
    assert [step["priority"] for step in text["remediation"]] == list(range(1, len(actions) + 1))


def test_the_second_time_the_drive_should_be_replaced():
    before = dump(DISK_LOSS, "2027-01-10T10:00:00Z", 7381.20002)
    text = report(telemetry([LOSS_DUMP, before]))
    assert "The same disk failed the same way on 2027-01-10 10:00 UTC." in text["root_cause"]
    assert text["remediation"][1]["action"].startswith("Replace the drive")


def test_a_dump_outweighs_a_journal_that_looks_like_a_clean_shutdown():
    assert detect_crash_type(telemetry([LOSS_DUMP], tail=CLEAN_TAIL)).crash_type is CrashType.DISK_ERROR
    assert detect_crash_type(telemetry([], tail=CLEAN_TAIL)).crash_type is CrashType.CLEAN_SHUTDOWN


def test_a_driver_panic_names_the_driver():
    data = telemetry([dump(DRIVER_PANIC, "2027-01-15T08:08:20Z", 500.1)])
    found = detect_crash_type(data)
    assert found.crash_type is CrashType.KERNEL_PANIC and found.confidence == 0.95
    assert "widget_poll" in _headline(found)
    text = report(data)
    assert "widget_poll (module widget) while running kworker/2:1" in text["root_cause"]
    assert "Update the widget driver" in text["remediation"][0]["action"]
    assert not any("journalctl -k -b -1" in step["action"] for step in text["remediation"])


@pytest.mark.parametrize(("reason", "expected"), [
    ("Fatal machine check", CrashType.MCE),
    ("System is deadlocked on memory", CrashType.OOM_KILL),
    ("VFS: Unable to mount root fs on unknown-block(0,0)", CrashType.KERNEL_PANIC),
])
def test_the_panic_reason_decides_the_type(reason, expected):
    log = f"[  500.100000] Kernel panic - not syncing: {reason}"
    assert detect_crash_type(telemetry([dump(log, "2027-01-15T08:08:20Z", 500.1)])).crash_type is expected


def test_the_same_chain_is_found_in_a_log_from_a_serial_console():
    found = detect_crash_type({"dmesg": {"full_tail": DISK_LOSS}})
    assert found.crash_type is CrashType.DISK_ERROR and found.evidence_sources[0] == "dmesg"


def test_the_crash_time_is_when_it_crashed_not_when_the_log_stopped():
    assert _extract_boot_context(telemetry([LOSS_DUMP]))[2] == "2027-01-15T10:03:01Z"
    assert _extract_boot_context(telemetry([]))[2] == "2027-01-15T09:59:40Z"


def test_the_steps_are_on_the_timeline_with_their_times():
    data = telemetry([LOSS_DUMP])
    events = build_timeline(data, detect_crash_type(data).signals["failure_chain"])
    assert events[0]["timestamp"] == "2027-01-15T09:59:30Z" and events[0]["source"] == "crash_dump"
    assert events[0]["message"].startswith("The disk stopped answering requests: [ 7200.700000] nvme")


def test_the_same_failure_gets_the_same_fingerprint():
    def fingerprint(log: str) -> str:
        data = telemetry([dump(log, "2027-01-15T10:03:01Z", 7381.20002)])
        found = detect_crash_type(data)
        detection = {"crash_type": found.crash_type.value, "evidence": found.evidence, "signals": found.signals}
        return build_forensic_snapshot(data, detection, [])["fingerprint"]

    assert fingerprint(DISK_LOSS) == fingerprint(DISK_LOSS.replace("(252:0:1000)", "(252:0:9999)").replace("tag 10", "tag 11"))
    assert fingerprint(DISK_LOSS) != fingerprint(DISK_LOSS.replace("0000:04:00.0", "0000:05:00.0"))


def test_the_dashboard_gets_the_end_of_the_dump():
    summary = _build_telemetry_summary(telemetry([LOSS_DUMP], capture=CAN_SAVE))
    assert summary["crash_dump"]["saved_at"] == "2027-01-15T10:03:01Z"
    assert summary["crash_dump"]["tail"].endswith("RIP: 0033:0x5f0000000fa0")
    assert summary["crash_capture"]["can_save_panic"] is True
    assert "crash_dump" not in _build_telemetry_summary(telemetry([]))


# ---- a stop that left nothing behind


def test_no_dump_on_a_machine_that_saves_them_makes_a_panic_unlikely():
    data = telemetry([], capture=CAN_SAVE, endings=3)
    analysis = analyze_abrupt_end(data)
    assert analysis["panic_record"] == "none_saved" and confidence(analysis) == 0.80
    assert any("saved none for this stop" in line for line in describe(analysis))
    assert not any("set to stay stopped after a kernel panic" in line for line in describe(analysis))
    assert "so a panic is unlikely" in report(data)["root_cause"]


def test_silence_from_a_machine_that_cannot_save_one_proves_nothing():
    data = telemetry([], capture=CANNOT_SAVE, endings=3)
    analysis = analyze_abrupt_end(data)
    # It keeps happening, which used to raise this to 70%.
    assert analysis["panic_record"] == "cannot_save" and confidence(analysis) == 0.60
    assert any("would leave exactly this same silence" in line for line in describe(analysis))
    assert any("set to stay stopped after a kernel panic" in line for line in describe(analysis))
    text = report(data)
    assert "a system disk that stopped responding" in text["root_cause"]
    actions = [step["action"] for step in text["remediation"]]
    assert "kernel.panic = 30" in actions[0] and "netconsole" in actions[1]
    assert any("Example SSD 4TB, firmware 1.0A" in action for action in actions)


@pytest.mark.parametrize("data", [
    telemetry([], capture=None, endings=3),
    # It can save panics, but this run could not look at them, or looked in the wrong place.
    telemetry([], capture=CAN_SAVE, endings=3, searched=[]),
    telemetry([], capture=CAN_SAVE, endings=3, searched=["raw_pstore", "kdump"]),
    telemetry([], capture={**CANNOT_SAVE, "kdump_loaded": True}, endings=3),
])
def test_when_it_is_not_known_nothing_is_claimed(data):
    analysis = analyze_abrupt_end(data)
    assert analysis["panic_record"] == "unknown" and confidence(analysis) == 0.70
    assert not any("kernel panic is unlikely" in line for line in describe(analysis))


def test_weeks_after_the_restart_a_missing_dump_proves_nothing():
    # systemd deletes its copies after 14 days, and the analysis can be repeated by hand.
    late = (PREVIOUS, {**CURRENT, "last_entry": "2027-02-10T00:00:00Z"})
    assert analyze_abrupt_end(telemetry([], boots=late, capture=CAN_SAVE))["panic_record"] == "unknown"


def test_a_crash_after_this_stop_is_not_an_earlier_one():
    assert telemetry([dump(DISK_LOSS, "2027-01-20T10:00:00Z", 7381.2)])["crash_dump"]["earlier"] == []


def test_a_disk_that_failed_before_is_the_first_suspect():
    old = dump(DISK_LOSS, "2027-01-10T10:00:00Z", 7381.20002)
    text = report(telemetry([old], capture=CAN_SAVE))
    assert "An earlier stop, on 2027-01-10 10:00 UTC, was caused by a disk that stopped responding" in text["root_cause"]
    assert "Example SSD 4TB" in text["remediation"][0]["action"]


def test_a_drive_that_stalled_during_the_boot_is_the_first_lead():
    line = "2027-01-15T09:30:00+00:00 host kernel: nvme nvme0: controller is down; will reset: CSTS=0xffffffff"
    data = telemetry([], capture=CANNOT_SAVE, disk_events=f"{line}\n{line}")
    assert any(text.startswith("A drive had stalled or dropped out 2 times") for text in describe(analyze_abrupt_end(data)))
    assert report(data)["remediation"][0]["action"].startswith("Start with the drive that stalled")
    assert disk_warnings("host kernel: nvme nvme0: Shutdown timeout set to 10 seconds") is None


def test_a_sudden_stop_no_longer_claims_to_be_a_power_loss():
    found = detect_crash_type(telemetry([], endings=3))
    assert _headline(found) == "Stopped suddenly, with no shutdown and no error in its log (70% confidence)"


@pytest.mark.parametrize(("line", "critical"), [
    ("[1.0] nvme nvme0: I/O tag 1 (1001) opcode 0x1 (I/O Cmd) QID 1 timeout, aborting req_op:WRITE(1)", True),
    ("[1.0] nvme nvme0: controller is down; will reset: CSTS=0xffffffff, PCI_STATUS=0x10", True),
    ("[1.0] nvme nvme0: Device not ready; aborting reset, CSTS=0x1", True),
    ("[1.0] nvme nvme0: Shutdown timeout set to 10 seconds", False),
    ("[1.0] nvme nvme0: 16/0/0 default/read/poll queues", False),
])
def test_a_struggling_drive_raises_a_live_alert(line, critical):
    assert _is_critical_line(line) is critical
