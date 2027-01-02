"""What failed first, and how it brought the rest of the machine down.

The last line of a crash is rarely its cause. A machine whose system disk stops answering
ends with "Kernel panic - not syncing: Attempted to kill init!", because systemd could not
read its own code back from the dead disk. Reported as a kernel panic, that sends the owner
looking for a kernel bug. The cause is a minute earlier, in lines that say the drive timed
out, was reset, and was given up on.

This module reads a kernel log in order and returns the steps it can prove, each with the
line that proves it. It names a disk as the cause only when the kernel itself gave up on the
disk: a slow command that recovered is not a failure.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

# The stages of losing a disk, in the order they happen. The title completes the sentence
# "<time>: <title>".
_DISK_STAGES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("disk_timeout", "the disk stopped answering requests", re.compile(
        r"nvme (?:nvme\d+|[0-9a-f:.]+): I/O .*timeout, (?:aborting|reset|disable|completion)"
        r"|ata\d+(?:\.\d+)?: (?:failed command|qc timeout|exception Emask .*(?:frozen|timeout))"
        r"|(?:sd [\d:]+|sd\w+).*timing out command", re.IGNORECASE)),
    ("disk_reset_failed", "resetting the disk did not bring it back", re.compile(
        r"nvme (?:nvme\d+|[0-9a-f:.]+): (?:Device not ready; aborting reset|controller is down; will reset"
        r"|not ready \d+ms after \w+; giving up|Device shutdown incomplete)"
        r"|ata\d+(?:\.\d+)?: (?:hardreset failed|softreset failed|reset failed, giving up)", re.IGNORECASE)),
    ("disk_lost", "the kernel gave up on the disk", re.compile(
        r"nvme (?:nvme\d+|[0-9a-f:.]+): (?:Disabling device after reset failure|Removing after probe failure)"
        r"|ata\d+\.\d+: disable(?:d| device)|rejecting I/O to (?:offline|dead) device|Device offlined", re.IGNORECASE)),
    ("filesystem_failed", "filesystems on it could no longer be read or written", re.compile(
        r"EXT4-fs error|EXT4-fs \([^)]*\): (?:I/O error while writing superblock|Remounting filesystem read-only"
        r"|shut down requested)|Aborting journal on device|XFS \([^)]*\): .*(?:Shutting down filesystem|log I/O error"
        r"|metadata I/O error)|BTRFS.*(?:forced readonly|IO failure|lost page write)", re.IGNORECASE)),
    ("swap_failed", "memory that had been moved to swap could not be read back", re.compile(
        r"Read-error on swap-device", re.IGNORECASE)),
    ("init_died", "systemd, which everything else depends on, crashed, and the kernel stopped the machine",
     re.compile(r"Attempted to kill init", re.IGNORECASE)),
    ("panic", "the kernel stopped the machine", re.compile(r"Kernel panic - not syncing", re.IGNORECASE)),
)
# A disk is only blamed when the kernel gave up on it. "controller is down; will reset" on its
# own is a drive that dropped out and may well have come back.
_RECOVERABLE = re.compile(r"controller is down; will reset", re.IGNORECASE)

_UPTIME = re.compile(r"^\[\s*(\d+\.\d+)\]\s?")
_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(Z|[+-]\d{2}:?\d{2})?\s")
_NVME_NAME = re.compile(r"\bnvme (nvme\d+)\b|\b(nvme\d+)n\d+")
_NVME_ADDRESS = re.compile(r"\bnvme ([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.\d)\b")
_SATA_NAME = re.compile(r"\b(ata\d+)(?:\.\d+)?:|\b\[?(sd[a-z]+)\]?\b")
_COMMAND_TIMEOUT_S = 30  # the kernel waits this long for an NVMe command before saying so
# A machine whose system disk is gone lasts minutes. A disk lost longer before the end than
# this was some other disk, and the machine stopped for a reason of its own.
_CAUSE_WINDOW_S = 900
# How far the clock at boot may be from the clock at the crash.
_CLOCK_MARGIN = timedelta(seconds=300)
_DUMP_KEPT_FOR = timedelta(days=13)

# The drive's status register as the kernel last read it. All ones is what a read returns when
# the drive is no longer on the bus; anything else means it was there but did not respond.
_CSTS = re.compile(r"CSTS=0x(?P<value>[0-9a-f]+)", re.IGNORECASE)

_PANIC = re.compile(r"Kernel panic - not syncing: ?(?P<reason>.*)$", re.IGNORECASE | re.MULTILINE)
_BUG = re.compile(
    r"(?:BUG: .*|general protection fault.*|kernel BUG at .*|Oops: .*|double fault.*)$", re.IGNORECASE | re.MULTILINE
)
# The instruction that faulted, in kernel code (segment 0010). 0033 is a program's own code.
_RIP = re.compile(r"RIP: 0010:(?P<where>\S+?)\+0x[0-9a-f]+/0x[0-9a-f]+(?: \[(?P<module>[\w-]+)\])?")
_COMM = re.compile(r"CPU: \d+ .*?PID: \d+ Comm: (?P<comm>.+?) (?:Not tainted|Tainted|Kdump)")
_TAINT = re.compile(r"Tainted: (?P<flags>[A-Z ]+?) +\S*\d+\.\d+")
_EXIT = re.compile(r"exitcode=0x(?P<code>[0-9a-f]+)", re.IGNORECASE)
_SIGNALS = {4: "an illegal instruction", 6: "an abort", 7: "a bus error (memory it could not read)",
            9: "being killed", 11: "a segmentation fault"}


def _parse(moment: Any) -> datetime | None:
    if not isinstance(moment, str) or not moment:
        return None
    try:
        parsed = datetime.fromisoformat(moment.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _uptime(line: str) -> float | None:
    stamped = _UPTIME.match(line)
    return float(stamped.group(1)) if stamped else None


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Clock:
    """Turns the seconds-since-boot in a kernel line into a time of day.

    The dump says when it was saved, and its last line says how long the machine had been up
    at that moment, so every other line can be placed from the difference.
    """

    def __init__(self, saved_at: Any, uptime_s: float | None):
        self.saved_at, self.uptime_s = _parse(saved_at), uptime_s

    def at(self, line: str) -> datetime | None:
        stamped = _ISO.match(line)
        if stamped:
            zone = stamped.group(2) or "Z"
            zone = zone if zone == "Z" or ":" in zone else f"{zone[:3]}:{zone[3:]}"
            return _parse(stamped.group(1) + zone)
        up = _uptime(line)
        if up is not None and self.saved_at and self.uptime_s is not None:
            return self.saved_at - timedelta(seconds=self.uptime_s - up)
        return None


def _find_drive(lines: list[str], drives: list[dict[str, str]]) -> dict[str, str]:
    """Which drive the lines are about, with its model when the machine still lists it.

    The address is preferred: the kernel can number drives differently at the next boot, and
    naming the wrong one would have the owner replace a healthy disk.
    """
    address = next((m.group(1) for line in lines if (m := _NVME_ADDRESS.search(line))), "")
    name = next((m.group(1) or m.group(2) for line in lines if (m := _NVME_NAME.search(line))), "")
    match = next((d for d in drives if address and d.get("address") == address), None)
    if match is None and not address:
        match = next((d for d in drives if name and d.get("name") == name), None)
    if match:
        return {"name": name or match.get("name", ""), "model": match.get("model", ""),
                "firmware": match.get("firmware", ""), "kind": "nvme"}
    if name or address:
        return {"name": name or address, "model": "", "firmware": "", "kind": "nvme"}
    sata = next((m.group(1) or m.group(2) for line in lines if (m := _SATA_NAME.search(line))), "")
    return {"name": sata, "model": "", "firmware": "", "kind": "sata"}


def analyze_disk_loss(
    log: str, *, saved_at: Any = None, uptime_s: float | None = None, drives: list[dict[str, str]] | None = None,
) -> dict[str, Any] | None:
    """The steps by which a lost disk took the machine down, or None when that is not what happened."""
    clock = _Clock(saved_at, uptime_s)
    first: dict[str, tuple[int, str]] = {}
    counts: dict[str, int] = {}
    gave_up_at: int | None = None
    lines = log.splitlines()
    for number, line in enumerate(lines):
        for key, _, pattern in _DISK_STAGES:
            if pattern.search(line):
                first.setdefault(key, (number, line.strip()))
                counts[key] = counts.get(key, 0) + 1
                if key == "disk_lost" or (key == "disk_reset_failed" and not _RECOVERABLE.search(line)):
                    gave_up_at = number if gave_up_at is None else gave_up_at
                break
    if gave_up_at is None:
        return None
    lost, end = _uptime(lines[gave_up_at]), next((up for line in reversed(lines) if (up := _uptime(line)) is not None), None)
    if lost is not None and end is not None and end - lost > _CAUSE_WINDOW_S:
        return None
    # What came before the disk was lost is not its consequence.
    consequences = {"filesystem_failed", "swap_failed", "init_died", "panic"}
    steps: list[dict[str, Any]] = []
    moments: list[datetime] = []
    for key, title, _ in _DISK_STAGES:
        if key not in first:
            continue
        number, line = first[key]
        if key in consequences and number < gave_up_at and key != "filesystem_failed":
            continue
        moment = clock.at(line)
        if key == "disk_timeout" and moment and "nvme" in line.lower():
            # The kernel reports a command 30 seconds after sending it.
            moment -= timedelta(seconds=_COMMAND_TIMEOUT_S)
        if moment:
            moments.append(moment)
        steps.append({
            "key": key, "title": title, "at": _iso(moment) if moment else None,
            "line": line[:200], "count": counts[key],
        })
    disk_lines = [
        line for line in lines
        if any(pattern.search(line) for key, _, pattern in _DISK_STAGES if key.startswith("disk_"))
    ]
    status = [m["value"].lower() for line in disk_lines if (m := _CSTS.search(line))]
    return {
        "cause": "disk_lost",
        "drive": _find_drive(disk_lines, drives or []),
        "steps": steps,
        "ended_in_panic": bool({"init_died", "panic"} & {step["key"] for step in steps}),
        # Losing a data disk does not stop a machine. Losing the one systemd runs from does.
        "system_disk": bool({"init_died", "swap_failed"} & {step["key"] for step in steps}),
        "still_on_bus": status[-1] != "ffffffff" if status else None,
        "lasted_s": int((moments[-1] - moments[0]).total_seconds()) if len(moments) > 1 else None,
    }


def describe_panic(log: str) -> dict[str, Any] | None:
    """What a panic says about itself: the reason, the code that faulted, and what was running."""
    panics = list(_PANIC.finditer(log))
    if not panics:
        return None
    reason = panics[-1]["reason"].strip()
    before = log[: panics[-1].start()]
    bugs = list(_BUG.finditer(before))
    # The first fault is the one to explain. Later ones are usually its damage.
    fault = bugs[0] if bugs else None
    # With no fault the only process worth naming is the one the panic itself reports. A warning
    # printed earlier has the same layout and would name a bystander.
    details = log[fault.start():] if fault else log[panics[-1].start():]
    rip = _RIP.search(details) if fault else None
    comm = _COMM.search(details)
    taint = _TAINT.search(details)
    code = _EXIT.search(reason)
    signal = int(code["code"], 16) & 0x7F if code else 0
    return {
        "reason": reason[:200],
        "panic_line": _line_at(log, panics[-1].start()),
        "fault_line": _line_at(log, fault.start()) if fault else None,
        "function": rip["where"] if rip else None,
        "module": rip["module"] if rip else None,
        "process": comm["comm"] if comm else None,
        "taint": taint["flags"].replace(" ", "") if taint else None,
        "init_killed": "attempted to kill init" in reason.lower(),
        "init_signal": _SIGNALS.get(signal),
    }


def _line_at(log: str, position: int) -> str:
    start = log.rfind("\n", 0, position) + 1
    end = log.find("\n", position)
    return log[start: end if end != -1 else len(log)].strip()[:200]


def _dump_for_boot(boots: list[dict[str, Any]], dumps: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The dump that belongs to the boot being analysed, or None.

    An older dump can still be on the machine, and blaming it for a later stop would be worse
    than finding nothing. So a dump counts only when it was saved between the start of the
    previous boot and the start of this one. The margin covers the hardware clock: until the
    network corrects it, the first lines of a boot can be off by seconds or minutes.
    """
    if len(boots) < 2:
        return None
    started, next_started = _parse(boots[-2].get("first_entry")), _parse(boots[-1].get("first_entry"))
    if started is None or next_started is None:
        return None
    matching: list[dict[str, Any]] = []
    for dump in dumps:
        saved = _parse(dump.get("saved_at"))
        if saved is None or not started - _CLOCK_MARGIN <= saved <= next_started + _CLOCK_MARGIN:
            continue
        uptime = dump.get("uptime_s")
        # It must also have been up for as long as that boot had been. This is what tells two
        # boots apart when the machine crashed again within minutes.
        if isinstance(uptime, (int, float)) and abs((saved - started).total_seconds() - uptime) > _CLOCK_MARGIN.total_seconds():
            continue
        matching.append(dump)
    # A panic ends the boot. An oops may only have hurt it.
    return next((dump for dump in matching if dump.get("kind") == "panic"), matching[0] if matching else None)


def assign_dumps(telemetry: dict[str, Any]) -> dict[str, Any]:
    """What the saved dumps say about the stop being analysed.

    `this_stop` is the dump of the boot that just ended. `earlier` reduces the others to when
    they were and what failed, which is how a fault that keeps coming back is recognised.
    `searched` names the places that could be read, so that not being able to look is never
    mistaken for there being nothing to find.
    """
    collected = telemetry.get("crash_dump") or {}
    dumps = [dump for dump in collected.get("dumps") or [] if isinstance(dump, dict)]
    drives = collected.get("drives") or []
    boots = (telemetry.get("journal") or {}).get("boots") or []
    current = _dump_for_boot(boots, dumps)
    began = _parse(boots[-1].get("first_entry")) if boots else None
    earlier = []
    for dump in dumps:
        saved = _parse(dump.get("saved_at"))
        if dump is current or dump.get("kind") != "panic" or saved is None or (began and saved > began):
            continue
        loss = disk_loss_in(dump, drives)
        earlier.append({
            "saved_at": dump.get("saved_at"),
            "cause": "disk_lost" if loss else "panic",
            "drive": loss["drive"] if loss else None,
        })
    return {
        "this_stop": current,
        "earlier": earlier,
        # Long after the restart, a dump that was there may have been cleaned up.
        "searched": collected.get("searched") or [] if _still_kept(boots) else [],
        "drives": drives,
    }


def _still_kept(boots: list[dict[str, Any]]) -> bool:
    """Whether a dump from the last stop would still be there.

    systemd removes its copies 14 days after the restart that saved them. The analysis runs at
    boot, so this matters only when it is repeated later by hand.
    """
    began, now = (_parse(boots[-1].get(key)) for key in ("first_entry", "last_entry")) if boots else (None, None)
    return began is None or now is None or now - began < _DUMP_KEPT_FOR


def disk_loss_in(dump: dict[str, Any], drives: list[dict[str, str]]) -> dict[str, Any] | None:
    return analyze_disk_loss(
        dump.get("log") or "", saved_at=dump.get("saved_at"), uptime_s=dump.get("uptime_s"), drives=drives,
    )


# A drive that stalled or dropped out and came back. On its own it is a warning, not a cause,
# but before an unexplained stop it is the best lead there is: a machine whose system disk
# disappears for good cannot write that down.
DISK_WARNING_GREP = (
    "nvme.*(timeout, |controller is down|Device not ready|reset controller)"
    "|ata[0-9.]+: (failed command|hard resetting link|exception Emask)"
)
_DISK_WARNING = re.compile(
    r"nvme (?:nvme\d+|[0-9a-f:.]+): (?:I/O .*timeout, |controller is down|Device not ready|.*reset controller)"
    r"|ata\d+(?:\.\d+)?: (?:failed command|hard resetting link|exception Emask)", re.IGNORECASE)


def disk_warnings(text: str) -> dict[str, Any] | None:
    """How often a drive stalled or reset during the previous boot, and the last time it did."""
    hits = [line.strip() for line in text.splitlines() if _DISK_WARNING.search(line)]
    return {"count": len(hits), "last_line": hits[-1][:200]} if hits else None
