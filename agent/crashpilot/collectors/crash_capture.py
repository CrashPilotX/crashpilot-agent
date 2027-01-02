"""Whether this machine could record a crash at all.

"Nothing was logged" means two different things. On a machine that saves kernel panics to its
firmware, an empty record is evidence: it very likely did not panic. On a machine with nowhere
to save one, it means nothing, and a panic looks exactly like a power cut. Without knowing
which machine it is looking at, the report cannot say what a silent stop rules out.

It is also the one thing the owner can fix before the next stop, so `crashpilot doctor` and
the report both say what is missing and how to add it.

Everything here is read from /proc and /sys. Nothing is changed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import BaseCollector

# How long a machine should wait after a panic before restarting, in the command we suggest.
# Long enough to read a screen, short enough not to need a trip to the machine.
SUGGESTED_PANIC_REBOOT_S = 30


def _text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _int(path: Path) -> int | None:
    value = _text(path)
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _watchdog_armed(root: Path) -> bool:
    """A hardware watchdog that something is feeding, so a freeze ends in a reset."""
    try:
        return any(_text(item / "state") == "active" for item in (root / "sys/class/watchdog").iterdir())
    except OSError:
        return False


def read_crash_capture(root: Path = Path("/")) -> dict[str, Any]:
    backend = _text(root / "sys/module/pstore/parameters/backend")
    # The kernel prints "(null)" when it found nowhere to store a panic.
    panic_storage = backend if backend and backend not in ("(null)", "null") else None
    return {
        "panic_storage": panic_storage,
        "firmware": "uefi" if (root / "sys/firmware/efi").is_dir() else "legacy_bios",
        "kdump_loaded": _int(root / "sys/kernel/kexec_crash_loaded") == 1,
        "netconsole": (root / "sys/module/netconsole").is_dir(),
        # 0: stay stopped after a panic. Above 0: restart after that many seconds.
        # Below 0: restart at once.
        "panic_reboot_s": _int(root / "proc/sys/kernel/panic"),
        "watchdog_armed": _watchdog_armed(root),
        "journal_persistent": (root / "var/log/journal").is_dir(),
    }


def can_save_panic(capture: dict[str, Any]) -> bool:
    """Whether a panic would have left a dump that the crash-dump collector can read."""
    return bool(capture.get("panic_storage") or capture.get("kdump_loaded"))


def stays_down_after_panic(capture: dict[str, Any]) -> bool:
    return capture.get("panic_reboot_s") == 0


def capture_gaps(capture: dict[str, Any]) -> list[dict[str, str]]:
    """What is missing, why it matters, and the command that adds it. Most useful first."""
    gaps: list[dict[str, str]] = []
    if stays_down_after_panic(capture):
        gaps.append({
            "key": "panic_reboot",
            "problem": "After a kernel panic this machine stays on but unreachable until someone restarts it.",
            "action": (
                f"Make it restart by itself: echo 'kernel.panic = {SUGGESTED_PANIC_REBOOT_S}' | "
                "sudo tee /etc/sysctl.d/60-kernel-panic.conf && sudo sysctl -p /etc/sysctl.d/60-kernel-panic.conf"
            ),
        })
    if not can_save_panic(capture):
        why = (
            "it starts in legacy BIOS mode, which gives the kernel nowhere to keep one"
            if capture.get("firmware") == "legacy_bios"
            else "its firmware storage is not available to the kernel"
        )
        gaps.append({
            "key": "panic_storage",
            "problem": f"This machine cannot save a kernel panic: {why}.",
            "action": (
                "Set up kdump (sudo apt install linux-crashdump, then reboot), or send kernel messages to another "
                "machine with netconsole. Only netconsole still works when the disk is what failed."
            ),
        })
    if not capture.get("watchdog_armed"):
        gaps.append({
            "key": "watchdog",
            "problem": "No hardware watchdog is running, so a machine that freezes stays frozen.",
            "action": (
                "If the board has one, load its driver (sp5100_tco on AMD, iTCO_wdt on Intel) and set "
                "RuntimeWatchdogSec=30 in /etc/systemd/system.conf."
            ),
        })
    if not capture.get("journal_persistent"):
        gaps.append({
            "key": "journal",
            "problem": "The system log is kept in memory only, so it is lost at every restart.",
            "action": "Keep it on disk: sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald",
        })
    return gaps


def capture_status(capture: dict[str, Any]) -> dict[str, Any]:
    """The readings plus the verdict, small enough to send with the hourly health report."""
    return {
        **capture,
        "can_save_panic": can_save_panic(capture),
        "gaps": [gap["key"] for gap in capture_gaps(capture)],
    }


class CrashCaptureCollector(BaseCollector):
    name = "crash_capture"

    def __init__(self, root: Path = Path("/")):
        self.root = root

    async def collect(self) -> dict[str, Any]:
        return read_crash_capture(self.root)
