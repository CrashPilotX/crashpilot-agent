"""Kernel crash dumps the machine saved outside its own log.

When the kernel panics it cannot write to the journal any more: nothing is left running to
write it, and often the disk is the very thing that failed. So the journal of a machine that
panicked just stops, exactly like the journal of one whose power was cut, and for a long time
this agent reported both as a sudden stop.

The kernel does keep a record, in places that do not need the disk:

  - pstore: on a UEFI machine the last part of the kernel log goes into the firmware's own
    storage. At the next boot systemd-pstore moves it to /var/lib/systemd/pstore.
  - kdump: a second kernel boots after the panic and writes the log to /var/crash.

This collector reads what is there. It changes and deletes nothing. systemd removes its
copies after 14 days, so what it finds is recent.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .base import BaseCollector

SYSTEMD_PSTORE = Path("/var/lib/systemd/pstore")
RAW_PSTORE = Path("/sys/fs/pstore")
KDUMP = Path("/var/crash")
NVME_CLASS = Path("/sys/class/nvme")

# The kernel log in a dump is at most a few hundred kilobytes. The end is what matters.
_MAX_CHARS = 60_000
_MAX_DUMPS = 5
_MAX_FILES = 400

# pstore stores the log in chunks, each headed by why and which: "Panic#1 Part17". Part 1 is
# the newest text, so the log reads from the highest part down.
_PART = re.compile(r"^(?P<kind>[A-Z][A-Za-z ]*)#(?P<count>\d+) Part(?P<part>\d+)\s*$", re.MULTILINE)
# Every kernel line in a dump starts with its level: "<0>[40880.969131] Kernel panic ...".
_LEVEL = re.compile(r"^<\d+>", re.MULTILINE)
_UPTIME = re.compile(r"^\[\s*(\d+\.\d+)\]", re.MULTILINE)
_EPOCH_NAME = re.compile(r"^\d{10}$")


def join_parts(text: str) -> list[tuple[str, str]]:
    """Split a pstore log into its records, each put back in reading order.

    Returns (kind, log) pairs in the order the kernel wrote them, for example
    [("Oops", ...), ("Panic", ...)]. Text with no part headers is one record of kind "".
    """
    heads = list(_PART.finditer(text))
    if not heads:
        cleaned = _LEVEL.sub("", text).strip("\n\x00")
        return [("", cleaned)] if cleaned.strip() else []

    records: dict[tuple[int, str], dict[int, str]] = {}
    for head, following in zip(heads, [*heads[1:], None], strict=True):
        body = text[head.end():following.start() if following else len(text)].strip("\n\x00")
        key = (int(head["count"]), head["kind"])
        records.setdefault(key, {})[int(head["part"])] = body
    joined: list[tuple[str, str]] = []
    for (_, kind), parts in sorted(records.items(), key=lambda item: item[0][0]):
        log = "\n".join(parts[number] for number in sorted(parts, reverse=True))
        joined.append((kind, _LEVEL.sub("", log)))
    return joined


def last_uptime(log: str) -> float | None:
    """Seconds since boot of the newest line, which is when the dump was written."""
    stamps = _UPTIME.findall(log)
    return float(stamps[-1]) if stamps else None


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read(path: Path) -> str:
    """The end of a file, which is where a crash is. A kdump log can be megabytes long."""
    limit = 4 * _MAX_CHARS
    with path.open("rb") as handle:
        size = path.stat().st_size
        if size > limit:
            handle.seek(size - limit)
        return handle.read(limit).decode("utf-8", errors="replace")


def _dump(source: str, saved_at: float, kind: str, log: str) -> dict[str, Any]:
    return {
        "source": source,
        "kind": kind.lower() or "unknown",
        "saved_at": _iso(saved_at),
        "uptime_s": last_uptime(log),
        "log": log[-_MAX_CHARS:],
    }


def _saved_at(folder: Path, parts: list[Path], dmesg: Path) -> float:
    """When the kernel wrote the dump.

    The chunks keep the time of the crash. The joined dmesg.txt does not: systemd writes it
    during the next boot, which can be days later, so it is only the last resort.
    """
    if parts:
        return max(path.stat().st_mtime for path in parts)
    for directory in (folder, folder.parent):
        if _EPOCH_NAME.match(directory.name):
            return float(directory.name)
    return dmesg.stat().st_mtime


def _systemd_dumps(root: Path) -> list[dict[str, Any]]:
    # <root>/<time>/dmesg.txt, or <root>/<time>/<number>/dmesg.txt on newer systemd.
    found: list[dict[str, Any]] = []
    joined = sorted([*root.glob("*/dmesg.txt"), *root.glob("*/*/dmesg.txt")])
    for dmesg in joined[-_MAX_FILES:]:
        folder = dmesg.parent
        parts = [path for path in folder.glob("dmesg-*") if path.is_file()]
        saved = _saved_at(folder, parts, dmesg)
        found.extend(_dump("pstore", saved, kind, log) for kind, log in join_parts(_read(dmesg)))
    return found


def _raw_dumps(root: Path) -> list[dict[str, Any]]:
    """Dumps still in the firmware, on a system where systemd-pstore does not move them."""
    parts = [path for path in sorted(root.glob("dmesg-*"))[:_MAX_FILES] if path.is_file() and ".enc" not in path.name]
    if not parts:
        return []
    # Chunks of one dump are written within moments of each other.
    groups: list[list[Path]] = []
    for path in sorted(parts, key=lambda item: item.stat().st_mtime):
        if groups and path.stat().st_mtime - groups[-1][-1].stat().st_mtime <= 30:
            groups[-1].append(path)
        else:
            groups.append([path])
    found: list[dict[str, Any]] = []
    for group in groups:
        saved = max(path.stat().st_mtime for path in group)
        text = "\n".join(_read(path) for path in group)
        found.extend(_dump("pstore", saved, kind, log) for kind, log in join_parts(text))
    return found


def _kdump_dumps(root: Path) -> list[dict[str, Any]]:
    # kdump-tools: /var/crash/<time>/dmesg.<time>. Fedora's kdump: /var/crash/<host-time>/vmcore-dmesg.txt.
    found: list[dict[str, Any]] = []
    for path in sorted([*root.glob("*/dmesg.*"), *root.glob("*/vmcore-dmesg.txt")])[-_MAX_FILES:]:
        if path.is_file():
            log = _LEVEL.sub("", _read(path)).strip("\n\x00")
            if log:
                found.append(_dump("kdump", path.stat().st_mtime, "panic", log))
    return found


def nvme_drives(root: Path = NVME_CLASS) -> list[dict[str, str]]:
    """NVMe drives by name, model, firmware and PCI address. Never the serial number."""
    drives: list[dict[str, str]] = []
    try:
        controllers = sorted(root.iterdir())
    except OSError:
        return []
    for controller in controllers:
        drive = {"name": controller.name}
        for key, file in (("model", "model"), ("firmware", "firmware_rev"), ("address", "address")):
            try:
                drive[key] = (controller / file).read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                drive[key] = ""
        drives.append(drive)
    return drives


class CrashDumpCollector(BaseCollector):
    name = "crash_dump"

    def __init__(
        self,
        systemd_pstore: Path = SYSTEMD_PSTORE,
        raw_pstore: Path = RAW_PSTORE,
        kdump: Path = KDUMP,
        nvme_class: Path = NVME_CLASS,
    ):
        self.sources = (
            ("pstore", systemd_pstore, _systemd_dumps),
            ("raw_pstore", raw_pstore, _raw_dumps),
            ("kdump", kdump, _kdump_dumps),
        )
        self.nvme_class = nvme_class

    async def collect(self) -> dict[str, Any]:
        dumps: list[dict[str, Any]] = []
        # The places that were there and could be read. "No dump" and "could not look" are
        # different answers, and only the first says anything about how a boot ended. Without
        # root these folders are closed, and in a container they exist only when mounted.
        searched: list[str] = []
        for name, root, reader in self.sources:
            try:
                if root.is_dir():
                    next(root.iterdir(), None)
                    dumps.extend(reader(root))
                    searched.append(name)
            except OSError:
                continue
        dumps.sort(key=lambda dump: str(dump["saved_at"]), reverse=True)
        return {
            "dumps": dumps[:_MAX_DUMPS],
            "searched": searched,
            "drives": nvme_drives(self.nvme_class),
        }
