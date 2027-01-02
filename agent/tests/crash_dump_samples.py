"""Synthetic kernel dumps, shaped like real ones, shared by the crash-dump tests.

The disk-loss log follows the order a real machine printed when its system SSD stopped
answering: commands time out, the reset fails, the kernel gives up on the drive, filesystem and
swap reads fail, and systemd crashes. Names, numbers and block addresses are made up.
"""

from __future__ import annotations

DISK_LOSS = "\n".join([
    "[ 7000.100000] docker0: port 1(veth0) entered forwarding state",
    "[ 7200.700000] nvme nvme0: I/O tag 10 (100a) opcode 0x1 (I/O Cmd) QID 3 timeout, aborting req_op:WRITE(1) size:4096",
    "[ 7200.700100] nvme nvme0: Abort status: 0x0",
    "[ 7300.300000] nvme nvme0: Device not ready; aborting reset, CSTS=0x1",
    "[ 7380.400000] nvme 0000:04:00.0: not ready 65535ms after FLR; giving up",
    "[ 7381.000000] nvme nvme0: Disabling device after reset failure: -25",
    "[ 7381.010000] EXT4-fs error (device dm-0): ext4_wait_block_bitmap:582: comm worker: Cannot read block bitmap",
    "[ 7381.020000] EXT4-fs (dm-0): Remounting filesystem read-only",
    "[ 7381.030000] Read-error on swap-device (252:0:1000)",
    "[ 7381.100000] WARNING: mm/swapfile.c:1910 at swap_put_entries_direct+0x8c/0xd0, CPU#4: bystander/77",
    "[ 7381.100010] CPU: 4 UID: 1000 PID: 77 Comm: bystander Not tainted 7.0.0-1-generic #1 PREEMPT(lazy)",
    "[ 7381.100020] RIP: 0010:swap_put_entries_direct+0x8c/0xd0",
    "[ 7381.200000] Kernel panic - not syncing: Attempted to kill init! exitcode=0x0000000b",
    "[ 7381.200010] CPU: 1 UID: 0 PID: 1 Comm: systemd Tainted: G        W           7.0.0-1-generic #1 PREEMPT(lazy)",
    "[ 7381.200020] RIP: 0033:0x5f0000000fa0",
])

DRIVER_PANIC = "\n".join([
    "[  500.000000] BUG: unable to handle page fault for address: ffffffffc0aa0000",
    "[  500.000010] CPU: 2 UID: 0 PID: 900 Comm: kworker/2:1 Tainted: P           OE      6.8.0-1-generic #1",
    "[  500.000020] RIP: 0010:widget_poll+0x1c/0x90 [widget]",
    "[  500.000030] Call Trace:",
    "[  500.100000] Kernel panic - not syncing: Fatal exception in interrupt",
])

DRIVES = [
    {"name": "nvme0", "model": "Example SSD 4TB", "firmware": "1.0A", "address": "0000:04:00.0"},
    {"name": "nvme1", "model": "Other SSD 1TB", "firmware": "2.0B", "address": "0000:05:00.0"},
]


def as_pstore(log: str, *, kind: str = "Panic", count: int = 1, lines_per_part: int = 4) -> str:
    """The log as pstore keeps it: in chunks, each line led by its level, the newest chunk Part1."""
    lines = [f"<4>{line}" for line in log.splitlines()]
    chunks = [lines[i:i + lines_per_part] for i in range(0, len(lines), lines_per_part)]
    total = len(chunks)
    return "\n".join(
        "\n".join([f"{kind}#{count} Part{total - index}", *chunk]) for index, chunk in enumerate(chunks)
    ) + "\n"


def dump(log: str, saved_at: str, uptime_s: float | None, kind: str = "panic") -> dict:
    return {"source": "pstore", "kind": kind, "saved_at": saved_at, "uptime_s": uptime_s, "log": log}
