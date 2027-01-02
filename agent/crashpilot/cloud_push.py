"""
Cloud push: sends heartbeats and crash reports directly to Supabase.

Used in push mode (no public URL required). The agent authenticates using
the system_id + supabase_token pair, validated server-side by SECURITY DEFINER
RPCs in Postgres (so the anon key is safe to use here).
"""

from __future__ import annotations

import asyncio
import importlib.metadata
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import httpx

from .amd_faults import LIVE_ALERT_PATTERNS
from .analyzers.network_health import assess as assess_network
from .collectors.amd_live import collect_amd_gpus
from .collectors.crash_capture import capture_status, read_crash_capture
from .collectors.dmesg import NVME_TROUBLE_PATTERN
from .collectors.net_health import take_sample as take_network_sample
from .collectors.temps_live import collect_temperatures
from .config import require_https
from .redaction import redact_value

log = logging.getLogger(__name__)

_TIMEOUT = httpx.Timeout(10.0)
# Tool output is decoded with errors="replace" throughout: firmware strings in
# dmidecode, device models in lsblk and mount points in df are not always
# UTF-8, and a strict decode failed the whole heartbeat every minute.
_LIVE_DMESG_TTL_SECONDS = 300
_DMESG_ISO_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[,.]\d+)?(?:[+-]\d{2}:?\d{2}|Z))")
_DMESG_MONOTONIC_TIME = re.compile(r"^\[\s*(\d+\.\d+)\]")
_LIVE_DMESG_TAIL_CHARS = 800
_LIVE_DMESG_MAX_CRITICAL = 10
# Only kernel lines this recent count as something to raise. The ring
# buffer keeps days of history, so counting all of it reported one burst
# again on every collection until the buffer rotated. Matches the interval
# the dmesg section is sent on, so nothing inside a window is missed.
_LIVE_DMESG_WINDOW_SECONDS = 1800
# How far ahead of now a kernel timestamp may sit and still be believed. A line
# stamped further into the future came from a clock since corrected backwards,
# or an RTC that booted wrong; with no upper bound it stays "recent" on every
# collection forever, which is the storm the window above exists to stop.
_DMESG_CLOCK_SKEW_SECONDS = 120
_HARDWARE_PROFILE_TTL_SECONDS = 86400  # 24 h: hardware almost never changes

# Per-section send intervals for stable heartbeat sections.
# Live metrics (cpu/memory/disk/gpu/network) are always included.
_DMESG_SECTION_TTL_SECS         = 1800  # every 30 min: live incident hints
_FLIGHT_RECORDER_SECTION_TTL_SECS = 3600  # every 60 min: 6-hour window summary
_AGENT_HEALTH_SECTION_TTL_SECS  = 3600  # every 60 min: version/timer states
_HARDWARE_SECTION_TTL_SECS      = 86400 # every 24 h: static CPU/memory/disk profile
_LIVE_METRICS_SECTION_TTL_SECS  = 900   # every 15 min: keep one-minute ticks tiny
_CLOUD_STATUS_TTL_SECS          = 1800  # every 30 min: remote update/maintenance poll
_LIVE_DMESG_PATTERN = re.compile(
    "|".join([
        r"Kernel panic",
        r"BUG:",
        r"OOPS:",
        r"general protection fault",
        r"Hardware Error",
        r"MCE:",
        r"NMI:",
        r"watchdog: BUG",
        r"hung_task",
        r"soft lockup",
        r"hard LOCKUP",
        r"RCU stall",
        r"unable to handle kernel",
        r"page fault",
        r"I/O error",
        r"EXT4-fs error",
        r"BTRFS.*error",
        r"xfs.*error",
        r"ata\d+.*error",
        r"SCSI.*error",
        r"nvme.*error",
        # A drive that stalls or drops off the bus prints no "error". When it is the system
        # disk this can be the only warning that leaves the machine.
        NVME_TROUBLE_PATTERN,
        r"GPU fault",
        # NVRM prints its version banner on every boot, so match the
        # failures (Xid faults, allocation failures) rather than the name.
        # "fallen off the bus" and "crash dump" are spelled out because they
        # share no substring with the others, and a GPU that drops off the bus
        # may be the only line left once its Xid has rotated out of the buffer.
        r"NVRM:.*(?:Xid|fault|error|fail|Out of memory|timeout|hang"
        r"|fallen off the bus|crash dump|RmInitAdapter)",
        r"amdgpu.*ERROR",
        # A reset prints no "ERROR", so the line above never saw one (nor a hang's
        # "ring ... timeout", nor a card that failed to start). See amd_faults.py.
        *LIVE_ALERT_PATTERNS,
        # PCIe faults the hardware could not recover from. These used to be
        # bare "PCIe.*error" and "AER:", which also matched correctable errors
        # (routine link noise the hardware has already recovered from), their
        # detail lines, and the "AER: enabled" line printed at boot, and every
        # one of those raised a critical alert. Current kernels say
        # "Uncorrectable", older ones "Uncorrected".
        r"Uncorrect(?:ed|able) \((?:Non-)?Fatal\)",
        r"AER: (?:device recovery failed|can'?t recover)",
        r"thermal throttling",
        r"temperature.*critical",
    ]),
    re.IGNORECASE,
)

# Routine PCIe notices: correctable errors the hardware already recovered
# from, and "AER: enabled" printed at boot. Never critical, whichever pattern
# above happens to match them - a correctable error reported by an NVMe drive,
# for one, would otherwise alert through "nvme.*error".
_ROUTINE_PCIE_LINE = re.compile(
    r"severity=Correct(?:ed|able)|AER: (?:Multiple )?Correct(?:ed|able) error|AER: enabled",
    re.IGNORECASE,
)


def _is_critical_line(line: str) -> bool:
    """Whether a dmesg line counts as a critical kernel event."""
    return bool(_LIVE_DMESG_PATTERN.search(line)) and not _ROUTINE_PCIE_LINE.search(line)


def _atomic_write_text(path: Path, text: str) -> None:
    """Write a cache file via a temp-file-plus-rename instead of a direct write.

    Several of these caches (section TTLs, the daily egress tracker, network
    counters) are rewritten on effectively every heartbeat tick. A direct
    write() interrupted by a crash, OOM-kill, or power loss leaves a
    truncated/corrupt file; the reader already treats that as a cache miss,
    which silently forces extra work (re-running subprocess-based collectors)
    more often than the TTL design intends. os.replace is atomic on POSIX.
    """
    tmp_path = path.with_suffix(f"{path.suffix}.tmp")
    tmp_path.write_text(text, encoding="utf-8")
    os.replace(tmp_path, path)


def _fresh(saved_at: float, max_age_seconds: float) -> bool:
    """Whether a cache or "sent at" time is less than max_age old.

    A time in the future was written while the clock ran ahead, and counts as
    stale: after the clock is corrected backwards it would otherwise read as
    "just now" until the clock caught up, holding back that section or cache.
    """
    return 0 <= time.time() - saved_at < max_age_seconds


def _headers(anon_key: str) -> dict[str, str]:
    return {
        "apikey": anon_key,
        "Authorization": f"Bearer {anon_key}",
        "Content-Type": "application/json",
    }


def _agent_version() -> str:
    try:
        return importlib.metadata.version("crashpilot")
    except Exception:
        return "0.2.0"


def _hostname() -> str | None:
    try:
        return socket.gethostname()
    except Exception:
        return None


def _read_meminfo() -> dict[str, int]:
    parsed: dict[str, int] = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    parsed[parts[0].rstrip(":")] = int(parts[1])
    except OSError:
        return {}
    return parsed


def _filesystem_entry(
    filesystem: str,
    mountpoint: str,
    total_bytes: int,
    used_bytes: int,
    free_bytes: int,
) -> dict[str, Any]:
    total_gb = round(total_bytes / 1024 / 1024 / 1024, 2)
    used_gb = round(used_bytes / 1024 / 1024 / 1024, 2)
    free_gb = round(free_bytes / 1024 / 1024 / 1024, 2)
    used_pct = round((used_bytes / total_bytes) * 100, 1) if total_bytes else 0
    return {
        "filesystem": filesystem,
        "mountpoint": mountpoint,
        "total_gb": total_gb,
        "used_gb": used_gb,
        "free_gb": free_gb,
        "used_pct": used_pct,
    }


def _collect_disk_usage() -> dict[str, Any]:
    """Collect disk pressure for root and useful local filesystems."""
    try:
        root_usage = shutil.disk_usage("/")
    except OSError:
        return {}

    root = _filesystem_entry(
        "/",
        "/",
        root_usage.total,
        root_usage.used,
        root_usage.free,
    )
    filesystems: list[dict[str, Any]] = []

    try:
        result = subprocess.run(
            ["df", "-P", "-B1", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs"],
            check=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        result = None

    if result and result.returncode == 0:
        for line in result.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 6:
                continue
            filesystem, total, used, free = parts[0], parts[1], parts[2], parts[3]
            mountpoint = parts[-1]
            try:
                filesystems.append(
                    _filesystem_entry(
                        filesystem,
                        mountpoint,
                        int(total),
                        int(used),
                        int(free),
                    )
                )
            except ValueError:
                continue

    if not filesystems:
        filesystems = [root]

    most_used = max(filesystems, key=lambda item: item.get("used_pct", 0))
    lowest_free = min(filesystems, key=lambda item: item.get("free_gb", float("inf")))
    return {
        "primary": root,
        "root": root,
        "filesystems": filesystems[:6],
        "most_used": most_used,
        "lowest_free": lowest_free,
    }


_NETWORK_INTERFACE_PREFIXES_TO_SKIP = (
    "br-",
    "cni",
    "docker",
    "flannel",
    "kube-ipvs",
    "lo",
    "veth",
    "virbr",
)


def _speedtest_cache_path() -> Path | None:
    try:
        from .config import get_settings

        data_dir = get_settings().data_dir
        if data_dir is None:
            return None
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir / "speedtest_result.json"
    except Exception:
        return None


def _load_cached_speedtest(path: Path | None, max_age_seconds: int) -> dict[str, Any] | None:
    if path is None:
        return None
    try:
        cache = json.loads(path.read_text(encoding="utf-8"))
        saved_at = float(cache.get("saved_at", 0))
        result = cache.get("result")
        if isinstance(result, dict) and _fresh(saved_at, max_age_seconds):
            cached = dict(result)
            cached["cached"] = True
            cached["age_seconds"] = round(time.time() - saved_at, 1)
            return cached
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return None
    return None


def _collect_speedtest_capacity() -> dict[str, Any] | None:
    """Optionally run speedtest-cli and return internet capacity in Mbps."""
    try:
        from .config import get_settings

        settings = get_settings()
    except Exception as exc:
        return {"enabled": True, "available": False, "error": str(exc)}

    if not getattr(settings, "bandwidth_speedtest_enabled", False):
        return None

    interval = max(int(getattr(settings, "bandwidth_speedtest_interval_seconds", 21600)), 300)
    timeout = max(int(getattr(settings, "bandwidth_speedtest_timeout_seconds", 90)), 10)
    cache_path = _speedtest_cache_path()
    cached = _load_cached_speedtest(cache_path, interval)
    if cached:
        return cached

    if not shutil.which("speedtest-cli"):
        return {
            "enabled": True,
            "available": False,
            "cached": False,
            "error": "speedtest-cli is not installed",
        }

    try:
        completed = subprocess.run(
            ["speedtest-cli", "--json", "--secure"],
            check=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"enabled": True, "available": False, "cached": False, "error": str(exc)}

    if completed.returncode != 0:
        error = (completed.stderr or completed.stdout or "speedtest-cli failed").strip()
        return {"enabled": True, "available": False, "cached": False, "error": error[:500]}

    try:
        payload = json.loads(completed.stdout)
        download_bps = float(payload.get("download", 0) or 0)
        upload_bps = float(payload.get("upload", 0) or 0)
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        return {"enabled": True, "available": False, "cached": False, "error": f"invalid speedtest-cli JSON: {exc}"}

    server = payload.get("server") if isinstance(payload.get("server"), dict) else {}
    result: dict[str, Any] = {
        "enabled": True,
        "available": True,
        "cached": False,
        "tested_at": datetime.now(timezone.utc).isoformat(),
        "download_mbps": round(download_bps / 1_000_000, 2),
        "upload_mbps": round(upload_bps / 1_000_000, 2),
    }
    ping = payload.get("ping")
    if isinstance(ping, (int, float)):
        result["ping_ms"] = round(float(ping), 1)
    if server:
        result["server"] = {
            key: server.get(key)
            for key in ("sponsor", "name", "country", "host")
            if server.get(key)
        }

    if cache_path is not None:
        try:
            _atomic_write_text(cache_path, json.dumps({"saved_at": time.time(), "result": result}))
        except OSError:
            pass

    return result


def _network_counters_cache_path() -> Path | None:
    try:
        from .config import get_settings

        data_dir = get_settings().data_dir
        if data_dir is None:
            return None
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir / "network_counters.json"
    except Exception:
        return None


def _read_network_counters(proc_net_dev: Path = Path("/proc/net/dev")) -> dict[str, Any]:
    """Read /proc/net/dev and aggregate physical/default network interfaces."""
    interfaces: list[dict[str, Any]] = []
    try:
        lines = proc_net_dev.read_text(encoding="utf-8").splitlines()[2:]
    except OSError:
        return {}

    for line in lines:
        if ":" not in line:
            continue
        raw_name, raw_values = line.split(":", 1)
        name = raw_name.strip()
        if not name or name.startswith(_NETWORK_INTERFACE_PREFIXES_TO_SKIP):
            continue
        parts = raw_values.split()
        if len(parts) < 16:
            continue
        try:
            rx_bytes = int(parts[0])
            rx_packets = int(parts[1])
            tx_bytes = int(parts[8])
            tx_packets = int(parts[9])
        except ValueError:
            continue
        if rx_bytes == 0 and tx_bytes == 0:
            continue
        interfaces.append({
            "name": name,
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
            "rx_packets": rx_packets,
            "tx_packets": tx_packets,
        })

    if not interfaces:
        return {}

    return {
        "interfaces": interfaces[:4],
        "rx_bytes": sum(item["rx_bytes"] for item in interfaces),
        "tx_bytes": sum(item["tx_bytes"] for item in interfaces),
    }


def _collect_network_usage() -> dict[str, Any]:
    """Collect current network byte counters and RX/TX throughput since last heartbeat."""
    counters = _read_network_counters()
    if not counters:
        return {}

    now = time.time()
    cache_path = _network_counters_cache_path()
    previous: dict[str, Any] | None = None
    if cache_path is not None:
        try:
            previous = json.loads(cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            previous = None

    counters["sampled_at"] = datetime.now(timezone.utc).isoformat()
    counters["rate_interval_seconds"] = None
    counters["rx_bytes_per_second"] = None
    counters["tx_bytes_per_second"] = None
    counters["rx_mbps"] = None
    counters["tx_mbps"] = None

    if previous:
        try:
            elapsed = now - float(previous.get("saved_at", 0) or 0)
            prev_rx = int(previous.get("rx_bytes", 0) or 0)
            prev_tx = int(previous.get("tx_bytes", 0) or 0)
        except (TypeError, ValueError):
            elapsed = 0
            prev_rx = counters["rx_bytes"]
            prev_tx = counters["tx_bytes"]
        rx_delta = counters["rx_bytes"] - prev_rx
        tx_delta = counters["tx_bytes"] - prev_tx
        # Interface counters can reset on reboot/link flap; only compute sane positive rates.
        if elapsed > 0 and rx_delta >= 0 and tx_delta >= 0:
            rx_bps = rx_delta / elapsed
            tx_bps = tx_delta / elapsed
            counters["rate_interval_seconds"] = round(elapsed, 1)
            counters["rx_bytes_per_second"] = round(rx_bps, 1)
            counters["tx_bytes_per_second"] = round(tx_bps, 1)
            counters["rx_mbps"] = round((rx_bps * 8) / 1_000_000, 2)
            counters["tx_mbps"] = round((tx_bps * 8) / 1_000_000, 2)

    if cache_path is not None:
        try:
            _atomic_write_text(cache_path, json.dumps({
                "saved_at": now,
                "rx_bytes": counters["rx_bytes"],
                "tx_bytes": counters["tx_bytes"],
            }))
        except OSError:
            pass

    speedtest = _collect_speedtest_capacity()
    if speedtest:
        counters["speedtest"] = speedtest

    return counters


def record_network_sample() -> None:
    """Take and store one reading of the default connection.

    Called once per heartbeat tick, separately from the live-metrics build: that runs every few
    minutes, far too coarse to see a slowdown that lasts a few. It costs a few milliseconds plus 3
    pings to the router. A failure here is logged and never stops the heartbeat.
    """
    from .config import get_settings
    from .storage.store import init_db, save_network_sample

    settings = get_settings()
    if not getattr(settings, "network_health_enabled", True):
        return
    try:
        sample = take_network_sample(
            dashboard_url=settings.supabase_url,
            probe_gateway=getattr(settings, "network_probe_gateway", True),
            probe_internet=getattr(settings, "network_probe_internet", True),
        )
        if sample:
            init_db()
            save_network_sample(sample)
    except Exception as exc:
        log.warning("Network reading failed; the heartbeat goes on without it: %s", exc)


def _network_health_sections(speedtest: dict[str, Any] | None) -> dict[str, Any]:
    """The heartbeat's network health, assessment and monthly usage, from what was stored locally."""
    from .config import get_settings
    from .storage.store import get_network_usage, list_network_samples

    settings = get_settings()
    sections: dict[str, Any] = {}
    samples = list_network_samples(168)
    if samples:
        last = samples[-1]
        resent_pct: float | None = None
        if len(samples) > 1:
            before = samples[-2]
            try:
                segments, resent = last["tcp_out"] - before["tcp_out"], last["tcp_retrans"] - before["tcp_retrans"]
                if segments >= 50 and resent >= 0:
                    resent_pct = round(100 * resent / segments, 2)
            except TypeError:
                resent_pct = None
        sections["health"] = {
            "interface": last["iface"], "medium": last["medium"], "link_speed_mbps": last["link_speed_mbps"],
            "duplex": last["duplex"], "gateway_rtt_ms": last["gw_rtt_ms"], "internet_rtt_ms": last["inet_rtt_ms"],
            "retransmit_pct": resent_pct,
        }
        sections["assessment"] = assess_network(
            samples,
            plan_down_mbps=getattr(settings, "network_plan_down_mbps", None),
            plan_up_mbps=getattr(settings, "network_plan_up_mbps", None),
            speedtest=speedtest,
        )
    usage = get_network_usage()
    if usage:
        rx, tx = usage["rx_bytes"] / 1e9, usage["tx_bytes"] / 1e9
        sections["usage"] = {
            "month": usage["month"], "rx_gb": round(rx, 2), "tx_gb": round(tx, 2),
            "total_gb": round(rx + tx, 2), "since": usage["since"],
        }
    return sections


def _live_dmesg_cache_path() -> Path | None:
    try:
        from .config import get_settings

        data_dir = get_settings().data_dir
        if data_dir is None:
            return None
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir / "live_dmesg.json"
    except Exception:
        return None


def _load_live_dmesg_cache(path: Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    try:
        cache = json.loads(path.read_text(encoding="utf-8"))
        saved_at = float(cache.get("saved_at", 0))
        if _fresh(saved_at, _LIVE_DMESG_TTL_SECONDS):
            return cache.get("dmesg")
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return None
    return None


def _save_live_dmesg_cache(path: Path | None, dmesg: dict[str, Any]) -> None:
    if path is None:
        return
    try:
        _atomic_write_text(path, json.dumps({"saved_at": time.time(), "dmesg": dmesg}))
    except OSError:
        return


def _boot_time() -> float | None:
    """When this boot started, for dmesg output stamped in seconds since it."""
    try:
        with open("/proc/uptime", encoding="utf-8") as handle:
            return time.time() - float(handle.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _dmesg_line_time(line: str, boot_time: float | None) -> float | None:
    """When a dmesg line was logged, or None when it cannot be read.

    Handles the two stamped forms: --time-format=iso, which is asked for
    first because it does not depend on the machine's locale, and the plain
    seconds-since-boot form.
    """
    iso = _DMESG_ISO_TIME.match(line)
    if iso:
        # Normalized for Python 3.10's stricter parser: a comma for the
        # fraction, a trailing Z, and an offset written without its colon.
        stamp = iso.group(1).replace(",", ".")
        stamp = re.sub(r"Z$", "+00:00", stamp)
        stamp = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", stamp)
        try:
            return datetime.fromisoformat(stamp).timestamp()
        except ValueError:
            return None
    monotonic = _DMESG_MONOTONIC_TIME.match(line)
    if monotonic and boot_time is not None:
        try:
            return boot_time + float(monotonic.group(1))
        except ValueError:
            return None
    return None


def _recent_critical(critical: list[str], now: float) -> tuple[list[str], bool]:
    """The critical lines logged within the window, and whether times were read.

    With no readable timestamp anywhere (an unstamped dmesg), every line
    counts, which is what this did before: noisier, but nothing is missed.
    """
    if not critical:
        return [], True
    boot_time = _boot_time()
    cutoff = now - _LIVE_DMESG_WINDOW_SECONDS
    recent: list[str] = []
    stamped = False
    horizon = now + _DMESG_CLOCK_SKEW_SECONDS
    for line in critical:
        logged_at = _dmesg_line_time(line, boot_time)
        if logged_at is None:
            continue
        stamped = True
        # A stamp past the horizon is not believable, and counting it would
        # re-report the same burst on every collection for as long as it sits
        # in the buffer. It still shows up in critical_total.
        if logged_at > horizon:
            continue
        if logged_at >= cutoff:
            recent.append(line)
    return (recent, True) if stamped else (list(critical), False)


def _collect_live_dmesg() -> dict[str, Any]:
    """Collect a small, throttled dmesg snapshot for the dashboard."""
    cache_path = _live_dmesg_cache_path()
    cached = _load_live_dmesg_cache(cache_path)
    if cached is not None:
        return cached

    output = ""
    available = False
    failure: str | None = None
    for args in (
        # iso first: its timestamps parse the same in any locale.
        ["dmesg", "--time-format=iso", "--level=emerg,alert,crit,err,warn"],
        # Then plain, whose [12345.678] stamps are seconds since boot and are
        # parsed against /proc/uptime. There is deliberately no `dmesg -T`
        # fallback: its ctime stamps match neither timestamp pattern, so every
        # line read as unstamped and the whole buffer counted as recent on
        # every collection - the storm this window exists to stop. A host whose
        # kernel records no timestamps at all (printk.time=0) cannot be helped
        # by -T either, since -T only reformats a stamp the kernel did record.
        ["dmesg", "--level=emerg,alert,crit,err,warn"],
    ):
        try:
            result = subprocess.run(
                args,
                check=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
            )
        except FileNotFoundError:
            failure = "dmesg is not installed"
            continue
        except (OSError, subprocess.SubprocessError) as exc:
            failure = f"dmesg could not be run: {exc}"
            continue
        if result.returncode != 0:
            # Usually kernel.dmesg_restrict=1 without CAP_SYSLOG. Reported
            # rather than swallowed: a kernel log nobody can read must not be
            # indistinguishable from a clean one.
            failure = (result.stderr or "").strip()[:200] or f"dmesg exited {result.returncode}"
            continue
        available = True
        output = result.stdout
        if output.strip():
            break

    lines = [line for line in output.splitlines() if line.strip()]
    critical = [line for line in lines if _is_critical_line(line)]
    recent, stamped = _recent_critical(critical, time.time())
    dmesg = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "tail": "\n".join(lines)[-_LIVE_DMESG_TAIL_CHARS:],
        # critical_count is what raises an alert, so it counts only what is
        # recent; critical_total is everything still in the buffer, which the
        # dashboard shows as context.
        "critical_events": (recent or critical[-_LIVE_DMESG_MAX_CRITICAL:])[:_LIVE_DMESG_MAX_CRITICAL],
        "critical_count": len(recent),
        "critical_total": len(critical),
        "critical_window_seconds": _LIVE_DMESG_WINDOW_SECONDS if stamped else None,
        "refresh_interval_seconds": _LIVE_DMESG_TTL_SECONDS,
        # Without these, a dmesg that cannot be read at all reported zero
        # critical events, which reads exactly like a healthy kernel log.
        "available": available,
        "error": None if available else (failure or "dmesg produced no output"),
    }
    _save_live_dmesg_cache(cache_path, dmesg)
    return dmesg


def _systemctl_unit_state(unit: str) -> tuple[str | None, str | None]:
    """Return (active_state, enabled_state) for one unit via a single call.

    `_build_agent_health` used to spend two `_systemctl_state` subprocess
    spawns per unit (is-active, is-enabled) across three units: six spawns
    every heartbeat tick. `systemctl show --property=` returns both in one
    call per unit, so this halves that to three.
    """
    if not shutil.which("systemctl"):
        return None, None
    try:
        result = subprocess.run(
            ["systemctl", "show", unit, "--property=ActiveState,UnitFileState", "--no-pager"],
            check=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None, None
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip()
    return values.get("ActiveState") or None, values.get("UnitFileState") or None




def _collect_cpu_hardware() -> dict[str, Any]:
    hardware: dict[str, Any] = {}
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
        first: dict[str, str] = {}
        for line in cpuinfo.splitlines():
            if not line.strip():
                if first:
                    break
                continue
            if ":" in line:
                key, value = line.split(":", 1)
                first[key.strip()] = value.strip()
        flags = first.get("flags", "").split()
        instruction_flags = [
            flag for flag in flags
            if flag in {
                "sse", "sse2", "sse3", "ssse3", "sse4_1", "sse4_2",
                "avx", "avx2", "avx512f", "avx512dq", "avx512cd", "avx512bw", "avx512vl",
                "aes", "fma", "f16c", "sha_ni", "amx_tile", "amx_int8", "amx_bf16",
            }
        ]
        hardware.update({
            "model_name": first.get("model name") or first.get("Hardware"),
            "vendor_id": first.get("vendor_id"),
            "cpu_family": first.get("cpu family"),
            "model": first.get("model"),
            "stepping": first.get("stepping"),
            "microcode": first.get("microcode"),
            "instruction_flags": instruction_flags,
        })
    except OSError:
        pass

    if shutil.which("lscpu"):
        try:
            result = subprocess.run(["lscpu", "-J"], check=False, capture_output=True, text=True, errors="replace", timeout=5)
            if result.returncode == 0:
                payload = json.loads(result.stdout)
                fields = {
                    item.get("field", "").rstrip(":"): item.get("data")
                    for item in payload.get("lscpu", [])
                    if item.get("field")
                }
                hardware.update({
                    "architecture": fields.get("Architecture"),
                    "threads_per_core": _safe_int(fields.get("Thread(s) per core")),
                    "cores_per_socket": _safe_int(fields.get("Core(s) per socket")),
                    "sockets": _safe_int(fields.get("Socket(s)")),
                    "cpu_max_mhz": _safe_float(fields.get("CPU max MHz")),
                    "cpu_min_mhz": _safe_float(fields.get("CPU min MHz")),
                    "virtualization": fields.get("Virtualization"),
                    "cache_l1d": fields.get("L1d cache"),
                    "cache_l1i": fields.get("L1i cache"),
                    "cache_l2": fields.get("L2 cache"),
                    "cache_l3": fields.get("L3 cache"),
                })
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            pass
    return {key: value for key, value in hardware.items() if value not in (None, "")}


def _safe_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _safe_float(value: Any) -> float | None:
    try:
        return round(float(str(value).strip()), 1)
    except (TypeError, ValueError):
        return None


def _collect_memory_hardware() -> dict[str, Any]:
    if not shutil.which("dmidecode"):
        return {"available": False, "error": "dmidecode not installed"}
    try:
        result = subprocess.run(["dmidecode", "--type", "memory"], check=False, capture_output=True, text=True, errors="replace", timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "error": str(exc)}
    if result.returncode != 0:
        return {"available": False, "error": (result.stderr or "dmidecode failed").strip()[:300]}

    modules: list[dict[str, Any]] = []
    current: dict[str, str] = {}
    in_device = False
    for raw in result.stdout.splitlines():
        line = raw.rstrip()
        if line.startswith("Memory Device"):
            if current:
                modules.append(current)
            current = {}
            in_device = True
            continue
        if not in_device or ":" not in line:
            continue
        key, value = line.strip().split(":", 1)
        current[key.strip()] = value.strip()
    if current:
        modules.append(current)

    parsed = []
    for module in modules:
        size = module.get("Size", "")
        if not size or size in {"No Module Installed", "Unknown"}:
            continue
        parsed.append({
            "locator": module.get("Locator"),
            "bank_locator": module.get("Bank Locator"),
            "size": size,
            "type": module.get("Type"),
            "speed": module.get("Speed"),
            "configured_speed": module.get("Configured Memory Speed"),
            "manufacturer": module.get("Manufacturer"),
            "part_number": module.get("Part Number"),
            "serial_number": module.get("Serial Number"),
            "form_factor": module.get("Form Factor"),
        })
    return {"available": True, "modules": parsed[:32], "module_count": len(parsed)}


def _collect_block_devices() -> list[dict[str, Any]]:
    if not shutil.which("lsblk"):
        return []
    try:
        result = subprocess.run(
            ["lsblk", "-J", "-b", "-o", "NAME,TYPE,SIZE,MODEL,SERIAL,TRAN,MOUNTPOINT,FSTYPE"],
            check=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    devices: list[dict[str, Any]] = []
    def walk(items: list[dict[str, Any]], parent: str | None = None) -> None:
        for item in items:
            entry = {
                "name": item.get("name"),
                "type": item.get("type"),
                "size_gb": round((float(item.get("size") or 0) / 1024 / 1024 / 1024), 2),
                "model": item.get("model"),
                "serial": item.get("serial"),
                "transport": item.get("tran"),
                "mountpoint": item.get("mountpoint"),
                "fstype": item.get("fstype"),
                "parent": parent,
            }
            devices.append({key: value for key, value in entry.items() if value not in (None, "")})
            children = item.get("children") or []
            if isinstance(children, list):
                walk(children, item.get("name"))
    walk(payload.get("blockdevices", []))
    return devices[:80]


def _hardware_profile_cache_path() -> Path | None:
    try:
        from .config import get_settings

        data_dir = get_settings().data_dir
        if data_dir is None:
            return None
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir / "hardware_profile.json"
    except Exception:
        return None


def _collect_hardware_profile() -> dict[str, Any]:
    """Collect static hardware details (CPU/memory/block devices), cached for 24 h.

    These collectors run external tools (lscpu, dmidecode, lsblk) that add 10-100 KB
    to every heartbeat.  Since the data rarely changes, we cache it on disk and skip
    the collection on subsequent heartbeats within the TTL window.
    """
    cache_path = _hardware_profile_cache_path()
    if cache_path is not None:
        try:
            cache = json.loads(cache_path.read_text(encoding="utf-8"))
            if _fresh(float(cache.get("saved_at", 0)), _HARDWARE_PROFILE_TTL_SECONDS):
                cached_profile = cache.get("profile")
                if isinstance(cached_profile, dict):
                    return cached_profile
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass

    profile: dict[str, Any] = {
        "cpu": _collect_cpu_hardware(),
        "memory": _collect_memory_hardware(),
        "block_devices": _collect_block_devices(),
    }

    if cache_path is not None:
        try:
            _atomic_write_text(cache_path, json.dumps({"saved_at": time.time(), "profile": profile}))
        except OSError:
            pass

    return profile


# ── Daily egress budget ────────────────────────────────────────────────────────

def _egress_tracker_path() -> Path | None:
    try:
        from .config import get_settings

        data_dir = get_settings().data_dir
        if data_dir is None:
            return None
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir / "daily_egress.json"
    except Exception:
        return None


def _egress_daily_limit_bytes() -> int:
    """Return the hard daily limit in bytes, or 0 to disable."""
    try:
        from .config import get_settings

        limit_mb = int(getattr(get_settings(), "egress_daily_limit_mb", 32))
    except Exception:
        limit_mb = 32
    return max(limit_mb, 0) * 1024 * 1024


def _egress_soft_limit_bytes() -> int:
    """Return the soft daily limit in bytes (slim mode threshold), or 0 to disable."""
    try:
        from .config import get_settings

        limit_mb = int(getattr(get_settings(), "egress_soft_limit_mb", 16))
    except Exception:
        limit_mb = 16
    return max(limit_mb, 0) * 1024 * 1024


def _load_egress_tracker(path: Path | None) -> dict[str, Any]:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if path is not None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("date") == today:
                return data
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass
    return {
        "date": today,
        "bytes_sent": 0,
        "heartbeats_sent": 0,
        "heartbeats_skipped": 0,
        "reports_sent": 0,
    }


def _save_egress_tracker(path: Path | None, tracker: dict[str, Any]) -> None:
    if path is None:
        return
    try:
        _atomic_write_text(path, json.dumps(tracker))
    except OSError:
        pass


def _check_egress_budget() -> tuple[str, int, int]:
    """Return (mode, bytes_used_today, hard_limit_bytes).

    mode is one of:
      "normal": under soft limit; send full payload including stable sections
      "slim"  : over soft limit but under hard limit; live metrics only
      "skip"  : over hard limit; send a tiny status-only heartbeat
    """
    hard_limit = _egress_daily_limit_bytes()
    soft_limit = _egress_soft_limit_bytes()
    if hard_limit == 0 and soft_limit == 0:
        return "normal", 0, 0
    path = _egress_tracker_path()
    tracker = _load_egress_tracker(path)
    used = tracker["bytes_sent"]
    if hard_limit > 0 and used >= hard_limit:
        return "skip", used, hard_limit
    if soft_limit > 0 and used >= soft_limit:
        return "slim", used, hard_limit
    return "normal", used, hard_limit


def _egress_status(*, mode: str, bytes_used: int | None = None, hard_limit_bytes: int | None = None) -> dict[str, Any]:
    """Return the small egress status block shown in agent health."""
    tracker = _load_egress_tracker(_egress_tracker_path())
    limit_bytes = _egress_daily_limit_bytes() if hard_limit_bytes is None else hard_limit_bytes
    soft_limit_bytes = _egress_soft_limit_bytes()
    sent = tracker.get("bytes_sent", 0) if bytes_used is None else bytes_used
    status: dict[str, Any] = {
        "date": tracker.get("date"),
        "bytes_sent": sent,
        "soft_limit_bytes": soft_limit_bytes,
        "limit_bytes": limit_bytes,
        "used_pct": round(sent / limit_bytes * 100, 1) if limit_bytes else None,
        "mode": mode,
        "heartbeats_sent": tracker.get("heartbeats_sent", 0),
        "heartbeats_minimal": tracker.get("heartbeats_minimal", 0),
        "heartbeats_skipped": tracker.get("heartbeats_skipped", 0),
        "reports_sent": tracker.get("reports_sent", 0),
    }
    if mode == "minimal":
        status["hard_limit_exceeded"] = True
        status["message"] = (
            "Daily egress budget is exhausted; sending minimal heartbeat so "
            "CrashPilot does not mark this system offline."
        )
    return status


def _record_egress(n_bytes: int, kind: str) -> None:
    """Accumulate sent bytes in today's egress tracker file."""
    path = _egress_tracker_path()
    tracker = _load_egress_tracker(path)
    tracker["bytes_sent"] = tracker.get("bytes_sent", 0) + n_bytes
    counter_key = {
        "heartbeat": "heartbeats_sent",
        "heartbeat_minimal": "heartbeats_minimal",
        "report": "reports_sent",
    }.get(kind, f"{kind}s_sent")
    tracker[counter_key] = tracker.get(counter_key, 0) + 1
    _save_egress_tracker(path, tracker)


def _record_skipped_heartbeat() -> None:
    path = _egress_tracker_path()
    tracker = _load_egress_tracker(path)
    tracker["heartbeats_skipped"] = tracker.get("heartbeats_skipped", 0) + 1
    _save_egress_tracker(path, tracker)


def _build_minimal_heartbeat_metrics(bytes_used: int, hard_limit_bytes: int) -> dict[str, Any]:
    """Tiny heartbeat payload used after the daily egress hard limit is reached."""
    return {
        "heartbeat": {
            "mode": "minimal",
            "sent_at": datetime.now(timezone.utc).isoformat(),
            "egress": {
                "bytes_sent": bytes_used,
                "limit_bytes": hard_limit_bytes,
                "used_pct": round(bytes_used / hard_limit_bytes * 100, 1)
                if hard_limit_bytes
                else None,
                "hard_limit_exceeded": True,
            },
        }
    }


def _settings_int(name: str, default: int, *, minimum: int = 0) -> int:
    try:
        from .config import get_settings

        value = int(getattr(get_settings(), name, default))
    except Exception:
        value = default
    return max(value, minimum)


def _live_metrics_interval_seconds() -> int:
    return _settings_int(
        "live_metrics_interval_seconds",
        _LIVE_METRICS_SECTION_TTL_SECS,
        minimum=60,
    )


def _cloud_status_interval_seconds() -> int:
    return _settings_int(
        "cloud_status_interval_seconds",
        _CLOUD_STATUS_TTL_SECS,
        minimum=60,
    )


def _build_pulse_metrics(mode: str, bytes_used: int, hard_limit_bytes: int) -> dict[str, Any]:
    """Tiny in-between heartbeat that refreshes last_ping without resending telemetry."""
    return {
        "heartbeat": {
            "mode": mode,
            "sent_at": datetime.now(timezone.utc).isoformat(),
            "live_metrics_interval_seconds": _live_metrics_interval_seconds(),
            "egress": {
                "bytes_sent": bytes_used,
                "limit_bytes": hard_limit_bytes,
                "used_pct": round(bytes_used / hard_limit_bytes * 100, 1)
                if hard_limit_bytes
                else None,
            },
        }
    }


def _build_hardware_profile_metrics() -> dict[str, Any]:
    """Static hardware profile sent on a slow cadence, not every heartbeat."""
    hw = _collect_hardware_profile()
    return {
        "cpu": {"hardware": hw.get("cpu", {})},
        "memory": {"hardware": hw.get("memory", {})},
        "disk": {"block_devices": hw.get("block_devices", [])},
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "refresh_interval_seconds": _HARDWARE_SECTION_TTL_SECS,
    }


# ── Section TTL tracker ────────────────────────────────────────────────────────

def _section_ttl_path() -> Path | None:
    try:
        from .config import get_settings

        data_dir = get_settings().data_dir
        if data_dir is None:
            return None
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir / "section_ttl.json"
    except Exception:
        return None


def _load_section_ttl(path: Path | None) -> dict[str, float]:
    if path is not None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {k: float(v) for k, v in data.items() if isinstance(v, (int, float))}
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass
    return {}


def _save_section_ttl(path: Path | None, ttl: dict[str, float]) -> None:
    if path is None:
        return
    try:
        _atomic_write_text(path, json.dumps(ttl))
    except OSError:
        pass


def _section_due(sent_at: dict[str, float], section: str, interval_seconds: int) -> bool:
    return not _fresh(sent_at.get(section, 0), interval_seconds)


def _mark_section_sent(section: str) -> None:
    section_path = _section_ttl_path()
    sent_at = _load_section_ttl(section_path)
    _save_section_ttl(section_path, {**sent_at, section: time.time()})


def _build_agent_health(dmesg: dict[str, Any]) -> dict[str, Any]:
    """Small diagnostic payload shown in the dashboard health panel."""
    timer_active, timer_enabled = _systemctl_unit_state("crashpilot-heartbeat.timer")
    update_active, update_enabled = _systemctl_unit_state("crashpilot-update.timer")
    snapshot_active, snapshot_enabled = _systemctl_unit_state("crashpilot-snapshot.timer")
    health: dict[str, Any] = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "version": _agent_version(),
        "hostname": _hostname(),
        "timer": {
            "active": timer_active,
            "enabled": timer_enabled,
        },
        "update_timer": {
            "active": update_active,
            "enabled": update_enabled,
        },
        "snapshot_timer": {
            "active": snapshot_active,
            "enabled": snapshot_enabled,
        },
        "tools": {
            "systemctl": bool(shutil.which("systemctl")),
            "dmesg": bool(shutil.which("dmesg")),
            "nvidia_smi": bool(shutil.which("nvidia-smi")),
            "rocm_smi": bool(shutil.which("rocm-smi")),
        },
        "dmesg": {
            "readable": bool(dmesg.get("tail") or dmesg.get("critical_events")),
            "critical_count": dmesg.get("critical_count", 0),
            "refresh_interval_seconds": dmesg.get("refresh_interval_seconds"),
        },
    }
    try:
        from .config import get_settings

        settings = get_settings()
        health["push_config"] = {
            "configured": bool(
                settings.supabase_url
                and settings.supabase_system_id
                and settings.supabase_token
            ),
            "system_id": settings.supabase_system_id,
        }
        health["data_dir"] = str(settings.data_dir) if settings.data_dir else None
        from .storage.store import get_meta, webhook_delivery_status

        health["maintenance_until"] = (
            get_meta("maintenance_until") or settings.maintenance_until or None
        )
        health["webhooks"] = webhook_delivery_status()
    except Exception as exc:
        health["config_error"] = str(exc)
    try:
        health["crash_capture"] = capture_status(read_crash_capture())
    except Exception as exc:
        log.debug("Could not check crash capture: %s", exc)
    try:
        mode, bytes_sent, limit_bytes = _check_egress_budget()
        health["egress"] = _egress_status(
            mode="minimal" if mode == "skip" else mode,
            bytes_used=bytes_sent,
            hard_limit_bytes=limit_bytes,
        )
    except Exception:
        pass
    return health


def _isolated(section: str, build: Callable[[], Any]) -> Any:
    """Build one heartbeat section. A failure leaves out that section (None)
    instead of failing the heartbeat, which would mark the node offline."""
    try:
        return build()
    except Exception as exc:
        log.warning("Heartbeat section %s failed; sending the heartbeat without it: %s", section, exc)
        return None


def _build_live_metrics(*, slim: bool = False) -> dict[str, Any]:
    """Small heartbeat payload for near-live resource load in the dashboard.

    When slim=True (egress soft limit reached) only compact live values are
    included. Static hardware/profile data is sent separately on a slow cadence
    and preserved in Supabase by JSONB merge.
    """
    metrics: dict[str, Any] = {}

    cpu_count = os.cpu_count() or 1
    getloadavg = getattr(os, "getloadavg", None)
    try:
        if not callable(getloadavg):
            raise OSError("load average is not available on this platform")
        load_1m, load_5m, load_15m = getloadavg()
        metrics["cpu"] = {
            "cpu_count": cpu_count,
            "load_1m": round(load_1m, 2),
            "load_5m": round(load_5m, 2),
            "load_15m": round(load_15m, 2),
            "load_pct": min(round((load_1m / cpu_count) * 100, 1), 999.0),
        }
    except OSError:
        metrics["cpu"] = {"cpu_count": cpu_count}

    mem = _isolated("memory", _read_meminfo)
    if mem:
        total_kb = mem.get("MemTotal", 0)
        available_kb = mem.get("MemAvailable", mem.get("MemFree", 0))
        used_kb = max(total_kb - available_kb, 0)
        swap_total_kb = mem.get("SwapTotal", 0)
        swap_free_kb = mem.get("SwapFree", 0)
        metrics["memory"] = {
            "total_gb": round(total_kb / 1024 / 1024, 2),
            "used_gb": round(used_kb / 1024 / 1024, 2),
            "available_gb": round(available_kb / 1024 / 1024, 2),
            "used_pct": round((used_kb / total_kb) * 100, 1) if total_kb else 0,
            "swap_used_gb": round((swap_total_kb - swap_free_kb) / 1024 / 1024, 2),
            "swap_total_gb": round(swap_total_kb / 1024 / 1024, 2),
        }

    disk = _isolated("disk", _collect_disk_usage)
    if disk:
        if slim:
            disk = {key: value for key, value in disk.items() if key != "filesystems"}
        metrics["disk"] = disk

    network = _isolated("network", _collect_network_usage)
    if network:
        # The verdict uses the speed test, so it is read before slim mode drops that from the payload.
        health = _isolated("network_health", lambda: _network_health_sections(network.get("speedtest"))) or {}
        if slim:
            network = {key: value for key, value in network.items() if key != "speedtest"}
        metrics["network"] = {**network, **health}

    # Temperatures from the kernel's hwmon files (see collectors/temps_live.py). Each part sits
    # inside its own component's section, and only where that section exists, so a missing
    # meminfo or disk reading never leaves a section holding nothing but a temperature.
    temperatures = _isolated("temperatures", collect_temperatures) or {}
    for component, readings in temperatures.items():
        if component in metrics:
            metrics[component]["temperatures"] = readings

    if shutil.which("nvidia-smi"):
        try:
            result = subprocess.run(
                [
                    "nvidia-smi",
                    "--query-gpu=index,name,utilization.gpu,utilization.memory,memory.total,memory.used,temperature.gpu,power.draw",
                    "--format=csv,noheader,nounits",
                ],
                check=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
            )
            gpus = []
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) < 8:
                        continue

                    def as_int(value: str) -> int | None:
                        try:
                            return int(float(value))
                        except ValueError:
                            return None

                    def as_float(value: str) -> float | None:
                        try:
                            return round(float(value), 1)
                        except ValueError:
                            return None

                    gpus.append({
                        "index": as_int(parts[0]),
                        "name": parts[1],
                        "utilization_gpu_pct": as_int(parts[2]),
                        "utilization_memory_pct": as_int(parts[3]),
                        "memory_total_mb": as_int(parts[4]),
                        "memory_used_mb": as_int(parts[5]),
                        "temperature_gpu": as_int(parts[6]),
                        "power_draw_w": as_float(parts[7]),
                    })
            metrics["gpu"] = {"nvidia": {"available": True, "gpus": gpus}}
        except (OSError, subprocess.SubprocessError):
            metrics["gpu"] = {"nvidia": {"available": True, "gpus": []}}
    else:
        metrics["gpu"] = {"nvidia": {"available": False, "gpus": []}}

    # AMD GPUs, read from the kernel's amdgpu driver (see collectors/amd_live.py). Reported
    # beside the NVIDIA entry with the same field names, so a machine with either vendor,
    # or both, shows its GPUs. Without this a machine with only AMD cards reported "no GPU".
    amd_gpus = _isolated("amd_gpu", collect_amd_gpus) or []
    metrics["gpu"]["amd"] = {"available": bool(amd_gpus), "gpus": amd_gpus}

    # ── Stable sections with per-section TTLs ─────────────────────────────────
    # The Supabase upsert merges metrics (COALESCE || patch) so absent keys are
    # preserved from the previous heartbeat.  Each section is only included when
    # its TTL has expired, keeping most ticks at ~3-5 KB.
    # In slim mode (soft egress limit reached) all stable sections are skipped
    # outright: the dashboard still sees their last-sent values via the merge.
    section_path = _section_ttl_path()
    sent_at = _load_section_ttl(section_path)
    now = time.time()
    updates: dict[str, float] = {}

    if not slim:
        # A section that fails is left out and not marked sent, so it is
        # tried again when next due.
        if _section_due(sent_at, "hardware_profile", _HARDWARE_SECTION_TTL_SECS):
            hardware = _isolated("hardware_profile", _build_hardware_profile_metrics)
            if hardware is not None:
                metrics["hardware_profile"] = hardware
                updates["hardware_profile"] = now

        # dmesg: collect every tick (uses 5-min file cache), include only when due.
        dmesg = _isolated("dmesg", _collect_live_dmesg)
        if dmesg is not None and _section_due(sent_at, "dmesg", _DMESG_SECTION_TTL_SECS):
            metrics["dmesg"] = dmesg
            updates["dmesg"] = now

        # flight_recorder: record a snapshot every tick for accuracy, include
        # the window summary only when due.
        try:
            from .flight_recorder import record_snapshot, summarize_window

            record_snapshot()
            if _section_due(sent_at, "flight_recorder", _FLIGHT_RECORDER_SECTION_TTL_SECS):
                metrics["flight_recorder"] = summarize_window(hours=6)
                updates["flight_recorder"] = now
        except Exception as exc:
            if _section_due(sent_at, "flight_recorder", _FLIGHT_RECORDER_SECTION_TTL_SECS):
                metrics["flight_recorder"] = {"error": str(exc)}
                updates["flight_recorder"] = now

        # agent_health: version, timer states, tool availability; include when due.
        if _section_due(sent_at, "agent_health", _AGENT_HEALTH_SECTION_TTL_SECS):
            health = _isolated("agent_health", lambda: _build_agent_health(dmesg or {}))
            if health is not None:
                metrics["agent_health"] = health
                updates["agent_health"] = now

        if updates:
            _save_section_ttl(section_path, {**sent_at, **updates})
    else:
        # Still record the flight-recorder snapshot locally even in slim mode so
        # the window summary stays accurate when we next send it in full.
        try:
            from .flight_recorder import record_snapshot
            record_snapshot()
        except Exception:
            pass

    return metrics


def _maybe_start_remote_update(status: dict[str, Any]) -> None:
    """Start the verified updater when Supabase requests a remote agent update."""
    requested_at = status.get("agent_update_requested_at")
    if not requested_at:
        return

    try:
        from .storage.store import get_meta, set_meta

        last_seen = get_meta("agent_update_requested_at")
        if last_seen == requested_at:
            return

        if shutil.which("systemctl"):
            result = subprocess.run(
                ["systemctl", "start", "--no-block", "crashpilot-update.service"],
                check=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
            )
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or "systemctl start failed").strip()
                log.warning("Remote CrashPilot update request could not start updater: %s", detail)
                return
        else:
            log.warning("Remote CrashPilot update requested, but systemctl is unavailable")
            return

        set_meta("agent_update_requested_at", requested_at)
        log.info("Remote CrashPilot update requested at %s; updater service started", requested_at)
    except Exception as exc:
        log.warning("Remote CrashPilot update request failed: %s", exc)


class CredentialsRejected(RuntimeError):
    """Supabase does not recognise this system_id / agent_token pair.

    Raised instead of a plain RuntimeError so a node that enrolled with a
    join token can enroll again (its credentials were replaced by a newer
    enrollment of the same identity, or by a restore from the dashboard).
    """


def _credentials_rejected(exc: httpx.HTTPStatusError) -> bool:
    body = exc.response.text or ""
    return exc.response.status_code == 400 and "Invalid system_id or agent_token" in body


def _explain_http_error(exc: httpx.HTTPStatusError) -> str:
    """Turn a Supabase REST error into an actionable message.

    Supabase returns useful JSON in the body (code/message/hint) that
    raise_for_status() drops: surface it so the user can self-diagnose.
    """
    from .config import _find_env_file

    resp = exc.response
    body = (resp.text or "").strip()
    status = resp.status_code

    # Missing RPC → the push-mode schema was never applied to this database.
    if status == 404 or "Could not find the function" in body or "PGRST202" in body:
        return (
            f"HTTP {status}: the agent_heartbeat function does not exist on your "
            f"Supabase project. Run supabase/schema.sql in the Supabase SQL editor "
            f"to create the push-mode tables and RPCs.\n  Server said: {body}"
        )
    if status in (401, 403):
        return (
            f"HTTP {status}: Supabase rejected the request: check that "
            f"CRASHPILOT_SUPABASE_ANON_KEY in {_find_env_file()} matches your "
            f"project's anon key.\n  Server said: {body}"
        )
    if status == 400 and ("Invalid system_id or agent_token" in body or "P0001" in body):
        return (
            f"HTTP {status}: the dashboard does not accept this system_id / agent_token "
            f"(from {_find_env_file()}). If the system was retired, restore it in the "
            f"dashboard, then run `sudo crashpilot enroll` on this machine. Otherwise a "
            f"machine enrolled with a join token enrolls again by itself, and one set up "
            f"with a connection string needs `sudo crashpilot configure cpilot_...` with a "
            f"fresh one from the dashboard.\n  Server said: {body}"
        )
    return f"HTTP {status} from Supabase.\n  Server said: {body}"


async def push_heartbeat(
    supabase_url: str,
    anon_key: str,
    system_id: str,
    agent_token: str,
    metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """UPSERT a heartbeat row via the agent_heartbeat RPC."""
    # Check the daily egress budget before building the (potentially large) payload.
    mode, bytes_used, hard_limit_bytes = _check_egress_budget()
    minimal_mode = mode == "skip"
    slim_mode = mode == "slim"
    if minimal_mode:
        log.warning(
            "Daily egress hard limit of %.0f MB reached (%.1f MB used today). "
            "Sending minimal heartbeat until UTC midnight.",
            hard_limit_bytes / 1024 / 1024,
            bytes_used / 1024 / 1024,
        )
    elif slim_mode:
        log.debug(
            "Egress soft limit reached (%.1f MB used today). "
            "Sending slim heartbeat (live metrics only).",
            bytes_used / 1024 / 1024,
        )

    sent_at = _load_section_ttl(_section_ttl_path())
    live_metrics_due = _section_due(
        sent_at,
        "live_metrics",
        _live_metrics_interval_seconds(),
    )
    status_due = _section_due(
        sent_at,
        "cloud_status",
        _cloud_status_interval_seconds(),
    )
    if metrics is not None:
        heartbeat_metrics = metrics
        live_metrics_due = False
    elif minimal_mode:
        heartbeat_metrics = _build_minimal_heartbeat_metrics(bytes_used, hard_limit_bytes)
        live_metrics_due = False
    elif live_metrics_due:
        # _build_live_metrics does substantial synchronous work (subprocess
        # calls for dmesg/hardware/systemctl, a flight-recorder snapshot, and
        #: when its cache is stale: a speedtest-cli run with up to a 90s
        # timeout). Run it off the event loop so a slow tick doesn't stall
        # anything else this process is doing concurrently (e.g. the local
        # API server) for the length of that call.
        heartbeat_metrics = await asyncio.to_thread(_build_live_metrics, slim=slim_mode)
    else:
        heartbeat_metrics = _build_pulse_metrics(
            "slim" if slim_mode else "pulse",
            bytes_used,
            hard_limit_bytes,
        )

    # Crash reports are redacted in monitor.py; the heartbeat carries its own
    # copies of process command lines and kernel log text.
    heartbeat_metrics, _ = redact_value(heartbeat_metrics)

    url = f"{require_https(supabase_url).rstrip('/')}/rest/v1/rpc/agent_heartbeat"
    payload = {
        "p_system_id": system_id,
        "p_agent_token": agent_token,
        "p_hostname": _hostname(),
        "p_version": _agent_version(),
        "p_metrics": heartbeat_metrics,
    }
    payload_bytes = json.dumps(payload).encode()
    status_bytes = 0

    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        resp = await client.post(url, headers=_headers(anon_key), content=payload_bytes)
        if resp.status_code == 404 and "p_metrics" in resp.text:
            # Existing deployments may not have the metrics-enabled RPC yet.
            legacy_payload = {k: v for k, v in payload.items() if k != "p_metrics"}
            resp = await client.post(url, headers=_headers(anon_key), json=legacy_payload)
            payload_bytes = json.dumps(legacy_payload).encode()
        try:
            resp.raise_for_status()
        except httpx.HTTPStatusError as exc:
            if _credentials_rejected(exc):
                raise CredentialsRejected(_explain_http_error(exc)) from exc
            raise RuntimeError(_explain_http_error(exc)) from exc

    response_data: dict[str, Any] = {}
    if status_due:
        status_url = f"{supabase_url.rstrip('/')}/rest/v1/rpc/agent_system_status"
        status_payload = {"p_system_id": system_id, "p_agent_token": agent_token}
        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
                status_resp = await client.post(
                    status_url,
                    headers=_headers(anon_key),
                    json=status_payload,
                )
            status_bytes = len(json.dumps(status_payload).encode()) + len(status_resp.content)
            if status_resp.status_code != 404:
                try:
                    status_resp.raise_for_status()
                except httpx.HTTPStatusError as exc:
                    raise RuntimeError(_explain_http_error(exc)) from exc
                try:
                    decoded = status_resp.json()
                    if isinstance(decoded, dict):
                        response_data = decoded
                except (ValueError, json.JSONDecodeError):
                    pass

                from .storage.store import set_meta

                set_meta("maintenance_until", response_data.get("maintenance_until") or "")
                _maybe_start_remote_update(response_data)

            # Older schemas may not expose agent_system_status; remember that check too
            # so we do not spend a second HTTP request every minute discovering it again.
            _mark_section_sent("cloud_status")
        except Exception as exc:
            log.warning(
                "Heartbeat reached Supabase, but the optional status poll failed: %s",
                exc,
            )
            _mark_section_sent("cloud_status")

    if live_metrics_due:
        _mark_section_sent("live_metrics")

    _record_egress(
        len(payload_bytes) + len(resp.content) + status_bytes,
        "heartbeat_minimal" if minimal_mode else "heartbeat",
    )
    log.debug("Heartbeat sent for system %s", system_id)
    return response_data


# Caps for what we send to the cloud: enough to be useful, small enough for JSONB.
_DMESG_TAIL_CHARS = 8000
_JOURNAL_SNIPPET_CHARS = 4000
_MAX_CRITICAL_EVENTS = 80


def _build_telemetry_summary(telemetry: dict[str, Any]) -> dict[str, Any]:
    """Trim the raw telemetry down to what the dashboard shows (kernel log etc.)."""
    dmesg = telemetry.get("dmesg") or {}
    journal = telemetry.get("journal") or {}
    system = telemetry.get("system") or {}
    flight_recorder = dict(telemetry.get("flight_recorder") or {})
    if flight_recorder.get("samples"):
        flight_recorder["samples"] = flight_recorder["samples"][-15:]
    return {
        "dmesg": {
            "critical_events": (dmesg.get("critical_events") or [])[:_MAX_CRITICAL_EVENTS],
            "critical_count": dmesg.get("critical_count", 0),
            # Keep the tail (most recent lines): that's where the crash shows up.
            "tail": (dmesg.get("full_tail") or "")[-_DMESG_TAIL_CHARS:],
            "mce_events": (dmesg.get("mce_events") or "")[:_JOURNAL_SNIPPET_CHARS],
        },
        "journal": {
            "oom_events": (journal.get("oom_events") or "")[:_JOURNAL_SNIPPET_CHARS],
            "previous_boot_errors": (journal.get("previous_boot_errors") or "")[-_DMESG_TAIL_CHARS:],
        },
        "system": {
            "memory": system.get("memory"),
            "cpu": system.get("cpu"),
            "disk": system.get("disk"),
        },
        "flight_recorder": flight_recorder,
        **_crash_dump_summary(telemetry),
    }


def _crash_dump_summary(telemetry: dict[str, Any]) -> dict[str, Any]:
    """The end of the log saved by the crash itself, and whether the machine can save one."""
    summary: dict[str, Any] = {}
    dump = (telemetry.get("crash_dump") or {}).get("this_stop")
    if isinstance(dump, dict):
        summary["crash_dump"] = {
            "source": dump.get("source"),
            "kind": dump.get("kind"),
            "saved_at": dump.get("saved_at"),
            "tail": (dump.get("log") or "")[-_DMESG_TAIL_CHARS:],
        }
    capture = telemetry.get("crash_capture") or {}
    if "panic_storage" in capture:
        summary["crash_capture"] = capture_status(capture)
    return summary


async def push_report(
    supabase_url: str,
    anon_key: str,
    system_id: str,
    agent_token: str,
    report: dict[str, Any],
) -> str | None:
    """Push a crash report to Supabase via the agent_push_report RPC.

    Strips the raw telemetry blob (too large) before sending.
    Returns the report id on success, None on failure.
    """
    # The raw telemetry blob is too large for Supabase, but the dashboard still
    # needs the kernel log to show "why". Build a trimmed summary (dmesg + key
    # journal snippets) before dropping the full telemetry.
    telemetry_summary = _build_telemetry_summary(report.get("telemetry") or {})

    cloud_report = {k: v for k, v in report.items() if k != "telemetry"}
    cloud_report["telemetry_summary"] = telemetry_summary

    # The agent_push_report RPC reads these from the TOP level, but they live
    # inside `analysis`. Lift them so the cloud row (and the dashboard's "AI
    # analyzed" badge/stat + severity) reflects the analysis, not just heuristics.
    analysis = report.get("analysis") or {}
    cloud_report["ai_analyzed"] = bool(analysis.get("ai_analyzed", False))
    if analysis.get("severity"):
        cloud_report["severity"] = analysis["severity"]
    if analysis.get("crash_type"):
        cloud_report["crash_type"] = analysis["crash_type"]

    url = f"{require_https(supabase_url).rstrip('/')}/rest/v1/rpc/agent_push_report"
    rpc_payload = {
        "p_system_id": system_id,
        "p_agent_token": agent_token,
        "p_report": cloud_report,
    }
    rpc_bytes = json.dumps(rpc_payload).encode()
    async with httpx.AsyncClient(timeout=httpx.Timeout(30.0)) as client:
        resp = await client.post(url, headers=_headers(anon_key), content=rpc_bytes)
        resp.raise_for_status()

    _record_egress(len(rpc_bytes) + len(resp.content), "report")

    report_id = report.get("id")
    result = resp.json()
    cloud_result = result if isinstance(result, str) else report_id
    if cloud_result and cloud_result.startswith("suppressed:"):
        log.info("Report %s suppressed by an active maintenance window", report_id)
    else:
        log.info("Report %s pushed to Supabase cloud", report_id)
    return cloud_result
