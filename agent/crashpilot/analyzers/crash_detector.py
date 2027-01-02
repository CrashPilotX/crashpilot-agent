"""Heuristic crash type detection - runs before AI analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..amd_faults import CRASH_EVIDENCE_PATTERNS
from ..shutdown_markers import SHUTDOWN_SEQUENCE_PATTERNS, ended_with_shutdown, journal_output
from .abrupt_end import analyze_abrupt_end
from .abrupt_end import confidence as abrupt_end_confidence
from .abrupt_end import describe as describe_abrupt_end
from .failure_chain import analyze_disk_loss, describe_panic, disk_loss_in


class CrashType(str, Enum):
    KERNEL_PANIC = "kernel_panic"
    OOM_KILL = "oom_kill"
    THERMAL_SHUTDOWN = "thermal_shutdown"
    POWER_LOSS = "power_loss"
    WATCHDOG_RESET = "watchdog_reset"
    GPU_FAULT = "gpu_fault"
    DISK_ERROR = "disk_error"
    MCE = "machine_check_exception"
    SOFT_LOCKUP = "soft_lockup"
    CLEAN_SHUTDOWN = "clean_shutdown"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class DetectionResult:
    crash_type: CrashType
    severity: Severity
    confidence: float  # 0-1
    evidence: list[str] = field(default_factory=list)
    signals: dict[str, Any] = field(default_factory=dict)
    # Other crash-type patterns that also matched, but scored lower than the
    # chosen result - real runner-up detections, not invented possibilities.
    # Populated only when more than one rule matched (see detect_crash_type).
    alternatives: list[dict[str, Any]] = field(default_factory=list)
    # Which collector each evidence[i] line actually came from - aligned by
    # index. "system" means the line wasn't found verbatim in any collected
    # log chunk (e.g. a derived signal like "no shutdown record found"),
    # not a guess at a specific source.
    evidence_sources: list[str] = field(default_factory=list)


# Heuristic rules. List order is not priority: the winner is the match with the
# most evidence lines, then the more severe, and order only breaks an exact tie.
# That is why one line matching two rules was a real bug - the earlier rule won.
_RULES: list[tuple[CrashType, Severity, list[str]]] = [
    (CrashType.KERNEL_PANIC, Severity.CRITICAL, [
        r"Kernel panic",
        r"BUG: unable to handle",
        r"general protection fault",
        r"double fault",
        r"triple fault",
    ]),
    (CrashType.MCE, Severity.CRITICAL, [
        r"Machine check exception",
        r"MCE:.*MEMORY_ERROR",
        r"EDAC.*correctable",
        r"EDAC.*uncorrectable",
        r"mcelog",
    ]),
    (CrashType.OOM_KILL, Severity.HIGH, [
        r"Out of memory: Kill process",    # kernel < 5.x
        r"Out of memory: Killed process",  # kernel 5.x+
        r"oom_kill_process",
        r"Killed process \d+.*oom_kill",
        # The kernel prints "<process> invoked oom-killer: gfp_mask=...". This
        # used to read "oom-killer invoked", which the kernel never prints, so
        # a log whose only OOM evidence was this line came back as no crash.
        r"invoked oom-killer",
        r"Memory cgroup out of memory",
    ]),
    (CrashType.THERMAL_SHUTDOWN, Severity.HIGH, [
        r"ACPI: Thermal Zone.*critical",
        r"thermal: critical",
        r"Critical temperature reached",
        r"CPU.*thermal throttle",
        r"PM: suspend.*thermal",
    ]),
    # Two patterns removed from here, both of which named something that is
    # not a watchdog reset:
    #  - "watchdog: BUG" is the prefix of the kernel's soft lockup report,
    #    "watchdog: BUG: soft lockup - CPU#N stuck". It matched this rule as
    #    well as SOFT_LOCKUP, won the tie by coming first, and reported a
    #    soft lockup as a reboot that never happened.
    #  - "NMI watchdog" matched the boot message "NMI watchdog: Enabled.
    #    Permanently consumes one hw-PMU counter." and older kernels' soft
    #    lockup prefix "NMI watchdog: BUG: soft lockup". A real hard lockup
    #    always says "hard LOCKUP", which is matched below.
    (CrashType.WATCHDOG_RESET, Severity.HIGH, [
        r"hard LOCKUP",
        r"watchdog reset",
    ]),
    (CrashType.SOFT_LOCKUP, Severity.HIGH, [
        r"soft lockup",
        r"RCU.*stall",
        r"hung_task.*blocked",
        r"INFO: task.*blocked for more than",
    ]),
    (CrashType.GPU_FAULT, Severity.HIGH, [
        r"NVRM: Xid",
        r"amdgpu.*GPU fault",
        # What current amdgpu kernels print for a hang, a reset, a failed start or a
        # bad memory access. The line above matches none of it, so these used to be
        # filed under "power loss". See amd_faults.py.
        *CRASH_EVIDENCE_PATTERNS,
        # The driver says "GPU has fallen off the bus" and "fallen off the bus
        # and is not responding to commands". This read "GPU fell off the
        # bus" and only caught the event when an Xid line was also present.
        r"(?:fell|fallen) off the bus",
        r"NVRM.*RmInitAdapter.*failed",
        r"drm.*GPU HANG",
    ]),
    (CrashType.DISK_ERROR, Severity.HIGH, [
        r"ata\d+.*error",
        r"SCSI.*I/O error",
        r"nvme.*error",
        r"EXT4-fs error",
        r"BTRFS.*error",
        r"end_request: I/O error",
    ]),
    # Shared with the code that checks how earlier boots ended, so "this boot shut down
    # normally" means one thing everywhere (see shutdown_markers.py).
    (CrashType.CLEAN_SHUTDOWN, Severity.INFO, SHUTDOWN_SEQUENCE_PATTERNS),
]


def detect_crash_type(telemetry: dict[str, Any]) -> DetectionResult:
    """Run heuristic rules against collected telemetry to classify the crash."""

    # A dump the kernel saved as it died is the best evidence there is. The journal of the
    # same boot ends before the failure, so nothing in it can outvote the dump.
    dumped = _detect_from_dump(telemetry)
    if dumped is not None:
        return dumped

    # Aggregate all text evidence
    text_corpus = _build_corpus(telemetry)
    line_sources = _line_source_map(telemetry)

    # Check clean shutdown first
    shutdown_hits = _match_patterns(CrashType.CLEAN_SHUTDOWN.value, text_corpus, _RULES[-1][2])
    if not shutdown_hits:
        shutdown_hits = _shutdown_at_end_of_log(telemetry)
    if shutdown_hits and not _has_panic_patterns(text_corpus):
        return DetectionResult(
            crash_type=CrashType.CLEAN_SHUTDOWN,
            severity=Severity.INFO,
            confidence=0.85,
            evidence=shutdown_hits,
            evidence_sources=[_line_source(line_sources, e) for e in shutdown_hits],
        )

    # A panic that reached the log itself, or a log handed to `crashpilot classify`.
    if _PANIC_LINE.search(text_corpus):
        loss = analyze_disk_loss(text_corpus)
        if loss and loss["ended_in_panic"]:
            result = _disk_loss_result(loss, {})
            result.evidence_sources = [_line_source(line_sources, e) for e in result.evidence]
            return result

    # Run through prioritized rules
    best: DetectionResult | None = None
    all_matches: list[DetectionResult] = []

    for crash_type, severity, patterns in _RULES[:-1]:  # skip CLEAN_SHUTDOWN
        hits = _match_patterns(crash_type.value, text_corpus, patterns)
        if crash_type is not CrashType.KERNEL_PANIC:
            # A panic line names its trigger - "Kernel panic - not syncing:
            # Hard LOCKUP", "...: hung_task: blocked tasks". Counted as
            # evidence for that trigger as well, it gave the trigger a second
            # line and let it outvote the panic it caused.
            hits = [h for h in hits if not _PANIC_LINE.search(h)]
        if not hits:
            continue
        confidence = min(0.95, 0.5 + len(hits) * 0.1)
        result = DetectionResult(
            crash_type=crash_type,
            severity=severity,
            confidence=confidence,
            evidence=hits[:5],
        )
        all_matches.append(result)

    # Enrich with hardware signals
    _enrich_with_hardware(all_matches, telemetry)

    if all_matches:
        # Return highest-confidence match (ties broken by severity)
        severity_rank = {
            Severity.CRITICAL: 0, Severity.HIGH: 1,
            Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4,
        }
        all_matches.sort(key=lambda r: (-r.confidence, severity_rank[r.severity]))
        best = all_matches[0]
        best.evidence_sources = [_line_source(line_sources, e) for e in best.evidence]
        # Real runner-up detections - each one genuinely matched its own
        # pattern set with its own evidence and confidence, just lower than
        # `best`. Surfaced as structured alternative hypotheses (see
        # alternatives below) instead of being duplicated into best.evidence
        # as "[secondary] ..." text, which used to show the same line twice
        # under two different labels.
        best.alternatives = [
            {
                "crash_type": other.crash_type.value,
                "confidence": other.confidence,
                "evidence": other.evidence[:3],
            }
            for other in all_matches[1:]
        ]
        return best

    # No pattern matched - power loss or unknown
    result = _infer_power_loss_or_unknown(telemetry)
    if not result.evidence_sources:
        result.evidence_sources = [_line_source(line_sources, e) for e in result.evidence]
    return result


# The steps of a lost disk worth showing when there is room for only a few lines, best first.
_STEP_PRIORITY = ("disk_lost", "init_died", "disk_timeout", "disk_reset_failed", "swap_failed", "panic", "filesystem_failed")
_MAX_EVIDENCE = 5


def _disk_loss_result(loss: dict[str, Any], signals: dict[str, Any]) -> DetectionResult:
    """The system disk went away. The panic that followed is a symptom, and is reported as one."""
    chosen = sorted(loss["steps"], key=lambda step: _STEP_PRIORITY.index(step["key"]))[:_MAX_EVIDENCE]
    evidence = list(dict.fromkeys(step["line"] for step in loss["steps"] if step in chosen))
    return DetectionResult(
        crash_type=CrashType.DISK_ERROR,
        severity=Severity.CRITICAL,
        confidence=0.95,
        evidence=evidence,
        evidence_sources=["crash_dump"] * len(evidence),
        signals={"failure_chain": loss, **signals},
    )


# What the kernel says when it stops for one of these reasons. Anything else stays a panic.
_PANIC_REASONS: tuple[tuple[CrashType, re.Pattern[str]], ...] = (
    (CrashType.MCE, re.compile(r"machine check|hardware (?:memory )?error", re.IGNORECASE)),
    (CrashType.OOM_KILL, re.compile(r"out of memory|deadlocked on memory", re.IGNORECASE)),
)


def _detect_from_dump(telemetry: dict[str, Any]) -> DetectionResult | None:
    """Classify the crash from the log the kernel saved while it was going down."""
    dumps = telemetry.get("crash_dump") or {}
    dump = dumps.get("this_stop")
    # An oops does not have to end a boot, so it is left to the rules (see _build_corpus).
    if not isinstance(dump, dict) or dump.get("kind") != "panic":
        return None
    log = dump.get("log") or ""
    signals: dict[str, Any] = {
        "crash_dump": {key: dump.get(key) for key in ("source", "saved_at", "uptime_s")},
        "earlier_dumps": dumps.get("earlier") or [],
    }
    loss = disk_loss_in(dump, dumps.get("drives") or [])
    if loss is not None:
        return _disk_loss_result(loss, signals)

    panic = describe_panic(log)
    if panic is None:
        # Only the start of the dump survived. That it is there still says the kernel panicked.
        evidence = [line.strip()[:200] for line in log.splitlines() if line.strip()][-3:]
        confidence = 0.80
    else:
        evidence = [line for line in (panic["fault_line"], panic["panic_line"]) if line]
        confidence = 0.95
        signals["panic"] = panic
    reason = panic["reason"] if panic else ""
    crash_type = next((kind for kind, pattern in _PANIC_REASONS if pattern.search(reason)), CrashType.KERNEL_PANIC)
    return DetectionResult(
        crash_type=crash_type,
        severity=Severity.CRITICAL,
        confidence=confidence,
        evidence=evidence,
        evidence_sources=["crash_dump"] * len(evidence),
        signals=signals,
    )


def _saved_oops(telemetry: dict[str, Any]) -> str:
    """The log of a fault the kernel saved but survived, for the rules to read."""
    dump = (telemetry.get("crash_dump") or {}).get("this_stop")
    return (dump.get("log") or "")[-10000:] if isinstance(dump, dict) and dump.get("kind") != "panic" else ""


def _line_source_map(telemetry: dict) -> dict[str, str]:
    """Map each distinct log line to the collector it came from, so a
    heuristic evidence line (just matched text - see _match_patterns) can be
    honestly attributed to a real source instead of left unlabeled."""
    sources: dict[str, str] = {}
    journal = telemetry.get("journal", {})
    dmesg = telemetry.get("dmesg", {})
    gpu = telemetry.get("gpu", {})
    # Ordered most- to least-specific collector: NVIDIA driver lines often
    # appear in dmesg's own tail too (the kernel ring buffer captures
    # everything), so a duplicate line should be attributed to the specific
    # gpu_nvidia collector rather than the generic dmesg catch-all. First
    # match wins below, so check gpu_nvidia before dmesg/journal.
    chunks = (
        ("gpu_nvidia", gpu.get("nvidia", {}).get("xid_errors", "")),
        ("crash_dump", _saved_oops(telemetry)),
        ("dmesg", dmesg.get("full_tail", "")[-10000:]),
        ("dmesg", "\n".join(dmesg.get("critical_events", []))),
        ("dmesg", dmesg.get("mce_events", "")),
        ("journal", journal.get("previous_boot_errors", "")),
        ("journal", journal.get("previous_boot_logs_tail", "")[-10000:]),
        ("journal", journal.get("oom_events", "")),
    )
    for source, text in chunks:
        for line in text.splitlines():
            stripped = line.strip()[:200]
            if stripped and stripped not in sources:
                sources[stripped] = source
    return sources


def _line_source(line_sources: dict[str, str], evidence_line: str) -> str:
    """Look up a real source for an evidence line, or "system" - an honest
    "not a specific collector" label - if it's a derived signal rather than
    text found verbatim in a collected log."""
    line = evidence_line.removeprefix("[secondary] ").strip()
    return line_sources.get(line, "system")


def _build_corpus(telemetry: dict) -> str:
    """Extract all loggable text from telemetry into one string."""
    parts = []
    journal = telemetry.get("journal", {})
    parts.append(journal.get("previous_boot_errors", ""))
    parts.append(journal.get("previous_boot_logs_tail", "")[-10000:])
    parts.append(journal.get("oom_events", ""))

    dmesg = telemetry.get("dmesg", {})
    parts.append(dmesg.get("full_tail", "")[-10000:])
    parts.append("\n".join(dmesg.get("critical_events", [])))
    parts.append(dmesg.get("mce_events", ""))

    gpu = telemetry.get("gpu", {})
    parts.append(gpu.get("nvidia", {}).get("xid_errors", ""))
    parts.append(_saved_oops(telemetry))

    return "\n".join(filter(None, parts))


def _match_patterns(label: str, corpus: str, patterns: list[str]) -> list[str]:
    hits = []
    for pattern in patterns:
        for match in re.finditer(pattern, corpus, re.IGNORECASE | re.MULTILINE):
            # Return the line containing the match
            start = corpus.rfind("\n", 0, match.start()) + 1
            end = corpus.find("\n", match.end())
            if end == -1:
                end = len(corpus)
            line = corpus[start:end].strip()[:200]
            if line and line not in hits:
                hits.append(line)
    return hits


# Must cover every KERNEL_PANIC/MCE pattern from _RULES above - otherwise
# a real panic whose corpus also happens to contain a shutdown-target
# line (e.g. a watchdog-forced reboot right after a double fault) gets
# silently reclassified as CLEAN_SHUTDOWN instead of the actual panic.
# Anchored at a word boundary: as bare substrings, "bug:" matched every
# "debug:" line and "mce:" every "ecommerce:". The kernel prints BUG: in
# capitals, so that one is also case-sensitive.
_PANIC_MARKERS = re.compile(
    r"\bBUG:|(?i:kernel panic|general protection fault|double fault|triple fault"
    r"|machine check exception|\bmce:|mcelog)"
)

# The line the kernel prints when it gives up. It names what triggered the
# panic, so other rules can match it too - see detect_crash_type.
_PANIC_LINE = re.compile(r"Kernel panic - not syncing", re.IGNORECASE)


def _has_panic_patterns(corpus: str) -> bool:
    return _PANIC_MARKERS.search(corpus) is not None


def _enrich_with_hardware(results: list[DetectionResult], telemetry: dict) -> None:
    """Add hardware evidence signals to detection results."""
    smart = telemetry.get("smart", {})
    if smart.get("critical_disks"):
        for r in results:
            if r.crash_type == CrashType.DISK_ERROR:
                r.confidence = min(0.95, r.confidence + 0.2)
                r.signals["smart_critical_disks"] = len(smart["critical_disks"])

    thermal = telemetry.get("thermal", {})
    if thermal.get("thermal_warnings"):
        for r in results:
            if r.crash_type == CrashType.THERMAL_SHUTDOWN:
                r.confidence = min(0.95, r.confidence + 0.2)
                r.signals["thermal_warnings"] = thermal["thermal_warnings"]


def _shutdown_at_end_of_log(telemetry: dict) -> list[str]:
    """The last line of the previous boot, if the log ends with a shutdown sequence.

    journald's "Journal stopped" is the final line of a normal shutdown but also what it
    prints when it is merely restarted, so unlike the other markers it only counts at the end.
    """
    tail = (telemetry.get("journal") or {}).get("previous_boot_logs_tail") or ""
    lines = [line for line in tail.splitlines() if line.strip()]
    if lines and ended_with_shutdown(lines):
        return [lines[-1].strip()[:200]]
    return []


def _abrupt_end_result(analysis: dict) -> DetectionResult:
    """A boot whose log just stops: no shutdown sequence, and no error before it.

    The type stays power_loss, the nearest existing one, but the evidence says what is
    actually known: the log ended abruptly, what had just started, how long the machine then
    stayed down, and whether earlier boots ended the same way. Whether it was the power supply
    or a lock-up is something the logs cannot say, and the report does not claim to know.
    """
    evidence = describe_abrupt_end(analysis)
    return DetectionResult(
        crash_type=CrashType.POWER_LOSS,
        severity=Severity.HIGH,
        confidence=abrupt_end_confidence(analysis),
        evidence=evidence,
        evidence_sources=["journal"] * len(evidence),
        signals={"abrupt_end": analysis},
    )


def _infer_power_loss_or_unknown(telemetry: dict) -> DetectionResult:
    """When no patterns match, work out whether the boot simply stopped, or is unknown."""
    journal = telemetry.get("journal", {})

    abrupt = analyze_abrupt_end(telemetry)
    if abrupt is not None:
        return _abrupt_end_result(abrupt)

    # No log of the previous boot to read: all there is to go on is whether a shutdown record
    # was found at all. journalctl answers an empty query with a placeholder line, which is not
    # "a record".
    boots = journal.get("boots", [])
    shutdown = journal_output(journal.get("shutdown_info", ""))
    if not shutdown and len(boots) > 1:
        return DetectionResult(
            crash_type=CrashType.POWER_LOSS,
            severity=Severity.HIGH,
            confidence=0.55,
            evidence=["No systemd shutdown record found for previous boot"],
        )

    return DetectionResult(
        crash_type=CrashType.UNKNOWN,
        severity=Severity.MEDIUM,
        confidence=0.30,
        evidence=["No clear crash signature detected; requires AI analysis"],
    )
