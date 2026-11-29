"""Everything the window shows, worked out as plain text and numbers.

Kept separate from the window code so it can be tested without opening a window.
"""
from __future__ import annotations

import ipaddress
from collections import namedtuple

from analysis.risk_rules import overall_summary
from core.models import PortRecord, ScanResult, Severity
from core.validation import is_private_address

# Row background colours in the results table (light, so black text stays readable).
RISK_COLORS = {
    Severity.CRITICAL: "#f1aeb5",   # red
    Severity.HIGH: "#ffd8a8",       # orange
    Severity.MEDIUM: "#fff3bf",     # yellow
    Severity.LOW: "#d3f0d8",        # green
    Severity.NONE: "#ffffff",       # white
}

Row = namedtuple("Row", "values tag record")

WELCOME_TEXT = (
    "Only scan computers and networks that you own, or that you have permission to test.\n\n"
    "Scanning other people's systems without permission may be illegal.\n\n"
    "This tool only looks: it connects to ports and reads what they say. "
    "It does not attack or change anything."
)


def risk_tag(severity: Severity) -> str:
    return severity.name.lower()


def format_duration(seconds: float | None) -> str:
    if seconds is None:
        return "unknown time"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    minutes, rest = divmod(int(round(seconds)), 60)
    return f"{minutes} min {rest} s"


def target_text(target: str, ip: str | None) -> str:
    """'Target: scanme.nmap.org (45.33.32.156)', like an Nmap scan report."""
    if not ip:
        return ""
    if (target or "").strip().lower() == ip.lower():
        return f"Target: {ip}"
    return f"Target: {target} ({ip})"


def progress_text(done: int, total: int) -> str:
    return f"Scanning ports... {done:,} of {total:,}"


def live_row(record: PortRecord) -> tuple:
    """A row shown while the scan is still running."""
    return (str(record.port), record.service, "-", "checking...", "")


def table_rows(result: ScanResult, assessed: bool = True) -> list[Row]:
    """One row per OPEN port. assessed=False is for a scan stopped before the checks ran."""
    rows = []
    for p in result.open_ports:
        if assessed:
            values = (str(p.port), p.service, p.version or "-", p.risk.label, str(len(p.findings)))
            tag = risk_tag(p.risk)
        else:
            values = (str(p.port), p.service, "-", "-", "-")
            tag = risk_tag(Severity.NONE)
        rows.append(Row(values, tag, p))
    return rows


def summary_text(result: ScanResult, stopped: bool = False) -> str:
    counts = (f"{result.total_scanned:,} ports checked in {format_duration(result.duration_seconds)}: "
              f"{len(result.open_ports)} open, {result.closed_count:,} closed, "
              f"{result.no_response_count:,} no response.")
    if stopped:
        n = len(result.open_ports)
        return (f"Scan stopped early, so these results are partial. {n} open "
                f"port{'s' if n != 1 else ''} found so far (not yet checked for problems).\n{counts}")
    return f"{overall_summary(result)}\n{counts}"


def details_segments(record: PortRecord) -> list[tuple[str, str]]:
    """The details panel for one port, as (text, style) pieces. style is 'bold' or ''."""
    info = []
    if record.version:
        info.append(f"Software: {record.version}")
    if record.banner:
        info.append(f"Greeting: {record.banner}")
    info.append(f"Risk: {record.risk.label}")
    pieces = [(f"Port {record.port} - {record.service}\n", "bold"), ("\n".join(info) + "\n\n", "")]
    if not record.findings:
        pieces.append(("No problems were found on this port.\n", ""))
    for f in sorted(record.findings, key=lambda f: -int(f.severity)):
        pieces.append((f"[{f.severity.label}] {f.title}\n", "bold"))
        pieces.append((f"What it means: {f.description}\n", ""))
        pieces.append((f"How to fix it: {f.recommendation}\n\n", ""))
    return pieces


# ---------------------------------------------------------------------------
# Questions asked before a scan starts
# ---------------------------------------------------------------------------
def is_local_target(target: str) -> bool:
    text = (target or "").strip().lower().rstrip(".")
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def needs_permission_prompt(target: str) -> bool:
    """True unless the target is clearly this computer or a private network address."""
    text = (target or "").strip()
    if not text:
        return False
    if is_local_target(text):
        return False
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return True                        # a website name: could be anywhere
    return not is_private_address(text)


def slow_scan_warning(target: str, start, end, quick: bool = False) -> str | None:
    """A warning for big scans of your own computer (slow on Windows), else None."""
    if quick or not is_local_target(target):
        return None
    try:
        count = int(end) - int(start) + 1
    except (TypeError, ValueError):
        return None
    if count <= 10000:
        return None
    minutes = max(1, round(count / 300 * 2 / 60))      # 300 at a time, about 2 s each
    return (f"Scanning {count:,} ports on your own computer can take about {minutes} "
            f"minute{'s' if minutes != 1 else ''} on Windows.\n\nDo you want to continue?")