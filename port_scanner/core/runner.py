"""The runner: does a whole scan, start to finish, in one function.

    result = run_scan("192.168.1.10", 1, 1024)

Steps, in order:
    1. check the input and find the IP address
    2. scan the ports
    3. read software versions from open ports
    4. look for known problems, and rate risky ports
    5. run the extra safety checks
The GUI (and the command line below) only has to call run_scan.
"""
from __future__ import annotations

import ipaddress
import threading
from typing import Callable

from analysis.checks import run_safety_checks
from analysis.cve_match import check_ports
from analysis.risk_rules import assess_ports
from core.banner import identify_ports
from core.models import PortRecord, ScanResult
from core.scanner import DEFAULT_TIMEOUT, DEFAULT_WORKERS, scan_ports
from core.services import QUICK_SCAN_PORTS
from core.validation import (resolve_target, validate_port_range,
                             validate_target)

# Scanning your own computer: Windows takes about 2 seconds to refuse a
# connection to a closed local port, so wait longer (and check more at once).
LOCAL_MIN_TIMEOUT = 3.0
LOCAL_WORKERS = 300

PhaseCallback = Callable[[str], None]                     # "Scanning ports..."
PortCallback = Callable[[int, int, PortRecord], None]     # done, total, that port
ResolvedCallback = Callable[[str, str], None]             # target as typed, its IP address


def effective_settings(ip: str, timeout: float | None = None) -> tuple[float, int]:
    """The (timeout, workers) that will really be used for this target."""
    base = DEFAULT_TIMEOUT if timeout is None else timeout
    try:
        is_local = ipaddress.ip_address(ip).is_loopback
    except ValueError:
        is_local = False
    if is_local:
        return max(base, LOCAL_MIN_TIMEOUT), LOCAL_WORKERS
    return base, DEFAULT_WORKERS


def run_scan(
    target: str,
    start_port: int | str = 1,
    end_port: int | str = 1024,
    quick: bool = False,
    timeout: float | None = None,
    run_checks: bool = True,
    on_phase: PhaseCallback | None = None,
    on_port: PortCallback | None = None,
    stop_event: threading.Event | None = None,
    on_resolved: ResolvedCallback | None = None,
) -> ScanResult:
    """Run a full scan and return the finished ScanResult.

    Raises ValidationError (with a friendly message) for bad input.
    If stop_event is set part-way, the result so far is returned; the caller
    can see it was stopped by checking stop_event.is_set().
    """
    phase = on_phase or (lambda text: None)
    stop_event = stop_event or threading.Event()

    # 1. input
    target = validate_target(target)
    if quick:
        ports = QUICK_SCAN_PORTS
        start_port, end_port = min(ports), max(ports)
    else:
        start_port, end_port = validate_port_range(start_port, end_port)
        ports = range(start_port, end_port + 1)
    phase("Finding the target...")
    ip = resolve_target(target)
    if on_resolved:
        on_resolved(target, ip)               # e.g. ("scanme.nmap.org", "45.33.32.156")
    timeout, workers = effective_settings(ip, timeout)
    result = ScanResult(target=target, start_port=start_port, end_port=end_port, resolved_ip=ip)

    # 2. scan
    phase("Scanning ports...")
    for record in scan_ports(ip, ports, timeout, workers, on_progress=on_port, stop_event=stop_event):
        result.add_port(record)
    if stop_event.is_set():
        result.finish()
        return result

    # 3. versions
    phase("Reading software versions...")
    identify_ports(ip, result.ports, stop_event=stop_event)

    # 4. known problems and risky ports
    phase("Checking for known problems...")
    check_ports(result.ports)
    assess_ports(result.ports)

    # 5. extra checks
    if run_checks and not stop_event.is_set():
        phase("Running safety checks...")
        run_safety_checks(ip, result.ports, stop_event=stop_event)

    result.finish()
    phase("Done.")
    return result


# ---------------------------------------------------------------------------
# Temporary command-line tool (the window replaces it on Days 8-9).
#   python -m core.runner 127.0.0.1 1 1024
#   python -m core.runner scanme.nmap.org --quick
#   python -m core.runner 127.0.0.1 9000 9500 --no-checks
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse

    from analysis.risk_rules import GENERAL_ADVICE, overall_summary, sorted_findings
    from core.validation import ValidationError

    parser = argparse.ArgumentParser(description="Run a full scan")
    parser.add_argument("target")
    parser.add_argument("start", nargs="?", default=1)
    parser.add_argument("end", nargs="?", default=1024)
    parser.add_argument("--quick", action="store_true", help="common ports only")
    parser.add_argument("--timeout", type=float, default=None, help="seconds to wait per port")
    parser.add_argument("--no-checks", action="store_true", help="skip the extra safety checks")
    args = parser.parse_args()

    try:
        result = run_scan(args.target, args.start, args.end, quick=args.quick,
                          timeout=args.timeout, run_checks=not args.no_checks,
                          on_phase=lambda text: print(f"  {text}"))
    except ValidationError as error:
        raise SystemExit(f"Error: {error}")
    except KeyboardInterrupt:
        raise SystemExit("\nStopped.")

    same = result.target.lower() == str(result.resolved_ip).lower()
    print(f"\nTarget: {result.target if same else f'{result.target} ({result.resolved_ip})'}")
    print(f"\n{'PORT':<8}{'SERVICE':<20}{'RISK':<10}VERSION")
    for p in result.open_ports:
        print(f"{p.port:<8}{p.service:<20}{p.risk.label:<10}{p.version or '-'}")
    print(f"\n{result.total_scanned} scanned: {len(result.open_ports)} open, "
          f"{result.closed_count} closed, {result.no_response_count} no response "
          f"({result.duration_seconds:.1f}s)")
    print(f"\n{overall_summary(result)}")
    findings = sorted_findings(result)
    if findings:
        print("\nFindings (most serious first):")
        for p, f in findings:
            print(f"  [{f.severity.label}] Port {p.port} ({p.service}): {f.title}")
            print(f"      Fix: {f.recommendation}")
    print("\nGeneral advice:")
    for tip in GENERAL_ADVICE:
        print(f"  - {tip}")