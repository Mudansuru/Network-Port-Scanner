"""The port scanner: checks which ports are open, closed, or not responding.

How one port is checked: we try to connect to it.
    connection works          -> OPEN
    connection refused        -> CLOSED        (nothing is listening)
    no answer / other error   -> NO_RESPONSE   (usually a firewall)
"""
from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable

from core.models import PortRecord, PortStatus
from core.services import get_service_name

DEFAULT_TIMEOUT = 1.0   # seconds to wait for each port
DEFAULT_WORKERS = 100   # how many ports are checked at the same time

# Called after each port is checked: (ports_done, ports_total, that_port's_record)
ProgressCallback = Callable[[int, int, PortRecord], None]


def scan_port(ip: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> PortStatus:
    """Check one port and return its status."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return PortStatus.OPEN
    except ConnectionRefusedError:
        return PortStatus.CLOSED
    except OSError:  # timeouts, unreachable network, blocked, etc.
        return PortStatus.NO_RESPONSE


def scan_ports(
    ip: str,
    ports: Iterable[int],
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    on_progress: ProgressCallback | None = None,
    stop_event: threading.Event | None = None,
) -> list[PortRecord]:
    """Check many ports at the same time. Returns one record per port, sorted.

    on_progress  - optional function, called after every port (for the
                   progress bar and live results). It is always called from
                   the thread that called scan_ports, never from a worker.
    stop_event   - set this event (from another thread) to stop early. Ports
                   not yet checked are skipped; the records so far are returned.
    """
    if timeout <= 0:
        raise ValueError("timeout must be greater than 0")
    if workers < 1:
        raise ValueError("workers must be at least 1")

    port_list = list(ports)
    total = len(port_list)
    stop_event = stop_event or threading.Event()
    records: list[PortRecord] = []

    def check(port: int) -> PortRecord | None:
        if stop_event.is_set():
            return None
        status = scan_port(ip, port, timeout)
        return PortRecord(port=port, status=status, service=get_service_name(port))

    with ThreadPoolExecutor(max_workers=max(1, min(workers, total))) as pool:
        futures = [pool.submit(check, p) for p in port_list]
        try:
            for future in as_completed(futures):
                record = future.result()
                if record is None:      # skipped because of stop
                    continue
                records.append(record)
                if on_progress:
                    on_progress(len(records), total, record)
        except BaseException:           # includes Ctrl+C: stop the workers, then re-raise
            stop_event.set()
            raise

    records.sort(key=lambda r: r.port)
    return records