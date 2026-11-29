import socket
import threading
from unittest.mock import patch

import pytest

from core.models import PortStatus
from core.scanner import scan_port, scan_ports
from core.services import QUICK_SCAN_PORTS, get_service_name


# ---------- helpers: real sockets on this computer ----------
def open_listener():
    """Start a listening socket on a free port. Returns (socket, port)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))        # 0 = let the system pick a free port
    s.listen()
    return s, s.getsockname()[1]


def free_closed_port():
    """A port that nothing is listening on."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---------- single port ----------
def test_open_port_is_detected():
    listener, port = open_listener()
    try:
        assert scan_port("127.0.0.1", port) == PortStatus.OPEN
    finally:
        listener.close()


def test_closed_port_is_detected():
    # Windows takes about 2 seconds to refuse a connection to a closed port
    # on your own computer, so this test waits longer than the 1s default.
    assert scan_port("127.0.0.1", free_closed_port(), timeout=4) == PortStatus.CLOSED


def test_timeout_means_no_response():
    with patch("core.scanner.socket.create_connection", side_effect=TimeoutError):
        assert scan_port("10.255.255.1", 80) == PortStatus.NO_RESPONSE


def test_other_network_errors_mean_no_response():
    with patch("core.scanner.socket.create_connection",
               side_effect=OSError("Network is unreachable")):
        assert scan_port("10.255.255.1", 80) == PortStatus.NO_RESPONSE


# ---------- many ports ----------
def test_range_scan_finds_the_open_port():
    listener, open_port = open_listener()
    closed_port = free_closed_port()
    try:
        records = scan_ports("127.0.0.1", [closed_port, open_port], timeout=4, workers=10)
        by_port = {r.port: r.status for r in records}
        assert by_port[open_port] == PortStatus.OPEN
        assert by_port[closed_port] == PortStatus.CLOSED
    finally:
        listener.close()


def test_results_are_sorted_and_complete():
    ports = [5000, 100, 3000, 20, 4000]
    records = scan_ports("127.0.0.1", ports, timeout=0.5)
    assert [r.port for r in records] == sorted(ports)


def test_progress_callback_is_called_for_every_port():
    calls = []
    ports = list(range(40000, 40020))
    scan_ports("127.0.0.1", ports, timeout=0.5,
               on_progress=lambda done, total, rec: calls.append((done, total, rec.port)))
    assert len(calls) == 20
    assert calls[-1][0] == 20 and all(c[1] == 20 for c in calls)
    assert {c[2] for c in calls} == set(ports)


def test_stop_event_skips_remaining_ports():
    stop = threading.Event()
    stop.set()                                   # already stopped
    records = scan_ports("127.0.0.1", range(1, 500), stop_event=stop)
    assert records == []


def test_empty_port_list_is_fine():
    assert scan_ports("127.0.0.1", []) == []


def test_bad_settings_are_rejected():
    with pytest.raises(ValueError):
        scan_ports("127.0.0.1", [80], timeout=0)
    with pytest.raises(ValueError):
        scan_ports("127.0.0.1", [80], workers=0)


def test_records_get_service_names():
    records = scan_ports("127.0.0.1", [22, 80], timeout=0.5)
    assert [r.service for r in records] == ["SSH", "HTTP"]


# ---------- service names ----------
def test_service_names():
    assert get_service_name(443) == "HTTPS"
    assert get_service_name(3306) == "MySQL"
    assert isinstance(get_service_name(54321), str)   # unknown ports never crash


def test_quick_scan_list():
    assert QUICK_SCAN_PORTS == sorted(QUICK_SCAN_PORTS)
    assert len(QUICK_SCAN_PORTS) == len(set(QUICK_SCAN_PORTS))
    for must_have in (21, 22, 80, 443, 3306, 3389):
        assert must_have in QUICK_SCAN_PORTS