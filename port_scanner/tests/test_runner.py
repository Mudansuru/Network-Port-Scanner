import socket
import threading

import pytest

from core.models import PortStatus, Severity
from core.runner import (LOCAL_MIN_TIMEOUT, LOCAL_WORKERS, effective_settings,
                         run_scan)
from core.scanner import DEFAULT_TIMEOUT, DEFAULT_WORKERS
from core.services import QUICK_SCAN_PORTS
from core.validation import ValidationError


def serve_forever(handler):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(20)

    def loop():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return server.getsockname()[1]


def ssh_handler(conn):
    try:
        conn.sendall(b"SSH-2.0-OpenSSH_7.4p1 Debian-10\r\n")
    except OSError:
        pass
    conn.close()


def ftp_handler(conn):
    conn.settimeout(3)
    try:
        conn.sendall(b"220 (vsFTPd 2.3.4)\r\n")
        for line in conn.makefile("rb"):
            command = line.decode("ascii", "ignore").strip().upper()
            if command.startswith("USER"):
                conn.sendall(b"331 Password please.\r\n")
            elif command.startswith("PASS"):
                conn.sendall(b"230 Login successful.\r\n")
            elif command.startswith("QUIT"):
                conn.sendall(b"221 Bye.\r\n")
                break
            else:
                conn.sendall(b"502 No.\r\n")
    except OSError:
        pass
    conn.close()


# ---------- settings ----------
def test_settings_for_own_computer_and_for_others():
    assert effective_settings("127.0.0.1") == (LOCAL_MIN_TIMEOUT, LOCAL_WORKERS)
    assert effective_settings("127.0.0.1", 0.5) == (LOCAL_MIN_TIMEOUT, LOCAL_WORKERS)  # too short for Windows
    assert effective_settings("127.0.0.1", 10) == (10, LOCAL_WORKERS)                  # longer is respected
    assert effective_settings("45.33.32.156") == (DEFAULT_TIMEOUT, DEFAULT_WORKERS)
    assert effective_settings("192.168.1.10", 2) == (2, DEFAULT_WORKERS)
    assert effective_settings("not-an-ip") == (DEFAULT_TIMEOUT, DEFAULT_WORKERS)


# ---------- a full scan ----------
def test_full_scan_of_one_old_ssh_server():
    port = serve_forever(ssh_handler)
    phases, progress = [], []
    result = run_scan("127.0.0.1", port, port,
                      on_phase=phases.append, on_port=lambda d, t, r: progress.append((d, t)))

    assert result.target == "127.0.0.1" and result.resolved_ip == "127.0.0.1"
    assert (result.start_port, result.end_port) == (port, port)
    assert result.total_scanned == 1 and len(result.open_ports) == 1
    record = result.open_ports[0]
    assert record.version == "OpenSSH 7.4p1"
    assert {"CVE-2018-15473", "CVE-2023-48795"} <= {f.cve_id for f in record.findings}
    assert result.finished_at is not None and result.overall_risk == Severity.MEDIUM
    assert progress == [(1, 1)]
    assert phases == ["Finding the target...", "Scanning ports...", "Reading software versions...",
                      "Checking for known problems...", "Running safety checks...", "Done."]


def test_full_scan_runs_the_safety_checks_when_asked():
    port = serve_forever(ftp_handler)
    with_checks = run_scan("127.0.0.1", port, port)
    titles = [f.title for f in with_checks.open_ports[0].findings]
    assert "FTP sends passwords in plain text" in titles
    assert "FTP allows login without a password (anonymous)" in titles
    assert any(f.cve_id == "CVE-2011-2523" for f in with_checks.open_ports[0].findings)

    without = run_scan("127.0.0.1", port, port, run_checks=False)
    assert [f.title for f in without.open_ports[0].findings] == \
        [f.title for f in without.open_ports[0].findings if f.cve_id]      # only known-problem findings


def test_closed_port_scan_has_no_findings():
    free = socket.socket()
    free.bind(("127.0.0.1", 0))
    port = free.getsockname()[1]
    free.close()
    result = run_scan("127.0.0.1", port, port)
    assert result.total_scanned == 1 and result.open_ports == []
    assert result.ports[0].status in (PortStatus.CLOSED, PortStatus.NO_RESPONSE)
    assert result.score == 0


def test_quick_scan_uses_the_common_ports():
    result = run_scan("127.0.0.1", quick=True, run_checks=False)
    assert [p.port for p in result.ports] == QUICK_SCAN_PORTS
    assert (result.start_port, result.end_port) == (min(QUICK_SCAN_PORTS), max(QUICK_SCAN_PORTS))


def test_accepts_text_from_the_window():
    port = serve_forever(ssh_handler)
    result = run_scan("  127.0.0.1 ", str(port), str(port))      # the GUI gives text
    assert result.target == "127.0.0.1" and len(result.open_ports) == 1


# ---------- bad input and stopping ----------
def test_bad_input_gives_friendly_errors():
    for args in [("999.1.1.1", 1, 10), ("", 1, 10), ("127.0.0.1", 500, 100),
                 ("127.0.0.1", 0, 10), ("127.0.0.1", "abc", 10),
                 ("this-name-should-not-exist.invalid", 1, 10)]:
        with pytest.raises(ValidationError):
            run_scan(*args)


def test_stop_before_the_scan_returns_an_empty_result():
    stop = threading.Event()
    stop.set()
    phases = []
    result = run_scan("127.0.0.1", 1, 5000, on_phase=phases.append, stop_event=stop)
    assert result.ports == [] and result.finished_at is not None
    assert "Reading software versions..." not in phases