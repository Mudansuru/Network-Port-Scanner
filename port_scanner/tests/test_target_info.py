"""Showing which IP address a typed name turned into (like an Nmap scan report)."""
import queue
import socket
import threading
import time

import pytest

from core.runner import run_scan
from core.validation import ValidationError
from gui import formatting as fmt
from gui.session import ScanSession


def ssh_server():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(20)

    def loop():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            try:
                conn.sendall(b"SSH-2.0-OpenSSH_9.8p1\r\n")
            except OSError:
                pass
            conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return server.getsockname()[1]


def run_session(session, timeout=60):
    session.start()
    events, deadline = [], time.time() + timeout
    while time.time() < deadline:
        try:
            event = session.events.get(timeout=0.5)
        except queue.Empty:
            continue
        events.append(event)
        if event[0] in ("finished", "error"):
            return events
    raise AssertionError("the scan did not finish in time")


# ---------- the runner ----------
def test_a_name_is_reported_with_its_ip_address():
    port = ssh_server()
    seen = []
    result = run_scan("localhost", port, port, run_checks=False,
                      on_resolved=lambda target, ip: seen.append((target, ip)))
    assert seen == [("localhost", "127.0.0.1")]
    assert result.target == "localhost" and result.resolved_ip == "127.0.0.1"


def test_an_ip_address_is_reported_as_itself():
    port = ssh_server()
    seen = []
    run_scan("127.0.0.1", port, port, run_checks=False,
             on_resolved=lambda target, ip: seen.append((target, ip)))
    assert seen == [("127.0.0.1", "127.0.0.1")]


def test_nothing_is_reported_when_the_input_is_bad():
    seen = []
    with pytest.raises(ValidationError):
        run_scan("this-name-should-not-exist.invalid", 1, 10, on_resolved=lambda t, ip: seen.append(ip))
    with pytest.raises(ValidationError):
        run_scan("999.1.1.1", 1, 10, on_resolved=lambda t, ip: seen.append(ip))
    assert seen == []


# ---------- the background session ----------
def test_session_sends_the_address_before_scanning_starts():
    port = ssh_server()
    events = run_session(ScanSession("localhost", port, port, run_checks=False))
    assert ("resolved", "localhost", "127.0.0.1") in events
    kinds = [(e[0], e[1] if e[0] == "phase" else None) for e in events]
    assert kinds.index(("resolved", None)) < kinds.index(("phase", "Scanning ports..."))
    assert [e for e in events if e[0] == "resolved"] == [("resolved", "localhost", "127.0.0.1")]


# ---------- the text on screen ----------
def test_target_text():
    assert fmt.target_text("scanme.nmap.org", "45.33.32.156") == "Target: scanme.nmap.org (45.33.32.156)"
    assert fmt.target_text("127.0.0.1", "127.0.0.1") == "Target: 127.0.0.1"
    assert fmt.target_text("LocalHost", "127.0.0.1") == "Target: LocalHost (127.0.0.1)"
    assert fmt.target_text("::1", "::1") == "Target: ::1"
    assert fmt.target_text("example.com", None) == ""
    assert fmt.target_text("example.com", "") == ""