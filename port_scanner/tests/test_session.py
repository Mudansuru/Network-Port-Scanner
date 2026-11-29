import queue
import socket
import threading
import time
from unittest.mock import patch

from gui.session import ScanSession


def run_session(session, timeout=60):
    """Start a session and collect events until it finishes."""
    session.start()
    events = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            event = session.events.get(timeout=0.5)
        except queue.Empty:
            continue
        events.append(event)
        if event[0] in ("finished", "error"):
            return events
    raise AssertionError("the scan did not finish in time")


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
                conn.sendall(b"SSH-2.0-OpenSSH_7.4p1 Debian-10\r\n")
            except OSError:
                pass
            conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return server.getsockname()[1]


def test_session_runs_a_scan_and_reports_everything():
    port = ssh_server()
    session = ScanSession("127.0.0.1", port, port)
    events = run_session(session)
    kinds = [e[0] for e in events]

    assert kinds[0] == "phase" and events[0][1] == "Finding the target..."
    assert kinds[-1] == "finished" and kinds.count("finished") == 1
    progress = [e for e in events if e[0] == "progress"]
    assert len(progress) == 1 and progress[0][1:3] == (1, 1) and progress[0][3].is_open

    _, result, stopped = events[-1]
    assert stopped is False and not session.is_running
    assert result.open_ports[0].version == "OpenSSH 7.4p1"
    assert [e[1] for e in events if e[0] == "phase"] == [
        "Finding the target...", "Scanning ports...", "Reading software versions...",
        "Checking for known problems...", "Running safety checks...", "Done."]


def test_bad_input_becomes_a_friendly_error_event():
    events = run_session(ScanSession("999.1.1.1", 1, 10))
    assert [e[0] for e in events] == ["error"]
    assert "not a valid IP address" in events[0][1]

    events = run_session(ScanSession("127.0.0.1", 500, 100))
    assert events[-1][0] == "error" and "cannot be bigger" in events[-1][1]


def test_unexpected_crash_becomes_an_error_event_not_a_hang():
    with patch("gui.session.run_scan", side_effect=RuntimeError("boom")):
        events = run_session(ScanSession("127.0.0.1", 1, 10))
    assert events == [("error", "Something went wrong: boom")]


def test_stop_returns_the_partial_result():
    session = ScanSession("127.0.0.1", 1, 65535, run_checks=False)
    session.start()
    time.sleep(0.3)
    session.stop()
    deadline = time.time() + 90
    last = None
    while time.time() < deadline:
        try:
            last = session.events.get(timeout=0.5)
        except queue.Empty:
            continue
        if last[0] in ("finished", "error"):
            break
    assert last is not None and last[0] == "finished"
    _, result, stopped = last
    assert stopped is True
    assert result.finished_at is not None and len(result.ports) < 65535


def test_progress_events_are_throttled_for_big_scans():
    session = ScanSession("127.0.0.1", 1, 600, run_checks=False)
    events = run_session(session, timeout=120)
    progress = [e for e in events if e[0] == "progress"]
    assert 100 <= len(progress) < 400          # about 200, not 600
    assert progress[-1][1] == 600              # the last update says 600 of 600


def test_drain_takes_a_limited_number_without_waiting():
    session = ScanSession("127.0.0.1", 1, 10)
    assert session.drain() == []
    for number in range(7):
        session.events.put(("phase", str(number)))
    assert len(session.drain(limit=3)) == 3
    assert len(session.drain()) == 4
    assert session.drain() == []