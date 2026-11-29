"""Runs one scan in the background and reports what happens through a queue.

The window never waits for the scan. It looks at `session.events` a few times a
second and updates itself. Events are tuples:

    ("phase", "Scanning ports...")
    ("resolved", "scanme.nmap.org", "45.33.32.156")   the name was turned into an IP address
    ("progress", done, total, record)        (not every port - see below)
    ("finished", result, stopped)            stopped is True if the user pressed Stop
    ("error", "friendly message")
"""
from __future__ import annotations

import queue
import threading

from core.runner import run_scan
from core.validation import ValidationError


class ScanSession:
    def __init__(self, target, start_port=1, end_port=1024, quick=False, run_checks=True):
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.quick = quick
        self.run_checks = run_checks
        self.events: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def drain(self, limit: int = 500) -> list[tuple]:
        """Take up to `limit` waiting events (never blocks)."""
        events = []
        while len(events) < limit:
            try:
                events.append(self.events.get_nowait())
            except queue.Empty:
                break
        return events

    def _run(self) -> None:
        step = None

        def on_port(done, total, record):
            # A scan of 65,535 ports must not flood the window: send every open
            # port straight away, but the rest only about 200 times in total.
            nonlocal step
            if step is None:
                step = max(1, total // 200)
            if record.is_open or done == total or done % step == 0:
                self.events.put(("progress", done, total, record))

        try:
            result = run_scan(
                self.target, self.start_port, self.end_port,
                quick=self.quick, run_checks=self.run_checks,
                on_phase=lambda text: self.events.put(("phase", text)),
                on_resolved=lambda target, ip: self.events.put(("resolved", target, ip)),
                on_port=on_port, stop_event=self._stop)
            self.events.put(("finished", result, self._stop.is_set()))
        except ValidationError as error:
            self.events.put(("error", str(error)))
        except Exception as error:                      # never leave the window waiting
            self.events.put(("error", f"Something went wrong: {error}"))