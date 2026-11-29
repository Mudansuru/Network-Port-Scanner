import re
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from core.models import (Finding, PortRecord, PortStatus, ScanResult,
                         Severity)
from reports.pdf_report import export_pdf


def sample_result():
    result = ScanResult(target="scanme.nmap.org", start_port=1, end_port=100, resolved_ip="45.33.32.156",
                        started_at=datetime(2026, 11, 24, 15, 30))
    ftp = PortRecord(21, PortStatus.OPEN, service="FTP", version="vsFTPd 2.3.4")
    ftp.add_finding(Finding("Backdoor (CVE-2011-2523)", Severity.CRITICAL, "A hidden backdoor.", "Update it.",
                            source="known_vulnerability", cve_id="CVE-2011-2523"))
    result.add_port(ftp)
    result.add_port(PortRecord(8080, PortStatus.OPEN, service="HTTP (alternate)"))
    result.add_port(PortRecord(22, PortStatus.CLOSED))
    result.finished_at = result.started_at + timedelta(seconds=65)
    result.ports.sort(key=lambda p: p.port)
    return result


def make_pdf(result, **kwargs):
    path = Path(tempfile.mkdtemp()) / "report.pdf"
    export_pdf(result, path, **kwargs)
    return path.read_bytes()


def page_count(data):
    return len(re.findall(rb"/Type /Page\b", data))


def test_pdf_is_created():
    data = make_pdf(sample_result())
    assert data.startswith(b"%PDF") and data.rstrip().endswith(b"%%EOF")
    assert len(data) > 2000 and page_count(data) >= 1


def test_pdf_contains_the_facts():
    data = make_pdf(sample_result(), compress=False)
    for expected in (b"scanme.nmap.org", b"45.33.32.156", b"CVE-2011-2523", b"vsFTPd", b"Critical",
                     b"Security Assessment Report", b"General advice", b"Notes and limits"):
        assert expected in data, expected


def test_compression_makes_the_file_smaller():
    result = sample_result()
    assert len(make_pdf(result)) < len(make_pdf(result, compress=False))


def test_stopped_scan_is_labelled_partial():
    data = make_pdf(sample_result(), stopped=True, compress=False)
    assert b"partial" in data and b"Not rated" in data and b"Not checked" in data
    assert b"CVE-2011-2523" not in data              # no findings exist for an unchecked scan


def test_scan_with_no_open_ports():
    result = ScanResult(target="127.0.0.1", start_port=1, end_port=1024, resolved_ip="127.0.0.1")
    result.add_port(PortRecord(80, PortStatus.CLOSED))
    result.finish()
    data = make_pdf(result, compress=False)
    assert data.startswith(b"%PDF") and b"No open ports were found" in data


def test_text_from_the_scanned_server_cannot_break_the_report():
    result = sample_result()
    hostile = PortRecord(9000, PortStatus.OPEN, service="<b>x</b>", version="<font color=red>&evil</para>")
    hostile.add_finding(Finding("<i>bad & title</i>", Severity.LOW, "<para>unclosed", "</b></font> fix"))
    result.add_port(hostile)
    data = make_pdf(result, compress=False)
    assert data.startswith(b"%PDF") and b"evil" in data


def test_a_long_report_runs_to_several_pages():
    result = ScanResult(target="big.example.com", start_port=1, end_port=5000, resolved_ip="10.0.0.9")
    for n in range(1, 61):
        port = PortRecord(n, PortStatus.OPEN, service="Service", version=f"Software {n}.0")
        for severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            port.add_finding(Finding(f"Problem {n}", severity, "Some explanation. " * 6, "Some fix. " * 4))
        result.add_port(port)
    result.finish()
    data = make_pdf(result)
    assert data.startswith(b"%PDF") and page_count(data) >= 5


def test_saving_to_a_missing_folder_raises_an_oserror():
    with pytest.raises(OSError):
        export_pdf(sample_result(), Path(tempfile.mkdtemp()) / "nope" / "r.pdf")