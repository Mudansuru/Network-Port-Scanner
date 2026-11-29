from datetime import datetime, timedelta

from core.models import (Finding, PortRecord, PortStatus, ScanResult,
                         Severity)
from gui import formatting as fmt


def sample_result():
    result = ScanResult(target="10.0.0.5", start_port=1, end_port=100, resolved_ip="10.0.0.5")
    ftp = PortRecord(21, PortStatus.OPEN, service="FTP", banner="220 (vsFTPd 2.3.4)",
                     version="vsFTPd 2.3.4")
    ftp.add_finding(Finding("Old FTP (CVE-2011-2523)", Severity.CRITICAL, "Has a backdoor.", "Update it.",
                            source="known_vulnerability", cve_id="CVE-2011-2523"))
    ftp.add_finding(Finding("FTP sends passwords in plain text", Severity.HIGH, "Readable.", "Use SFTP."))
    clean = PortRecord(8080, PortStatus.OPEN, service="HTTP (alternate)")
    result.add_port(clean)
    result.add_port(ftp)
    result.add_port(PortRecord(22, PortStatus.CLOSED))
    result.add_port(PortRecord(23, PortStatus.NO_RESPONSE))
    result.finished_at = result.started_at + timedelta(seconds=2.5)
    result.ports.sort(key=lambda p: p.port)
    return result


# ---------- table ----------
def test_table_rows_show_open_ports_only_in_port_order():
    rows = fmt.table_rows(sample_result())
    assert [r.values[0] for r in rows] == ["21", "8080"]
    assert rows[0].values == ("21", "FTP", "vsFTPd 2.3.4", "Critical", "2")
    assert rows[0].tag == "critical"
    assert rows[1].values == ("8080", "HTTP (alternate)", "-", "None", "0")
    assert rows[1].tag == "none"
    assert rows[0].record.port == 21


def test_partial_results_are_not_shown_as_safe():
    rows = fmt.table_rows(sample_result(), assessed=False)
    assert rows[0].values == ("21", "FTP", "-", "-", "-")
    assert rows[0].tag == "none"


def test_every_severity_has_a_colour():
    for severity in Severity:
        assert fmt.RISK_COLORS[severity].startswith("#")
        assert fmt.risk_tag(severity) == severity.name.lower()


def test_live_row():
    assert fmt.live_row(PortRecord(9021, PortStatus.OPEN, service="unknown")) == \
        ("9021", "unknown", "-", "checking...", "")


# ---------- text ----------
def test_summary_text():
    text = fmt.summary_text(sample_result())
    assert text.startswith("Overall risk: Critical (")
    assert "4 ports checked in 2.5 seconds: 2 open, 1 closed, 1 no response." in text


def test_summary_for_a_stopped_scan_does_not_claim_a_rating():
    text = fmt.summary_text(sample_result(), stopped=True)
    assert "stopped early" in text and "partial" in text
    assert "Overall risk" not in text and "2 open ports found so far" in text


def test_format_duration():
    assert fmt.format_duration(None) == "unknown time"
    assert fmt.format_duration(0.04) == "0.0 seconds"
    assert fmt.format_duration(12.14) == "12.1 seconds"
    assert fmt.format_duration(125) == "2 min 5 s"


def test_progress_text():
    assert fmt.progress_text(1500, 65535) == "Scanning ports... 1,500 of 65,535"


def test_details_put_the_worst_problem_first():
    pieces = fmt.details_segments(sample_result().open_ports[0])      # port 21
    text = "".join(t for t, _ in pieces)
    assert text.startswith("Port 21 - FTP")
    assert "Software: vsFTPd 2.3.4" in text and "Risk: Critical" in text
    assert text.index("[Critical]") < text.index("[High]")
    assert "What it means: Has a backdoor." in text and "How to fix it: Use SFTP." in text
    assert pieces[0][1] == "bold"


def test_details_for_a_port_with_no_findings():
    text = "".join(t for t, _ in fmt.details_segments(PortRecord(80, PortStatus.OPEN, service="HTTP")))
    assert "No problems were found on this port." in text


# ---------- questions before a scan ----------
def test_permission_prompt():
    for yours in ["127.0.0.1", "localhost", "LOCALHOST", "192.168.1.10", "10.0.0.5", "172.16.3.4", "::1", ""]:
        assert fmt.needs_permission_prompt(yours) is False, yours
    for others in ["8.8.8.8", "45.33.32.156", "scanme.nmap.org", "example.com"]:
        assert fmt.needs_permission_prompt(others) is True, others


def test_local_target_detection():
    assert fmt.is_local_target("localhost") and fmt.is_local_target("127.0.0.1")
    assert fmt.is_local_target(" 127.0.0.5 ")
    assert not fmt.is_local_target("192.168.1.10") and not fmt.is_local_target("example.com")


def test_slow_scan_warning():
    assert fmt.slow_scan_warning("127.0.0.1", 1, 65535) is not None
    assert "65,535 ports" in fmt.slow_scan_warning("localhost", "1", "65535")
    assert "7 minutes" in fmt.slow_scan_warning("127.0.0.1", 1, 65535)
    assert fmt.slow_scan_warning("127.0.0.1", 1, 1024) is None           # small scan
    assert fmt.slow_scan_warning("127.0.0.1", 1, 65535, quick=True) is None
    assert fmt.slow_scan_warning("scanme.nmap.org", 1, 65535) is None    # other computers are fast
    assert fmt.slow_scan_warning("127.0.0.1", "x", "y") is None