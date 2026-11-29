import json

from core.models import (Finding, PortRecord, PortStatus, ScanResult,
                         Severity, MAX_SCORE)


def make_finding(sev, title="x"):
    return Finding(title=title, severity=sev, description="d", recommendation="r")


def test_port_without_findings_has_no_risk():
    p = PortRecord(port=80, status=PortStatus.OPEN)
    assert p.risk == Severity.NONE


def test_port_risk_is_highest_finding():
    p = PortRecord(port=21, status=PortStatus.OPEN)
    p.add_finding(make_finding(Severity.LOW))
    p.add_finding(make_finding(Severity.HIGH))
    p.add_finding(make_finding(Severity.MEDIUM))
    assert p.risk == Severity.HIGH


def test_scan_totals_and_score():
    r = ScanResult(target="127.0.0.1", start_port=1, end_port=100)
    ftp = PortRecord(21, PortStatus.OPEN, service="FTP")
    ftp.add_finding(make_finding(Severity.HIGH))      # 6 points
    ssh = PortRecord(22, PortStatus.OPEN, service="SSH")
    ssh.add_finding(make_finding(Severity.MEDIUM))    # 3 points
    r.add_port(ssh)
    r.add_port(ftp)
    r.add_port(PortRecord(23, PortStatus.CLOSED))
    r.add_port(PortRecord(24, PortStatus.NO_RESPONSE))
    r.finish()

    assert [p.port for p in r.ports] == [21, 22, 23, 24]   # sorted
    assert r.total_scanned == 4
    assert len(r.open_ports) == 2
    assert r.closed_count == 1
    assert r.no_response_count == 1
    assert r.score == 7                  # worst finding 6, plus 1 for the other one
    assert r.overall_risk == Severity.HIGH
    assert r.duration_seconds is not None


def test_only_critical_can_reach_ten():
    r = ScanResult(target="x", start_port=1, end_port=9)
    for n in range(5):                        # five High findings
        p = PortRecord(n + 1, PortStatus.OPEN)
        p.add_finding(make_finding(Severity.HIGH))
        r.add_port(p)
    assert r.score == 8 and r.overall_risk == Severity.HIGH   # 6 + max 2 extra

    r.ports[0].add_finding(make_finding(Severity.CRITICAL))
    assert r.score == MAX_SCORE


def test_single_finding_score_and_many_lows():
    r = ScanResult(target="x", start_port=1, end_port=9)
    p = PortRecord(1, PortStatus.OPEN)
    p.add_finding(make_finding(Severity.MEDIUM))
    r.add_port(p)
    assert r.score == 3                       # just its own points
    for n in range(2, 9):
        q = PortRecord(n, PortStatus.OPEN)
        q.add_finding(make_finding(Severity.LOW))
        r.add_port(q)
    assert r.score == 5                       # 3 + max 2 extra, not 3 + 7


def test_score_is_capped():
    r = ScanResult(target="x", start_port=1, end_port=1)
    p = PortRecord(1, PortStatus.OPEN)
    for _ in range(5):
        p.add_finding(make_finding(Severity.CRITICAL))
    r.add_port(p)
    assert r.score == MAX_SCORE


def test_closed_ports_findings_are_ignored_in_score():
    r = ScanResult(target="x", start_port=1, end_port=1)
    p = PortRecord(1, PortStatus.CLOSED)
    p.add_finding(make_finding(Severity.CRITICAL))
    r.add_port(p)
    assert r.score == 0


def test_to_dict_can_be_saved_as_json():
    r = ScanResult(target="example.com", start_port=20, end_port=25)
    p = PortRecord(21, PortStatus.OPEN, service="FTP", version="vsFTPd 2.3.4")
    p.add_finding(Finding("Old FTP", Severity.CRITICAL, "d", "r",
                          source="known_vulnerability", cve_id="CVE-2011-2523"))
    r.add_port(p)
    r.finish()
    text = json.dumps(r.to_dict())          # must not raise
    data = json.loads(text)
    assert data["summary"]["overall_risk"] == "Critical"
    assert data["ports"][0]["findings"][0]["cve_id"] == "CVE-2011-2523"