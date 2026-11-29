import csv
import json
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from core.models import (Finding, PortRecord, PortStatus, ScanResult,
                         Severity)
from reports.export import (CSV_COLUMNS, NOTES, _safe_cell, default_filename,
                            export_csv, export_dict, export_json)


def sample_result(target="scanme.nmap.org"):
    result = ScanResult(target=target, start_port=1, end_port=100, resolved_ip="45.33.32.156",
                        started_at=datetime(2026, 11, 24, 15, 30, 5))
    ftp = PortRecord(21, PortStatus.OPEN, service="FTP", version="vsFTPd 2.3.4", banner="220 (vsFTPd 2.3.4)")
    ftp.add_finding(Finding("Backdoor, \"classic\" (CVE-2011-2523)", Severity.CRITICAL, "d", "r",
                            source="known_vulnerability", cve_id="CVE-2011-2523"))
    ftp.add_finding(Finding("FTP sends passwords in plain text", Severity.HIGH, "d", "r"))
    result.add_port(ftp)
    result.add_port(PortRecord(8080, PortStatus.OPEN, service="HTTP (alternate)"))
    result.add_port(PortRecord(22, PortStatus.CLOSED))
    result.add_port(PortRecord(23, PortStatus.NO_RESPONSE))
    result.finished_at = result.started_at + timedelta(seconds=4)
    result.ports.sort(key=lambda p: p.port)
    return result


def new_path(name):
    return Path(tempfile.mkdtemp()) / name


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as handle:
        return list(csv.reader(handle))


# ---------- CSV ----------
def test_csv_has_one_row_per_open_port():
    path = new_path("r.csv")
    export_csv(sample_result(), path)
    rows = read_csv(path)
    assert rows[0] == CSV_COLUMNS
    assert len(rows) == 3                                   # header + 2 open ports (closed ones left out)
    assert rows[1] == ["21", "FTP", "vsFTPd 2.3.4", "Critical", "2",
                       "[Critical] Backdoor, \"classic\" (CVE-2011-2523); [High] FTP sends passwords in plain text"]
    assert rows[2] == ["8080", "HTTP (alternate)", "", "None", "0", ""]


def test_csv_opens_correctly_in_excel():
    path = new_path("r.csv")
    export_csv(sample_result(), path)
    assert path.read_bytes().startswith(b"\xef\xbb\xbf")     # the marker Excel needs for UTF-8


def test_csv_cells_cannot_run_as_formulas():
    result = ScanResult(target="t", start_port=1, end_port=9)
    for n, version in enumerate(["=HYPERLINK(\"http://evil\")", "@SUM(1)", "+1", "-2", "normal 1.0"], start=1):
        result.add_port(PortRecord(n, PortStatus.OPEN, service="x", version=version))
    path = new_path("r.csv")
    export_csv(result, path)
    versions = [row[2] for row in read_csv(path)[1:]]
    assert versions == ["'=HYPERLINK(\"http://evil\")", "'@SUM(1)", "'+1", "'-2", "normal 1.0"]
    assert _safe_cell(None) == "" and _safe_cell(21) == "21" and _safe_cell("a=b") == "a=b"


def test_csv_for_a_stopped_scan_does_not_claim_a_rating():
    path = new_path("r.csv")
    export_csv(sample_result(), path, stopped=True)
    rows = read_csv(path)
    assert rows[1][3:] == ["Not checked", "", ""]


# ---------- JSON ----------
def test_json_contains_the_open_ports_and_everything_needed():
    path = new_path("r.json")
    export_json(sample_result(), path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["target"] == "scanme.nmap.org" and data["resolved_ip"] == "45.33.32.156"
    assert data["scan_complete"] is True and data["port_range"] == [1, 100]
    summary = data["summary"]
    assert (summary["total_scanned"], summary["open"], summary["closed"], summary["no_response"]) == (4, 2, 1, 1)
    assert summary["overall_risk"] == "Critical" and summary["score"] == 10
    assert [p["port"] for p in data["open_ports"]] == [21, 8080]          # closed ports are only counted
    assert data["open_ports"][0]["findings"][0]["cve_id"] == "CVE-2011-2523"
    assert data["open_ports"][0]["findings"][0]["recommendation"] == "r"
    assert data["notes"] == NOTES and data["tool"] and data["generated_at"]
    assert "ports" not in data


def test_json_for_a_stopped_scan():
    data = export_dict(sample_result(), stopped=True)
    assert data["scan_complete"] is False
    assert data["summary"]["overall_risk"] is None and data["summary"]["score"] is None
    assert len(data["open_ports"]) == 2


# ---------- file names and errors ----------
def test_default_filename():
    assert default_filename(sample_result(), "pdf") == "scan_scanme.nmap.org_2026-11-24_1530.pdf"
    assert default_filename(sample_result(), ".csv").endswith("_1530.csv")
    assert default_filename(sample_result("::1"), "json").startswith("scan_1_")
    assert default_filename(sample_result("../../etc/passwd"), "pdf").startswith("scan_etc_passwd_")
    assert default_filename(sample_result("???"), "pdf").startswith("scan_scan_")
    assert "/" not in default_filename(sample_result("a/b\\c"), "pdf")


def test_saving_to_a_missing_folder_raises_an_oserror():
    missing = Path(tempfile.mkdtemp()) / "no_such_folder" / "r"
    with pytest.raises(OSError):
        export_csv(sample_result(), str(missing) + ".csv")
    with pytest.raises(OSError):
        export_json(sample_result(), str(missing) + ".json")