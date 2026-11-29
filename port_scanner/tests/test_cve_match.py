import json
import re
import tempfile
from pathlib import Path

import pytest

from analysis.cve_match import (VERSION_CAVEAT, VersionRange, check_port,
                                check_ports, compare_versions,
                                get_default_vulnerabilities,
                                load_known_vulnerabilities,
                                split_product_version)
from core.models import PortRecord, PortStatus, ScanResult, Severity


def port_with(version, status=PortStatus.OPEN):
    return PortRecord(port=1, status=status, version=version)


def cves_for(version):
    record = port_with(version)
    check_port(record)
    return sorted(f.cve_id for f in record.findings)


# ---------- comparing versions ----------
def test_compare_basic_numbers():
    assert compare_versions("2.4.49", "2.4.50") == -1
    assert compare_versions("2.4.50", "2.4.49") == 1
    assert compare_versions("2.4", "2.4.0") == 0            # missing parts count as zero
    assert compare_versions("10.0", "9.9") == 1             # numbers, not text
    assert compare_versions("1.3.5", "1.3.10") == -1


def test_compare_letter_suffixes():
    assert compare_versions("1.3.5a", "1.3.5") == 1         # letter = newer
    assert compare_versions("1.3.3b", "1.3.3c") == -1
    assert compare_versions("1.3.3c", "1.3.4") == -1        # numbers still come first
    assert compare_versions("7.4p1", "7.4p2") == -1
    assert compare_versions("9.6p1", "9.6") == 1            # portable OpenSSH is newer
    assert compare_versions("1.3.5rc3", "1.3.5") == -1      # pre-release = older
    assert compare_versions("5.7.30-0ubuntu0.18.04.1", "5.7.30") == 0   # distro tag ignored


def test_unreadable_versions_compare_as_none():
    assert compare_versions("abc", "1.0") is None
    assert compare_versions("1.0", "") is None


def test_version_range_edges():
    r = VersionRange(from_version="8.5p1", before="9.8p1")
    assert not r.contains("8.4p1")
    assert r.contains("8.5p1") and r.contains("9.7p1")
    assert not r.contains("9.8p1")
    through = VersionRange(from_version="4.87", through="4.91")
    assert through.contains("4.87") and through.contains("4.91")
    assert not through.contains("4.92") and not through.contains("4.86")
    assert not r.contains("garbage")


def test_split_product_version():
    assert split_product_version("OpenSSH 7.4p1") == ("OpenSSH", "7.4p1")
    assert split_product_version("Microsoft-IIS 6.0") == ("Microsoft-IIS", "6.0")
    assert split_product_version("Intel(R) Active Management Technology 16.1.42.2872") == \
        ("Intel(R) Active Management Technology", "16.1.42.2872")
    for text in ["nginx", "", None, "RFB"]:
        assert split_product_version(text) is None


# ---------- the built-in list ----------
def test_builtin_list_is_well_formed():
    vulns = get_default_vulnerabilities()
    assert len(vulns) >= 15
    keys = set()
    for v in vulns:
        assert re.fullmatch(r"CVE-\d{4}-\d{4,}", v.id)
        assert v.severity != Severity.NONE
        assert v.ranges and v.title and v.description and v.recommendation
        keys.add((v.id, v.software.lower()))
    assert len(keys) == len(vulns)                   # no accidental duplicates


# ---------- matching real-world examples ----------
def test_vsftpd_backdoor_version():
    assert cves_for("vsFTPd 2.3.4") == ["CVE-2011-2523"]
    assert cves_for("vsFTPd 3.0.5") == []
    record = port_with("vsFTPd 2.3.4")
    check_port(record)
    f = record.findings[0]
    assert f.severity == Severity.CRITICAL and f.source == "known_vulnerability"
    assert "CVE-2011-2523" in f.title and VERSION_CAVEAT in f.description
    assert f.recommendation


def test_proftpd_ranges():
    assert cves_for("ProFTPD 1.3.5") == ["CVE-2015-3306"]
    assert cves_for("ProFTPD 1.3.5a") == []              # fixed release
    assert cves_for("ProFTPD 1.3.3b") == ["CVE-2010-4221"]
    assert cves_for("ProFTPD 1.3.3c") == []              # fixed release
    assert cves_for("ProFTPD 1.3.1") == []               # older than the flaw
    assert cves_for("ProFTPD 1.3.2") == ["CVE-2010-4221"]


def test_openssh_ranges():
    assert cves_for("OpenSSH 7.4p1") == ["CVE-2018-15473", "CVE-2023-48795"]
    assert cves_for("OpenSSH 7.7p1") == ["CVE-2018-15473", "CVE-2023-48795"]
    assert cves_for("OpenSSH 7.8p1") == ["CVE-2023-48795"]
    assert cves_for("OpenSSH 8.9p1") == ["CVE-2023-48795", "CVE-2024-6387"]
    assert cves_for("OpenSSH 9.6p1") == ["CVE-2024-6387"]
    assert cves_for("OpenSSH 9.7p1") == ["CVE-2024-6387"]
    assert cves_for("OpenSSH 9.8p1") == []


def test_apache_ranges():
    assert cves_for("Apache 2.4.49") == ["CVE-2021-41773", "CVE-2021-42013"]
    assert cves_for("Apache 2.4.50") == ["CVE-2021-42013"]
    assert cves_for("Apache 2.4.51") == []
    assert cves_for("Apache 2.2.8") == ["CVE-2011-3192"]
    assert cves_for("Apache 2.2.20") == []
    assert cves_for("Apache 1.3.42") == ["CVE-2011-3192"]
    assert cves_for("Apache Tomcat 9.0.1") == []         # different product


def test_other_products():
    assert cves_for("Microsoft-IIS 6.0") == ["CVE-2017-7269"]
    assert cves_for("Microsoft-IIS 10.0") == []
    assert cves_for("Exim 4.89") == ["CVE-2019-10149", "CVE-2019-15846"]
    assert cves_for("Exim 4.92.1") == ["CVE-2019-15846"]
    assert cves_for("Exim 4.94") == []
    assert cves_for("MySQL 5.5.20") == ["CVE-2012-2122"]
    assert cves_for("MySQL 5.7.30") == []
    assert cves_for("MariaDB 5.5.22") == ["CVE-2012-2122"]
    assert cves_for("MariaDB 10.3.22") == []
    assert cves_for("nginx 1.4.0") == ["CVE-2013-2028"]
    assert cves_for("nginx 1.18.0") == []


def test_product_names_match_ignoring_case():
    assert cves_for("openssh 7.4p1") == ["CVE-2018-15473", "CVE-2023-48795"]


# ---------- what is (not) checked ----------
def test_closed_ports_and_missing_versions_are_skipped():
    for record in [port_with("vsFTPd 2.3.4", PortStatus.CLOSED),
                   port_with("vsFTPd 2.3.4", PortStatus.NO_RESPONSE),
                   port_with(None), port_with("nginx"), port_with("unknown thing")]:
        check_port(record)
        assert record.findings == []


def test_checking_twice_does_not_duplicate():
    record = port_with("Apache 2.4.49")
    check_ports([record])
    check_ports([record])
    assert len(record.findings) == 2


def test_findings_feed_the_scan_score():
    result = ScanResult(target="t", start_port=1, end_port=100)
    ftp = PortRecord(21, PortStatus.OPEN, version="vsFTPd 2.3.4")
    ssh = PortRecord(22, PortStatus.OPEN, version="OpenSSH 7.4p1")
    result.add_port(ftp)
    result.add_port(ssh)
    check_ports(result.ports)
    assert result.overall_risk == Severity.CRITICAL
    assert result.score == 10            # worst finding is Critical


# ---------- a broken file gives a clear error ----------
def write_file(content) -> Path:
    path = Path(tempfile.mkdtemp()) / "vulns.json"
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


GOOD = {"id": "CVE-2011-2523", "software": "vsFTPd", "severity": "Critical",
        "affected": [{"from": "2.3.4", "through": "2.3.4"}],
        "title": "t", "description": "d", "recommendation": "r"}


def test_custom_file_works():
    entries = load_known_vulnerabilities(write_file([GOOD]))
    assert entries[0].affects("2.3.4") and not entries[0].affects("2.3.5")


def test_broken_files_are_rejected():
    def without(key):
        return {k: v for k, v in GOOD.items() if k != key}
    bad_files = [
        "not json",
        {"id": "x"},                                                    # not a list
        [without("title")],                                             # missing field
        [{**GOOD, "id": "2011-2523"}],                                  # not a CVE id
        [{**GOOD, "severity": "Scary"}],
        [{**GOOD, "severity": "None"}],
        [{**GOOD, "affected": []}],                                     # no ranges
        [{**GOOD, "affected": [{}]}],                                   # empty range
        [{**GOOD, "affected": [{"before": "2", "through": "2"}]}],      # both bounds
        [{**GOOD, "affected": [{"from": "abc"}]}],                      # bad version
        [{**GOOD, "affected": [{"until": "2.0"}]}],                     # unknown key
        [GOOD, GOOD],                                                   # duplicate
    ]
    for content in bad_files:
        with pytest.raises(ValueError):
            load_known_vulnerabilities(write_file(content))
    with pytest.raises(ValueError):
        load_known_vulnerabilities(Path(tempfile.mkdtemp()) / "missing.json")