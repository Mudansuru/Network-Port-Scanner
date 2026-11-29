import json
import tempfile
from pathlib import Path

import pytest

from analysis.risk_rules import (GENERAL_ADVICE, assess_port, assess_ports,
                                 get_default_rules, load_risky_ports,
                                 overall_summary, sorted_findings)
from core.models import (Finding, PortRecord, PortStatus, ScanResult,
                         Severity)
from core.services import get_service_name


def make_scan(*records):
    result = ScanResult(target="t", start_port=1, end_port=65535)
    for r in records:
        result.add_port(r)
    result.finish()
    return result


# ---------- the built-in rules file ----------
def test_builtin_rules_load_and_are_complete():
    rules = get_default_rules()
    assert len(rules) >= 25
    for port, rule in rules.items():
        assert rule.port == port
        assert rule.severity != Severity.NONE
        assert rule.title and rule.description and rule.recommendation


def test_service_names_match_the_service_list():
    for port, rule in get_default_rules().items():
        assert rule.service == get_service_name(port), port


def test_key_ratings():
    rules = get_default_rules()
    assert rules[23].severity == Severity.CRITICAL      # Telnet
    assert rules[6379].severity == Severity.CRITICAL    # Redis
    assert rules[445].severity == Severity.HIGH         # SMB
    assert rules[3389].severity == Severity.HIGH        # RDP
    assert rules[22].severity == Severity.LOW           # SSH
    assert 443 not in rules                             # HTTPS is fine by itself


# ---------- assessing ports ----------
def test_open_risky_port_gets_a_finding():
    p = PortRecord(21, PortStatus.OPEN, service="FTP")
    assess_port(p)
    assert len(p.findings) == 1
    f = p.findings[0]
    assert f.severity == Severity.HIGH and f.source == "risky_port"
    assert f.recommendation
    assert p.risk == Severity.HIGH


def test_closed_and_unlisted_ports_get_nothing():
    closed = PortRecord(23, PortStatus.CLOSED)
    silent = PortRecord(23, PortStatus.NO_RESPONSE)
    unlisted = PortRecord(54321, PortStatus.OPEN)
    assess_ports([closed, silent, unlisted])
    assert closed.findings == [] and silent.findings == [] and unlisted.findings == []


def test_assessing_twice_does_not_duplicate():
    p = PortRecord(445, PortStatus.OPEN)
    assess_port(p)
    assess_port(p)
    assert len(p.findings) == 1


def test_existing_findings_are_kept():
    p = PortRecord(22, PortStatus.OPEN)
    p.add_finding(Finding("Old SSH", Severity.CRITICAL, "d", "r", source="known_vulnerability"))
    assess_port(p)
    assert len(p.findings) == 2
    assert p.risk == Severity.CRITICAL


def test_scan_rating_and_score_from_rules():
    result = make_scan(PortRecord(21, PortStatus.OPEN), PortRecord(22, PortStatus.OPEN),
                       PortRecord(80, PortStatus.CLOSED))
    assess_ports(result.ports)
    assert result.overall_risk == Severity.HIGH
    assert result.score == 7            # High (6) + 1 for the other finding


# ---------- summary and ordering ----------
def test_sorted_findings_most_serious_first():
    result = make_scan(PortRecord(22, PortStatus.OPEN), PortRecord(23, PortStatus.OPEN),
                       PortRecord(21, PortStatus.OPEN))
    assess_ports(result.ports)
    order = [(p.port, f.severity) for p, f in sorted_findings(result)]
    assert order == [(23, Severity.CRITICAL), (21, Severity.HIGH), (22, Severity.LOW)]


def test_overall_summary_wording():
    assert "No open ports" in overall_summary(make_scan(PortRecord(1, PortStatus.CLOSED)))

    quiet = make_scan(PortRecord(54321, PortStatus.OPEN))
    text = overall_summary(quiet)
    assert "1 open port " in text and "none are on the risky-ports list" in text

    risky = make_scan(PortRecord(445, PortStatus.OPEN), PortRecord(54321, PortStatus.OPEN))
    assess_ports(risky.ports)
    assert overall_summary(risky) == \
        "Overall risk: High (6/10). 2 open ports, 1 with security findings."


def test_general_advice_exists():
    assert len(GENERAL_ADVICE) >= 4 and all(GENERAL_ADVICE)


# ---------- a broken rules file gives a clear error ----------
def write_rules(content) -> Path:
    path = Path(tempfile.mkdtemp()) / "rules.json"
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


GOOD = {"port": 21, "service": "FTP", "severity": "High", "title": "t",
        "description": "d", "recommendation": "r"}


def test_custom_rules_file_works():
    rules = load_risky_ports(write_rules([GOOD]))
    assert rules[21].severity == Severity.HIGH


def test_broken_rules_files_are_rejected():
    bad_files = [
        "not json at all",
        {"port": 21},                                    # not a list
        [{**GOOD, "severity": "Scary"}],                 # unknown severity
        [{**GOOD, "severity": "None"}],                  # None is not allowed
        [{k: v for k, v in GOOD.items() if k != "title"}],   # missing field
        [{**GOOD, "port": 0}],                           # bad port
        [{**GOOD, "port": "21"}],                        # port as text
        [GOOD, GOOD],                                    # duplicate port
    ]
    for content in bad_files:
        with pytest.raises(ValueError):
            load_risky_ports(write_rules(content))
    with pytest.raises(ValueError):
        load_risky_ports(Path(tempfile.mkdtemp()) / "missing.json")