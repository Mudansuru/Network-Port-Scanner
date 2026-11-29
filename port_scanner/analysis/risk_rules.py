"""Risky-port rules: turns open ports into security findings.

The rules live in data/risky_ports.json (plain text, easy to read and edit).
Each rule says: if this port is open, add this finding with this severity.
Ratings assume the port could be reached by people you do not trust.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from core.models import Finding, PortRecord, ScanResult, Severity

DEFAULT_RULES_FILE = Path(__file__).resolve().parent.parent / "data" / "risky_ports.json"
SOURCE = "risky_port"

GENERAL_ADVICE = [
    "Close ports and turn off services you do not use.",
    "Use a firewall so that only the ports you need can be reached.",
    "Keep the operating system and all software up to date.",
    "Replace unprotected services (FTP, Telnet, HTTP) with protected ones (SFTP/SSH, HTTPS).",
    "Scan regularly, because new open ports can appear after changes.",
]

_REQUIRED = ("port", "service", "severity", "title", "description", "recommendation")
_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


@dataclass(frozen=True)
class RiskRule:
    port: int
    service: str
    severity: Severity
    title: str
    description: str
    recommendation: str


def load_risky_ports(path: str | Path | None = None) -> dict[int, RiskRule]:
    """Read the rules file. Raises ValueError with a clear message if it is broken."""
    path = Path(path) if path else DEFAULT_RULES_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"Risky-ports file not found: {path}") from None
    except json.JSONDecodeError as error:
        raise ValueError(f"Risky-ports file is not valid JSON: {error}") from None
    if not isinstance(data, list):
        raise ValueError("Risky-ports file must contain a list of rules.")

    rules: dict[int, RiskRule] = {}
    for number, entry in enumerate(data, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"Rule {number} is not an object.")
        missing = [key for key in _REQUIRED if key not in entry]
        if missing:
            raise ValueError(f"Rule {number} is missing: {', '.join(missing)}.")
        port = entry["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"Rule {number} has an invalid port: {port!r}.")
        if port in rules:
            raise ValueError(f"Port {port} appears twice in the risky-ports file.")
        severity_text = str(entry["severity"]).strip().upper()
        if severity_text not in _SEVERITIES:
            raise ValueError(f"Rule for port {port} has an invalid severity: {entry['severity']!r}.")
        rules[port] = RiskRule(
            port=port,
            service=str(entry["service"]),
            severity=Severity[severity_text],
            title=str(entry["title"]),
            description=str(entry["description"]),
            recommendation=str(entry["recommendation"]),
        )
    return rules


@lru_cache(maxsize=1)
def get_default_rules() -> dict[int, RiskRule]:
    """The built-in rules, loaded once."""
    return load_risky_ports()


def assess_port(record: PortRecord, rules: dict[int, RiskRule] | None = None) -> None:
    """Add a finding to an open port if its port number is on the risky list."""
    if not record.is_open:
        return
    rules = get_default_rules() if rules is None else rules
    rule = rules.get(record.port)
    if rule is None:
        return
    if any(f.source == SOURCE for f in record.findings):
        return                                   # already assessed
    record.add_finding(Finding(
        title=rule.title,
        severity=rule.severity,
        description=rule.description,
        recommendation=rule.recommendation,
        source=SOURCE,
    ))


def assess_ports(records: list[PortRecord], rules: dict[int, RiskRule] | None = None) -> None:
    for record in records:
        assess_port(record, rules)


def sorted_findings(result: ScanResult) -> list[tuple[PortRecord, Finding]]:
    """Every finding with its port, most serious first (then by port number)."""
    pairs = [(p, f) for p in result.open_ports for f in p.findings]
    pairs.sort(key=lambda pair: (-int(pair[1].severity), pair[0].port))
    return pairs


def overall_summary(result: ScanResult) -> str:
    """One or two plain sentences describing the result."""
    open_count = len(result.open_ports)
    if open_count == 0:
        return "No open ports were found in the range that was scanned."
    word = "port" if open_count == 1 else "ports"
    if not result.all_findings:
        return (f"{open_count} open {word} found, but none are on the risky-ports list. "
                "This does not guarantee the target is secure.")
    with_findings = sum(1 for p in result.open_ports if p.findings)
    return (f"Overall risk: {result.overall_risk.label} ({result.score}/10). "
            f"{open_count} open {word}, {with_findings} with security findings.")