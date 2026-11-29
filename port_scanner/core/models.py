"""Data models for the port scanner.

Every part of the program (scanner, analysis, GUI, reports) shares these
three classes, so they are kept small and simple:

    Finding     - one security problem or note about a port
    PortRecord  - everything we know about one scanned port
    ScanResult  - the whole scan: target, time, all port records, totals
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, IntEnum


class PortStatus(str, Enum):
    OPEN = "open"
    CLOSED = "closed"            # connection was refused
    NO_RESPONSE = "no response"  # timed out (often a firewall)


class Severity(IntEnum):
    """How serious a finding is. Higher number = more serious."""
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()


# Points for each severity. The overall score starts from the worst finding's
# points; see ScanResult.score for how extra findings are added.
SEVERITY_POINTS = {
    Severity.NONE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 6,
    Severity.CRITICAL: 10,
}
MAX_SCORE = 10
EXTRA_FINDING_POINTS = 1    # added for each finding beyond the worst one...
MAX_EXTRA_POINTS = 2        # ...but never more than this much in total


@dataclass
class Finding:
    """One problem (or note) found on a port."""
    title: str                    # short name, e.g. "FTP sends data unprotected"
    severity: Severity
    description: str              # what the problem is, in plain language
    recommendation: str           # what to do about it
    source: str = "risky_port"    # "risky_port", "known_vulnerability" or "check"
    cve_id: str | None = None     # only for known-vulnerability findings

    @property
    def points(self) -> int:
        return SEVERITY_POINTS[self.severity]

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity.label,
            "description": self.description,
            "recommendation": self.recommendation,
            "source": self.source,
            "cve_id": self.cve_id,
        }


@dataclass
class PortRecord:
    """Everything we know about one port."""
    port: int
    status: PortStatus
    service: str = "unknown"      # e.g. "SSH"
    banner: str | None = None     # raw "hello" message, if we got one
    version: str | None = None    # e.g. "OpenSSH 7.4"
    findings: list[Finding] = field(default_factory=list)

    @property
    def is_open(self) -> bool:
        return self.status == PortStatus.OPEN

    @property
    def risk(self) -> Severity:
        """Risk rating = the most serious finding on this port.

        Calculated on demand, so it can never go out of date when
        findings are added later.
        """
        if not self.findings:
            return Severity.NONE
        return max(f.severity for f in self.findings)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def to_dict(self) -> dict:
        return {
            "port": self.port,
            "status": self.status.value,
            "service": self.service,
            "banner": self.banner,
            "version": self.version,
            "risk": self.risk.label,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanResult:
    """The full result of one scan."""
    target: str                   # what the user typed (IP or name)
    start_port: int
    end_port: int
    resolved_ip: str | None = None
    started_at: datetime = field(default_factory=datetime.now)
    finished_at: datetime | None = None
    ports: list[PortRecord] = field(default_factory=list)

    # --- filled in as the scan runs -------------------------------------
    def add_port(self, record: PortRecord) -> None:
        self.ports.append(record)

    def finish(self) -> None:
        self.finished_at = datetime.now()
        self.ports.sort(key=lambda p: p.port)

    # --- handy totals ----------------------------------------------------
    @property
    def duration_seconds(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def total_scanned(self) -> int:
        return len(self.ports)

    @property
    def open_ports(self) -> list[PortRecord]:
        return [p for p in self.ports if p.is_open]

    @property
    def closed_count(self) -> int:
        return sum(1 for p in self.ports if p.status == PortStatus.CLOSED)

    @property
    def no_response_count(self) -> int:
        return sum(1 for p in self.ports if p.status == PortStatus.NO_RESPONSE)

    @property
    def all_findings(self) -> list[Finding]:
        return [f for p in self.open_ports for f in p.findings]

    # --- risk scoring ----------------------------------------------------
    @property
    def score(self) -> int:
        """Overall score from 0 to 10.

        Start with the points of the worst finding, then add 1 for each
        other finding (at most +2). Only a Critical finding can reach 10.
        Example: one High (6) plus two Lows = 8.
        """
        findings = self.all_findings
        if not findings:
            return 0
        worst = max(f.points for f in findings)
        extra = min(len(findings) - 1, MAX_EXTRA_POINTS) * EXTRA_FINDING_POINTS
        return min(worst + extra, MAX_SCORE)

    @property
    def overall_risk(self) -> Severity:
        """Overall rating = the most serious finding anywhere."""
        findings = self.all_findings
        if not findings:
            return Severity.NONE
        return max(f.severity for f in findings)

    # --- saving ----------------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "port_range": [self.start_port, self.end_port],
            "started_at": self.started_at.isoformat(timespec="seconds"),
            "finished_at": (self.finished_at.isoformat(timespec="seconds")
                            if self.finished_at else None),
            "duration_seconds": self.duration_seconds,
            "summary": {
                "total_scanned": self.total_scanned,
                "open": len(self.open_ports),
                "closed": self.closed_count,
                "no_response": self.no_response_count,
                "score": self.score,
                "overall_risk": self.overall_risk.label,
            },
            "ports": [p.to_dict() for p in self.ports],
        }