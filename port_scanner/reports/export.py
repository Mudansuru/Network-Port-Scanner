"""Saving a scan result as a CSV file (for Excel) or a JSON file (for programs).

Both files contain the OPEN ports only (closed ports are just counted).
"""
from __future__ import annotations

import csv
import json
import re
from datetime import datetime
from pathlib import Path

from core.models import ScanResult

TOOL_NAME = "Network Port Scanner and Security Assessment Tool"

# Shown at the end of every report so nobody over-trusts the results.
NOTES = [
    "Known-problem matches are based only on the software version the service reported. Some "
    "vendors fix problems without changing the version number, so treat each match as "
    "'may be affected' and confirm it.",
    "Only open TCP ports in the scanned range were assessed. Closed or filtered ports, UDP "
    "ports, and ports outside the range were not checked.",
    "A scan of your own computer (127.0.0.1) shows what is listening, not what other computers "
    "can reach. Your firewall settings decide that.",
    "Risk ratings assume the port can be reached by people you do not trust. This report is not "
    "a guarantee that the target is secure.",
    "Only scan systems that you own or have permission to test.",
]

CSV_COLUMNS = ["Port", "Service", "Software / version", "Risk", "Number of findings", "Findings"]


def _safe_cell(value) -> str:
    """Stop Excel from running a cell as a formula.

    Software names come from the scanned server, which we do not control. A name
    like '=cmd|...' would run when the CSV is opened, so such cells get a leading '.
    """
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def default_filename(result: ScanResult, extension: str) -> str:
    """e.g. scan_scanme.nmap.org_2026-11-24_1530.pdf"""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", result.target).strip("._") or "scan"
    return f"scan_{safe}_{result.started_at:%Y-%m-%d_%H%M}.{extension.lstrip('.')}"


def export_csv(result: ScanResult, path, stopped: bool = False) -> None:
    """One row per open port. Opens correctly in Excel."""
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle, lineterminator="\r\n")
        writer.writerow(CSV_COLUMNS)
        for p in result.open_ports:
            if stopped:                                     # checks never ran
                risk, count, findings = "Not checked", "", ""
            else:
                risk, count = p.risk.label, len(p.findings)
                findings = "; ".join(f"[{f.severity.label}] {f.title}" for f in p.findings)
            writer.writerow([_safe_cell(x) for x in (p.port, p.service, p.version, risk, count, findings)])


def export_dict(result: ScanResult, stopped: bool = False) -> dict:
    """Everything worth keeping, ready to be written as JSON."""
    data = result.to_dict()
    data.pop("ports")
    if stopped:
        data["summary"]["score"] = None
        data["summary"]["overall_risk"] = None
    return {
        "tool": TOOL_NAME,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "scan_complete": not stopped,
        **data,
        "open_ports": [p.to_dict() for p in result.open_ports],
        "notes": NOTES,
    }


def export_json(result: ScanResult, path, stopped: bool = False) -> None:
    Path(path).write_text(json.dumps(export_dict(result, stopped), indent=2), encoding="utf-8")