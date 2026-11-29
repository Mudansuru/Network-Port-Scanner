"""Known-problems check: compares software versions to a list of known weaknesses.

The list lives in data/known_vulnerabilities.json. Each entry names a piece of
software, the versions that are affected, and how serious the problem is.

IMPORTANT: this works only from the version the service reports. Some vendors
(Debian, Ubuntu, Red Hat...) fix problems without changing the version number,
so a match means "may be affected", never "is definitely affected".
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from core.models import Finding, PortRecord, Severity

DEFAULT_FILE = Path(__file__).resolve().parent.parent / "data" / "known_vulnerabilities.json"
SOURCE = "known_vulnerability"
VERSION_CAVEAT = (
    "This match is based only on the version the service reported. Some vendors fix "
    "problems without changing the version number, so check with your software provider "
    "or update to be sure."
)

_REQUIRED = ("id", "software", "affected", "severity", "title", "description", "recommendation")
_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
_PRE_RELEASE = ("rc", "alpha", "beta", "pre", "dev", "snapshot")


# ---------------------------------------------------------------------------
# Comparing versions
# ---------------------------------------------------------------------------
def _natural(text: str) -> tuple:
    return tuple((0, int(t)) if t.isdigit() else (1, t) for t in re.findall(r"\d+|[a-z]+", text))


def version_key(text: str):
    """Turn '7.4p1' / '1.3.3c' / '2.4.49' into something that can be compared.

    Rules: the dotted numbers decide first (2.4 equals 2.4.0). If they tie, a
    pre-release suffix (rc, beta...) is older, no suffix is next, and a letter
    suffix (a, c, p1...) is newer. Distro revisions like '-0ubuntu1' are ignored.
    Returns None if the text does not start with a number.
    """
    match = re.match(r"^v?(\d+(?:\.\d+)*)(.*)$", (text or "").strip(), re.IGNORECASE)
    if not match:
        return None
    numbers = tuple(int(n) for n in match.group(1).split("."))
    suffix = match.group(2).strip().lower().lstrip("-.+~_ ")
    if not suffix or suffix[0].isdigit():
        return numbers, 0, ()
    if suffix.startswith(_PRE_RELEASE):
        return numbers, -1, _natural(suffix)
    return numbers, 1, _natural(suffix)


def compare_versions(a: str, b: str) -> int | None:
    """-1 if a is older than b, 0 if equal, 1 if newer. None if either is unreadable."""
    ka, kb = version_key(a), version_key(b)
    if ka is None or kb is None:
        return None
    size = max(len(ka[0]), len(kb[0]))
    pad = lambda nums: nums + (0,) * (size - len(nums))
    ta, tb = (pad(ka[0]), ka[1], ka[2]), (pad(kb[0]), kb[1], kb[2])
    return (ta > tb) - (ta < tb)


def split_product_version(text: str | None) -> tuple[str, str] | None:
    """'OpenSSH 7.4p1' -> ('OpenSSH', '7.4p1'). None if there is no version number."""
    match = re.match(r"^(.*\S)\s+(\d\S*)$", (text or "").strip())
    return (match.group(1), match.group(2)) if match else None


# ---------------------------------------------------------------------------
# The list of known problems
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class VersionRange:
    """from_version (included), before (excluded), through (included). All optional."""
    from_version: str | None = None
    before: str | None = None
    through: str | None = None

    def contains(self, version: str) -> bool:
        if self.from_version is not None:
            c = compare_versions(version, self.from_version)
            if c is None or c < 0:
                return False
        if self.before is not None:
            c = compare_versions(version, self.before)
            if c is None or c >= 0:
                return False
        if self.through is not None:
            c = compare_versions(version, self.through)
            if c is None or c > 0:
                return False
        return True


@dataclass(frozen=True)
class KnownVulnerability:
    id: str
    software: str
    ranges: tuple[VersionRange, ...]
    severity: Severity
    title: str
    description: str
    recommendation: str

    def affects(self, version: str) -> bool:
        return any(r.contains(version) for r in self.ranges)


def _parse_range(raw, label: str) -> VersionRange:
    if not isinstance(raw, dict) or not raw:
        raise ValueError(f"{label}: each affected range must be an object with from/before/through.")
    unknown = set(raw) - {"from", "before", "through"}
    if unknown:
        raise ValueError(f"{label}: unknown range key(s): {', '.join(sorted(unknown))}.")
    if "before" in raw and "through" in raw:
        raise ValueError(f"{label}: a range cannot have both 'before' and 'through'.")
    if "before" not in raw and "through" not in raw and "from" not in raw:
        raise ValueError(f"{label}: a range needs at least one bound.")
    for key, value in raw.items():
        if not isinstance(value, str) or version_key(value) is None:
            raise ValueError(f"{label}: '{key}' is not a valid version: {value!r}.")
    return VersionRange(raw.get("from"), raw.get("before"), raw.get("through"))


def load_known_vulnerabilities(path: str | Path | None = None) -> list[KnownVulnerability]:
    """Read the known-problems file. Raises ValueError with a clear message if it is broken."""
    path = Path(path) if path else DEFAULT_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"Known-problems file not found: {path}") from None
    except json.JSONDecodeError as error:
        raise ValueError(f"Known-problems file is not valid JSON: {error}") from None
    if not isinstance(data, list):
        raise ValueError("Known-problems file must contain a list of entries.")

    entries, seen = [], set()
    for number, item in enumerate(data, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"Entry {number} is not an object.")
        missing = [k for k in _REQUIRED if k not in item]
        if missing:
            raise ValueError(f"Entry {number} is missing: {', '.join(missing)}.")
        label = f"Entry {number} ({item['id']})"
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(item["id"])):
            raise ValueError(f"{label}: the id is not a CVE number.")
        severity_text = str(item["severity"]).strip().upper()
        if severity_text not in _SEVERITIES:
            raise ValueError(f"{label}: invalid severity {item['severity']!r}.")
        if not isinstance(item["affected"], list) or not item["affected"]:
            raise ValueError(f"{label}: 'affected' must be a non-empty list.")
        key = (item["id"], str(item["software"]).lower())
        if key in seen:
            raise ValueError(f"{label}: appears twice for the same software.")
        seen.add(key)
        entries.append(KnownVulnerability(
            id=item["id"],
            software=str(item["software"]),
            ranges=tuple(_parse_range(r, label) for r in item["affected"]),
            severity=Severity[severity_text],
            title=str(item["title"]),
            description=str(item["description"]),
            recommendation=str(item["recommendation"]),
        ))
    return entries


@lru_cache(maxsize=1)
def get_default_vulnerabilities() -> list[KnownVulnerability]:
    return load_known_vulnerabilities()


# ---------------------------------------------------------------------------
# Checking ports
# ---------------------------------------------------------------------------
def check_port(record: PortRecord, vulnerabilities: list[KnownVulnerability] | None = None) -> None:
    """Add a finding for every known problem that may affect this port's software."""
    if not record.is_open or not record.version:
        return
    parts = split_product_version(record.version)
    if parts is None:
        return                                   # e.g. "nginx" with no version number
    product, version = parts
    vulnerabilities = get_default_vulnerabilities() if vulnerabilities is None else vulnerabilities
    already = {f.cve_id for f in record.findings if f.cve_id}
    for vuln in vulnerabilities:
        if vuln.software.lower() != product.lower() or vuln.id in already:
            continue
        if vuln.affects(version):
            record.add_finding(Finding(
                title=f"{vuln.title} ({vuln.id})",
                severity=vuln.severity,
                description=f"{vuln.description} {VERSION_CAVEAT}",
                recommendation=vuln.recommendation,
                source=SOURCE,
                cve_id=vuln.id,
            ))


def check_ports(records: list[PortRecord], vulnerabilities: list[KnownVulnerability] | None = None) -> None:
    for record in records:
        check_port(record, vulnerabilities)