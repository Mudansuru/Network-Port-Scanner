"""Extra safety checks. All of them are read-only.

  1. Unprotected services   - spots FTP / POP3 / IMAP / HTTP from what the
                              service says, even on unusual port numbers.
  2. Anonymous FTP          - tries ONE login as 'anonymous'. It does not list,
                              read, or change any files, and never guesses passwords.
  3. TLS certificate        - on encrypted ports: expired, expires soon, not valid
                              yet, self-signed, and old encryption (TLS 1.0/1.1).

A check that cannot get an answer (timeout, not the expected service...) quietly
adds nothing. One failing check never stops the scan.
"""
from __future__ import annotations

import ftplib
import socket
import ssl
import threading
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from analysis.cve_match import split_product_version
from core.banner import HTTPS_PORTS, TLS_PORTS
from core.models import Finding, PortRecord, Severity

SOURCE = "check"
CHECK_TIMEOUT = 3.0
TLS_CHECK_PORTS = frozenset(HTTPS_PORTS | TLS_PORTS | {636})   # 443 465 636 993 995 8443
EXPIRES_SOON_DAYS = 30


def _has_finding(record: PortRecord, title: str) -> bool:
    return any(f.source == SOURCE and f.title == title for f in record.findings)


# ---------------------------------------------------------------------------
# 1. Unprotected services (detected from the greeting, not the port number)
# ---------------------------------------------------------------------------
_FTP_PRODUCTS = {"vsftpd", "proftpd", "pure-ftpd", "filezilla server"}

_PLAINTEXT = {
    "ftp": (Severity.HIGH, "FTP sends passwords in plain text",
            "Anyone watching the network can read the login details.",
            "Use SFTP (file transfer over SSH) instead, or turn FTP off if you do not need it."),
    "pop3": (Severity.MEDIUM, "Email login without encryption",
             "Passwords and emails are sent in plain text.",
             "Use the encrypted version (POP3S, port 995) or turn this off."),
    "imap": (Severity.MEDIUM, "Email login without encryption",
             "Passwords and emails are sent in plain text.",
             "Use the encrypted version (IMAPS, port 993) or turn this off."),
    "http": (Severity.LOW, "Website without encryption",
             "Anything sent to this website, including logins, can be read on the way.",
             "Redirect visitors to HTTPS and use a valid certificate."),
}


def detect_plaintext_protocol(record: PortRecord) -> str | None:
    """'ftp', 'pop3', 'imap' or 'http' if the greeting shows an unprotected service."""
    if record.port in TLS_CHECK_PORTS:       # these ports are encrypted by design
        return None
    banner = (record.banner or "").strip()
    if banner.upper().startswith("HTTP/"):
        return "http"
    if banner.startswith("+OK"):
        return "pop3"
    if banner.startswith("* OK"):
        return "imap"
    if banner.startswith("220"):
        parts = split_product_version(record.version)
        product = (parts[0] if parts else record.version or "").lower()
        if product in _FTP_PRODUCTS or "FTP" in banner.upper():
            return "ftp"
    return None


def check_plaintext_service(record: PortRecord) -> None:
    if not record.is_open:
        return
    if any(f.source == "risky_port" for f in record.findings):
        return                                # the port-number rule already warns about it
    protocol = detect_plaintext_protocol(record)
    if protocol is None:
        return
    severity, title, description, recommendation = _PLAINTEXT[protocol]
    if _has_finding(record, title):
        return
    record.add_finding(Finding(
        title=title, severity=severity,
        description=f"{description} This was recognised from what the service said, not from its port number.",
        recommendation=recommendation, source=SOURCE))


# ---------------------------------------------------------------------------
# 2. Anonymous FTP login
# ---------------------------------------------------------------------------
ANON_FTP_TITLE = "FTP allows login without a password (anonymous)"


def check_anonymous_ftp(ip: str, record: PortRecord, timeout: float = CHECK_TIMEOUT) -> None:
    if not record.is_open or record.port in TLS_CHECK_PORTS:
        return
    if not (record.port == 21 or detect_plaintext_protocol(record) == "ftp"):
        return
    if _has_finding(record, ANON_FTP_TITLE):
        return
    ftp = ftplib.FTP()
    try:
        ftp.connect(ip, record.port, timeout=timeout)
        ftp.login()                      # user 'anonymous', no real password
    except (ftplib.Error, OSError, EOFError):
        ftp.close()
        return
    try:
        ftp.quit()
    except (ftplib.Error, OSError, EOFError):
        ftp.close()
    record.add_finding(Finding(
        title=ANON_FTP_TITLE, severity=Severity.MEDIUM,
        description=("Anyone on the network can log in to this FTP server without an account. "
                     "That is fine for a public download site, but dangerous if the server holds "
                     "private files or lets visitors upload."),
        recommendation="Turn off anonymous login unless you are sure it is needed, and never allow anonymous uploads.",
        source=SOURCE))


# ---------------------------------------------------------------------------
# 3. TLS certificate and protocol checks
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CertInfo:
    not_before: datetime      # UTC, no timezone attached
    not_after: datetime
    self_signed: bool         # issuer and subject are identical


def _read_element(data: bytes, pos: int) -> tuple[int, int, int]:
    """Read one DER element: returns (tag, value_start, value_end)."""
    if pos + 2 > len(data):
        raise ValueError("certificate is cut short")
    tag, length = data[pos], data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("certificate has a bad length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise ValueError("certificate is cut short")
    return tag, pos, pos + length


def _read_time(data: bytes, pos: int) -> tuple[datetime, int]:
    tag, start, end = _read_element(data, pos)
    text = data[start:end].decode("ascii")
    if tag == 0x17:                                   # UTCTime: YYMMDDHHMMSSZ
        year = int(text[:2])
        text = f"{1900 + year if year >= 50 else 2000 + year:04d}{text[2:]}"
    elif tag != 0x18:                                 # GeneralizedTime: YYYYMMDDHHMMSSZ
        raise ValueError("unexpected date format in certificate")
    return datetime.strptime(text, "%Y%m%d%H%M%SZ"), end


def parse_certificate(der: bytes) -> CertInfo:
    """Read the validity dates and self-signed status from a DER certificate.

    Uses only the standard library, so it also works for certificates that are
    NOT trusted (which is exactly what the ssl module refuses to show).
    Raises ValueError if the bytes are not a readable certificate.
    """
    try:
        _, cert_start, _ = _read_element(der, 0)              # Certificate
        _, pos, _ = _read_element(der, cert_start)            # TBSCertificate
        tag, _, end = _read_element(der, pos)
        if tag == 0xA0:                                       # optional version
            pos = end
        _, _, pos = _read_element(der, pos)                   # serial number
        _, _, pos = _read_element(der, pos)                   # signature algorithm
        issuer_start = pos
        _, _, pos = _read_element(der, pos)                   # issuer
        issuer = der[issuer_start:pos]
        _, validity_start, pos = _read_element(der, pos)      # validity
        not_before, next_pos = _read_time(der, validity_start)
        not_after, _ = _read_time(der, next_pos)
        subject_start = pos
        _, _, subject_end = _read_element(der, pos)           # subject
        return CertInfo(not_before, not_after, issuer == der[subject_start:subject_end])
    except (ValueError, IndexError, UnicodeDecodeError) as error:
        raise ValueError(f"not a readable certificate: {error}") from None


def certificate_findings(info: CertInfo, now: datetime | None = None) -> list[Finding]:
    """Turn certificate facts into findings. `now` (UTC) can be given for testing."""
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    findings = []

    def add(severity, title, description, recommendation):
        findings.append(Finding(title, severity, description, recommendation, source=SOURCE))

    renew = "Replace it with a new certificate, and set a reminder before the next expiry date."
    if now > info.not_after:
        add(Severity.MEDIUM, "TLS certificate has expired",
            f"The certificate expired on {info.not_after:%Y-%m-%d}. Browsers and programs will warn "
            "people or refuse to connect.", renew)
    elif info.not_after - now <= timedelta(days=EXPIRES_SOON_DAYS):
        days = max((info.not_after - now).days, 0)
        add(Severity.LOW, "TLS certificate expires soon",
            f"The certificate expires on {info.not_after:%Y-%m-%d} (in {days} days).", renew)
    if now < info.not_before:
        add(Severity.LOW, "TLS certificate is not valid yet",
            f"The certificate only becomes valid on {info.not_before:%Y-%m-%d}. Check the clock "
            "on the server.", "Fix the server's date and time, or install the correct certificate.")
    if info.self_signed:
        add(Severity.LOW, "Self-signed TLS certificate",
            "The certificate was not issued by a trusted authority, so browsers show a warning and "
            "users cannot be sure they reach the real server.",
            "Use a certificate from a trusted authority (free ones are available), or install "
            "your own authority's certificate on the computers that should trust it.")
    return findings


def _client_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False        # we are inspecting the certificate,
    context.verify_mode = ssl.CERT_NONE   # not deciding whether to trust it
    return context


def fetch_certificate(ip: str, port: int, timeout: float = CHECK_TIMEOUT):
    """Connect with TLS. Returns (certificate_bytes, 'TLSv1.3') or None."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as plain:
            with _client_context().wrap_socket(plain) as tls:
                return tls.getpeercert(binary_form=True), tls.version()
    except (OSError, ValueError):
        return None


def accepts_old_tls(ip: str, port: int, timeout: float = CHECK_TIMEOUT) -> bool:
    """True only if the server completes a handshake using TLS 1.0 or 1.1.

    If our own system cannot speak those old versions, or anything goes wrong,
    the answer is False: we only report what we could actually prove.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context = _client_context()
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1_1
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
        with socket.create_connection((ip, port), timeout=timeout) as plain:
            with context.wrap_socket(plain):
                return True
    except (OSError, ValueError, AttributeError):
        return False


OLD_TLS_TITLE = "Server accepts outdated encryption (TLS 1.0 / 1.1)"


def check_tls(ip: str, record: PortRecord, timeout: float = CHECK_TIMEOUT,
              tls_ports=TLS_CHECK_PORTS) -> None:
    if not record.is_open or record.port not in tls_ports:
        return
    fetched = fetch_certificate(ip, record.port, timeout)
    if fetched is None:
        return                                # not TLS, or handshake refused
    der, version = fetched
    try:
        findings = certificate_findings(parse_certificate(der))
    except ValueError:
        findings = []
    for finding in findings:
        if not _has_finding(record, finding.title):
            record.add_finding(finding)
    if (version in ("SSLv3", "TLSv1", "TLSv1.1") or accepts_old_tls(ip, record.port, timeout)) \
            and not _has_finding(record, OLD_TLS_TITLE):
        record.add_finding(Finding(
            OLD_TLS_TITLE, Severity.MEDIUM,
            "TLS 1.0 and 1.1 are old versions with known weaknesses, and modern browsers no longer use them.",
            "Allow only TLS 1.2 and TLS 1.3 in the server's settings.", source=SOURCE))


# ---------------------------------------------------------------------------
# Run everything
# ---------------------------------------------------------------------------
def run_safety_checks(ip: str, records: list[PortRecord], timeout: float = CHECK_TIMEOUT,
                      workers: int = 10, stop_event: threading.Event | None = None) -> None:
    """Run all checks on every open port (a few ports at the same time)."""
    open_records = [r for r in records if r.is_open]
    if not open_records:
        return
    stop_event = stop_event or threading.Event()

    def work(record: PortRecord) -> None:
        steps = (
            lambda: check_plaintext_service(record),
            lambda: check_anonymous_ftp(ip, record, timeout),
            lambda: check_tls(ip, record, timeout),
        )
        for step in steps:
            if stop_event.is_set():
                return
            try:
                step()
            except Exception:            # one broken check must never stop the scan
                pass

    with ThreadPoolExecutor(max_workers=min(workers, len(open_records))) as pool:
        list(pool.map(work, open_records))