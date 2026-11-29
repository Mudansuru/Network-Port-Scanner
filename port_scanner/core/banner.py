"""Banner grabbing: ask open ports what software is running on them.

Many services introduce themselves as soon as you connect (SSH, FTP, mail,
MySQL). Web servers stay silent until asked, so for those we send one small,
harmless request (HEAD /) and read the "Server:" line of the answer.

Nothing here changes anything on the target. It only connects and reads.
"""
from __future__ import annotations

import re
import socket
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor

from core.models import PortRecord

DEFAULT_TIMEOUT = 2.0     # seconds to wait for an answer
PASSIVE_WAIT = 1.0        # how long to listen for a "hello" before trying a web request
MAX_BYTES = 4096
MAX_BANNER_LENGTH = 200

HTTP_PORTS = {80, 8000, 8008, 8080, 8888}   # web servers: ask them directly
HTTPS_PORTS = {443, 8443}                   # web servers behind encryption
TLS_PORTS = {465, 993, 995}                 # encrypted mail ports: server speaks first


# ---------------------------------------------------------------------------
# 1. Getting the raw answer
# ---------------------------------------------------------------------------
def _read(sock, wait: float, until_headers_end: bool = False) -> bytes:
    """Read what the server sends. Stops on timeout, close, or size limit."""
    sock.settimeout(wait)
    data = b""
    try:
        while len(data) < MAX_BYTES:
            chunk = sock.recv(MAX_BYTES - len(data))
            if not chunk:
                break
            data += chunk
            if not until_headers_end or b"\r\n\r\n" in data:
                break
    except TimeoutError:
        pass            # nothing (more) to read - keep what we have
    return data


def _http_probe(sock, host: str, wait: float) -> bytes:
    request = (f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
               "User-Agent: port-scanner\r\nConnection: close\r\n\r\n")
    sock.settimeout(wait)
    sock.sendall(request.encode("ascii", errors="ignore"))
    return _read(sock, wait, until_headers_end=True)


def grab_banner(ip: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> bytes | None:
    """Connect to an open port and return the raw bytes it tells us (or None)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as plain:
            sock = plain
            if port in HTTPS_PORTS or port in TLS_PORTS:
                context = ssl.create_default_context()
                context.check_hostname = False      # we only want to read the
                context.verify_mode = ssl.CERT_NONE  # banner, not judge the certificate
                sock = context.wrap_socket(plain)

            if port in HTTP_PORTS or port in HTTPS_PORTS:
                data = _http_probe(sock, ip, timeout)
            else:
                data = _read(sock, min(timeout, PASSIVE_WAIT))       # listen first
                if not data and port not in TLS_PORTS:
                    data = _http_probe(sock, ip, timeout)            # maybe a web server
            return data or None
    except (OSError, ValueError):   # refused, reset, TLS failure, etc.
        return None


# ---------------------------------------------------------------------------
# 2. Understanding the answer
# ---------------------------------------------------------------------------
_KNOWN_PRODUCTS = {
    "vsftpd": "vsFTPd", "proftpd": "ProFTPD", "pure-ftpd": "Pure-FTPd",
    "filezilla server": "FileZilla Server", "exim": "Exim", "sendmail": "Sendmail",
    "postfix": "Postfix", "opensmtpd": "OpenSMTPD", "dovecot": "Dovecot",
}
_PRODUCT_RE = re.compile(
    r"\b(" + "|".join(re.escape(n) for n in _KNOWN_PRODUCTS) + r")\b"
    r"(?:[\s/]+v?(\d+(?:\.\d+)+\w*))?", re.IGNORECASE)
_NOT_A_PRODUCT = {"version", "server", "service", "ready", "welcome", "release", "protocol"}


def _ascii(raw: bytes) -> str:
    return raw.decode("ascii", errors="ignore")


def _header(text: str, name: str) -> str | None:
    match = re.search(rf"(?im)^{name}:[ \t]*(.+?)\s*$", text)
    return match.group(1) if match else None


def _name_version(value: str) -> str | None:
    """Turn a Server: line into 'Software version'.

    'Apache/2.4.49 (Unix)'  -> 'Apache 2.4.49'
    'nginx'                 -> 'nginx'
    'Intel(R) Active Management Technology 11.8' -> kept whole (no slash to split on)
    """
    value = value.strip()
    match = re.match(r"([A-Za-z][\w.\-]*)/v?(\d[\w.\-]*)", value)
    if match:
        return f"{match.group(1)} {match.group(2)}"
    return value[:80] or None


def _parse_mysql(raw: bytes):
    """MySQL/MariaDB send a binary greeting. Returns (product, version, full) or None."""
    if len(raw) > 10 and raw[3] == 0 and raw[4] == 10:
        full = raw[5:].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        match = re.match(r"(?:5\.5\.5-)?(\d+\.\d+\.\d+)", full)
        if match:
            product = "MariaDB" if "mariadb" in full.lower() else "MySQL"
            return product, match.group(1), full
    return None


def parse_version(raw: bytes | None) -> str | None:
    """Work out 'Software version' from a raw answer, e.g. 'OpenSSH 7.4p1'."""
    if not raw:
        return None

    mysql = _parse_mysql(raw)
    if mysql:
        return f"{mysql[0]} {mysql[1]}"

    text = _ascii(raw)

    if text.startswith("HTTP/"):                     # web server: use the Server: line
        server = _header(text, "server")
        return _name_version(server) if server else None

    ssh = re.match(r"SSH-\d+(?:\.\d+)*-(\S+)", text)  # SSH-2.0-OpenSSH_7.4p1 Debian
    if ssh:
        return ssh.group(1).replace("_", " ", 1)

    head = text[:500]
    product = _PRODUCT_RE.search(head)               # FTP / mail servers
    if product:
        name = _KNOWN_PRODUCTS[product.group(1).lower()]
        return f"{name} {product.group(2)}" if product.group(2) else name

    first_line = next((l for l in text.splitlines() if l.strip()), "")
    named = re.match(                                 # "220 VMware ... Daemon Version 1.10: ..."
        r"\d{3}[ -]([A-Za-z][\w\- ]{2,60}?) [Vv]ersion:? ?v?(\d+(?:\.\d+)+)", first_line)
    if named:
        return f"{named.group(1)} {named.group(2)}"
    for match in re.finditer(                         # last resort: "name/1.2.3"
            r"([A-Za-z][A-Za-z0-9\-]{2,})[/ _]v?(\d+\.\d+(?:\.\d+)*\w*)", first_line):
        if match.group(1).lower() not in _NOT_A_PRODUCT:
            return f"{match.group(1)} {match.group(2)}"
    return None


def clean_banner(raw: bytes | None) -> str | None:
    """A short, safe-to-display version of the raw answer."""
    if not raw:
        return None

    mysql = _parse_mysql(raw)
    if mysql:
        return f"{mysql[0]} server {mysql[2]}"[:MAX_BANNER_LENGTH]

    text = _ascii(raw)
    if text.startswith("HTTP/"):
        server = _header(text, "server")
        summary = text.splitlines()[0] + (f" | Server: {server}" if server else "")
    else:
        summary = next((l for l in text.splitlines() if l.strip()), "")

    summary = "".join(c for c in summary if 32 <= ord(c) < 127).strip()
    return summary[:MAX_BANNER_LENGTH] or None


# ---------------------------------------------------------------------------
# 3. Putting it on port records
# ---------------------------------------------------------------------------
def identify_port(ip: str, record: PortRecord, timeout: float = DEFAULT_TIMEOUT) -> None:
    """Fill in banner and version on one port record."""
    raw = grab_banner(ip, record.port, timeout)
    record.banner = clean_banner(raw)
    record.version = parse_version(raw)


def identify_ports(
    ip: str,
    records: list[PortRecord],
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = 20,
    stop_event: threading.Event | None = None,
) -> None:
    """Fill in banner and version on every OPEN port (other ports are left alone)."""
    open_records = [r for r in records if r.is_open]
    if not open_records:
        return
    stop_event = stop_event or threading.Event()

    def work(record: PortRecord) -> None:
        if not stop_event.is_set():
            identify_port(ip, record, timeout)

    with ThreadPoolExecutor(max_workers=min(workers, len(open_records))) as pool:
        list(pool.map(work, open_records))