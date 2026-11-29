"""Port number -> service name, plus the list used for the quick scan."""
from __future__ import annotations

import socket

# One list that does two jobs: names the service for a port number,
# and (its keys) is the list of ports checked by the "quick scan".
COMMON_SERVICES: dict[int, str] = {
    20: "FTP (data)",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    135: "MS RPC",
    139: "NetBIOS",
    143: "IMAP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP (submission)",
    623: "IPMI / Intel AMT",
    631: "IPP (printing)",
    993: "IMAPS",
    995: "POP3S",
    1433: "MS SQL Server",
    1521: "Oracle DB",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    6379: "Redis",
    8080: "HTTP (alternate)",
    8443: "HTTPS (alternate)",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

QUICK_SCAN_PORTS: list[int] = sorted(COMMON_SERVICES)


def get_service_name(port: int) -> str:
    """Return the service name for a port, or 'unknown'."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:  # fall back to the operating system's own list
        return socket.getservbyport(port, "tcp").upper()
    except (OSError, OverflowError):
        return "unknown"