import socket
import ssl
import tempfile
import threading
from datetime import datetime
from pathlib import Path

import pytest

from analysis.checks import (ANON_FTP_TITLE, OLD_TLS_TITLE, CertInfo,
                             accepts_old_tls, certificate_findings,
                             check_anonymous_ftp, check_plaintext_service,
                             check_tls, detect_plaintext_protocol,
                             fetch_certificate, parse_certificate,
                             run_safety_checks)
from core.models import Finding, PortRecord, PortStatus, Severity

# ---------------------------------------------------------------------------
# Test certificates (made once, only for these tests; the keys protect nothing).
#   VALID   : self-signed, valid 2024-01-01 to 2099-01-01
#   EXPIRED : self-signed, valid 2019-01-01 to 2020-01-01
#   ISSUED  : signed by a different issuer ("Test CA"), valid 2024 to 2099
# ---------------------------------------------------------------------------
VALID_CERT = """-----BEGIN CERTIFICATE-----
MIIBWTCCAQCgAwIBAgIUcLhJ8ekANlIms/R2ImbbqWbg7NswCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRcG9ydC1zY2FubmVyLXRlc3QwIBcNMjQwMTAxMDAwMDAwWhgP
MjA5OTAxMDEwMDAwMDBaMBwxGjAYBgNVBAMMEXBvcnQtc2Nhbm5lci10ZXN0MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+jR5q3NbxwWYjSW2jcZZBjMX+JMtkEiB
QsEiSgRlWuaTkpxRG6DXa224+mo0e3PcGWF2hNC7qtHhQNL4UzwFR6MeMBwwGgYD
VR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAoGCCqGSM49BAMCA0cAMEQCIB4KsWyv
8rPFY3kSdqzlcoYBw9v0LMgwIIkAIGsWs6vaAiBYH4+cQbH8t4Ac9PzEHnLlW5ct
tOJr+EbGLZYbkn/grw==
-----END CERTIFICATE-----
"""

VALID_KEY = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdKgDwbn71D3UhnVz
kcWOKnQ5c9ISIacF7Ej284rAWsShRANCAAT6NHmrc1vHBZiNJbaNxlkGMxf4ky2Q
SIFCwSJKBGVa5pOSnFEboNdrbbj6ajR7c9wZYXaE0Luq0eFA0vhTPAVH
-----END PRIVATE KEY-----
"""

EXPIRED_CERT = """-----BEGIN CERTIFICATE-----
MIIBTTCB9KADAgECAhRHvCqBU1Y5gjX66lag8h2Yaf6pnzAKBggqhkjOPQQDAjAX
MRUwEwYDVQQDDAxleHBpcmVkLnRlc3QwHhcNMTkwMTAxMDAwMDAwWhcNMjAwMTAx
MDAwMDAwWjAXMRUwEwYDVQQDDAxleHBpcmVkLnRlc3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAATg3GFGQivRGzqIUc0CzbRBTEZhHrmhGDXouXtgzmMdruesoXQP
dWtYCvPIZ1zJ4eNk9UgUA65Fnvvfw7B1xigvox4wHDAaBgNVHREEEzARgglsb2Nh
bGhvc3SHBH8AAAEwCgYIKoZIzj0EAwIDSAAwRQIhAMFDl/a6S5ySlRMmvMfgnyh5
GYkqPCPl5q3NWYxGerY3AiBz3tnmCoQP1H9Pd7fhYbR7pIIDatnbzjOQu6dFmM96
Dw==
-----END CERTIFICATE-----
"""

EXPIRED_KEY = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgl+YYKdTRan1BL7Xg
bJpZrYz4yT398LftBRnUFSO+A5uhRANCAATg3GFGQivRGzqIUc0CzbRBTEZhHrmh
GDXouXtgzmMdruesoXQPdWtYCvPIZ1zJ4eNk9UgUA65Fnvvfw7B1xigv
-----END PRIVATE KEY-----
"""

CA_ISSUED_CERT = """-----BEGIN CERTIFICATE-----
MIIBRjCB7qADAgECAhQHCckt0T2UvB+gU7t2fOlBOGMnDzAKBggqhkjOPQQDAjAS
MRAwDgYDVQQDDAdUZXN0IENBMCAXDTI0MDEwMTAwMDAwMFoYDzIwOTkwMTAxMDAw
MDAwWjAUMRIwEAYDVQQDDAlsZWFmLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAAR4q9zs2w03wH2E8K/Y32Vutr3uZfQI97hEROQToXFrASa0yDSenUFomeYI
UE0EO+61JbC5qnBSbNVWBv99absaox4wHDAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwCgYIKoZIzj0EAwIDRwAwRAIgPTbrNbRO3bMvVVVYBTxQuNKOBYJ+ydvd
YFcAFO3weP0CIEIFlno3p8GuOLj0gCc9SUq1+nqavBOFlAj7vtEb/cyF
-----END CERTIFICATE-----
"""



def der(pem: str) -> bytes:
    return ssl.PEM_cert_to_DER_cert(pem)


def open_record(port=1, banner=None, version=None):
    return PortRecord(port=port, status=PortStatus.OPEN, banner=banner, version=version)


def titles(record):
    return [f.title for f in record.findings]


# ---------- reading certificates ----------
def test_parse_certificate_dates_and_self_signed():
    valid = parse_certificate(der(VALID_CERT))
    assert valid.not_before == datetime(2024, 1, 1)
    assert valid.not_after == datetime(2099, 1, 1)           # a 4-digit-year date format
    assert valid.self_signed is True

    expired = parse_certificate(der(EXPIRED_CERT))
    assert expired.not_before == datetime(2019, 1, 1)
    assert expired.not_after == datetime(2020, 1, 1)         # a 2-digit-year date format
    assert expired.self_signed is True

    assert parse_certificate(der(CA_ISSUED_CERT)).self_signed is False


def test_unreadable_certificates_are_rejected():
    good = der(VALID_CERT)
    for bad in [b"", b"hello", b"\x30\x03\x01\x01\x01", good[:40], good[:-20]]:
        with pytest.raises(ValueError):
            parse_certificate(bad)


# ---------- certificate findings (the clock is given, so results never change) ----------
def test_expired_certificate():
    found = certificate_findings(parse_certificate(der(EXPIRED_CERT)), now=datetime(2026, 1, 1))
    assert [f.title for f in found] == ["TLS certificate has expired", "Self-signed TLS certificate"]
    assert found[0].severity == Severity.MEDIUM and "2020-01-01" in found[0].description


def test_good_certificate_from_an_authority_has_no_findings():
    assert certificate_findings(parse_certificate(der(CA_ISSUED_CERT)), now=datetime(2030, 1, 1)) == []


def test_self_signed_certificate():
    found = certificate_findings(parse_certificate(der(VALID_CERT)), now=datetime(2030, 1, 1))
    assert [f.title for f in found] == ["Self-signed TLS certificate"]
    assert found[0].severity == Severity.LOW


def test_expires_soon_and_not_valid_yet():
    issued = parse_certificate(der(CA_ISSUED_CERT))
    soon = certificate_findings(issued, now=datetime(2098, 12, 20))
    assert [f.title for f in soon] == ["TLS certificate expires soon"]
    assert "12 days" in soon[0].description
    early = certificate_findings(issued, now=datetime(2023, 6, 1))
    assert [f.title for f in early] == ["TLS certificate is not valid yet"]


# ---------- unprotected services ----------
def test_detect_plaintext_protocols():
    assert detect_plaintext_protocol(open_record(9021, "220 (vsFTPd 2.3.4)", "vsFTPd 2.3.4")) == "ftp"
    assert detect_plaintext_protocol(open_record(2121, "220 Welcome to my FTP server")) == "ftp"
    assert detect_plaintext_protocol(open_record(9110, "+OK Dovecot ready.")) == "pop3"
    assert detect_plaintext_protocol(open_record(9143, "* OK Dovecot ready.")) == "imap"
    assert detect_plaintext_protocol(open_record(9080, "HTTP/1.1 200 OK | Server: nginx/1.18.0")) == "http"
    assert detect_plaintext_protocol(open_record(25, "220 mail.example.com ESMTP Postfix")) is None
    assert detect_plaintext_protocol(open_record(22, "SSH-2.0-OpenSSH_8.9")) is None
    assert detect_plaintext_protocol(open_record(9000)) is None
    # encrypted-by-design ports are never called unprotected
    assert detect_plaintext_protocol(open_record(443, "HTTP/1.1 200 OK")) is None
    assert detect_plaintext_protocol(open_record(993, "* OK Dovecot ready.")) is None


def test_plaintext_finding_and_severity():
    ftp = open_record(9021, "220 (vsFTPd 2.3.4)", "vsFTPd 2.3.4")
    web = open_record(9080, "HTTP/1.1 200 OK")
    check_plaintext_service(ftp)
    check_plaintext_service(web)
    assert ftp.findings[0].severity == Severity.HIGH and ftp.findings[0].source == "check"
    assert web.findings[0].severity == Severity.LOW
    check_plaintext_service(ftp)                              # twice: no duplicate
    assert len(ftp.findings) == 1


def test_plaintext_skipped_when_port_rule_already_warned():
    record = open_record(21, "220 (vsFTPd 2.3.4)")
    record.add_finding(Finding("FTP sends passwords in plain text", Severity.HIGH, "d", "r",
                               source="risky_port"))
    check_plaintext_service(record)
    assert len(record.findings) == 1


def test_plaintext_ignores_closed_ports():
    record = PortRecord(9021, PortStatus.CLOSED, banner="220 (vsFTPd 2.3.4)")
    check_plaintext_service(record)
    assert record.findings == []


# ---------- local fake servers ----------
def serve_forever(handler):
    """Tiny server on a free local port, handles many connections. Returns the port."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(20)

    def loop():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return server.getsockname()[1]


def ftp_handler(accept_anonymous, greeting=b"220 (vsFTPd 2.3.4)\r\n"):
    def handle(conn):
        conn.settimeout(3)
        try:
            conn.sendall(greeting)
            for line in conn.makefile("rb"):
                command = line.decode("ascii", "ignore").strip().upper()
                if command.startswith("USER"):
                    conn.sendall(b"331 Please specify the password.\r\n")
                elif command.startswith("PASS"):
                    conn.sendall(b"230 Login successful.\r\n" if accept_anonymous
                                 else b"530 Login incorrect.\r\n")
                elif command.startswith("QUIT"):
                    conn.sendall(b"221 Goodbye.\r\n")
                    break
                else:
                    conn.sendall(b"502 Not implemented.\r\n")
        except OSError:
            pass
        finally:
            conn.close()
    return handle


def tls_handler(cert, key):
    folder = Path(tempfile.mkdtemp())
    (folder / "c.pem").write_text(cert)
    (folder / "k.pem").write_text(key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "c.pem", folder / "k.pem")

    def handle(conn):
        conn.settimeout(3)
        try:
            context.wrap_socket(conn, server_side=True).close()
        except (ssl.SSLError, OSError):
            conn.close()
    return handle


def silent_handler(conn):
    conn.settimeout(3)
    try:
        conn.recv(1024)
    except OSError:
        pass
    conn.close()


# ---------- anonymous FTP ----------
def test_anonymous_ftp_found():
    port = serve_forever(ftp_handler(accept_anonymous=True))
    record = open_record(port, "220 (vsFTPd 2.3.4)", "vsFTPd 2.3.4")
    check_anonymous_ftp("127.0.0.1", record, timeout=3)
    assert titles(record) == [ANON_FTP_TITLE]
    assert record.findings[0].severity == Severity.MEDIUM
    check_anonymous_ftp("127.0.0.1", record, timeout=3)       # twice: no duplicate
    assert len(record.findings) == 1


def test_anonymous_ftp_refused_gives_nothing():
    port = serve_forever(ftp_handler(accept_anonymous=False))
    record = open_record(port, "220 (vsFTPd 2.3.4)", "vsFTPd 2.3.4")
    check_anonymous_ftp("127.0.0.1", record, timeout=3)
    assert record.findings == []


def test_anonymous_ftp_only_tries_ftp_services():
    port = serve_forever(ftp_handler(accept_anonymous=True))
    not_ftp = open_record(port, "SSH-2.0-OpenSSH_8.9")        # a login would work, but it is not FTP
    closed = PortRecord(port, PortStatus.CLOSED, banner="220 (vsFTPd 2.3.4)")
    check_anonymous_ftp("127.0.0.1", not_ftp, timeout=3)
    check_anonymous_ftp("127.0.0.1", closed, timeout=3)
    assert not_ftp.findings == [] and closed.findings == []


def test_anonymous_ftp_survives_a_server_that_hangs_up():
    port = serve_forever(lambda conn: conn.close())
    record = open_record(port, "220 (vsFTPd 2.3.4)")
    check_anonymous_ftp("127.0.0.1", record, timeout=2)
    assert record.findings == []


# ---------- TLS (live, on this computer) ----------
def test_fetch_certificate_and_version():
    port = serve_forever(tls_handler(VALID_CERT, VALID_KEY))
    der_bytes, version = fetch_certificate("127.0.0.1", port, timeout=3)
    assert parse_certificate(der_bytes).not_after == datetime(2099, 1, 1)
    assert version in ("TLSv1.2", "TLSv1.3")


def test_tls_check_on_self_signed_server():
    port = serve_forever(tls_handler(VALID_CERT, VALID_KEY))
    record = open_record(port)
    check_tls("127.0.0.1", record, timeout=3, tls_ports={port})
    assert titles(record) == ["Self-signed TLS certificate"]   # valid dates, modern TLS only
    check_tls("127.0.0.1", record, timeout=3, tls_ports={port})
    assert len(record.findings) == 1                           # no duplicates


def test_tls_check_on_expired_server():
    port = serve_forever(tls_handler(EXPIRED_CERT, EXPIRED_KEY))
    record = open_record(port)
    check_tls("127.0.0.1", record, timeout=3, tls_ports={port})
    assert "TLS certificate has expired" in titles(record)


def test_tls_check_ignores_other_ports_and_non_tls_servers():
    tls_port = serve_forever(tls_handler(VALID_CERT, VALID_KEY))
    plain_port = serve_forever(silent_handler)
    not_listed = open_record(tls_port)
    check_tls("127.0.0.1", not_listed, timeout=3)               # port is not on the TLS list
    plain = open_record(plain_port)
    check_tls("127.0.0.1", plain, timeout=2, tls_ports={plain_port})
    assert not_listed.findings == [] and plain.findings == []
    assert fetch_certificate("127.0.0.1", plain_port, timeout=2) is None


def test_modern_server_does_not_accept_old_tls():
    port = serve_forever(tls_handler(VALID_CERT, VALID_KEY))
    assert accepts_old_tls("127.0.0.1", port, timeout=3) is False
    assert OLD_TLS_TITLE not in titles(open_record(port))


# ---------- running everything ----------
def test_run_safety_checks_on_a_scan():
    ftp_port = serve_forever(ftp_handler(accept_anonymous=True))
    web_port = serve_forever(silent_handler)
    records = [
        open_record(ftp_port, "220 (vsFTPd 2.3.4)", "vsFTPd 2.3.4"),
        open_record(web_port, "HTTP/1.1 200 OK | Server: nginx/1.18.0"),
        PortRecord(1, PortStatus.CLOSED),
    ]
    run_safety_checks("127.0.0.1", records, timeout=3)
    assert "FTP sends passwords in plain text" in titles(records[0])
    assert ANON_FTP_TITLE in titles(records[0])
    assert titles(records[1]) == ["Website without encryption"]
    assert records[2].findings == []


def test_stop_event_skips_the_checks():
    port = serve_forever(ftp_handler(accept_anonymous=True))
    records = [open_record(port, "220 (vsFTPd 2.3.4)")]
    stop = threading.Event()
    stop.set()
    run_safety_checks("127.0.0.1", records, timeout=3, stop_event=stop)
    assert records[0].findings == []