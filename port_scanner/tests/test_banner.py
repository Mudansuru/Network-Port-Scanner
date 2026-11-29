import socket
import threading

from core.banner import (clean_banner, grab_banner, identify_ports,
                         parse_version)
from core.models import PortRecord, PortStatus


# ---------- reading answers (no network needed) ----------
def test_ssh_versions():
    assert parse_version(b"SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n") == "OpenSSH 7.4p1"
    assert parse_version(b"SSH-2.0-dropbear_2019.78\r\n") == "dropbear 2019.78"


def test_ftp_versions():
    assert parse_version(b"220 (vsFTPd 2.3.4)\r\n") == "vsFTPd 2.3.4"
    assert parse_version(b"220 ProFTPD 1.3.5 Server (Debian) [::ffff:10.0.0.1]\r\n") == "ProFTPD 1.3.5"
    assert parse_version(b"220 Welcome to Pure-FTPd\r\n") == "Pure-FTPd"


def test_mail_versions():
    assert parse_version(b"220 mail.example.com ESMTP Postfix (Ubuntu)\r\n") == "Postfix"
    assert parse_version(b"220 host ESMTP Exim 4.94 Mon, 01 Jan\r\n") == "Exim 4.94"


def test_web_server_versions():
    assert parse_version(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n") == "Apache 2.4.49"
    assert parse_version(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n\r\n") == "nginx 1.18.0"
    assert parse_version(b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n") == "Microsoft-IIS 10.0"
    assert parse_version(b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n") == "nginx"   # version hidden


def test_server_names_with_several_words_are_kept_whole():
    raw = b"HTTP/1.1 200 OK\r\nServer: Intel(R) Active Management Technology 11.8.50\r\n\r\n"
    assert parse_version(raw) == "Intel(R) Active Management Technology 11.8.50"


def test_banner_with_product_then_version_word():
    raw = b"220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP\r\n"
    assert parse_version(raw) == "VMware Authentication Daemon 1.10"
    # a bare "Version 6.4" inside brackets must still not count as a product
    assert parse_version(b"220 FTP server (Version 6.4/OpenBSD) ready.\r\n") is None


def test_web_response_without_server_line_has_no_version():
    # must NOT turn "HTTP/1.1" into a fake product version
    assert parse_version(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n") is None


def test_mysql_and_mariadb():
    mysql = b"\x4a\x00\x00\x00\x0a5.7.30-0ubuntu0.18.04.1\x00\x08\x00\x00\x00abcdefgh\x00"
    assert parse_version(mysql) == "MySQL 5.7.30"
    assert clean_banner(mysql) == "MySQL server 5.7.30-0ubuntu0.18.04.1"
    maria = b"\x4a\x00\x00\x00\x0a5.5.5-10.3.22-MariaDB-0ubuntu0\x00\x08\x00\x00\x00abcdefgh\x00"
    assert parse_version(maria) == "MariaDB 10.3.22"


def test_unreadable_answers_give_no_version():
    for raw in [None, b"", b"\xff\xfd\x18\xff\xfd\x20", b"hello there\r\n", b"220 ready\r\n"]:
        assert parse_version(raw) is None


def test_clean_banner():
    assert clean_banner(None) is None
    assert clean_banner(b"\xff\xfd\x18") is None                       # telnet noise
    assert clean_banner(b"SSH-2.0-OpenSSH_7.4\x00\x01\r\nmore\r\n") == "SSH-2.0-OpenSSH_7.4"
    assert clean_banner(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n") == \
        "HTTP/1.1 200 OK | Server: nginx/1.18.0"
    assert len(clean_banner(b"A" * 1000)) == 200


# ---------- talking to real (local) servers ----------
def start_server(handler):
    """Tiny one-connection server on a free local port. Returns the port."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(4)
            with conn:
                handler(conn)
        except OSError:
            pass
        finally:
            srv.close()

    threading.Thread(target=run, daemon=True).start()
    return port


def speaks_first(payload):
    return lambda conn: conn.sendall(payload)


def web_server(conn):
    conn.recv(1024)     # wait for the request, then answer it
    conn.sendall(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n")


def silent_server(conn):
    try:
        conn.recv(1024)
        conn.recv(1024)     # reads and never replies
    except OSError:
        pass


def test_grab_from_server_that_speaks_first():
    port = start_server(speaks_first(b"SSH-2.0-OpenSSH_7.4p1 Debian-10\r\n"))
    raw = grab_banner("127.0.0.1", port, timeout=2)
    assert parse_version(raw) == "OpenSSH 7.4p1"


def test_grab_from_web_server_on_unusual_port():
    port = start_server(web_server)      # silent until asked -> scanner sends HEAD
    raw = grab_banner("127.0.0.1", port, timeout=2)
    assert parse_version(raw) == "Apache 2.4.49"


def test_silent_server_gives_nothing_and_does_not_hang():
    port = start_server(silent_server)
    assert grab_banner("127.0.0.1", port, timeout=0.5) is None


def test_closed_port_gives_nothing():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert grab_banner("127.0.0.1", port, timeout=4) is None


def test_identify_ports_only_touches_open_ports():
    ssh_port = start_server(speaks_first(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu\r\n"))
    ftp_port = start_server(speaks_first(b"220 (vsFTPd 2.3.4)\r\n"))
    records = [
        PortRecord(ssh_port, PortStatus.OPEN),
        PortRecord(ftp_port, PortStatus.OPEN),
        PortRecord(1, PortStatus.CLOSED),
        PortRecord(2, PortStatus.NO_RESPONSE),
    ]
    identify_ports("127.0.0.1", records, timeout=2)
    assert records[0].version == "OpenSSH 8.9p1"
    assert records[0].banner == "SSH-2.0-OpenSSH_8.9p1 Ubuntu"
    assert records[1].version == "vsFTPd 2.3.4"
    assert records[2].version is None and records[2].banner is None
    assert records[3].version is None and records[3].banner is None