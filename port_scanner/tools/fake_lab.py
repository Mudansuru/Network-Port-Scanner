"""A harmless fake 'outdated server' for demos and testing.

It opens local ports that only PRETEND to be old or badly set up software, by
sending the same greeting lines the real software would send. Nothing here is
vulnerable or can be attacked, and it only listens on your own computer (127.0.0.1).

Run it in one terminal:      python tools/fake_lab.py
Scan it in another:          python -m core.runner 127.0.0.1 8000 9400
Stop it with Ctrl+C.
"""
import socket
import ssl
import tempfile
import threading
import time
from pathlib import Path

# A made-up, long-expired, self-signed certificate (for the 'expired certificate'
# demo on port 8443). The key protects nothing.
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


def speak_first(greeting):
    def handle(conn):
        try:
            conn.sendall(greeting)
        except OSError:
            pass
        conn.close()
    return handle


def web_server(reply):
    def handle(conn):
        conn.settimeout(3)
        try:
            conn.recv(1024)                     # web servers wait for a request
            conn.sendall(reply)
        except OSError:
            pass
        conn.close()
    return handle


def ftp_server(conn):
    """FTP that lets anyone log in as 'anonymous' (and does nothing else)."""
    conn.settimeout(3)
    try:
        conn.sendall(b"220 (vsFTPd 2.3.4)\r\n")
        for line in conn.makefile("rb"):
            command = line.decode("ascii", "ignore").strip().upper()
            if command.startswith("USER"):
                conn.sendall(b"331 Please specify the password.\r\n")
            elif command.startswith("PASS"):
                conn.sendall(b"230 Login successful.\r\n")
            elif command.startswith("QUIT"):
                conn.sendall(b"221 Goodbye.\r\n")
                break
            else:
                conn.sendall(b"502 Not implemented.\r\n")
    except OSError:
        pass
    conn.close()


def tls_server():
    folder = Path(tempfile.mkdtemp())
    (folder / "cert.pem").write_text(EXPIRED_CERT)
    (folder / "key.pem").write_text(EXPIRED_KEY)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")

    def handle(conn):
        conn.settimeout(3)
        try:
            context.wrap_socket(conn, server_side=True).close()
        except (ssl.SSLError, OSError):
            conn.close()
    return handle


MYSQL_GREETING = b"\x4a\x00\x00\x00\x0a5.5.20-log\x00\x08\x00\x00\x00abcdefgh\x00"

LAB = [
    (9021, "FTP    pretends to be vsFTPd 2.3.4, lets anyone log in",   ftp_server),
    (9022, "SSH    pretends to be OpenSSH 7.4p1",                      speak_first(b"SSH-2.0-OpenSSH_7.4p1\r\n")),
    (9080, "Web    pretends to be Apache 2.4.49",                      web_server(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n")),
    (9081, "Web    pretends to be nginx 1.18.0 (no known problems)",   web_server(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n")),
    (9306, "MySQL  pretends to be MySQL 5.5.20",                       speak_first(MYSQL_GREETING)),
    (8443, "HTTPS  has an expired, self-signed certificate",           tls_server()),
]


def serve(port, handler):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(50)

    def loop():
        while True:
            conn, _ = server.accept()
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


if __name__ == "__main__":
    for port, label, handler in LAB:
        try:
            serve(port, handler)
            print(f"port {port}: {label}")
        except OSError as error:
            print(f"port {port}: SKIPPED ({error}). Is something else using it?")
    print("\nFake lab running on 127.0.0.1. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopped.")