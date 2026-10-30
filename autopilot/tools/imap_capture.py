#!/usr/bin/env python3
"""IMAP STARTTLS shim that captures WS02's NTLM authentication.

Run this on MAIL after stopping gromox-imap.service. WS02 periodically
connects to MAIL over IMAP and authenticates with NTLM; this listener speaks
just enough IMAP to reach the ``AUTHENTICATE NTLM`` exchange, then forwards the
Type 1 / Type 3 messages to the relay broker (imap_relay_broker.py), which
relays them to WS02's SMB service.

It reuses MAIL's own TLS certificate so the client accepts STARTTLS.

Environment:
    BROKER_HOST   address of the relay broker (default 10.10.17.145)
"""

import os
import socket
import ssl
import threading

BROKER = (os.environ.get("BROKER_HOST", "10.10.17.145"), 1144)
CERT = "/etc/grommunio-common/ssl/server-bundle.pem"
KEY = "/etc/grommunio-common/ssl/server.key"

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)


def readln(f):
    line = f.readline()
    if not line:
        raise EOFError
    return line.decode(errors="replace").rstrip("\r\n")


def relay(client, tag, initial=None):
    """Forward the NTLM Type 1 / Type 3 exchange to the broker."""
    client.sendall(b"+ \r\n")
    f = client.makefile("rb")

    first = initial if initial is not None else readln(f)
    while first in ("=", ""):
        first = readln(f)

    with socket.create_connection(BROKER, timeout=10) as broker:
        broker.sendall(b"TYPE1 " + first.encode() + b"\n")
        reply = broker.makefile("rb").readline().decode().strip()
        kind, challenge = reply.split(" ", 1)
        if kind != "CHAL":
            raise RuntimeError(reply)

        client.sendall(b"+ " + challenge.encode() + b"\r\n")
        third = readln(f)

        broker.sendall(b"TYPE3 " + third.encode() + b"\n")
        result = broker.makefile("rb").readline().decode().strip()
        print("relay result", result, flush=True)

        if result == "OK":
            client.sendall((tag + " OK AUTHENTICATE completed\r\n").encode())
        else:
            client.sendall((tag + " NO AUTHENTICATE failed\r\n").encode())


def handle(conn, addr):
    c = conn
    try:
        print("client", addr, flush=True)
        c.sendall(b"* OK grommunio IMAP ready\r\n")
        f = c.makefile("rb")

        while True:
            line = readln(f)
            print("line", line[:180], flush=True)
            parts = line.split()
            if not parts:
                continue

            tag = parts[0]
            cmd = parts[1].upper() if len(parts) > 1 else ""

            if cmd == "CAPABILITY":
                c.sendall(
                    b"* CAPABILITY IMAP4rev1 STARTTLS AUTH=NTLM SASL-IR\r\n"
                    + (tag + " OK CAPABILITY completed\r\n").encode()
                )
            elif cmd == "STARTTLS":
                c.sendall((tag + " OK Begin TLS negotiation now\r\n").encode())
                c = ctx.wrap_socket(c, server_side=True)
                f = c.makefile("rb")
            elif cmd == "AUTHENTICATE" and len(parts) >= 3 and parts[2].upper() == "NTLM":
                initial = parts[3] if len(parts) > 3 else None
                relay(c, tag, initial)
                return
            elif cmd == "LOGOUT":
                c.sendall(
                    b"* BYE logging out\r\n"
                    + (tag + " OK LOGOUT completed\r\n").encode()
                )
                return
            elif cmd == "NOOP":
                c.sendall((tag + " OK NOOP completed\r\n").encode())
            else:
                c.sendall((tag + " BAD unsupported\r\n").encode())
    except Exception as e:
        print("client error", repr(e), flush=True)
    finally:
        try:
            c.close()
        except Exception:
            pass


def main():
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", 143))
        s.listen()
        print("IMAP capture on 143", flush=True)
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
