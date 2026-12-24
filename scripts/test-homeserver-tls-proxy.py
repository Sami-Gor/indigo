#!/usr/bin/env python3
"""Minimal TLS-terminating TCP proxy for the Indigo local test homeserver.

The guest only ever sees `https://<server_name>/...` (SNI and certificate
validation use <server_name>). `tools/net_relay.py` maps that name to
127.0.0.1:<tls-port> on this host; this proxy terminates TLS with the locally
generated certificate (SAN DNS:<server_name>) and forwards the plain HTTP
bytes to the homeserver, which listens on 127.0.0.1:<http-port>.

Synapse and Conduit both run plain HTTP behind this proxy, so the same cert
guidance applies to either implementation. Nothing about a request (headers,
paths, bodies, tokens, passwords) is logged: only startup and generic socket
errors go to stderr. The script never reads credentials.

Python 3.9+; standard library only.
"""
import argparse
import os
import signal
import socket
import ssl
import sys
import threading


def log(message):
    print("tls-proxy: " + message, file=sys.stderr, flush=True)


def pipe(src, dst):
    """Copy bytes one way until EOF, then half-close the destination."""
    try:
        while True:
            data = src.recv(16384)
            if not data:
                break
            dst.sendall(data)
    except (OSError, ValueError):
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client, context, upstream_host, upstream_port):
    tls = None
    upstream = None
    try:
        tls = context.wrap_socket(client, server_side=True)
        upstream = socket.create_connection((upstream_host, upstream_port), timeout=10)
        upstream.settimeout(None)
        tls.settimeout(None)
        a = threading.Thread(target=pipe, args=(tls, upstream), daemon=True)
        b = threading.Thread(target=pipe, args=(upstream, tls), daemon=True)
        a.start()
        b.start()
        a.join()
        b.join()
    except (OSError, ssl.SSLError) as exc:
        # Generic class/message only: never log request bytes or peer payloads.
        log("connection closed: " + type(exc).__name__)
    finally:
        for sock in (tls, upstream, client):
            try:
                if sock is not None:
                    sock.close()
            except OSError:
                pass


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=8448)
    parser.add_argument("--upstream-host", default="127.0.0.1")
    parser.add_argument("--upstream-port", type=int, default=8008)
    parser.add_argument("--cert", required=True, help="server certificate PEM (SAN DNS:<server-name>)")
    parser.add_argument("--key", required=True, help="server private key PEM (mode 0600)")
    parser.add_argument("--server-name", default="", help="only used in the startup log line")
    args = parser.parse_args()

    if not (1 <= args.listen_port <= 65535 and 1 <= args.upstream_port <= 65535):
        parser.error("ports must be 1..65535")
    if args.listen_host != "127.0.0.1":
        log("warning: listening on a non-loopback address; this proxy is for throwaway tests only")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=args.cert, keyfile=args.key)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.listen_host, args.listen_port))
    listener.listen(64)

    stopping = threading.Event()

    def stop(_signum, _frame):
        stopping.set()
        try:
            listener.close()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    label = (" (" + args.server_name + ")") if args.server_name else ""
    log(
        "listening on %s:%d -> %s:%d%s; TLS terminated, request data not logged"
        % (args.listen_host, args.listen_port, args.upstream_host, args.upstream_port, label)
    )

    while not stopping.is_set():
        try:
            client, _ = listener.accept()
        except OSError:
            if stopping.is_set():
                break
            continue
        threading.Thread(
            target=handle,
            args=(client, context, args.upstream_host, args.upstream_port),
            daemon=True,
        ).start()
    return 0


if __name__ == "__main__":
    sys.exit(main())
