#!/usr/bin/env python3
"""Small HTTP forward proxy used only by the Linux package E2E test."""

import argparse
import select
import socket
import socketserver
import threading
import urllib.parse


def relay(left: socket.socket, right: socket.socket) -> None:
    sockets = [left, right]
    try:
        while True:
            readable, _, _ = select.select(sockets, [], [], 30)
            if not readable:
                return
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                destination = right if source is left else left
                destination.sendall(data)
    finally:
        left.close()
        right.close()


class ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        request = b""
        self.request.settimeout(30)
        while b"\r\n\r\n" not in request and len(request) < 65536:
            chunk = self.request.recv(4096)
            if not chunk:
                return
            request += chunk
        header, _, remaining = request.partition(b"\r\n\r\n")
        lines = header.split(b"\r\n")
        if not lines:
            return
        parts = lines[0].split()
        if len(parts) < 2:
            return
        method, target = parts[0].decode("ascii", "replace"), parts[1].decode(
            "ascii", "replace"
        )

        if method.upper() == "CONNECT":
            host, _, port_text = target.rpartition(":")
            port = int(port_text)
            upstream_request = b""
            response_header = b"HTTP/1.1 200 Connection Established\r\n\r\n"
        else:
            parsed = urllib.parse.urlsplit(target)
            if not parsed.hostname:
                return
            host = parsed.hostname
            port = parsed.port or 80
            path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
            rewritten = [f"{method} {path} {parts[2] if len(parts) > 2 else 'HTTP/1.1'}".encode()]
            for line in lines[1:]:
                if line.lower().startswith((b"proxy-connection:", b"connection:")):
                    continue
                rewritten.append(line)
            rewritten.append(b"Connection: close")
            upstream_request = b"\r\n".join(rewritten) + b"\r\n\r\n" + remaining
            response_header = b""

        upstream = socket.create_connection((host.strip("[]"), port), timeout=10)
        with self.server.log_lock:
            with open(self.server.log_path, "a", encoding="utf-8") as output:
                output.write(f"{method} {target}\n")
        if response_header:
            self.request.sendall(response_header)
        if upstream_request:
            upstream.sendall(upstream_request)
        relay(self.request, upstream)


class ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, handler, log_path):
        super().__init__(address, handler)
        self.log_path = log_path
        self.log_lock = threading.Lock()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1:19001")
    parser.add_argument("--log", required=True)
    args = parser.parse_args()
    host, port = args.listen.rsplit(":", 1)
    with ProxyServer((host, int(port)), ProxyHandler, args.log) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
