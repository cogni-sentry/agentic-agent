#!/usr/bin/env python3
"""Minimal CONNECT proxy used by the isolated macOS proxy-path E2E test."""

import argparse
import json
import select
import signal
import socket
import socketserver


def split_authority(authority, default_port=443):
    authority = authority.strip()
    if authority.startswith("["):
        host, separator, tail = authority[1:].partition("]")
        if not separator or not tail.startswith(":"):
            raise ValueError("invalid IPv6 CONNECT target")
        return host, int(tail[1:])
    host, separator, port = authority.rpartition(":")
    if not separator:
        return authority, default_port
    return host, int(port)


class ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, log_path):
        self.log_path = log_path
        super().__init__(address, ProxyHandler)


class ProxyHandler(socketserver.StreamRequestHandler):
    def handle(self):
        first = self.rfile.peek(1)
        if first and first[0] == 0x05:
            self.handle_socks5()
            return
        request_line = self.rfile.readline(8192)
        if not request_line:
            return
        headers = []
        while True:
            line = self.rfile.readline(65536)
            if not line or line in (b"\r\n", b"\n"):
                break
            headers.append(line)
            if len(headers) > 100:
                self.wfile.write(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                return
        fields = request_line.decode("latin-1").strip().split()
        if len(fields) < 2 or fields[0].upper() != "CONNECT":
            self.wfile.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            return
        try:
            target_host, target_port = split_authority(fields[1])
        except (TypeError, ValueError):
            self.wfile.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        peer_host, peer_port = self.client_address[:2]
        record = {
            "event": "connect",
            "target": f"{target_host}:{target_port}",
            "peer_host": peer_host,
            "peer_port": int(peer_port),
        }
        self.log(record)
        try:
            upstream = socket.create_connection((target_host, target_port), timeout=10)
        except OSError as error:
            self.log({**record, "event": "upstream_error", "error": str(error)})
            self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        self.log({**record, "event": "upstream_open"})
        upstream.settimeout(None)
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        self.tunnel(upstream)

    def read_exact(self, size):
        chunks = []
        remaining = size
        while remaining:
            chunk = self.rfile.read(remaining)
            if not chunk:
                raise EOFError("unexpected end of SOCKS5 handshake")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def handle_socks5(self):
        try:
            greeting = self.read_exact(2)
            methods = self.read_exact(greeting[1]) if greeting[1] else b""
            if greeting[0] != 0x05 or 0x00 not in methods:
                self.wfile.write(b"\x05\xff")
                self.wfile.flush()
                return
            self.wfile.write(b"\x05\x00")
            self.wfile.flush()
            header = self.read_exact(4)
            if header[0] != 0x05 or header[1] != 0x01 or header[2] != 0:
                self.wfile.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                self.wfile.flush()
                return
            address_type = header[3]
            if address_type == 0x01:
                target_host = socket.inet_ntop(socket.AF_INET, self.read_exact(4))
            elif address_type == 0x03:
                length = self.read_exact(1)[0]
                target_host = self.read_exact(length).decode("idna")
            elif address_type == 0x04:
                target_host = socket.inet_ntop(socket.AF_INET6, self.read_exact(16))
            else:
                raise ValueError("unsupported SOCKS5 address type")
            target_port = int.from_bytes(self.read_exact(2), "big")
        except (EOFError, OSError, UnicodeError, ValueError):
            return
        peer_host, peer_port = self.client_address[:2]
        record = {
            "event": "connect",
            "protocol": "socks5",
            "target": f"{target_host}:{target_port}",
            "peer_host": peer_host,
            "peer_port": int(peer_port),
        }
        self.log(record)
        try:
            upstream = socket.create_connection((target_host, target_port), timeout=10)
        except OSError as error:
            self.log({**record, "event": "upstream_error", "error": str(error)})
            self.wfile.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            self.wfile.flush()
            return
        self.log({**record, "event": "upstream_open"})
        upstream.settimeout(None)
        self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        self.wfile.flush()
        self.tunnel(upstream)

    def log(self, record):
        with open(self.server.log_path, "a", encoding="utf-8") as output:
            output.write(json.dumps(record, sort_keys=True) + "\n")
            output.flush()

    def tunnel(self, upstream):
        sockets = [self.connection, upstream]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], 30)
                if not readable:
                    return
                for source in readable:
                    destination = upstream if source is self.connection else self.connection
                    data = source.recv(65536)
                    if not data:
                        return
                    if source is self.connection:
                        self.log({"event": "client_to_upstream", "bytes": len(data)})
                    else:
                        self.log({"event": "upstream_to_client", "bytes": len(data)})
                    destination.sendall(data)
        except OSError:
            return
        finally:
            try:
                upstream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            upstream.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1:27890")
    parser.add_argument("--log", required=True)
    args = parser.parse_args()
    host, port = split_authority(args.listen, default_port=8080)
    server = ProxyServer((host, port), args.log)

    def stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
