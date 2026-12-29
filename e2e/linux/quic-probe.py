#!/usr/bin/env python3
import socket
import sys

address = sys.argv[1]
expect_refused = sys.argv[2] == "refused"
connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
connection.settimeout(2)
connection.connect((address, 443))
try:
    connection.send(b"agenticguard-quic-downgrade-e2e")
except OSError as exc:
    if expect_refused and isinstance(exc, (ConnectionRefusedError, PermissionError)):
        # Linux can surface a locally generated nftables reject synchronously
        # as EPERM instead of delivering the ICMP error on the connected UDP
        # socket; both outcomes tell the client that QUIC is unavailable.
        connection.close()
        raise SystemExit(0) from None
    connection.close()
    raise
try:
    connection.recv(2048)
    error = None
except OSError as exc:
    error = exc
finally:
    connection.close()
if expect_refused:
    if not isinstance(error, ConnectionRefusedError):
        raise SystemExit(f"expected ICMP port-unreachable, got {error!r}")
elif error is not None and not isinstance(error, TimeoutError):
    raise SystemExit(f"disabled downgrade returned unexpected error {error!r}")
