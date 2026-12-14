"""Health check: ask the local resolver to resolve a name it has not cached."""

import secrets
import socket
import struct
import sys

# A random label cannot be answered from cache, and root-servers.net is
# unsigned, so aggressive NSEC cannot synthesise the answer either.
ZONE = "root-servers.net"


def build_query(name, ident):
    header = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    question = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split("."))
    return header + question + b"\0" + struct.pack(">HH", 1, 1)


def check(server="127.0.0.1", port=53, timeout=4.0, zone=ZONE):
    """Return (healthy, description)."""
    ident = secrets.randbits(16)
    name = f"hc-{secrets.token_hex(6)}.{zone}"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, port))
            sock.send(build_query(name, ident))
            reply = sock.recv(2048)
    except OSError as exc:
        return False, f"no answer: {exc}"
    if len(reply) < 12 or struct.unpack(">H", reply[:2])[0] != ident:
        return False, "malformed reply"
    rcode = reply[3] & 0x0F
    # NXDOMAIN is the expected answer and proves recursion worked.
    if rcode in (0, 3):
        return True, "resolving"
    return False, f"rcode {rcode}"


def main():
    healthy, description = check()
    print(description)
    sys.exit(0 if healthy else 1)


if __name__ == "__main__":
    main()
