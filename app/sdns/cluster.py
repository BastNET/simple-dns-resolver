"""Messages between the nodes that share a certificate name.

The nodes are those in CLUSTER_PEERS, or else the addresses the name resolves to.  Everything they send each
other is encrypted and authenticated with CLUSTER_SECRET, so it can cross the
internet on port 80: a stranger can neither read an answer, which holds the
private key, nor make a request.
"""

import hashlib
import http.client
import json
import os
import secrets
import socket
import time
from concurrent.futures import ThreadPoolExecutor

from . import dynamic, log

# Any address normally routable: connect() on a UDP socket picks the source
# address the kernel would use to reach it, without sending anything -- the
# standard trick to learn a host's own outbound address.
_V4_PROBE, _V6_PROBE = ("1.1.1.1", 80), ("2606:4700:4700::1111", 80)


def own_addresses():
    """This host's own outbound addresses, as a peer resolving TLS_DOMAIN would see them.

    Only meaningful with host networking (the default): behind a NAT or in
    bridge mode, a peer's address is usually not one of these, and that is
    fine -- it only means a node's own row never merges with its peer entry.
    """
    found = set()
    for family, probe in ((socket.AF_INET, _V4_PROBE), (socket.AF_INET6, _V6_PROBE)):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect(probe)
                found.add(sock.getsockname()[0])
        except OSError:
            pass
    return found

PATH = "/.well-known/sdns"
LOCAL_PATH = "/local/"          # this node's own open and close, loopback only
REQUEST, REPLY = b"sdns1 request", b"sdns1 reply"
MAX_MESSAGE = 64 * 1024
MAX_PEERS = 16
TIMEOUT = 4
MAX_SKEW = 300                  # seconds between two nodes' clocks


class Box:
    """AES-256-GCM with a key made from the shared secret and the domain."""

    def __init__(self, secret, domain):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        # The secret is long and random (config.py insists), so a hash suffices.
        self.aead = AESGCM(hashlib.sha256(f"sdns1\0{domain}\0{secret}".encode()).digest())

    def seal(self, message, direction):
        nonce = os.urandom(12)
        return nonce + self.aead.encrypt(nonce, json.dumps(message).encode(), direction)

    def open(self, data, direction):
        """The message, or None if it was not made with the secret."""
        try:
            return json.loads(self.aead.decrypt(data[:12], data[12:], direction))
        except Exception:
            return None


def peer_addresses(domain, resolve=dynamic.lookup):
    """Every address of the name (this node's own among them)."""
    found = []
    for rtype in (dynamic.A, dynamic.AAAA):
        try:
            found += resolve(domain, rtype)
        except dynamic.LookupFailed:
            pass
    return found[:MAX_PEERS]


def post(address, host, path, body=b"", port=80):
    """The response body, or None."""
    connection = http.client.HTTPConnection(address, port, timeout=TIMEOUT)
    try:
        connection.request("POST", path, body=body, headers={"Host": host})
        response = connection.getresponse()
        data = response.read(MAX_MESSAGE + 1)
        return data if response.status == 200 and len(data) <= MAX_MESSAGE else None
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def finder(listed):
    """How to find the nodes of a name: those listed, if any are."""
    if listed:
        return lambda domain: list(listed)
    return peer_addresses


class Peers:
    def __init__(self, domain, secret, addresses=peer_addresses, send=post, clock=time.time):
        self.domain = domain
        self.box = Box(secret, domain) if secret else None
        self.addresses, self.send, self.clock = addresses, send, clock
        self.id = secrets.token_hex(8)

    def _ask(self, operation, **extra):
        """[(address, reply)] from every node that answers."""
        if not self.box:
            return []
        addresses = self.addresses(self.domain)
        if not addresses:
            return []
        message = {"op": operation, "id": self.id, "time": int(self.clock()),
                   "nonce": secrets.token_hex(8), **extra}
        sealed = self.box.seal(message, REQUEST)

        def ask(address):
            data = self.send(address, self.domain, PATH, sealed)
            reply = self.box.open(data, REPLY) if data else None
            # The nonce ties a reply to this request; old ones cannot be replayed.
            if reply and reply.get("nonce") == message["nonce"]:
                return address, reply
            return None

        with ThreadPoolExecutor(len(addresses)) as pool:
            return [found for found in pool.map(ask, addresses) if found]

    def fetch(self, have=None):
        """What each node holds.  This node answers too; its copy is nothing new.

        have is the digest of the certificate this node serves already, so that
        nobody reports sending what was there before.
        """
        return self._ask("get", have=have)

    def open(self):
        """Open port 80 here and on every other node."""
        self.send("127.0.0.1", self.domain, LOCAL_PATH + "open")
        answered = self._ask("open")
        if self.box:
            log.info(f"tls: asked {len(answered)} address(es) of {self.domain} to open port 80")

    def close(self):
        self._ask("close")
        self.send("127.0.0.1", self.domain, LOCAL_PATH + "close")

    def push_stats(self, values):
        """Hand this node's latest numbers to its own port 80, to answer peers with."""
        self.send("127.0.0.1", self.domain, LOCAL_PATH + "stats", json.dumps(values).encode())

    def pull_stats(self):
        """[(address, values)] of every peer that has some to give."""
        return [(address, reply["stats"]) for address, reply in self._ask("stats")
                if isinstance(reply.get("stats"), dict)]
