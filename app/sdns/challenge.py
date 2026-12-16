"""The port 80 responder, for certificate checks and messages between nodes.

It gives no reply at all, only a hang up, unless a certificate is being issued
or the request was made with CLUSTER_SECRET.

With several nodes behind one name, the authority may check any of them.  A node
that does not hold the wanted token asks the other nodes and
passes their answer on.

Run as its own process: it binds the port as root, then becomes "unbound".
"""

import http.client
import ipaddress
import json
import os
import pwd
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import cluster, log
from .certificate import Certificate
from .config import load

PREFIX = "/.well-known/acme-challenge/"
TOKEN = re.compile(r"[A-Za-z0-9_-]{1,128}")
PEER_HEADER = "X-Sdns-Peer"     # on a passed on request, so it is passed on once
MAX_REQUESTS = 32
OPEN_FOR = 600                  # seconds, if nobody says "close"
MISMATCH_EVERY = 600            # seconds between warnings about a wrong secret


def is_key_authorization(token, text):
    """Only "token.thumbprint" may be relayed, never whatever a peer sends."""
    return re.fullmatch(re.escape(token) + r"\.[A-Za-z0-9_-]{20,128}", text) is not None


def ask_peer(address, domain, token, port=80):
    connection = http.client.HTTPConnection(address, port, timeout=3)
    try:
        connection.request("GET", PREFIX + token, headers={"Host": domain, PEER_HEADER: "1"})
        response = connection.getresponse()
        text = response.read(512).decode("ascii").strip()
        return text if response.status == 200 and is_key_authorization(token, text) else None
    except (OSError, http.client.HTTPException, UnicodeError):
        return None
    finally:
        connection.close()


class Gate:
    """What is answered, independent of HTTP."""

    def __init__(self, certificate, secret, addresses=cluster.peer_addresses, ask=ask_peer,
                 clock=time.time):
        self.certificate = certificate
        self.box = cluster.Box(secret, certificate.domain) if secret else None
        self.addresses, self.ask, self.clock = addresses, ask, clock
        self.opened = {}        # who asked -> until when
        self.next_mismatch = 0  # not before this: anyone can send rubbish
        self.local_stats = None  # this node's own latest stats.snapshot(), or None

    def is_open(self):
        now = self.clock()
        self.opened = {who: until for who, until in self.opened.items() if until > now}
        return bool(self.opened)

    def set_open(self, who, on):
        was = self.is_open()
        if on:
            self.opened[who] = self.clock() + OPEN_FOR
        else:
            self.opened.pop(who, None)
        now = self.is_open()
        if now != was:
            log.info("tls: port 80 answers certificate checks" if now
                     else "tls: port 80 closed again")

    def set_local_stats(self, data):
        """What the local supervisor just logged, to answer a peer's "stats" with."""
        try:
            parsed = json.loads(data)
        except (ValueError, UnicodeError):
            return
        if isinstance(parsed, dict):
            self.local_stats = parsed

    def token(self, path, passed_on):
        """The body for a certificate check, or None."""
        name = path[len(PREFIX):] if path.startswith(PREFIX) else ""
        if not self.is_open() or not TOKEN.fullmatch(name):
            return None
        try:
            with open(os.path.join(self.certificate.webroot, *PREFIX.strip("/").split("/"),
                                   name), encoding="ascii") as handle:
                return handle.read(512).strip()
        except (OSError, UnicodeError):
            pass
        if passed_on:
            return None
        addresses = self.addresses(self.certificate.domain)
        if not addresses:
            return None
        with ThreadPoolExecutor(len(addresses)) as pool:
            for text in pool.map(lambda a: self.ask(a, self.certificate.domain, name), addresses):
                if text:
                    log.info("tls: passed on a certificate check to another node")
                    return text
        return None

    def message(self, data, source="another node"):
        """The sealed reply to another node's sealed request, or None."""
        request = self.box.open(data, cluster.REQUEST) if self.box else None
        if request is None and self.box and self.clock() >= self.next_mismatch:
            self.next_mismatch = self.clock() + MISMATCH_EVERY
            log.warn(f"tls: ignored a message from {source} that does not match "
                     "CLUSTER_SECRET; do all nodes have the same one?")
        if not isinstance(request, dict) or not all(
                isinstance(request.get(key), kind)
                for key, kind in (("op", str), ("id", str), ("nonce", str), ("time", int))):
            return None
        if abs(self.clock() - request["time"]) > cluster.MAX_SKEW:
            log.warn("tls: ignored a message from a node whose clock is far off")
            return None
        reply = {"nonce": request["nonce"]}
        if request["op"] == "open":
            self.set_open(request["id"], True)
        elif request["op"] == "close":
            self.set_open(request["id"], False)
        elif request["op"] == "stats":
            if self.local_stats is not None:
                reply["stats"] = self.local_stats
        elif request["op"] == "get":
            self.is_open()
            reply["busy"] = "local" in self.opened  # this node's own job is running
            pair = self.certificate.read()
            if pair:
                reply["chain"], reply["key"] = pair
                if request.get("have") != self.certificate.digest():
                    log.info(f"tls: sent the certificate for {self.certificate.domain} "
                             f"to {source}")
        else:
            return None
        return self.box.seal(reply, cluster.REPLY)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, sock, gate):
        super().__init__(sock.getsockname()[:2], Handler, bind_and_activate=False)
        self.socket.close()
        self.socket = sock
        self.gate = gate
        self.slots = threading.BoundedSemaphore(MAX_REQUESTS)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass  # a broken connection is not worth a traceback


def is_loopback(address):
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def reply(self, data):
        if data is None:
            self.close_connection = True  # hang up without a word
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        body = self.server.gate.token(self.path, PEER_HEADER in self.headers)
        self.reply(None if body is None else body.encode("ascii"))

    def do_POST(self):
        gate = self.server.gate
        length = self.headers.get("Content-Length", "")
        if self.path.startswith(cluster.LOCAL_PATH) and is_loopback(self.client_address[0]):
            action = self.path[len(cluster.LOCAL_PATH):]
            if action in ("open", "close"):
                gate.set_open("local", action == "open")
            elif action == "stats" and length.isdigit() and int(length) <= 4096:
                gate.set_local_stats(self.rfile.read(int(length)))
            self.reply(b"ok")
            return
        if self.path != cluster.PATH or not length.isdigit() or int(length) > 4096:
            self.reply(None)
            return
        source = self.client_address[0].removeprefix("::ffff:")
        self.reply(gate.message(self.rfile.read(int(length)), source))

    def send_error(self, code, message=None, explain=None):
        self.close_connection = True  # strangers learn nothing, not even an error

    def log_message(self, *args):
        pass  # no client addresses in the log


def listen(port=80):
    """One socket for IPv4 and IPv6, or IPv4 alone where there is no IPv6."""
    try:
        return socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)
    except (OSError, ValueError):
        return socket.create_server(("0.0.0.0", port))


def drop_privileges(user="unbound"):
    account = pwd.getpwnam(user)
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)


def main():
    from .unboundconf import STATE_DIR

    config = load(os.environ)
    try:
        sock = listen()
    except OSError as exc:
        log.error(f"tls: cannot listen on port 80: {exc}")
        time.sleep(60)  # the supervisor starts this again
        sys.exit(1)
    drop_privileges()
    certificate = Certificate(config.tls_domain, config.acme_server, STATE_DIR)
    gate = Gate(certificate, config.cluster_secret, cluster.finder(config.cluster_peers))
    Server(sock, gate).serve_forever()


if __name__ == "__main__":
    main()
