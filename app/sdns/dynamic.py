"""Allowlisting by (dynamic) DNS name.

Names are resolved through the local Unbound, so lookups use full recursion and
DNSSEC and do not depend on the host's resolver settings.
"""

import ipaddress
import json
import os
import secrets
import socket
import struct
import time

from .health import build_query

A, AAAA = 1, 28
# How long the last known addresses survive while lookups keep failing.
KEEP_FOR = 24 * 3600


class LookupFailed(Exception):
    pass


def _skip_name(data, at):
    while data[at]:
        if data[at] >= 0xC0:          # compression pointer
            return at + 2
        at += data[at] + 1
    return at + 1


def parse_reply(data, ident, rtype):
    """Addresses of the wanted type in a reply; empty if the name has none."""
    try:
        got, flags, questions, answers = struct.unpack(">HHHH", data[:8])
        rcode = flags & 0x0F
        if got != ident or flags & 0x0200 or rcode not in (0, 3):
            raise LookupFailed(f"rcode {rcode}" if got == ident else "wrong id")
        at = 12
        for _ in range(questions):
            at = _skip_name(data, at) + 4
        found = []
        for _ in range(answers):
            at = _skip_name(data, at)
            kind, _, _, length = struct.unpack(">HHIH", data[at:at + 10])
            at += 10
            if kind == rtype:
                found.append(str(ipaddress.ip_address(data[at:at + length])))
            at += length
        return found
    except (IndexError, struct.error, ValueError) as exc:
        raise LookupFailed(f"malformed reply: {exc}") from None


def lookup(name, rtype, server="127.0.0.1", port=53, timeout=3.0):
    ident = secrets.randbits(16)
    query = build_query(name, ident)[:-4] + struct.pack(">HH", rtype, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, port))
            sock.send(query)
            return parse_reply(sock.recv(4096), ident, rtype)
    except OSError as exc:
        raise LookupFailed(str(exc)) from None


def usable(address):
    ip = ipaddress.ip_address(address)
    return not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local)


class Hostnames:
    def __init__(self, hosts, state_path, resolve=lookup, clock=time.time):
        self.hosts = hosts                  # ((name, ipv6_prefix), ...)
        self.path = state_path
        self.resolve = resolve
        self.clock = clock
        # {name: {"1" or "28": {"addresses": [...], "seen": time}}}
        self.state = {}
        try:
            with open(state_path, encoding="ascii") as handle:
                saved = json.load(handle)
            self.state = {name: saved.get(name, {}) for name, _ in hosts}
        except (OSError, ValueError, AttributeError):
            pass
        self.failing = set()

    def networks(self):
        """The CIDR ranges currently allowed, sorted."""
        result = set()
        now = self.clock()
        for name, prefix in self.hosts:
            for rtype, entry in self.state.get(name, {}).items():
                if now - entry["seen"] > KEEP_FOR:
                    continue
                for address in entry["addresses"]:
                    length = 32 if rtype == str(A) else prefix
                    result.add(str(ipaddress.ip_network(f"{address}/{length}", strict=False)))
        return tuple(sorted(result))

    def refresh(self, log):
        """Look every name up again.  Returns True if the ranges changed."""
        before = self.networks()
        for name, _ in self.hosts:
            entries = self.state.setdefault(name, {})
            old = sorted(a for e in entries.values() for a in e["addresses"])
            errors = []
            for rtype in (A, AAAA):
                try:
                    found = sorted(filter(usable, self.resolve(name, rtype)))
                except LookupFailed as exc:
                    errors.append(str(exc))
                    continue
                entries[str(rtype)] = {"addresses": found, "seen": self.clock()}
            new = sorted(a for e in entries.values() for a in e["addresses"])
            if errors and name not in self.failing:
                log.warn(f"allowlist: lookup of {name} failed ({errors[0]}); "
                         "keeping the last known addresses for up to 24h")
                self.failing.add(name)
            elif not errors:
                self.failing.discard(name)
            if new != old:
                log.info(f"allowlist: {name} is now {', '.join(new) or 'without addresses'}")
        self.save()
        return self.networks() != before

    def save(self):
        with open(self.path + ".tmp", "w", encoding="ascii") as handle:
            json.dump(self.state, handle)
        os.replace(self.path + ".tmp", self.path)
