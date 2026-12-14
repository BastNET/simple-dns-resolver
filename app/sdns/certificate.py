"""The TLS certificate for DNS-over-TLS and DNS-over-HTTPS.

Run as a short-lived job (as the "unbound" user).  A node that needs a
certificate first copies it from the other nodes of the name (see cluster.py);
only if none has a good one does it ask the certificate authority, with certbot.

Unbound serves the copy in "active", whichever way it arrived.  Everything is in
the state volume, if there is one.
"""

import datetime
import hashlib
import os
import sys
import time

from . import log

DONE, UNCHANGED, FAILED, BUSY = 0, 10, 1, 11

LETS_ENCRYPT = "https://acme-v02.api.letsencrypt.org/directory"
STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"


class Certificate:
    """Where the files of one domain from one authority are kept."""

    def __init__(self, domain, server, state_dir):
        self.domain = domain
        self.server = server
        self.root = os.path.join(state_dir, "acme")
        self.webroot = os.path.join(self.root, "webroot")
        # Per authority, so that a test certificate is never kept as a real one.
        self.home = os.path.join(self.root, hashlib.sha256(server.encode()).hexdigest()[:12])
        self.active = os.path.join(self.home, "active")
        self.chain = os.path.join(self.active, "fullchain.pem")
        self.key = os.path.join(self.active, "privkey.pem")
        self.issued = os.path.join(self.home, "config", "live", domain)

    def directories(self):
        return (self.root, self.webroot, self.home, self.active)

    def command(self):
        """certbot: get a certificate, or renew it when it is due."""
        return [
            "certbot", "certonly", "--non-interactive", "--quiet", "--agree-tos",
            "--register-unsafely-without-email", "--keep-until-expiring",
            "--server", self.server, "--webroot", "--webroot-path", self.webroot,
            "--domain", self.domain, "--cert-name", self.domain,
            "--config-dir", os.path.join(self.home, "config"),
            "--work-dir", os.path.join(self.home, "work"),
            "--logs-dir", os.path.join(self.home, "logs"),
        ]

    def read(self):
        """(chain, key) as served now, or None."""
        return _read_pair(self.chain, self.key)

    def read_issued(self):
        return _read_pair(os.path.join(self.issued, "fullchain.pem"),
                          os.path.join(self.issued, "privkey.pem"))

    def digest(self):
        """Changes when the certificate does; None until there is one."""
        pair = self.read()
        return hashlib.sha256("".join(pair).encode()).hexdigest() if pair else None

    def install(self, chain, key):
        os.makedirs(self.active, exist_ok=True)
        for path, text, mode in ((self.chain, chain, 0o644), (self.key, key, 0o600)):
            descriptor = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(descriptor, "w", encoding="ascii") as handle:
                handle.write(text)
        os.replace(self.key + ".tmp", self.key)
        os.replace(self.chain + ".tmp", self.chain)


def _read_pair(chain, key):
    try:
        with open(chain, encoding="ascii") as first, open(key, encoding="ascii") as second:
            return first.read(), second.read()
    except (OSError, UnicodeError):
        return None


def inspect(pair, domain, now=None):
    """(days left, due for renewal) of a usable (chain, key) pair, else None."""
    from cryptography import x509  # installed in the image with certbot
    from cryptography.hazmat.primitives import serialization

    if not pair:
        return None
    chain, key = pair
    try:
        certificate = x509.load_pem_x509_certificate(chain.encode("ascii"))
        private = serialization.load_pem_private_key(key.encode("ascii"), password=None)
        names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        encoding = (serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo)
        if domain not in names or (private.public_key().public_bytes(*encoding)
                                   != certificate.public_key().public_bytes(*encoding)):
            return None
    except Exception:  # anything unreadable is simply not a certificate
        return None
    start, end = certificate.not_valid_before_utc, certificate.not_valid_after_utc
    now = now or datetime.datetime.now(datetime.timezone.utc)
    left = end - now
    if left <= datetime.timedelta(0):
        return None
    # The last third of its life is the time to renew.
    return left.total_seconds() / 86400, left < (end - start) / 3


def days_left(certificate):
    found = inspect(certificate.read(), certificate.domain)
    return found[0] if found else None


def run(certificate, peers, issue):
    """One attempt at having a current certificate.

    peers is a cluster.Peers; issue() runs certbot and returns True on success.
    """
    domain = certificate.domain
    have = inspect(certificate.read(), domain)
    if have and not have[1]:
        return UNCHANGED

    # certbot's own copy may be newer, if the last run stopped half way.
    offers = [certificate.read_issued()]
    busy = False
    answers = peers.fetch(certificate.digest())
    for address, answer in answers:
        busy = busy or answer.get("busy", False)
        offers.append((answer.get("chain") or "", answer.get("key") or ""))
    best, best_left = None, have[0] if have else 0
    for pair in offers:
        found = inspect(pair, domain)
        # An hour's margin: the same certificate is not "newer".
        if found and not found[1] and found[0] > best_left + 1 / 24:
            best, best_left = pair, found[0]
    if best:
        certificate.install(*best)
        log.info(f"tls: took the certificate for {domain} from another copy, "
                 f"valid for {best_left:.0f} more days")
        return DONE
    if busy:
        log.info(f"tls: another node is getting the certificate for {domain}; waiting")
        return BUSY

    peers.open()
    try:
        succeeded = issue()
    finally:
        peers.close()
    pair = certificate.read_issued()
    if not succeeded or not inspect(pair, domain):
        return FAILED
    if pair == certificate.read():
        return UNCHANGED
    certificate.install(*pair)
    log.info(f"tls: new certificate for {domain} from {certificate.server}")
    return DONE


def main():
    from . import cluster
    from .config import load
    from .unboundconf import STATE_DIR

    log.expendable()
    config = load(os.environ)
    certificate = Certificate(config.tls_domain, config.acme_server, STATE_DIR)
    peers = cluster.Peers(config.tls_domain, config.cluster_secret,
                          cluster.finder(config.cluster_peers))

    def issue():
        time.sleep(2)  # let the other nodes open port 80
        return log.run(certificate.command(), "certbot") == 0

    sys.exit(run(certificate, peers, issue))


if __name__ == "__main__":
    main()
