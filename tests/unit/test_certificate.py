"""Certificates and the messages between nodes.

Most of this needs the cryptography package, which the image has; the
integration tests run this file inside the image.
"""

import datetime
import os
import tempfile
import unittest
from unittest import mock

import context  # noqa: F401
from sdns import certificate, challenge, cluster, config

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:
    x509 = None

DOMAIN = "resolve.example.com"
SECRET = "0123456789abcdef" * 4
TOKEN = "t0ken_-X"
AUTHORIZATION = TOKEN + "." + "a" * 43


def make(days_left, lifetime=90, domain=DOMAIN):
    """A self signed (chain, key) pair."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, domain)])
    end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days_left)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(end - datetime.timedelta(days=lifetime)).not_valid_after(end)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode())


class Settings(unittest.TestCase):
    def test_off_unless_a_domain_is_set(self):
        c = config.load({"ALLOW": ""})
        self.assertEqual((c.tls_domain, c.cluster_secret), ("", ""))
        self.assertEqual(c.acme_server, certificate.LETS_ENCRYPT)

    def test_values(self):
        c = config.load({"ALLOW": "", "TLS_DOMAIN": "Resolve.Example.COM.",
                         "CLUSTER_SECRET": SECRET, "ACME_SERVER": "staging"})
        self.assertEqual((c.tls_domain, c.cluster_secret, c.acme_server),
                         (DOMAIN, SECRET, certificate.STAGING))
        for name, value in [("TLS_DOMAIN", "nodots"), ("TLS_DOMAIN", "a b.example"),
                            ("CLUSTER_SECRET", "short"), ("ACME_SERVER", "http://ca.example/dir")]:
            with self.subTest(value), self.assertRaises(config.ConfigError) as caught:
                config.load({"ALLOW": "", name: value})
            self.assertIn(name, str(caught.exception))
        with self.assertRaises(config.ConfigError) as caught:
            config.load({"ALLOW": "", "CLUSTER_SECRET": "hunter2"})
        self.assertNotIn("hunter2", str(caught.exception), "the secret is not repeated")


class FakeNode:
    """One node's gate, reachable without a network."""

    def __init__(self, directory, secret=SECRET, pair=None):
        self.certificate = certificate.Certificate(DOMAIN, "https://ca.invalid", directory)
        for path in self.certificate.directories():
            os.makedirs(path, exist_ok=True)
        if pair:
            self.certificate.install(*pair)
        self.gate = challenge.Gate(self.certificate, secret)


class Finder(unittest.TestCase):
    def test_listed_nodes_replace_the_lookup(self):
        self.assertEqual(cluster.finder(("192.0.2.1", "192.0.2.2"))(DOMAIN),
                         ["192.0.2.1", "192.0.2.2"])
        self.assertIs(cluster.finder(()), cluster.peer_addresses)


class OwnAddresses(unittest.TestCase):
    def test_finds_at_least_one_address_here(self):
        # This machine has a default route (tests need the network), so at
        # least the v4 address should come back.
        self.assertTrue(cluster.own_addresses())

    def test_no_route_is_just_left_out(self):
        with mock.patch.object(cluster.socket, "socket", side_effect=OSError):
            self.assertEqual(cluster.own_addresses(), set())


class Network:
    def __init__(self, test, **nodes):
        self.nodes = {}
        for address, options in nodes.items():
            directory = tempfile.TemporaryDirectory()
            test.addCleanup(directory.cleanup)
            self.nodes[address] = FakeNode(directory.name, **options)

    def peers(self, me, secret=SECRET):
        def send(address, host, path, body=b""):
            if path.startswith(cluster.LOCAL_PATH):
                action = path[len(cluster.LOCAL_PATH):]
                if action in ("open", "close"):
                    self.nodes[me].gate.set_open("local", action == "open")
                elif action == "stats":
                    self.nodes[me].gate.set_local_stats(body)
                return b"ok"
            return self.nodes[address].gate.message(body)

        return cluster.Peers(DOMAIN, secret, lambda domain: list(self.nodes), send)

    def open_nodes(self):
        return [name for name, node in self.nodes.items() if node.gate.is_open()]


def write_issued(node, pair):
    os.makedirs(node.certificate.issued, exist_ok=True)
    for name, text in zip(("fullchain.pem", "privkey.pem"), pair):
        with open(os.path.join(node.certificate.issued, name), "w") as handle:
            handle.write(text)


# Reading a certificate's dates needs version 42 or newer. The image has it; an
# older host, such as the CI runner, leaves these to the run inside the image.
DATES = x509 is not None and hasattr(x509.Certificate, "not_valid_before_utc")


@unittest.skipUnless(DATES, "needs cryptography 42 or newer")
class Job(unittest.TestCase):
    def run_job(self, network, me="a", issued=None):
        """Returns (status, whether certbot ran, which nodes were open while it did)."""
        ran = []

        def issue():
            ran.append(network.open_nodes())
            if issued:
                write_issued(network.nodes[me], issued)
            return bool(issued)

        status = certificate.run(network.nodes[me].certificate, network.peers(me), issue)
        return status, bool(ran), ran[0] if ran else []

    def test_every_node_opens_for_the_request_and_closes_after(self):
        network = Network(self, a={}, b={}, c={})
        pair = make(90)
        self.assertEqual(self.run_job(network, issued=pair),
                         (certificate.DONE, True, ["a", "b", "c"]))
        self.assertEqual(network.open_nodes(), [])
        self.assertEqual(network.nodes["a"].certificate.read(), pair)

    def test_a_failed_request_also_closes(self):
        network = Network(self, a={}, b={})
        self.assertEqual(self.run_job(network)[:2], (certificate.FAILED, True))
        self.assertEqual(network.open_nodes(), [])

    def test_a_new_node_copies_instead_of_asking_the_authority(self):
        pair = make(80)
        network = Network(self, a={}, b={"pair": pair})
        self.assertEqual(self.run_job(network)[:2], (certificate.DONE, False))
        self.assertEqual(network.nodes["a"].certificate.read(), pair)
        self.assertEqual(os.stat(network.nodes["a"].certificate.key).st_mode & 0o77, 0)

    def test_nothing_to_do_until_due(self):
        network = Network(self, a={"pair": make(40)}, b={})
        self.assertEqual(self.run_job(network)[:2], (certificate.UNCHANGED, False))

    def test_due_takes_a_renewed_one_or_renews(self):
        old, new = make(20), make(89)
        network = Network(self, a={"pair": old}, b={"pair": new})
        self.assertEqual(self.run_job(network)[:2], (certificate.DONE, False))
        self.assertEqual(network.nodes["a"].certificate.read(), new)
        network = Network(self, a={"pair": old}, b={"pair": old})
        self.assertEqual(self.run_job(network, issued=new)[:2], (certificate.DONE, True))

    def test_waits_for_a_node_that_is_already_asking(self):
        network = Network(self, a={}, b={})
        network.nodes["b"].gate.set_open("local", True)
        self.assertEqual(self.run_job(network)[:2], (certificate.BUSY, False))

    def test_useless_certificates_are_not_copied(self):
        for pair in (make(-1), make(5), make(80, domain="other.example.com"),
                     (make(80)[0], make(80)[1]), ("junk", "junk")):
            network = Network(self, a={}, b={"pair": pair})
            self.assertEqual(self.run_job(network)[:2], (certificate.FAILED, True))

    def test_single_node_without_a_secret(self):
        network = Network(self, a={"secret": ""})
        status = certificate.run(network.nodes["a"].certificate, network.peers("a", ""),
                                 lambda: network.open_nodes() != ["a"])
        self.assertEqual(status, certificate.FAILED)
        self.assertEqual(network.open_nodes(), [])


@unittest.skipUnless(x509, "needs the cryptography package")
class Messages(unittest.TestCase):
    def setUp(self):
        self.network = Network(self, a={"pair": make(80)})
        self.node = self.network.nodes["a"]
        self.box = cluster.Box(SECRET, DOMAIN)

    def request(self, op="get", box=None, direction=cluster.REQUEST, **changes):
        message = {"op": op, "id": "x", "nonce": "n", "time": int(self.node.gate.clock())}
        message.update(changes)
        return (box or self.box).seal(message, direction)

    def test_only_the_secret_gets_an_answer_and_the_key_is_not_in_clear(self):
        reply = self.node.gate.message(self.request())
        self.assertNotIn(b"PRIVATE KEY", reply)
        self.assertIn("PRIVATE KEY", self.box.open(reply, cluster.REPLY)["key"])
        for data in (self.request(box=cluster.Box("f" * 64, DOMAIN)),
                     self.request(box=cluster.Box(SECRET, "other.example.com")),
                     self.request(direction=cluster.REPLY), reply, b"", b"x" * 100,
                     self.request(time=int(self.node.gate.clock()) - 3600),
                     self.request(op="delete")):
            self.assertIsNone(self.node.gate.message(data))
        self.assertIsNone(challenge.Gate(self.node.certificate, "").message(self.request()))

    def test_sending_the_certificate_is_logged(self):
        with mock.patch.object(challenge.log, "info") as info:
            self.node.gate.message(self.request(), "192.0.2.7")
            self.assertEqual(info.call_args.args[0],
                             f"tls: sent the certificate for {DOMAIN} to 192.0.2.7")
            info.reset_mock()
            # Nothing to report to a node that holds the same one, such as itself.
            self.node.gate.message(self.request(have=self.node.certificate.digest()))
            info.assert_not_called()

    def test_a_wrong_secret_is_warned_about_but_not_endlessly(self):
        now = [float(int(self.node.gate.clock()))]
        self.node.gate.clock = lambda: now[0]
        stranger = self.request(box=cluster.Box("f" * 64, DOMAIN))
        with mock.patch.object(challenge.log, "warn") as warn:
            for _ in range(5):
                self.assertIsNone(self.node.gate.message(stranger, "192.0.2.7"))
            self.assertEqual(warn.call_count, 1)
            self.assertIn("192.0.2.7", warn.call_args.args[0])
            now[0] += challenge.MISMATCH_EVERY
            self.node.gate.message(stranger, "192.0.2.7")
            self.assertEqual(warn.call_count, 2)

    def test_a_replayed_reply_is_ignored(self):
        captured = []
        peers = self.network.peers("a")
        send = peers.send
        peers.send = lambda *a: captured.append(send(*a)) or captured[-1]
        self.assertEqual(len(peers.fetch()), 1)
        peers.send = lambda *a: captured[0]
        self.assertEqual(peers.fetch(), [])

    def test_stats_is_relayed_only_once_pushed(self):
        self.assertNotIn("stats", self.box.open(
            self.node.gate.message(self.request(op="stats")), cluster.REPLY))
        self.node.gate.set_local_stats(b'{"q": 9}')
        reply = self.box.open(self.node.gate.message(self.request(op="stats")), cluster.REPLY)
        self.assertEqual(reply["stats"], {"q": 9})
        self.node.gate.set_local_stats(b"not json")  # ignored, the old value stays
        self.assertEqual(self.box.open(
            self.node.gate.message(self.request(op="stats")), cluster.REPLY)["stats"], {"q": 9})

    def test_push_and_pull_stats_between_nodes(self):
        network = Network(self, a={"pair": make(80)}, b={"pair": make(80)})
        a, b = network.peers("a"), network.peers("b")
        self.assertEqual(a.pull_stats(), [])  # neither has pushed yet
        a.push_stats({"q": 1})
        b.push_stats({"q": 2})
        self.assertEqual(sorted(a.pull_stats()), [("a", {"q": 1}), ("b", {"q": 2})])

    def test_open_runs_out_by_itself(self):
        now = [1000.0]
        gate = challenge.Gate(self.node.certificate, SECRET, clock=lambda: now[0])
        gate.set_open("x", True)
        self.assertTrue(gate.is_open())
        now[0] += challenge.OPEN_FOR + 1
        self.assertFalse(gate.is_open())


class Checks(unittest.TestCase):
    """The HTTP check itself; no cryptography needed."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.certificate = certificate.Certificate(DOMAIN, "https://ca.invalid", directory.name)
        self.asked = []
        self.gate = challenge.Gate(self.certificate, "", lambda d: ["192.0.2.1", "192.0.2.2"],
                                   self.ask)
        self.answers = {}

    def ask(self, address, domain, token):
        self.asked.append(address)
        return self.answers.get(address)

    def test_closed_answers_nothing_and_asks_nobody(self):
        self.assertIsNone(self.gate.token(challenge.PREFIX + TOKEN, False))
        self.assertEqual(self.asked, [])

    def test_open_serves_own_token_or_passes_on_once(self):
        self.gate.set_open("local", True)
        path = challenge.PREFIX + TOKEN
        self.answers = {"192.0.2.2": AUTHORIZATION}
        self.assertEqual(self.gate.token(path, False), AUTHORIZATION)
        self.asked.clear()
        self.assertIsNone(self.gate.token(path, True), "already passed on")
        self.assertEqual(self.asked, [])
        directory = os.path.join(self.certificate.webroot, ".well-known", "acme-challenge")
        os.makedirs(directory)
        with open(os.path.join(directory, TOKEN), "w") as handle:
            handle.write(AUTHORIZATION)
        self.assertEqual(self.gate.token(path, True), AUTHORIZATION)
        for bad in ("/", "/etc/passwd", challenge.PREFIX + "../x", challenge.PREFIX + "a/b"):
            self.assertIsNone(self.gate.token(bad, False), bad)

    def test_only_key_authorizations_are_relayed(self):
        self.assertTrue(challenge.is_key_authorization(TOKEN, AUTHORIZATION))
        for text in ("", "<html>", TOKEN, "other." + "a" * 43, AUTHORIZATION + "\nmore"):
            self.assertFalse(challenge.is_key_authorization(TOKEN, text), text)


if __name__ == "__main__":
    unittest.main()
