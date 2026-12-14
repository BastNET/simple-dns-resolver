import os
import struct
import tempfile
import unittest
from unittest import mock

import context  # noqa: F401
from sdns import config, dynamic, unboundconf
from sdns.health import build_query


class Settings(unittest.TestCase):
    def test_naming_hosts_closes_the_public_default(self):
        c = config.load({"ALLOWLIST_HOSTNAMES": "Home.Example.COM., office.example.net/56"})
        self.assertEqual(c.allow_hosts, (("home.example.com", 128), ("office.example.net", 56)))
        self.assertEqual((c.allow_v4, c.allow_v6, c.warnings), ((), (), ()))
        rules = unboundconf.access_control(c, ("198.51.100.7/32",))
        self.assertEqual((rules["0.0.0.0/0"], rules["198.51.100.7/32"]), ("deny", "allow"))

    def test_explicit_ranges_are_added(self):
        c = config.load({"ALLOWLIST_HOSTNAMES": "h.example.com",
                         "ALLOWLIST_IPV4": "192.0.2.0/24"})
        self.assertEqual(c.allow_v4, ("192.0.2.0/24",))
        c = config.load({"ALLOWLIST_HOSTNAMES": "h.example.com", "ALLOWLIST_IPV4": "0.0.0.0/0"})
        self.assertIn("IPv4 is open to everyone", " ".join(c.warnings))

    def test_invalid(self):
        for value in ["1.2.3.4", "host", "a b.example", "h.example.com/32",
                      "h.example.com/x", 'h.example.com" allow', "http://h.example.com"]:
            with self.subTest(value), self.assertRaises(config.ConfigError):
                config.load({"ALLOWLIST_HOSTNAMES": value})


def reply(ident, records, flags=0x8180, rtype=1):
    query = build_query("h.example.com", ident)
    data = struct.pack(">HHHHHH", ident, flags, 1, len(records), 0, 0) + query[12:]
    for kind, rdata in records:
        data += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 60, len(rdata)) + rdata
    return data


class Parse(unittest.TestCase):
    def test_addresses_behind_a_cname(self):
        data = reply(5, [(5, b"\x01x\xc0\x0c"), (1, bytes([192, 0, 2, 1]))])
        self.assertEqual(dynamic.parse_reply(data, 5, dynamic.A), ["192.0.2.1"])

    def test_nxdomain_is_an_answer_but_errors_are_not(self):
        self.assertEqual(dynamic.parse_reply(reply(5, [], 0x8183), 5, dynamic.A), [])
        for data, ident in [(reply(5, [], 0x8182), 5), (reply(5, [], 0x8380), 5),
                            (reply(6, []), 5), (b"\0\5", 5)]:
            with self.assertRaises(dynamic.LookupFailed):
                dynamic.parse_reply(data, ident, dynamic.A)


class Tracking(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "hostnames.json")
        self.now = 1000.0
        self.answers = {1: ["192.0.2.1"], 28: ["2001:db8:1:2:3::4"]}
        self.log = mock.Mock()

    def resolve(self, name, rtype):
        value = self.answers[rtype]
        if value is None:
            raise dynamic.LookupFailed("timeout")
        return value

    def make(self):
        return dynamic.Hostnames((("h.example.com", 64),), self.path,
                                 self.resolve, lambda: self.now)

    def test_change_failure_expiry_and_restart(self):
        h = self.make()
        self.assertTrue(h.refresh(self.log))
        self.assertEqual(h.networks(), ("192.0.2.1/32", "2001:db8:1:2::/64"))
        self.assertFalse(h.refresh(self.log), "unchanged")

        self.answers[1] = ["192.0.2.99"]
        self.assertTrue(h.refresh(self.log))
        self.assertIn("192.0.2.99/32", h.networks())
        self.assertNotIn("192.0.2.1/32", h.networks(), "the old address is revoked")

        self.answers = {1: None, 28: None}
        self.now += 3600
        self.assertFalse(h.refresh(self.log), "failure keeps addresses")
        self.assertEqual(self.make().networks(), h.networks(), "saved across restarts")
        self.now += dynamic.KEEP_FOR
        self.assertEqual(h.networks(), (), "but not for ever")

    def test_removed_record_and_unusable_addresses(self):
        h = self.make()
        h.refresh(self.log)
        self.answers = {1: ["0.0.0.0", "127.0.0.1", "224.0.0.1"], 28: []}
        self.assertTrue(h.refresh(self.log))
        self.assertEqual(h.networks(), ())


if __name__ == "__main__":
    unittest.main()
