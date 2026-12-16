import os
import re
import unittest

import context  # noqa: F401
from sdns import config, unboundconf, resources


PUBLIC = "0.0.0.0/0,::/0"


def load(env):
    """config.load with the required ALLOW filled in."""
    return config.load({"ALLOW": PUBLIC, **env})


class Defaults(unittest.TestCase):
    def test_no_environment(self):
        c = load({})
        self.assertEqual((c.allow_v4, c.allow_v6), (("0.0.0.0/0",), ("::/0",)))
        self.assertEqual((c.max_qps, c.log_level, c.update_day, c.workers), (200, 0, None, None))
        self.assertEqual((c.blocklist_urls, c.blocklist_interval), ((), 43200))
        self.assertEqual(c.warnings, ())


class Allow(unittest.TestCase):
    def test_both_protocols_and_hostnames_in_one_list(self):
        c = load({"ALLOW": " 10.0.0.0/8, 192.0.2.7 ,10.0.0.0/8,2001:db8::/32,fd00::1,"
                                  "Home.Example.com/64"})
        self.assertEqual(c.allow_v4, ("10.0.0.0/8", "192.0.2.7/32"))
        self.assertEqual(c.allow_v6, ("2001:db8::/32", "fd00::1/128"))
        self.assertEqual((c.allow_hosts, c.warnings), ((("home.example.com", 64),), ()))

    def test_invalid_values_are_rejected(self):
        for value in ["10.0.0.0/33", "10.0.0.256/32", "10.0.0.256", "10.0.0.5/8",
                      "10.0.0.0/255.0.0.0", "10.0.0.0/", "10.0.0.0/8 ; allow", "::/129",
                      "fe80::1%eth0/128", "2001:db8::1/32", "2001:db8::zz", "nonsense"]:
            with self.subTest(value), self.assertRaises(config.ConfigError):
                load({"ALLOW": value})

    def test_it_is_required(self):
        with self.assertRaisesRegex(config.ConfigError, "ALLOW is not set"):
            config.load({})

    def test_empty_blocks_everyone(self):
        for value in ("", " , "):
            c = load({"ALLOW": value})
            self.assertEqual((c.allow_v4, c.allow_v6, c.allow_hosts), ((), (), ()))
            self.assertIn("every client is blocked", c.warnings[0])
            rules = unboundconf.access_control(c)
            self.assertEqual((rules["0.0.0.0/0"], rules["::/0"]), ("deny", "deny"))

    def test_listing_one_thing_closes_everything_not_listed(self):
        c = load({"ALLOW": "192.0.2.0/24"})
        self.assertEqual((c.allow_v4, c.allow_v6, c.warnings), (("192.0.2.0/24",), (), ()))
        self.assertEqual(unboundconf.access_control(c)["::/0"], "deny")
        c = load({"ALLOW": "2001:db8::/32"})
        self.assertEqual((c.allow_v4, c.allow_v6), ((), ("2001:db8::/32",)))
        self.assertEqual(unboundconf.access_control(c)["0.0.0.0/0"], "deny")

    def test_one_protocol_can_be_public_alone(self):
        c = load({"ALLOW": "0.0.0.0/0"})
        self.assertEqual((c.allow_v4, c.allow_v6, c.warnings), (("0.0.0.0/0",), (), ()))

    def test_everyone_next_to_a_restriction_warns(self):
        c = load({"ALLOW": "192.0.2.0/24,::/0"})
        self.assertEqual(c.allow_v6, ("::/0",))
        self.assertIn("IPv6 is open to everyone", c.warnings[0])


class ExampleFile(unittest.TestCase):
    def test_copying_it_unchanged_blocks_everyone(self):
        path = os.path.join(os.path.dirname(__file__), "..", "..", ".env.example")
        with open(path, encoding="utf-8") as handle:
            # As docker compose reads it: the comment dropped, "" meaning empty.
            env = {name: value.strip('"') for name, value in re.findall(
                r'^([A-Z0-9_]+)=(""|[^\s#"]+)(?:\s+#.*)?$', handle.read(), re.M)}
        self.assertEqual(len(env), 16, "a setting line compose would misread")
        self.assertIn("ALLOW", env)
        self.assertEqual(config.load(env), load({"ALLOW": ""}))


class Values(unittest.TestCase):
    def test_ranges(self):
        for name, value in [("MAX_QPS", "-1"), ("MAX_QPS", "ten"), ("LOG_LEVEL", "6"),
                            ("AUTO_UPDATE_DAY", "0"), ("AUTO_UPDATE_DAY", "29"),
                            ("WORKERS", "0"), ("BLOCKLIST_UPDATE_INTERVAL", "12"),
                            ("BLOCKLIST_UPDATE_INTERVAL", "59s"),
                            ("BLOCKLIST_URLS", "ftp://example.org/x"),
                            ("BLOCKLIST_URLS", "/etc/passwd")]:
            with self.subTest(name=name, value=value), self.assertRaises(config.ConfigError):
                load({name: value})

    def test_fixed_settings_cannot_be_changed(self):
        c = load({"DNSSEC_ENABLED": "false", "UDP_MAX_SIZE": "4096"})
        self.assertEqual(len(c.warnings), 2)
        text = render(c)
        self.assertIn("max-udp-size: 1232", text)
        self.assertIn('module-config: "validator iterator"', text)

    def test_redaction(self):
        self.assertEqual(config.redact("https://u:pw@h.example/l.txt?token=abc"),
                         "https://h.example/l.txt?...")


def render(c, blocking=False, listen_v6=True, query_v6=True):
    sizing = resources.size(512 * resources.MIB, 2, c.workers)
    return unboundconf.render(c, sizing, blocking=blocking,
                              listen_v6=listen_v6, query_v6=query_v6)


class Render(unittest.TestCase):
    def test_a_small_limit_does_not_become_unlimited(self):
        self.assertIn("ip-ratelimit: 1\n", render(load({"MAX_QPS": "1"})))

    def test_rate_limit_covers_cookie_clients(self):
        text = render(load({"MAX_QPS": "42"}))
        self.assertIn("ip-ratelimit: 21\n", text)
        self.assertIn("ip-ratelimit-cookie: 42\n", text)
        self.assertIn("answer-cookie: yes", text)

    def test_zero_qps_disables_limit(self):
        self.assertNotIn("ip-ratelimit", render(load({"MAX_QPS": "0"})))

    def test_blocking_and_ipv6_switches(self):
        c = load({})
        self.assertNotIn("rpz:", render(c))
        self.assertIn('module-config: "respip validator iterator"', render(c, blocking=True))
        self.assertIn("do-not-query-address: ::/0", render(c, query_v6=False))
        self.assertIn("do-ip6: no", render(c, listen_v6=False, query_v6=False))

    def test_validation_copy_drops_only_the_zone(self):
        text = render(load({}), blocking=True)
        check = unboundconf.without_zones(text)
        self.assertNotIn("rpz:", check)
        self.assertNotIn("zonefile", check)
        self.assertNotIn("zones.conf", check)
        self.assertEqual(len(text.splitlines()) - len(check.splitlines()), 4)

    def test_always_on_features(self):
        text = render(load({}))
        for line in ("prefetch: yes", "do-tcp: yes", "edns-buffer-size: 1232",
                     "auto-trust-anchor-file:", "serve-expired: yes"):
            self.assertIn(line, text)


class ClusterPeers(unittest.TestCase):
    def load(self, peers, secret="c0ffee" * 8):
        return config.load({"ALLOW": "", "CLUSTER_PEERS": peers, "CLUSTER_SECRET": secret})

    def test_addresses(self):
        self.assertEqual(self.load("").cluster_peers, ())
        self.assertEqual(
            self.load("192.0.2.1, 2001:DB8::1,192.0.2.1 198.51.100.2").cluster_peers,
            ("192.0.2.1", "2001:db8::1", "198.51.100.2"))

    def test_refused(self):
        many = ",".join(f"192.0.2.{n}" for n in range(1, 18))
        for peers in ("node1.example.com", "192.0.2.0/24", many):
            with self.subTest(peers), self.assertRaisesRegex(config.ConfigError, "CLUSTER_PEERS"):
                self.load(peers)
        with self.assertRaisesRegex(config.ConfigError, "CLUSTER_SECRET"):
            self.load("192.0.2.1", secret="")


class Shareable(unittest.TestCase):
    def test_explicit_peers_are_listed(self):
        c = self.load("192.0.2.1,198.51.100.2")
        self.assertEqual(config.shareable(c)["cluster_peers"],
                         ["192.0.2.1", "198.51.100.2"])

    def test_no_peers_means_dynamic(self):
        c = self.load("")
        self.assertEqual(config.shareable(c)["cluster_peers"], "dynamic (DNS)")

    def load(self, peers, secret="c0ffee" * 8):
        return config.load({"ALLOW": "", "CLUSTER_PEERS": peers, "CLUSTER_SECRET": secret})


class Panel(unittest.TestCase):
    def test_off_by_default(self):
        c = load({})
        self.assertEqual((c.panel_user, c.panel_password), ("", ""))

    def test_both_or_neither(self):
        for env in ({"PANEL_USER": "a"}, {"PANEL_PASSWORD": "b"}):
            with self.subTest(env), self.assertRaisesRegex(
                    config.ConfigError, "PANEL_USER and PANEL_PASSWORD"):
                load(env)

    def test_needs_tls_domain(self):
        with self.assertRaisesRegex(config.ConfigError, "PANEL_USER needs TLS_DOMAIN"):
            load({"PANEL_USER": "a", "PANEL_PASSWORD": "b" * 8})

    def test_needs_panel_allow(self):
        with self.assertRaisesRegex(config.ConfigError, "PANEL_ALLOW is not set"):
            load({"PANEL_USER": "a", "PANEL_PASSWORD": "b" * 8,
                 "TLS_DOMAIN": "resolve.example.com"})

    def test_values(self):
        c = load({"PANEL_USER": "a", "PANEL_PASSWORD": "b" * 8,
                  "TLS_DOMAIN": "resolve.example.com", "PANEL_ALLOW": "198.51.100.0/24"})
        self.assertEqual((c.panel_user, c.panel_password), ("a", "b" * 8))
        self.assertEqual(c.panel_allow_v4, ("198.51.100.0/24",))

    def test_empty_panel_allow_warns(self):
        c = load({"PANEL_USER": "a", "PANEL_PASSWORD": "b" * 8,
                 "TLS_DOMAIN": "resolve.example.com", "PANEL_ALLOW": ""})
        self.assertIn("PANEL_ALLOW is empty", c.warnings[0])


if __name__ == "__main__":
    unittest.main()
