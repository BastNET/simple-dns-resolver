import unittest

import context  # noqa: F401
from sdns import config, unboundconf, resources


class Defaults(unittest.TestCase):
    def test_no_environment(self):
        c = config.load({})
        self.assertEqual((c.allow_v4, c.allow_v6), (("0.0.0.0/0",), ("::/0",)))
        self.assertEqual((c.max_qps, c.log_level, c.update_day, c.workers), (100, 1, 7, None))
        self.assertEqual((c.blocklist_urls, c.blocklist_interval), ((), 43200))
        self.assertEqual(c.warnings, ())


class Allowlist(unittest.TestCase):
    def test_multiple_ranges_and_hosts(self):
        c = config.load({"ALLOWLIST_IPV4": " 10.0.0.0/8, 192.0.2.7 ,10.0.0.0/8,",
                         "ALLOWLIST_IPV6": "2001:db8::/32,fd00::1"})
        self.assertEqual(c.allow_v4, ("10.0.0.0/8", "192.0.2.7/32"))
        self.assertEqual(c.allow_v6, ("2001:db8::/32", "fd00::1/128"))

    def test_invalid_values_are_rejected(self):
        bad4 = ["10.0.0.0/33", "10.0.0.256/32", "10.0.0.5/8", "10.0.0.0/255.0.0.0",
                "example.com", "10.0.0.0/", "2001:db8::/32", "10.0.0.0/8 ; allow"]
        for value in bad4:
            with self.subTest(value), self.assertRaises(config.ConfigError):
                config.load({"ALLOWLIST_IPV4": value})
        for value in ["::/129", "fe80::1%eth0/128", "10.0.0.0/8", "2001:db8::1/32"]:
            with self.subTest(value), self.assertRaises(config.ConfigError):
                config.load({"ALLOWLIST_IPV6": value})

    def test_empty_means_nobody_not_everybody(self):
        c = config.load({"ALLOWLIST_IPV4": "", "ALLOWLIST_IPV6": "fd00::/8"})
        self.assertEqual(c.allow_v4, ())
        self.assertEqual(unboundconf.access_control(c)["0.0.0.0/0"], "deny")

    def test_restricting_one_list_closes_everything_not_listed(self):
        c = config.load({"ALLOWLIST_IPV4": "192.0.2.0/24"})
        self.assertEqual((c.allow_v4, c.allow_v6, c.warnings), (("192.0.2.0/24",), (), ()))
        self.assertEqual(unboundconf.access_control(c)["::/0"], "deny")
        c = config.load({"ALLOWLIST_IPV6": "2001:db8::/32"})
        self.assertEqual((c.allow_v4, c.allow_v6), ((), ("2001:db8::/32",)))

    def test_listing_everyone_does_not_restrict_the_other_family(self):
        c = config.load({"ALLOWLIST_IPV4": "0.0.0.0/0"})
        self.assertEqual((c.allow_v6, c.warnings), (("::/0",), ()))

    def test_explicitly_open_family_next_to_a_restricted_one_warns(self):
        c = config.load({"ALLOWLIST_IPV4": "192.0.2.0/24", "ALLOWLIST_IPV6": "::/0"})
        self.assertEqual(c.allow_v6, ("::/0",))
        self.assertIn("IPv6 is open to everyone", c.warnings[0])


class Values(unittest.TestCase):
    def test_ranges(self):
        for name, value in [("MAX_QPS", "-1"), ("MAX_QPS", "ten"), ("LOG_LEVEL", "6"),
                            ("AUTO_UPDATE_DAY", "0"), ("AUTO_UPDATE_DAY", "29"),
                            ("WORKERS", "0"), ("BLOCKLIST_UPDATE_INTERVAL", "12"),
                            ("BLOCKLIST_UPDATE_INTERVAL", "59s"),
                            ("BLOCKLIST_URLS", "ftp://example.org/x"),
                            ("BLOCKLIST_URLS", "/etc/passwd")]:
            with self.subTest(name=name, value=value), self.assertRaises(config.ConfigError):
                config.load({name: value})

    def test_fixed_settings_cannot_be_changed(self):
        c = config.load({"DNSSEC_ENABLED": "false", "UDP_MAX_SIZE": "4096"})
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
    def test_rate_limit_covers_cookie_clients(self):
        text = render(config.load({"MAX_QPS": "42"}))
        self.assertIn("ip-ratelimit: 42\n", text)
        self.assertIn("ip-ratelimit-cookie: 42\n", text)
        self.assertIn("answer-cookie: yes", text)

    def test_zero_qps_disables_limit(self):
        self.assertNotIn("ip-ratelimit", render(config.load({"MAX_QPS": "0"})))

    def test_blocking_and_ipv6_switches(self):
        c = config.load({})
        self.assertNotIn("rpz:", render(c))
        self.assertIn('module-config: "respip validator iterator"', render(c, blocking=True))
        self.assertIn("do-not-query-address: ::/0", render(c, query_v6=False))
        self.assertIn("do-ip6: no", render(c, listen_v6=False, query_v6=False))

    def test_validation_copy_drops_only_the_zone(self):
        text = render(config.load({}), blocking=True)
        check = unboundconf.without_zones(text)
        self.assertNotIn("rpz:", check)
        self.assertNotIn("zonefile", check)
        self.assertNotIn("zones.conf", check)
        self.assertEqual(len(text.splitlines()) - len(check.splitlines()), 4)

    def test_always_on_features(self):
        text = render(config.load({}))
        for line in ("prefetch: yes", "do-tcp: yes", "edns-buffer-size: 1232",
                     "auto-trust-anchor-file:", "serve-expired: yes"):
            self.assertIn(line, text)


if __name__ == "__main__":
    unittest.main()
