import os
import tempfile
import unittest

import context  # noqa: F401
from sdns import blocklist, rpz
from sdns.rpz import BELOW, EXACT

ZONE = """$TTL 300
@ IN SOA localhost. root.localhost. (
        2026121401 ; serial
        3600 600 86400 60 )
  IN NS localhost.
; a comment
ads.example.com        CNAME .
*.ads.example.com 60 IN CNAME .
nodata.example         CNAME *.
dropped.example        CNAME rpz-drop.
null.example           A 0.0.0.0
good.ads.example.com   CNAME rpz-passthru.
redirect.example       CNAME evil.example.
local.example          A 203.0.113.5
32.1.2.0.192.rpz-ip    CNAME .
ns.bad.example.rpz-nsdname CNAME .
"""


def parse(text):
    parser = rpz.RpzParser()
    entries, bad = [], 0
    for line in text.splitlines(True):
        found, is_bad = parser.parse_line(line)
        entries += found
        bad += is_bad
    return entries, bad


class Parse(unittest.TestCase):
    def test_only_blocking_and_exception_rules_are_taken(self):
        self.assertEqual(parse(ZONE), ([
            (EXACT, "ads.example.com", False), (BELOW, "ads.example.com", False),
            (EXACT, "nodata.example", False), (EXACT, "dropped.example", False),
            (EXACT, "null.example", False), (EXACT, "good.ads.example.com", True)], 0))

    def test_absolute_names_lose_the_origin(self):
        for head in ("$ORIGIN rpz.vendor.test.\n",
                     "rpz.vendor.test. 300 IN SOA a. b. 1 2 3 4 5\n"):
            entries = parse(head + "*.x.example.rpz.vendor.test. CNAME .\n")[0]
            self.assertEqual(entries, [(BELOW, "x.example", False)])

    def test_names_are_normalised_and_invalid_ones_counted(self):
        self.assertEqual(parse("Ads.Example.COM CNAME .\nbücher.example CNAME .\n")[0],
                         [(EXACT, "ads.example.com", False),
                          (EXACT, "xn--bcher-kva.example", False)])
        for owner in ["-bad.example", "bad-.example", "a..example", "single",
                      "x." + "y" * 64, ("a" * 60 + ".") * 4 + "example"]:
            with self.subTest(owner):
                self.assertEqual(parse(owner + " CNAME .\n"), ([], 1))
        self.assertEqual(parse("localhost CNAME .\n"), ([], 0))

    def test_other_formats_yield_nothing(self):
        for text in ("0.0.0.0 a.example\n", "127.0.0.1 localhost a.example\n",
                     "a.example\n", "||a.example^\n",
                     "<html><body>503 Service Unavailable</body></html>\n"):
            with self.subTest(text):
                self.assertEqual(parse(text)[0], [])


class Merge(unittest.TestCase):
    def build(self, *texts):
        """Return (local-zones, rpz rules) as dictionaries."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        urls = []
        for number, text in enumerate(texts):
            path = os.path.join(tmp.name, str(number))
            with open(path, "w") as handle:
                handle.write(text)
            urls.append("file://" + path)
        state = os.path.join(tmp.name, "state")
        self.assertEqual(blocklist.update(tuple(urls), state, 100), blocklist.CHANGED)
        with open(os.path.join(state, "zones.conf")) as handle:
            zones = [(line.split('"')[1].rstrip("."), line.split()[-1]) for line in handle]
        with open(os.path.join(state, "rpz.zone")) as handle:
            rules = [tuple(line.split(" CNAME ")) for line in handle.read().splitlines()
                     if " CNAME " in line]
        for found in (zones, rules):
            self.assertEqual(len(found), len(dict(found)), "duplicate owner")
        self.assertEqual(blocklist.read_meta(state)["domains"], len(zones) + len(rules))
        return dict(zones), dict(rules)

    def test_an_rpz_pair_becomes_one_zone_and_absorbs_what_it_covers(self):
        zones, rules = self.build("x.example CNAME .\n*.x.example CNAME .\n",
                                  "ads.x.example CNAME .\n", "X.Example CNAME .\n",
                                  "ads.x.example CNAME .\n")
        self.assertEqual((zones, rules), ({"x.example": "always_nxdomain"}, {}))

    def test_exact_and_below_only_stay_in_rpz(self):
        zones, rules = self.build("a.example CNAME .\nwww.a.example CNAME .\n",
                                  "*.b.example CNAME .\n")
        self.assertEqual(zones, {})
        self.assertEqual(rules, {"a.example": ".", "www.a.example": ".", "*.b.example": "."})

    def test_names_that_only_look_alike_are_not_covered(self):
        zones, rules = self.build("a.example CNAME .\n*.a.example CNAME .\n"
                                  "a-b.example CNAME .\nxa.example CNAME .\n"
                                  "z.a.example CNAME .\n")
        self.assertEqual(set(zones), {"a.example"})
        self.assertEqual(set(rules), {"a-b.example", "xa.example"})

    def test_exceptions_carve_wider_blocks_but_never_undo_a_block(self):
        def pair(name):
            return f"{name} CNAME .\n*.{name} CNAME .\n"

        def allow(name):
            return f"{name} CNAME rpz-passthru.\n"

        zones, rules = self.build(
            pair("a.example") + allow("ok.a.example") + allow("blocked.example")
            + allow("unrelated.example"),
            "blocked.example CNAME .\n",
            "*.b.example CNAME .\n" + allow("fine.b.example"),
            pair("deeper.ok.a.example"))
        self.assertEqual(zones, {"a.example": "always_nxdomain", "ok.a.example": "transparent",
                                 "deeper.ok.a.example": "always_nxdomain"})
        self.assertEqual(rules, {"blocked.example": ".", "*.b.example": ".",
                                 "fine.b.example": "rpz-passthru.",
                                 "*.fine.b.example": "rpz-passthru."})


if __name__ == "__main__":
    unittest.main()
