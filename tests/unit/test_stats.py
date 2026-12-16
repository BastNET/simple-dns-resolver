import unittest

import context  # noqa: F401
from sdns import config, stats

OUTPUT = """total.num.queries=1500
total.num.cachehits=1200
total.num.cachemiss=300
total.num.queries_ip_ratelimited=7
total.recursion.time.avg=0.082010
num.answer.rcode.NXDOMAIN=215
num.answer.rcode.SERVFAIL=2
num.rpz.action.rpz-nxdomain=170
num.rpz.action.rpz-nodata=8
num.rpz.action.rpz-drop=2
num.rpz.action.rpz-passthru=40
time.elapsed=300.004
"""


class Summary(unittest.TestCase):
    def test_line(self):
        self.assertEqual(
            stats.summary(OUTPUT, 153),
            "stats 5m: q=1500  qps=5.0   blocked=180(12%)   hit=80%  "
            "nx=45    fail=2    limited=7     rec=82ms   mem=153M")

    def test_local_zone_blocks(self):
        line = stats.summary(OUTPUT.replace("NXDOMAIN=215", "NXDOMAIN=235"), None,
                             zone_blocks=20)
        self.assertIn(" blocked=200(13%) ", line)
        self.assertIn(" nx=45 ", line)

    def test_cache_use(self):
        counters = OUTPUT + ("msg.cache.count=2600\nrrset.cache.count=16700\n"
                             "mem.cache.message=1048576\nmem.cache.rrset=2621440\n")
        self.assertIn(" rec=82ms   cache=2600/16700  3.5M/16M  mem=153M",
                      stats.summary(counters, 153, 16))

    def test_idle_or_unknown(self):
        self.assertEqual(stats.summary("time.elapsed=300\nhistogram=x\n", None),
                         "stats 5m: q=0     qps=0.0   blocked=0          hit=-    "
                         "nx=0     fail=0    limited=0     rec=-")

    def test_fields_line_up(self):
        busy = stats.summary(OUTPUT.replace("=1500", "=61000"), 213, 16)
        quiet = stats.summary("time.elapsed=300\n", 68, 16)
        for name in ("qps=", "blocked=", "hit=", "nx=", "fail=", "limited=", "rec=", "mem="):
            with self.subTest(name):
                self.assertEqual(busy.index(name), quiet.index(name))

    def test_snapshot_is_json_safe(self):
        import json
        json.dumps(stats.snapshot(OUTPUT, 153, 16))  # raises if not plain types

    def test_format_line_matches_summary(self):
        values = stats.snapshot(OUTPUT, 153, 16)
        self.assertEqual(stats.format_line(f"stats {values['seconds'] / 60:.0f}m: ", values),
                         stats.summary(OUTPUT, 153, 16))

    def test_combine_adds_counts(self):
        a = stats.snapshot(OUTPUT, 153)
        b = stats.snapshot(OUTPUT.replace("=1500", "=500"), None)
        combined = stats.combine([a, b])
        self.assertEqual(combined["queries"], 2000)
        self.assertEqual(combined["blocked"], 360)
        self.assertNotIn("mem_mib", combined)  # per-node, not summed

    def test_combine_of_nothing(self):
        self.assertEqual(stats.combine([]), {"seconds": 0, "queries": 0, "blocked": 0,
                                             "nx": 0, "fail": 0, "limited": 0,
                                             "hits": 0, "misses": 0})

    def test_setting(self):
        def interval(value):
            return config.load({"ALLOW": "", "STATS_INTERVAL": value}).stats_interval

        self.assertEqual([interval(v) for v in ("", "0", "90s", "1h")], [300, 0, 90, 3600])
        for value in ("30s", "5", "off"):
            with self.subTest(value), self.assertRaisesRegex(config.ConfigError, "STATS_INTERVAL"):
                interval(value)


if __name__ == "__main__":
    unittest.main()
