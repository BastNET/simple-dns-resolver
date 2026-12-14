import unittest

import context  # noqa: F401
from sdns import config, stats

OUTPUT = """total.num.queries=1500
total.num.cachehits=1200
total.num.cachemiss=300
total.num.queries_ip_ratelimited=7
total.recursion.time.avg=0.082010
num.answer.rcode.NXDOMAIN=45
num.answer.rcode.SERVFAIL=2
time.elapsed=300.004
"""


class Summary(unittest.TestCase):
    def test_line(self):
        self.assertEqual(
            stats.summary(OUTPUT, 153),
            "stats 5m: q=1500 qps=5.0 hit=80% nx=45 fail=2 limited=7 rec=82ms mem=153M")

    def test_idle_or_unknown(self):
        self.assertEqual(stats.summary("time.elapsed=300\nhistogram=x\n", None),
                         "stats 5m: q=0 qps=0.0 nx=0 fail=0 limited=0")

    def test_setting(self):
        def interval(value):
            return config.load({"ALLOW": "", "STATS_INTERVAL": value}).stats_interval

        self.assertEqual([interval(v) for v in ("", "0", "90s", "1h")], [300, 0, 90, 3600])
        for value in ("30s", "5", "off"):
            with self.subTest(value), self.assertRaisesRegex(config.ConfigError, "STATS_INTERVAL"):
                interval(value)


if __name__ == "__main__":
    unittest.main()
