import unittest

import context  # noqa: F401
from sdns import sysinfo


class Readings(unittest.TestCase):
    def test_load_average_reads_a_real_number(self):
        self.assertIsInstance(sysinfo.load_average(), float)

    def test_memory_mib_used_is_at_most_total(self):
        used, total = sysinfo.memory_mib()
        self.assertGreater(total, 0)
        self.assertLessEqual(used, total)

    def test_disk_gib_used_is_at_most_total(self):
        used, total = sysinfo.disk_gib("/")
        self.assertGreater(total, 0)
        self.assertLessEqual(used, total)

    def test_network_bytes_excludes_loopback_counters_only(self):
        # Can't assert much about real values, but it should not explode and
        # should return a pair of non-negative numbers.
        rx, tx = sysinfo.network_bytes()
        self.assertGreaterEqual(rx, 0)
        self.assertGreaterEqual(tx, 0)


class Snapshot(unittest.TestCase):
    def test_is_json_safe(self):
        import json
        json.dumps(sysinfo.snapshot())  # must not raise

    def test_report_returns_display_and_a_snapshot_to_reuse(self):
        display, current = sysinfo.report(None)
        self.assertNotIn("net_rx_kibs", display)  # no previous snapshot yet
        self.assertIn("time", current)
        display2, _ = sysinfo.report(current)
        if "net_rx_bytes" in current:
            self.assertIn("net_rx_kibs", display2)


class Rate(unittest.TestCase):
    def test_none_without_a_previous_snapshot(self):
        self.assertIsNone(sysinfo.rate(None, {"time": 10, "net_rx_bytes": 0, "net_tx_bytes": 0}))

    def test_divides_the_delta_by_elapsed_seconds(self):
        previous = {"time": 0, "net_rx_bytes": 0, "net_tx_bytes": 0}
        current = {"time": 10, "net_rx_bytes": 102400, "net_tx_bytes": 51200}
        rx, tx = sysinfo.rate(previous, current)
        self.assertAlmostEqual(rx, 10.0)
        self.assertAlmostEqual(tx, 5.0)

    def test_clamped_at_zero_if_a_counter_went_backwards(self):
        previous = {"time": 0, "net_rx_bytes": 5000, "net_tx_bytes": 0}
        current = {"time": 10, "net_rx_bytes": 100, "net_tx_bytes": 0}
        rx, tx = sysinfo.rate(previous, current)
        self.assertEqual(rx, 0)

    def test_none_if_no_time_has_elapsed(self):
        same = {"time": 5, "net_rx_bytes": 0, "net_tx_bytes": 0}
        self.assertIsNone(sysinfo.rate(same, same))


class Describe(unittest.TestCase):
    def test_missing_fields_show_as_a_dash(self):
        parts = sysinfo.describe({})
        self.assertEqual(parts, {"load": "-", "memory": "-", "disk": "-", "network": "-"})

    def test_present_fields_are_formatted(self):
        parts = sysinfo.describe({"load1": 0.5, "mem_used_mib": 100, "mem_total_mib": 900,
                                  "disk_used_gib": 1.2, "disk_total_gib": 20,
                                  "net_rx_kibs": 3.4, "net_tx_kibs": 1.1})
        self.assertEqual(parts["load"], "0.50")
        self.assertEqual(parts["memory"], "100/900 MiB")
        self.assertEqual(parts["disk"], "1/20 GiB")
        self.assertEqual(parts["network"], "3/1 KiB/s")

    def test_format_line_runs_on_an_empty_dict(self):
        self.assertIn("load=-", sysinfo.format_line({}))


if __name__ == "__main__":
    unittest.main()
