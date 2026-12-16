import base64
import tempfile
import unittest
from unittest import mock

import context  # noqa: F401
from sdns import log, panel


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class Auth(unittest.TestCase):
    def test_matching_credentials(self):
        self.assertTrue(panel.check_auth(basic("admin", "hunter2"), "admin", "hunter2"))

    def test_wrong_password_or_user(self):
        self.assertFalse(panel.check_auth(basic("admin", "wrong"), "admin", "hunter2"))
        self.assertFalse(panel.check_auth(basic("eve", "hunter2"), "admin", "hunter2"))

    def test_missing_or_malformed_header(self):
        for header in (None, "", "Bearer x", "Basic not-base64!!", "Basic " + base64.b64encode(
                b"nocolon").decode()):
            with self.subTest(header):
                self.assertFalse(panel.check_auth(header, "admin", "hunter2"))


class Allow(unittest.TestCase):
    def test_v4_range(self):
        self.assertTrue(panel.allowed("198.51.100.5", ("198.51.100.0/24",), (), None))
        self.assertFalse(panel.allowed("198.51.101.5", ("198.51.100.0/24",), (), None))

    def test_v6_range(self):
        self.assertTrue(panel.allowed("2001:db8::1", (), ("2001:db8::/32",), None))

    def test_open_wide(self):
        self.assertTrue(panel.allowed("203.0.113.9", ("0.0.0.0/0",), ("::/0",), None))

    def test_hostname_addresses(self):
        class Hostnames:
            def networks(self):
                return ("203.0.113.0/32",)

        self.assertTrue(panel.allowed("203.0.113.0", (), (), Hostnames()))
        self.assertFalse(panel.allowed("203.0.113.1", (), (), Hostnames()))

    def test_malformed_address(self):
        self.assertFalse(panel.allowed("not-an-address", ("0.0.0.0/0",), (), None))


class Store(unittest.TestCase):
    def test_empty_until_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(panel.latest(f"{directory}/panel.db"), {})

    def test_latest_is_the_newest_row_per_node(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"q": 1}, "b": {"q": 2}}, when=100)
            panel.record(path, {"a": {"q": 3}}, when=200)
            rows = panel.latest(path, now=200)
            self.assertEqual(rows["a"], (200, {"q": 3}))
            self.assertEqual(rows["b"], (100, {"q": 2}))

    def test_old_rows_are_pruned(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"q": 1}}, when=0)
            panel.record(path, {"a": {"q": 2}}, when=panel.KEEP_DAYS * 86400 + 10)
            now = panel.KEEP_DAYS * 86400 + 10
            self.assertEqual(panel.latest(path, now=now)["a"], (now, {"q": 2}))

    def test_a_node_no_longer_written_to_eventually_drops_out(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"settings": {"stats_interval": 60}}}, when=1000)
            self.assertIn("a", panel.latest(path, now=1000 + 3 * 60))
            self.assertNotIn("a", panel.latest(path, now=1000 + 3 * 60 + 1))

    def test_a_row_without_settings_uses_the_default_interval(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"q": 1}}, when=1000)
            self.assertIn("a", panel.latest(path, now=1000 + 3 * panel.DEFAULT_INTERVAL))
            self.assertNotIn("a", panel.latest(path, now=1000 + 3 * panel.DEFAULT_INTERVAL + 1))


class Render(unittest.TestCase):
    def test_runs_without_data_or_log_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            body = panel.render(f"{directory}/panel.db", [], "resolve.example.com")
        self.assertIn(b"resolve.example.com", body)
        self.assertIn(b"<html>", body)

    def test_includes_each_node_and_a_combined_row(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"local": {"stats": {"queries": 3}},
                               "203.0.113.9": {"stats": {"queries": 5}}})
            body = panel.render(path, ["a log line\n"], "resolve.example.com").decode()
        self.assertIn("local", body)
        self.assertIn("203.0.113.9", body)
        self.assertIn("all 2 nodes", body)
        self.assertIn("a log line", body)

    def test_no_client_data_leaks_through_escaping(self):
        body = panel.render("/does/not/exist", ["<script>alert(1)</script>\n"], "x").decode()
        self.assertNotIn("<script>", body)

    def test_auto_refreshes_with_no_javascript(self):
        body = panel.render("/does/not/exist", [], "x").decode()
        self.assertIn(f'<meta http-equiv="refresh" content="{panel.REFRESH_SECONDS}">', body)
        self.assertNotIn("<script", body)

    def test_shows_each_nodes_blocklist_in_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"blocklist": {"urls": ["u1", "u2"], "domains": 846641,
                                                     "weight": 634980, "failed": 1,
                                                     "updated": __import__("time").time()}}})
            body = panel.render(path, [], "x").decode()
        self.assertIn("846641", body)
        self.assertIn("634980", body)
        self.assertIn("blocklist_sources", body)
        self.assertIn("<td>2</td>", body)  # two sources

    def test_a_different_blocklist_build_time_is_not_flagged_as_a_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"blocklist": {"urls": [], "updated": 100}},
                               "b": {"blocklist": {"urls": [], "updated": 200}}})
            body = panel.render(path, [], "x").decode()
        self.assertNotIn("blocklist_built (differs)", body)

    def test_settings_mismatch_is_marked(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"settings": {"stats_interval": 300, "max_qps": 50}},
                               "b": {"settings": {"stats_interval": 60, "max_qps": 50}}})
            body = panel.render(path, [], "x").decode()
        self.assertIn("stats_interval (differs)", body)
        self.assertNotIn("max_qps (differs)", body)

    def test_shows_each_nodes_system_resources_next_to_its_stats(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"system": {"load1": 0.42, "mem_used_mib": 500,
                                                 "mem_total_mib": 900}}})
            body = panel.render(path, [], "x").decode()
        self.assertIn("0.42", body)
        self.assertIn("500/900 MiB", body)

    def test_settings_table_omitted_fields_show_as_dash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"settings": {"update_day": None}}})
            body = panel.render(path, [], "x").decode()
        self.assertIn("<td>-</td>", body)

    def test_shows_each_nodes_certificate_in_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"certificate": {"domain": "n1.example.com",
                                                      "days_left": 62.391, "serving": True}}})
            body = panel.render(path, [], "x").decode()
        self.assertIn("n1.example.com", body)
        self.assertIn("62.4", body)
        self.assertIn("certificate_serving", body)

    def test_a_different_certificate_countdown_is_not_flagged_as_a_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/panel.db"
            panel.record(path, {"a": {"certificate": {"days_left": 10}},
                               "b": {"certificate": {"days_left": 70}}})
            body = panel.render(path, [], "x").decode()
        self.assertNotIn("certificate_days_left (differs)", body)

    def test_the_refresh_interval_is_shown_as_plain_text(self):
        body = panel.render("/does/not/exist", [], "x").decode()
        self.assertIn(f"Refreshes every {panel.REFRESH_SECONDS}s", body)


def config(tls_domain="n.example.com", panel_user=""):
    return mock.Mock(tls_domain=tls_domain, panel_user=panel_user)


class Start(unittest.TestCase):
    """The listener thread itself is not started here -- that needs a real
    socket and certificate, exercised instead by the integration test."""

    def setUp(self):
        self.addCleanup(setattr, log, "sink", log.sink)
        patcher = mock.patch.object(panel.threading, "Thread")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_off_without_tls_domain(self):
        self.assertIsNone(panel.start(config(tls_domain=""), None, "/does/not/matter"))

    def test_healthz_only_without_panel_user(self):
        log.sink = None
        result = panel.start(config(panel_user=""), None, "/does/not/matter")
        self.assertIsNotNone(result)
        self.assertIsNone(log.sink)  # no log tail kept: the dashboard is off

    def test_logs_to_the_panel_with_panel_user(self):
        result = panel.start(config(panel_user="admin"), None, "/does/not/matter")
        self.assertEqual(log.sink.__self__, result)


class Handler(unittest.TestCase):
    """do_GET against a stand-in request/server, no real socket."""

    def request(self, path, panel_user="admin"):
        handler = panel.Handler.__new__(panel.Handler)
        handler.path = path
        handler.client_address = ("203.0.113.9", 12345)
        handler.headers = {}
        handler.server = mock.Mock()
        handler.server.panel.config = config(panel_user=panel_user)
        handler.server.panel.hostnames = None
        handler.wfile = mock.Mock()
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        handler.close_connection = False
        with mock.patch.object(panel, "allowed", return_value=True):
            handler.do_GET()
        return handler

    def test_healthz_needs_no_credentials_or_allow_list(self):
        with mock.patch.object(panel.health, "check", return_value=(True, "resolving")):
            handler = self.request("/healthz", panel_user="")
        handler.send_response.assert_called_with(200)
        handler.wfile.write.assert_called_with(b"resolving\n")

    def test_healthz_reports_a_failure_as_503(self):
        with mock.patch.object(panel.health, "check", return_value=(False, "no answer")):
            handler = self.request("/healthz")
        handler.send_response.assert_called_with(503)

    def test_the_dashboard_is_off_without_panel_user(self):
        handler = self.request("/", panel_user="")
        self.assertTrue(handler.close_connection)
        handler.send_response.assert_not_called()


if __name__ == "__main__":
    unittest.main()
