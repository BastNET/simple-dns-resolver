import unittest
from unittest import mock

import context  # noqa: F401
from sdns import certificate, config as config_module, supervisor


class NewCertificate(unittest.TestCase):
    """How Unbound is told about a certificate."""

    def node(self, serving, reload=(True, "ok")):
        node = supervisor.Supervisor.__new__(supervisor.Supervisor)
        node.certificate = mock.Mock(domain="resolve.example.com")
        node.certificate.digest.return_value = "new"
        node.serving, node.certificate_failures = serving, 0
        node.check_config = mock.Mock(return_value=True)
        node.control = mock.Mock(return_value=reload)
        node.wait_until_ready = mock.Mock(return_value=True)
        for name in ("write_config", "stop_unbound", "start_unbound"):
            setattr(node, name, mock.Mock())
        with mock.patch.object(supervisor.certificate, "days_left", return_value=89.0), \
                mock.patch.object(supervisor.log, "info"), \
                mock.patch.object(supervisor.log, "error"):
            node.finish_certificate(certificate.DONE)
        return node

    def test_a_renewed_one_is_loaded_without_a_restart(self):
        node = self.node(serving="old")
        node.control.assert_called_once_with("fast_reload")
        node.stop_unbound.assert_not_called()

    def test_the_first_one_needs_a_restart_to_open_the_ports(self):
        node = self.node(serving=None)
        node.control.assert_not_called()
        node.stop_unbound.assert_called_once()
        node.start_unbound.assert_called_once()

    def test_a_failed_reload_falls_back_to_a_restart(self):
        node = self.node(serving="old", reload=(False, "error"))
        node.start_unbound.assert_called_once()

    def test_the_same_certificate_changes_nothing(self):
        node = self.node(serving="new")
        node.control.assert_not_called()
        node.stop_unbound.assert_not_called()


class ReportStats(unittest.TestCase):
    """A peer answering under this node's own public address folds into "local"."""

    def node(self, peer_replies, own_addresses=()):
        node = supervisor.Supervisor.__new__(supervisor.Supervisor)
        node.config = config_module.Config(
            allow_v4=("0.0.0.0/0",), allow_v6=(), max_qps=200, blocklist_urls=(),
            blocklist_interval=86400, workers=None, log_level=0, update_day=1,
            stats_interval=300)
        node.control = mock.Mock(return_value=(True, "total.num.queries=0\n"))
        node.zone_blocks = mock.Mock(total=0)
        node.zone_blocks_reported = 0
        node.unbound = mock.Mock(pid=1)
        node.sizing = mock.Mock(msg_mib=1, rrset_mib=1)
        node.sys_previous = None
        node.certificate = None
        node.peers = mock.Mock()
        node.own_addresses = set(own_addresses)
        node.peers.pull_stats.return_value = peer_replies
        node.panel = mock.Mock(db_path="/does/not/matter")
        with mock.patch.object(supervisor.panel, "record") as recorded, \
                mock.patch.object(supervisor.log, "info"), \
                mock.patch.object(supervisor.log, "warn"), \
                mock.patch.object(supervisor.blocklist, "summary", return_value={}), \
                mock.patch.object(supervisor.time, "monotonic", return_value=0):
            node.report_stats()
        node.recorded_rows = recorded.call_args[0][1]
        return node

    def test_a_distinct_peer_keeps_its_own_address(self):
        node = self.node([("203.0.113.9", {"stats": {"queries": 99}})])
        self.assertIn("local", node.recorded_rows)
        self.assertIn("203.0.113.9", node.recorded_rows)

    def test_an_address_recognized_as_our_own_merges_into_local(self):
        node = self.node([("198.51.100.5", {"stats": {"queries": 1}})],
                         own_addresses=["198.51.100.5"])
        self.assertNotIn("local", node.recorded_rows)
        self.assertIn("198.51.100.5 (local)", node.recorded_rows)
        self.assertEqual(len(node.recorded_rows), 1)

    def test_an_unrecognized_address_is_not_merged_even_if_it_matches(self):
        # No reliance on the payload's content: only the address decides.
        node = self.node([("203.0.113.9", {"stats": {"queries": 0}})], own_addresses=())
        self.assertIn("local", node.recorded_rows)
        self.assertIn("203.0.113.9", node.recorded_rows)
