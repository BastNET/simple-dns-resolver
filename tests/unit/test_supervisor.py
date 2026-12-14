import unittest
from unittest import mock

import context  # noqa: F401
from sdns import certificate, supervisor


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
