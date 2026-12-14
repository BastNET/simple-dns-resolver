import datetime
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import context  # noqa: F401
from sdns import pkgupdate

D = datetime.date


class Schedule(unittest.TestCase):
    def test_last_scheduled(self):
        self.assertEqual(pkgupdate.last_scheduled(D(2026, 3, 7), 7), D(2026, 3, 7))
        self.assertEqual(pkgupdate.last_scheduled(D(2026, 3, 6), 7), D(2026, 2, 7))
        self.assertEqual(pkgupdate.last_scheduled(D(2026, 1, 1), 28), D(2025, 12, 28))

    def test_due(self):
        due = pkgupdate.is_due
        today = D(2026, 3, 10)
        self.assertTrue(due(today, 10, D(2026, 3, 9), None), "the day itself")
        self.assertFalse(due(today, 10, D(2026, 3, 10), None), "image built today")
        self.assertFalse(due(today, 7, D(2026, 1, 1), D(2026, 3, 7)), "done this month")
        self.assertTrue(due(today, 7, D(2026, 1, 1), D(2026, 3, 6)), "missed while stopped")
        self.assertTrue(due(today, 7, D(2026, 1, 1), D(2025, 11, 7)), "missed for months")
        self.assertFalse(due(today, 7, D(2026, 3, 8), None), "newer image")
        self.assertTrue(due(today, 7, None, None), "no record at all")


class Run(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = tmp.name

    def test_failure_records_nothing_and_stays_due(self):
        with mock.patch.object(pkgupdate, "installed", return_value={"unbound": "1"}), \
                mock.patch.object(pkgupdate, "_run",
                                  side_effect=subprocess.CalledProcessError(100, "apt-get")), \
                mock.patch.object(pkgupdate.subprocess, "run"):
            self.assertEqual(pkgupdate.update(self.state), pkgupdate.FAILED)
        self.assertFalse(os.path.exists(os.path.join(self.state, "last-success")))
        self.assertTrue(pkgupdate.due(7, self.state))

    def test_only_one_at_a_time(self):
        import fcntl
        with open(os.path.join(self.state, "lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(pkgupdate.update(self.state), pkgupdate.BUSY)

    def test_success(self):
        versions = [{"unbound": "1"}, {"unbound": "2"}]
        with mock.patch.object(pkgupdate, "installed", side_effect=versions), \
                mock.patch.object(pkgupdate, "upgrade") as upgrade, \
                mock.patch.object(pkgupdate, "_run"), \
                mock.patch.object(pkgupdate.subprocess, "run"):
            self.assertEqual(pkgupdate.update(self.state), pkgupdate.CHANGED)
        upgrade.assert_called_once()
        self.assertFalse(pkgupdate.due(7, self.state))

    def plan(self, simulation):
        result = mock.Mock(stdout=simulation)
        with mock.patch.object(pkgupdate.subprocess, "run", return_value=result), \
                mock.patch.object(pkgupdate, "_run") as run:
            pkgupdate.upgrade()
        return run

    def test_library_transitions_are_allowed(self):
        run = self.plan("Inst libssl4 (4.0 Debian)\nRemv libssl3t64 [3.6]\n")
        self.assertEqual(run.call_args.args[0][-1], "dist-upgrade")

    def test_random_day_is_picked_once(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "update-day")
            day = pkgupdate.chosen_day(path)
            self.assertIn(day, range(1, 29))
            self.assertEqual({pkgupdate.chosen_day(path) for _ in range(20)}, {day})
            for junk in ("", "0", "29", "monday"):
                with open(path, "w") as handle:
                    handle.write(junk)
                self.assertIn(pkgupdate.chosen_day(path), range(1, 29))

    def test_never_removes_what_the_resolver_is_made_of(self):
        for package in ("unbound", "python3:amd64", "tini"):
            with self.subTest(package), self.assertRaisesRegex(RuntimeError, "would remove"):
                self.plan(f"Remv {package} [1.0]\n")


if __name__ == "__main__":
    unittest.main()
