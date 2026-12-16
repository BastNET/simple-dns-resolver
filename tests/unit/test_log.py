import io
import sys
import unittest
from unittest import mock

import context  # noqa: F401
from sdns import log

STAMP = r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4} "


class Format(unittest.TestCase):
    def capture(self, action):
        with mock.patch.object(log.sys, "stderr", io.StringIO()) as out:
            action()
        lines = out.getvalue().splitlines()
        for line in lines:
            self.assertRegex(line, STAMP)
        return [line.split(" ", 1)[1] for line in lines]

    def test_sink_gets_every_line(self):
        captured = []
        with mock.patch.object(log, "sink", captured.append), \
                mock.patch.object(log.sys, "stderr", io.StringIO()):
            log.info("one\ntwo")
        self.assertEqual(len(captured), 2)
        self.assertIn("one", captured[0])
        self.assertIn("two", captured[1])

    def test_a_broken_sink_does_not_stop_logging(self):
        def broken(line):
            raise ValueError("boom")

        with mock.patch.object(log, "sink", broken), \
                mock.patch.object(log.sys, "stderr", io.StringIO()) as out:
            log.info("still logged")
        self.assertIn("still logged", out.getvalue())

    def test_unbound_lines_are_rewritten(self):
        stream = io.BytesIO(
            b"Dec 14 15:02:16 unbound[11:0] notice: init module 0: respip\n"
            b"Dec 14 15:08:06 unbound[11:0] error: ssl handshake failed\n"
            b"[1797260536] unbound[11:1] warning: so-rcvbuf not granted\n"
            b"Dec 14 14:38:20 unbound[11:0] fatal error: could not open ports\n"
            b"a line in no known form\n\n")
        self.assertEqual(self.capture(lambda: log.relay(stream, "unbound")), [
            "[unbound] INFO  init module 0: respip",
            "[unbound] ERROR ssl handshake failed",
            "[unbound] WARN  so-rcvbuf not granted",
            "[unbound] ERROR could not open ports",
            "[unbound] INFO  a line in no known form"])

    def test_lines_to_skip_are_dropped(self):
        stream = io.BytesIO(
            b"Dec 14 17:10:01 unbound[11:0] error: ssl handshake failed: channel closed\n"
            b"Dec 14 17:10:03 unbound[11:0] error: could not open ports\n")
        self.assertEqual(
            self.capture(lambda: log.relay(stream, "unbound", "ssl handshake failed")),
            ["[unbound] ERROR could not open ports"])

    def test_local_zone_reports_are_counted_and_never_written(self):
        lines = (
            "ads.example. always_nxdomain 192.0.2.7@5000 x.ads.example. A IN",
            "ads.example. always_nxdomain 2001:db8::7@5001 ads.example. AAAA IN",
            "localhost. redirect 192.0.2.7@5002 localhost. A IN",
            "10.in-addr.arpa. static 192.0.2.7@5003 5.0.0.10.in-addr.arpa. PTR IN",
            "ok.ads.example. transparent 192.0.2.7@5004 ok.ads.example. A IN",
            "start of service (unbound 1.26.3).")
        stream = io.BytesIO("".join(
            f"Dec 14 19:00:00 unbound[11:0] info: {line}\n" for line in lines).encode())
        blocked = log.Counter()
        self.assertEqual(
            self.capture(lambda: log.relay(stream, "unbound", blocked=blocked)),
            ["[unbound] INFO  start of service (unbound 1.26.3)."])
        self.assertEqual(blocked.total, 2)

    def test_every_line_of_a_message_is_marked(self):
        self.assertEqual(self.capture(lambda: log.error("one\ntwo")),
                         ["[sdns]    ERROR one", "[sdns]    ERROR two"])

    def test_a_command_s_output_and_status(self):
        status = []
        lines = self.capture(lambda: status.append(log.run(
            [sys.executable, "-c", "import sys; print('out'); sys.exit(3)"], "apt")))
        self.assertEqual((lines, status), (["[apt]     INFO  out"], [3]))
