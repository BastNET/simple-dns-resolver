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

    def test_every_line_of_a_message_is_marked(self):
        self.assertEqual(self.capture(lambda: log.error("one\ntwo")),
                         ["[sdns]    ERROR one", "[sdns]    ERROR two"])

    def test_a_command_s_output_and_status(self):
        status = []
        lines = self.capture(lambda: status.append(log.run(
            [sys.executable, "-c", "import sys; print('out'); sys.exit(3)"], "apt")))
        self.assertEqual((lines, status), (["[apt]     INFO  out"], [3]))
