import os
import tempfile
import unittest
from unittest import mock

import context  # noqa: F401
from sdns import blocklist


class Parse(unittest.TestCase):
    def names(self, line):
        return blocklist.parse_line(line)[0]

    def test_hosts_and_domain_lines(self):
        self.assertEqual(self.names("0.0.0.0 Ads.Example.COM."), ["ads.example.com"])
        self.assertEqual(self.names("127.0.0.1\ta.example b.example # why"),
                         ["a.example", "b.example"])
        self.assertEqual(self.names(":: c.example"), ["c.example"])
        self.assertEqual(self.names("plain.example"), ["plain.example"])
        self.assertEqual(self.names("0.0.0.0 bücher.example"), ["xn--bcher-kva.example"])

    def test_ignored(self):
        for line in ["", "# comment", "! adblock comment", "10.1.2.3", "::1",
                     "127.0.0.1 localhost", "::1 ip6-localhost ip6-loopback",
                     "0.0.0.0 0.0.0.0", "192.168.1.1 router.example",
                     "||ads.example^", "http://ads.example/x", "single",
                     "-bad.example", "bad-.example", "a..example", "x." + "y" * 64,
                     ("a" * 60 + ".") * 4 + "example", 'evil.example CNAME .', "$ORIGIN"]:
            with self.subTest(line):
                self.assertEqual(self.names(line), [])


class Update(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = os.path.join(self.tmp.name, "state")

    def source(self, name, text):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return "file://" + path

    def zone(self):
        with open(os.path.join(self.state, "rpz.zone")) as handle:
            return [line.split()[0] for line in handle if line.endswith("CNAME .\n")]

    def test_multiple_sources_are_merged_and_deduplicated(self):
        a = self.source("a", "﻿0.0.0.0 b.example\n0.0.0.0 a.example\n")
        b = self.source("b", "A.EXAMPLE\nc.example\n")
        self.assertEqual(blocklist.update((a, b), self.state, 100), blocklist.CHANGED)
        self.assertEqual(self.zone(), ["a.example", "b.example", "c.example"])
        self.assertEqual(blocklist.update((a, b), self.state, 100), blocklist.UNCHANGED)

    def test_failed_source_keeps_its_last_copy(self):
        a = self.source("a", "a.example\n")
        b = self.source("b", "b.example\n")
        blocklist.update((a, b), self.state, 100)
        os.unlink(b[7:])
        self.source("a", "a2.example\n")
        self.assertEqual(blocklist.update((a, b), self.state, 100), blocklist.CHANGED)
        self.assertEqual(self.zone(), ["a2.example", "b.example"])
        self.assertEqual(blocklist.read_meta(self.state)["failed"], 1)

    def test_bad_content_never_replaces_a_good_list(self):
        a = self.source("a", "a.example\n")
        blocklist.update((a,), self.state, 100)
        for content in ["", "<html>\n<body> 503 Service Unavailable </body>\n</html>\n",
                        "# only comments\n"]:
            self.source("a", content)
            self.assertEqual(blocklist.update((a,), self.state, 100), blocklist.UNCHANGED)
            self.assertEqual(self.zone(), ["a.example"])

    def test_nothing_usable_leaves_zone_alone(self):
        a = self.source("a", "a.example\n")
        blocklist.update((a,), self.state, 100)
        missing = "file:///does/not/exist"
        self.assertEqual(blocklist.update((missing,), self.state, 100), blocklist.FAILED)
        self.assertEqual(self.zone(), ["a.example"])

    def test_too_large_for_memory_is_rejected(self):
        a = self.source("a", "a.example\n")
        blocklist.update((a,), self.state, 2)
        self.source("a", "a.example\nb.example\nc.example\n")
        self.assertEqual(blocklist.update((a,), self.state, 2), blocklist.FAILED)
        self.assertEqual(self.zone(), ["a.example"])

    def test_removed_source_is_forgotten_and_previous_zone_saved(self):
        a, b = self.source("a", "a.example\n"), self.source("b", "b.example\n")
        blocklist.update((a, b), self.state, 100)
        blocklist.update((a,), self.state, 100)
        self.assertEqual(self.zone(), ["a.example"])
        self.assertEqual(len(os.listdir(os.path.join(self.state, "sources"))), 1)
        self.assertTrue(os.path.exists(os.path.join(self.state, "rpz.zone.prev")))
        self.assertFalse([n for n in os.listdir(self.state) if n.startswith(".work-")])

    def test_crash_while_writing_leaves_old_zone(self):
        a = self.source("a", "a.example\n")
        blocklist.update((a,), self.state, 100)
        self.source("a", "b.example\n")
        with mock.patch.object(blocklist.os, "fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                blocklist.update((a,), self.state, 100)
        self.assertEqual(self.zone(), ["a.example"])

    def test_truncated_download_is_rejected(self):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.headers = {"Content-Length": "100"}
        response.read1.side_effect = [b"a.example\n", b""]
        with mock.patch.object(blocklist.urllib.request, "urlopen", return_value=response):
            with self.assertRaisesRegex(ValueError, "truncated"):
                blocklist.download("http://lists.invalid/x", mock.Mock())


if __name__ == "__main__":
    unittest.main()
