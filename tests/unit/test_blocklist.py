import os
import tempfile
import unittest
from unittest import mock

import context  # noqa: F401
from sdns import blocklist


def zone_file(*names):
    return "".join(f"{name} CNAME .\n" for name in names)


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
            return sorted(line.split()[0] for line in handle if line.endswith("CNAME .\n"))

    def test_multiple_sources_are_merged_and_deduplicated(self):
        a = self.source("a", "﻿" + zone_file("b.example", "a.example"))
        b = self.source("b", zone_file("A.EXAMPLE", "c.example"))
        self.assertEqual(blocklist.update((a, b), self.state, 100), blocklist.CHANGED)
        self.assertEqual(self.zone(), ["a.example", "b.example", "c.example"])
        self.assertEqual(blocklist.update((a, b), self.state, 100), blocklist.UNCHANGED)

    def test_failed_source_keeps_its_last_copy(self):
        a = self.source("a", zone_file("a.example"))
        b = self.source("b", zone_file("b.example"))
        blocklist.update((a, b), self.state, 100)
        os.unlink(b[7:])
        self.source("a", zone_file("a2.example"))
        self.assertEqual(blocklist.update((a, b), self.state, 100), blocklist.CHANGED)
        self.assertEqual(self.zone(), ["a2.example", "b.example"])
        self.assertEqual(blocklist.read_meta(self.state)["failed"], 1)

    def test_bad_content_never_replaces_a_good_list(self):
        a = self.source("a", zone_file("a.example"))
        blocklist.update((a,), self.state, 100)
        for content in ["", "<html>\n<body> 503 Service Unavailable </body>\n</html>\n",
                        "# only comments\n",
                        "0.0.0.0 b.example\n", "b.example\n"]:
            self.source("a", content)
            self.assertEqual(blocklist.update((a,), self.state, 100), blocklist.UNCHANGED)
            self.assertEqual(self.zone(), ["a.example"])

    def test_nothing_usable_leaves_zone_alone(self):
        a = self.source("a", zone_file("a.example"))
        blocklist.update((a,), self.state, 100)
        missing = "file:///does/not/exist"
        self.assertEqual(blocklist.update((missing,), self.state, 100), blocklist.FAILED)
        self.assertEqual(self.zone(), ["a.example"])

    def test_too_large_for_memory_is_loaded_with_a_warning(self):
        a = self.source("a", zone_file("a.example"))
        blocklist.update((a,), self.state, 2)
        self.source("a", zone_file("a.example", "b.example", "c.example"))
        with mock.patch.object(blocklist.log, "warn") as warn:
            self.assertEqual(blocklist.update((a,), self.state, 2), blocklist.CHANGED)
        self.assertEqual(self.zone(), ["a.example", "b.example", "c.example"])
        self.assertIn("loading them anyway", warn.call_args.args[0])

    def test_removed_source_is_forgotten_and_previous_zone_saved(self):
        a, b = self.source("a", zone_file("a.example")), self.source("b", zone_file("b.example"))
        blocklist.update((a, b), self.state, 100)
        blocklist.update((a,), self.state, 100)
        self.assertEqual(self.zone(), ["a.example"])
        self.assertEqual(len(os.listdir(os.path.join(self.state, "sources"))), 1)
        self.assertTrue(os.path.exists(os.path.join(self.state, "rpz.zone.prev")))
        self.assertFalse([n for n in os.listdir(self.state) if n.startswith(".work-")])

    def test_crash_while_writing_leaves_old_zone(self):
        a = self.source("a", zone_file("a.example"))
        blocklist.update((a,), self.state, 100)
        self.source("a", zone_file("b.example"))
        with mock.patch.object(blocklist.os, "fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                blocklist.update((a,), self.state, 100)
        self.assertEqual(self.zone(), ["a.example"])

    def test_truncated_download_is_rejected(self):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.headers = {"Content-Length": "100"}
        response.read1.side_effect = [zone_file("a.example").encode(), b""]
        with mock.patch.object(blocklist.urllib.request, "urlopen", return_value=response):
            with self.assertRaisesRegex(ValueError, "truncated"):
                blocklist.download("http://lists.invalid/x", mock.Mock())


if __name__ == "__main__":
    unittest.main()
