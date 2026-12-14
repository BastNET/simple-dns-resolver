import os
import tempfile
import unittest

import context  # noqa: F401
from sdns import resources
from sdns.resources import MIB


class Sizing(unittest.TestCase):
    def test_reference_points(self):
        small = resources.size(512 * MIB, 2)
        self.assertEqual((small.msg_mib, small.rrset_mib), (42, 86))
        large = resources.size(1024 * MIB, 4)
        self.assertEqual((large.msg_mib, large.rrset_mib), (85, 171))

    def test_cache_comes_in_steps(self):
        for limit in (128, 512, 967, 1024, 3000, 8192, 64 * 1024):
            for names in (0, 200_000, 900_000):
                s = resources.size(limit * MIB, 2, blocked_names=names, blocking=bool(names))
                self.assertIn(s.msg_mib + s.rrset_mib, resources.CACHE_STEPS_MIB, (limit, names))

    def test_limits(self):
        tiny = resources.size(128 * MIB, 8)
        self.assertEqual((tiny.threads, tiny.msg_mib, tiny.rrset_mib), (1, 5, 11))
        huge = resources.size(64 * 1024 * MIB, 64)
        self.assertEqual((huge.threads, huge.msg_mib, huge.rrset_mib), (16, 341, 683))
        self.assertEqual(resources.size(1024 * MIB, 8, workers=3).threads, 3)

    def test_blocklist_takes_room_from_cache_never_beyond_the_limit(self):
        for limit in (512, 1024, 4096):
            cap = resources.startup_name_cap(limit * MIB)
            for names in (0, 1000, cap // 2, cap):
                s = resources.size(limit * MIB, 4, blocked_names=names, blocking=True)
                used = (256 + limit // 16 + s.msg_mib + s.rrset_mib
                        + names * resources.BYTES_PER_BLOCKED_NAME // MIB)
                self.assertLessEqual(used, limit + 3, (limit, names, s))
                self.assertGreaterEqual(s.max_blocked_names, names - 3000, (limit, names, s))

    def test_room_is_kept_for_a_list_that_grows_or_is_not_there_yet(self):
        for names in (0, 1, 50_000):
            s = resources.size(512 * MIB, 4, blocked_names=names, blocking=True)
            self.assertGreaterEqual(s.max_blocked_names, 100_000, names)
            self.assertEqual((s.msg_mib, s.rrset_mib), (21, 43))
        self.assertGreater(resources.size(1024 * MIB, 4, blocking=True).max_blocked_names, 200_000)

    def test_an_oversized_list_still_leaves_a_cache(self):
        for limit in (512, 967, 4096):
            names = resources.startup_name_cap(limit * MIB) * 3
            s = resources.size(limit * MIB, 2, blocked_names=names, blocking=True)
            self.assertEqual((s.msg_mib, s.rrset_mib), (5, 11), (limit, s))

    def test_blocklist_capacity(self):
        # README figures: about 125,000 names at 512 MiB, 450,000 at 1 GiB.
        self.assertTrue(120_000 < resources.startup_name_cap(512 * MIB) < 130_000)
        self.assertTrue(440_000 < resources.startup_name_cap(1024 * MIB) < 460_000)
        s = resources.size(512 * MIB, 2, blocked_names=90_000, blocking=True)
        self.assertGreaterEqual(s.rrset_mib, 43)
        self.assertGreater(s.max_blocked_names, 88_000)


class Detection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "cg")

    def write(self, path, text):
        path = os.path.join(self.tmp.name, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(text)
        return path

    def memory(self, cgroup="0::/\n"):
        proc = self.write("proc", cgroup)
        meminfo = self.write("meminfo", "MemTotal:       16384000 kB\n")
        return resources.memory_limit(self.root, proc, meminfo)

    def test_v2(self):
        self.write("cg/memory.max", "536870912\n")
        self.assertEqual(self.memory(), (512 * MIB, "cgroup v2 memory.max"))

    def test_v2_parent_limit(self):
        self.write("cg/a/memory.max", "268435456")
        self.write("cg/a/b/memory.max", "max")
        self.assertEqual(self.memory("0::/a/b\n")[0], 256 * MIB)

    def test_v1(self):
        self.write("cg/memory/memory.limit_in_bytes", str(1024 * MIB))
        self.assertEqual(self.memory("4:memory:/docker/abc\n")[0], 1024 * MIB)

    def test_unlimited_uses_host(self):
        self.write("cg/memory.max", "max")
        self.write("cg/memory/memory.limit_in_bytes", "9223372036854771712")
        self.assertEqual(self.memory()[1], "host memory")

    def cpus(self, affinity, cgroup="0::/\n"):
        proc = self.write("proc", cgroup)
        return resources.cpu_limit(self.root, proc, affinity)[0]

    def test_cpu_quota(self):
        self.write("cg/cpu.max", "150000 100000")
        self.assertEqual(self.cpus(8), 1)
        self.write("cg/cpu.max", "400000 100000")
        self.assertEqual(self.cpus(8), 4)
        self.assertEqual(self.cpus(2), 2)
        self.write("cg/cpu.max", "max 100000")
        self.assertEqual(self.cpus(8), 8)

    def test_cpu_quota_v1(self):
        self.write("cg/cpu/cpu.cfs_quota_us", "200000")
        self.write("cg/cpu/cpu.cfs_period_us", "100000")
        self.assertEqual(self.cpus(8, "3:cpu,cpuacct:/x\n"), 2)


if __name__ == "__main__":
    unittest.main()
