"""Container-aware CPU and memory detection, and cache sizing."""

import os
from dataclasses import dataclass

MIB = 1024 * 1024

# Peak cost of one blocked name.  Measured with Unbound 1.26: about 610 bytes
# at rest, and twice that while fast_reload holds the old and new zone.
BYTES_PER_BLOCKED_NAME = 1331


def _read(path):
    try:
        with open(path, encoding="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return None


def _cgroup_dirs(root, proc_cgroup, controller):
    """Directories from the process's own cgroup up to the mount root.

    controller is "" for cgroup v2, else the v1 controller name.
    """
    base = os.path.join(root, controller) if controller else root
    relative = "/"
    for line in (_read(proc_cgroup) or "").splitlines():
        _, names, path = line.split(":", 2)
        if (not controller and not names) or (controller and controller in names.split(",")):
            relative = path
    relative = relative.strip("/")
    while relative:
        yield os.path.join(base, relative)
        relative = os.path.dirname(relative)
    yield base


def memory_limit(root="/sys/fs/cgroup", proc_cgroup="/proc/self/cgroup", meminfo="/proc/meminfo"):
    """Return (bytes, source): the tightest of host RAM and any cgroup limit."""
    best, source = None, "unknown"
    for line in (_read(meminfo) or "").splitlines():
        if line.startswith("MemTotal:"):
            best, source = int(line.split()[1]) * 1024, "host memory"
    candidates = [("", "memory.max", "cgroup v2 memory.max"),
                  ("", "memory.high", "cgroup v2 memory.high"),
                  ("memory", "memory.limit_in_bytes", "cgroup v1 memory limit")]
    for controller, filename, label in candidates:
        for directory in _cgroup_dirs(root, proc_cgroup, controller):
            value = _read(os.path.join(directory, filename))
            # "max" (v2) and a huge number (v1) both mean unlimited.
            if value and value.isdigit() and (best is None or int(value) < best):
                best, source = int(value), label
    return best or 512 * MIB, source


def cpu_limit(root="/sys/fs/cgroup", proc_cgroup="/proc/self/cgroup", affinity=None):
    """Return (cpus, source), honouring cpusets and CFS quotas."""
    count = affinity if affinity is not None else len(os.sched_getaffinity(0))
    source = "CPU affinity"
    quotas = []
    for directory in _cgroup_dirs(root, proc_cgroup, ""):
        fields = (_read(os.path.join(directory, "cpu.max")) or "").split()
        if len(fields) == 2 and fields[0].isdigit():
            quotas.append((int(fields[0]) / int(fields[1]), "cgroup v2 cpu.max"))
    for controller in ("cpu", "cpu,cpuacct"):
        for directory in _cgroup_dirs(root, proc_cgroup, controller):
            quota = _read(os.path.join(directory, "cpu.cfs_quota_us"))
            period = _read(os.path.join(directory, "cpu.cfs_period_us"))
            if quota and period and quota.isdigit() and int(quota) > 0:
                quotas.append((int(quota) / int(period), "cgroup v1 CFS quota"))
    for quota, label in quotas:
        if max(1, int(quota)) < count:
            count, source = max(1, int(quota)), label
    return count, source


@dataclass(frozen=True)
class Sizing:
    threads: int
    msg_mib: int
    rrset_mib: int
    key_mib: int
    neg_mib: int
    slabs: int
    tcp_per_thread: int
    max_blocked_names: int


def _reserve_mib(limit_mib):
    """Memory that is not cache or blocklist.

    Unbound itself, DNSSEC validation and the supervisor take under 100 MiB.
    The package updater was measured at 125 MiB on top of that, and must fit
    while the resolver is at its largest.
    """
    return 256 + limit_mib // 16


def _names_fitting(mib):
    return max(0, mib) * MIB // BYTES_PER_BLOCKED_NAME


# Room kept for a blocklist whenever blocking is on, however small the list is at
# startup: it may grow, or the first download may have failed.
MIN_NAME_ROOM = 100_000

# Message and RRset cache together come in these sizes only.
CACHE_STEPS_MIB = (16, 32, 64, 128, 256, 512, 1024)


def startup_name_cap(limit_bytes):
    """Most blocked names that can ever fit: caches shrunk to their floor."""
    limit = limit_bytes // MIB
    return _names_fitting(limit - _reserve_mib(limit) - limit // 8)


def size(limit_bytes, cpus, workers=None, blocked_names=0, blocking=False):
    limit = limit_bytes // MIB
    reserve = _reserve_mib(limit)
    blocked_mib = 0
    if blocking:
        room = max(blocked_names * 11 // 10, MIN_NAME_ROOM)
        room = max(blocked_names, min(room, startup_name_cap(limit_bytes)))
        blocked_mib = -(-room * BYTES_PER_BLOCKED_NAME // MIB)
    # The largest step within 3/8 of the limit, or within what a large blocklist
    # leaves; never below the smallest one, even for a list that leaves nothing.
    budget = min(limit * 3 // 8, limit - reserve - blocked_mib)
    total = max((step for step in CACHE_STEPS_MIB if step <= budget),
                default=CACHE_STEPS_MIB[0])
    msg = total // 3
    rrset = total - msg

    threads = workers or min(cpus, 16, max(1, limit // 128))
    slabs = 1
    while slabs < threads:
        slabs *= 2
    return Sizing(
        threads=threads,
        msg_mib=msg,
        rrset_mib=rrset,
        key_mib=max(4, msg // 8),
        neg_mib=max(1, msg // 32),
        slabs=max(2, slabs),
        # Every TCP slot preallocates a 64 KiB buffer.
        tcp_per_thread=max(16, min(256, limit // 8 // threads)),
        max_blocked_names=_names_fitting(limit - reserve - msg - rrset),
    )
