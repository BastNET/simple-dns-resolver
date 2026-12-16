"""Host resource usage: CPU load, memory, disk and network, read from /proc.

snapshot() is cheap and safe to call every report: each reading is its own
try/except, so one missing /proc file (a container without it, a permission
problem) only drops that one field, "-" on the panel, instead of the whole
report.  Network is a rate, so it needs the previous snapshot; rate() does
that subtraction, clamped at 0 in case a counter reset underneath it.
"""

import shutil
import time


def load_average():
    try:
        with open("/proc/loadavg", encoding="ascii") as handle:
            return float(handle.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def memory_mib():
    """(used, total) MiB, from /proc/meminfo; used = total - available."""
    try:
        values = {}
        with open("/proc/meminfo", encoding="ascii") as handle:
            for line in handle:
                key, _, rest = line.partition(":")
                if key in ("MemTotal", "MemAvailable"):
                    values[key] = int(rest.split()[0]) // 1024
        return values["MemTotal"] - values["MemAvailable"], values["MemTotal"]
    except (OSError, ValueError, IndexError, KeyError):
        return None


def disk_gib(path="/"):
    try:
        usage = shutil.disk_usage(path)
        return (usage.used / 2**30, usage.total / 2**30)
    except OSError:
        return None


def network_bytes():
    """Summed rx+tx bytes of every interface but loopback, from /proc/net/dev."""
    try:
        rx = tx = 0
        with open("/proc/net/dev", encoding="ascii") as handle:
            lines = handle.readlines()[2:]
        for line in lines:
            name, _, rest = line.partition(":")
            if name.strip() == "lo":
                continue
            fields = rest.split()
            rx += int(fields[0])
            tx += int(fields[8])
        return rx, tx
    except (OSError, ValueError, IndexError):
        return None


def snapshot():
    """A plain, JSON-safe dict of host numbers as of right now."""
    result = {"time": time.time()}
    load = load_average()
    if load is not None:
        result["load1"] = load
    mem = memory_mib()
    if mem:
        result["mem_used_mib"], result["mem_total_mib"] = mem
    disk = disk_gib()
    if disk:
        result["disk_used_gib"], result["disk_total_gib"] = disk
    net = network_bytes()
    if net:
        result["net_rx_bytes"], result["net_tx_bytes"] = net
    return result


def rate(previous, current):
    """(rx, tx) in KiB/s since previous, or None if there is no previous to compare."""
    if not previous or "net_rx_bytes" not in previous or "net_rx_bytes" not in current:
        return None
    elapsed = current["time"] - previous["time"]
    if elapsed <= 0:
        return None
    rx = max(0, current["net_rx_bytes"] - previous["net_rx_bytes"]) / 1024 / elapsed
    tx = max(0, current["net_tx_bytes"] - previous["net_tx_bytes"]) / 1024 / elapsed
    return rx, tx


def report(previous):
    """(display dict, this snapshot) -- keep the snapshot to pass in next time."""
    current = snapshot()
    display = {k: v for k, v in current.items() if k not in
              ("time", "net_rx_bytes", "net_tx_bytes")}
    rates = rate(previous, current)
    if rates:
        display["net_rx_kibs"], display["net_tx_kibs"] = rates
    return display, current


def describe(values):
    """values's fields as display strings for the panel, "-" for anything missing."""
    load = values.get("load1")
    return {
        "load": f"{load:.2f}" if load is not None else "-",
        "memory": (f"{values['mem_used_mib']}/{values['mem_total_mib']} MiB"
                  if "mem_used_mib" in values else "-"),
        "disk": (f"{values['disk_used_gib']:.0f}/{values['disk_total_gib']:.0f} GiB"
                if "disk_used_gib" in values else "-"),
        "network": (f"{values['net_rx_kibs']:.0f}/{values['net_tx_kibs']:.0f} KiB/s"
                   if "net_rx_kibs" in values else "-"),
    }


def format_line(values):
    parts = describe(values)
    return (f"system: load={parts['load']} mem={parts['memory']} "
           f"disk={parts['disk']} net(rx/tx)={parts['network']}")
