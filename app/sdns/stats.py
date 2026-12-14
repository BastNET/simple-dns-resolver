"""The periodic one line summary of Unbound's counters.

Only totals: no client addresses and no query names.
"""


# What the blocklist zone can do to a name besides letting it through.
BLOCK_ACTIONS = ("nxdomain", "nodata", "drop")


def read_rss_mib(pid):
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return None


def summary(output, rss_mib, cache_mib=None, zone_blocks=0):
    """One line from "unbound-control stats", which counts since the last call.

    zone_blocks is the number of queries a local zone blocked in that time,
    which Unbound does not count itself.
    """
    values = {}
    for line in output.splitlines():
        key, _, value = line.partition("=")
        try:
            values[key] = float(value)
        except ValueError:
            pass

    def count(key):
        return int(values.get(key, 0))

    queries = count("total.num.queries")
    seconds = values.get("time.elapsed", 0)
    hits, misses = count("total.num.cachehits"), count("total.num.cachemiss")
    blocked = zone_blocks + sum(count(f"num.rpz.action.rpz-{action}")
                                for action in BLOCK_ACTIONS)
    share = f"({100 * blocked / queries:.0f}%)" if queries else ""
    # Each field has a width, so that one line reads under the other.  A field
    # with nothing to show stays, as "-".
    fields = [
        ("q", queries, 5),
        ("qps", f"{queries / seconds if seconds else 0:.1f}", 5),
        ("blocked", f"{blocked}{share}", 10),
        ("hit", f"{100 * hits / (hits + misses):.0f}%" if hits + misses else "-", 4),
        # Blocked names answer NXDOMAIN too; they are counted above.
        ("nx", max(0, count("num.answer.rcode.NXDOMAIN") - zone_blocks
                   - count("num.rpz.action.rpz-nxdomain")), 5),
        ("fail", count("num.answer.rcode.SERVFAIL"), 4),
        ("limited", count("total.num.queries_ip_ratelimited"), 5),
        ("rec", f"{1000 * values.get('total.recursion.time.avg', 0):.0f}ms"
                if misses else "-", 6),
    ]
    parts = [f"{name}={value!s:<{width}}" for name, value, width in fields]
    # Answers and record sets cached now, and what they take of what they may.
    if "msg.cache.count" in values and cache_mib:
        used = count("mem.cache.message") + count("mem.cache.rrset")
        counts = f"{count('msg.cache.count')}/{count('rrset.cache.count')}"
        size = f"{used / 2**20:.1f}M/{cache_mib}M"
        parts.append(f"cache={counts:<11} {size:<9}")
    if rss_mib is not None:
        parts.append(f"mem={rss_mib}M")
    return f"stats {seconds / 60:.0f}m: " + " ".join(parts).rstrip()
