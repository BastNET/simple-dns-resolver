"""The periodic one line summary of Unbound's counters.

Only totals: no client addresses and no query names.  snapshot() gives the raw
numbers, so they can also be sent to another node or kept for the panel;
format_line() lays any such dict out the same way summary() always has.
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


def snapshot(output, rss_mib, cache_mib=None, zone_blocks=0):
    """The numbers behind one "unbound-control stats" report, as a plain dict.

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
    hits, misses = count("total.num.cachehits"), count("total.num.cachemiss")
    result = {
        "seconds": values.get("time.elapsed", 0),
        "queries": queries,
        "blocked": zone_blocks + sum(count(f"num.rpz.action.rpz-{action}")
                                     for action in BLOCK_ACTIONS),
        "hits": hits,
        "misses": misses,
        # Blocked names answer NXDOMAIN too; they are counted above.
        "nx": max(0, count("num.answer.rcode.NXDOMAIN") - zone_blocks
                  - count("num.rpz.action.rpz-nxdomain")),
        "fail": count("num.answer.rcode.SERVFAIL"),
        "limited": count("total.num.queries_ip_ratelimited"),
        "rec_ms": 1000 * values["total.recursion.time.avg"]
                  if misses and "total.recursion.time.avg" in values else None,
    }
    if "msg.cache.count" in values and cache_mib:
        result["cache_counts"] = (count("msg.cache.count"), count("rrset.cache.count"))
        result["cache_mib"] = ((count("mem.cache.message") + count("mem.cache.rrset")) / 2**20,
                               cache_mib)
    if rss_mib is not None:
        result["mem_mib"] = rss_mib
    return result


def format_line(prefix, values):
    """One line, in the layout this has always used.  Each field has a width,
    so that one line reads under the other; a field with nothing to show
    stays, as "-".
    """
    queries, blocked = values.get("queries", 0), values.get("blocked", 0)
    share = f"({100 * blocked / queries:.0f}%)" if queries else ""
    hits, misses = values.get("hits", 0), values.get("misses", 0)
    seconds = values.get("seconds", 0)
    fields = [
        ("q", queries, 5),
        ("qps", f"{queries / seconds if seconds else 0:.1f}", 5),
        ("blocked", f"{blocked}{share}", 10),
        ("hit", f"{100 * hits / (hits + misses):.0f}%" if hits + misses else "-", 4),
        ("nx", values.get("nx", 0), 5),
        ("fail", values.get("fail", 0), 4),
        ("limited", values.get("limited", 0), 5),
        ("rec", f"{values['rec_ms']:.0f}ms" if values.get("rec_ms") else "-", 6),
    ]
    parts = [f"{name}={value!s:<{width}}" for name, value, width in fields]
    if "cache_mib" in values:
        used, total = values["cache_mib"]
        counts = "/".join(str(n) for n in values["cache_counts"])
        parts.append(f"cache={counts:<11} {f'{used:.1f}M/{total}M':<9}")
    if "mem_mib" in values:
        parts.append(f"mem={values['mem_mib']}M")
    return prefix + " ".join(parts).rstrip()


def summary(output, rss_mib, cache_mib=None, zone_blocks=0):
    """One line from "unbound-control stats", which counts since the last call."""
    values = snapshot(output, rss_mib, cache_mib, zone_blocks)
    return format_line(f"stats {values['seconds'] / 60:.0f}m: ", values)


def combine(snapshots):
    """A reasonable sum of several nodes' snapshot() dicts, for one combined line.

    Per-node fields that do not add up (hit rate, recursion time, cache, memory)
    are approximated or left out; only the counts are exact.
    """
    total = {"seconds": max((v.get("seconds", 0) for v in snapshots), default=0)}
    for key in ("queries", "blocked", "nx", "fail", "limited", "hits", "misses"):
        total[key] = sum(v.get(key, 0) for v in snapshots)
    recursing = [v["rec_ms"] for v in snapshots if v.get("rec_ms")]
    if recursing:
        total["rec_ms"] = sum(recursing) / len(recursing)
    return total
