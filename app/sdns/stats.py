"""The periodic one line summary of Unbound's counters.

Only totals: no client addresses and no query names.
"""


def read_rss_mib(pid):
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return None


def summary(output, rss_mib, cache_mib=None):
    """One line from "unbound-control stats", which counts since the last call."""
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
    parts = [f"q={queries}", f"qps={queries / seconds if seconds else 0:.1f}"]
    if hits + misses:
        parts.append(f"hit={100 * hits / (hits + misses):.0f}%")
    parts += [
        f"nx={count('num.answer.rcode.NXDOMAIN')}",
        f"fail={count('num.answer.rcode.SERVFAIL')}",
        f"limited={count('total.num.queries_ip_ratelimited')}",
    ]
    if misses:
        parts.append(f"rec={1000 * values.get('total.recursion.time.avg', 0):.0f}ms")
    # Answers and record sets cached now, and what they take of what they may.
    if "msg.cache.count" in values and cache_mib:
        used = count("mem.cache.message") + count("mem.cache.rrset")
        parts.append(f"cache={count('msg.cache.count')}/{count('rrset.cache.count')} "
                     f"{used / 2**20:.1f}M/{cache_mib}M")
    if rss_mib is not None:
        parts.append(f"mem={rss_mib}M")
    return f"stats {seconds / 60:.0f}m: " + " ".join(parts)
