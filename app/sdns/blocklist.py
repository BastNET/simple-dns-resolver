"""Download blocklists and build the files Unbound loads.

Sources are RPZ zones; see rpz.py.

Run as a short-lived process (as the unbound user) so that downloaded data is
never parsed by root and its memory is returned when it exits.

The previous files are replaced only by complete, validated ones, with a rename.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

from . import log, merge, resources, rpz
from .config import load, redact

CHANGED, UNCHANGED, FAILED = 0, 10, 1
FILES = ("zones.conf", "rpz.zone")
# Bumped when saved files from an older version cannot be reused.
FORMAT = 2

MAX_DOWNLOAD = 128 * 1024 * 1024
TIMEOUT = 30            # per socket operation
DEADLINE = 180          # per source, against a trickling server

def download(url, target):
    request = urllib.request.Request(url, headers={"User-Agent": "blocklist-fetch"})
    deadline = time.monotonic() + DEADLINE
    received = 0
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        expected = response.headers.get("Content-Length")
        while chunk := response.read1(65536):
            received += len(chunk)
            if received > MAX_DOWNLOAD:
                raise ValueError("larger than the 128 MiB limit")
            if time.monotonic() > deadline:
                raise ValueError("download took too long")
            target.write(chunk)
    if expected and expected.isdigit() and received != int(expected):
        raise ValueError(f"truncated: {received} of {expected} bytes")


def sort_unique(sources, output, merge=False):
    """External sort, so memory stays flat however large the lists are."""
    command = ["sort", "-u", "-S", "16M", "-T", os.path.dirname(output), "-o", output]
    if merge:
        command.append("-m")
    subprocess.run(command + list(sources), check=True, env={**os.environ, "LC_ALL": "C"})


def count_lines(path):
    with open(path, "rb") as handle:
        return sum(1 for _ in handle)


def source_path(directory, url):
    key = f"{FORMAT}:{url}".encode()
    return os.path.join(directory, "sources", hashlib.sha256(key).hexdigest()[:32])


def fetch_source(url, directory, scratch):
    """Refresh one source's cached domain list.  Raises on any problem."""
    raw = os.path.join(scratch, "raw")
    parsed = os.path.join(scratch, "parsed")
    with open(raw, "wb") as handle:
        download(url, handle)
    good = bad = 0
    parse = rpz.RpzParser().parse_line
    with open(raw, encoding="utf-8", errors="replace") as lines, \
            open(parsed, "w", encoding="ascii") as out:
        for line in lines:
            entries, is_bad = parse(line.lstrip("\ufeff"))
            bad += is_bad
            good += len(entries)
            out.writelines(merge.sort_key(*entry) for entry in entries)
    if not good:
        raise ValueError("no RPZ rules found (only RPZ blocklists are supported)")
    if bad > good:
        raise ValueError(f"mostly invalid content ({bad} bad lines, {good} rules)")
    ordered = os.path.join(scratch, "ordered")
    sort_unique([parsed], ordered)
    os.replace(ordered, source_path(directory, url))
    log.info(f"blocklist: {redact(url)}: {good} entries, "
             f"{bad} malformed lines ignored")


def read_meta(directory):
    try:
        with open(os.path.join(directory, "meta.json"), encoding="ascii") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def summary(directory):
    """A small, shareable snapshot of the built list: counts and sources, no content."""
    meta = read_meta(directory)
    try:
        updated = os.path.getmtime(os.path.join(directory, "meta.json"))
    except OSError:
        updated = None
    return {"urls": meta.get("urls", []), "domains": meta.get("domains"),
            "weight": meta.get("count"), "failed": meta.get("failed", 0), "updated": updated}


def file_digest(path):
    try:
        with open(path, "rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()
    except OSError:
        return None


def update(urls, directory, max_names):
    """max_names is what fits comfortably in memory, in units of one RPZ rule.

    A bigger list is warned about and loaded all the same: the host may have
    swap, and the figure assumes the worst moment of a reload.
    """
    os.makedirs(os.path.join(directory, "sources"), exist_ok=True)
    failed = 0
    with tempfile.TemporaryDirectory(dir=directory, prefix=".work-") as scratch:
        for url in urls:
            try:
                fetch_source(url, directory, scratch)
            except Exception as exc:  # any failure keeps the cached copy
                failed += 1
                kept = "keeping its last good copy" if os.path.exists(
                    source_path(directory, url)) else "no earlier copy exists"
                log.warn(f"blocklist: {redact(url)} failed: {exc}; {kept}")

        available = [p for p in (source_path(directory, u) for u in urls) if os.path.exists(p)]
        if not available:
            log.error("blocklist: update failed, no usable source; existing list kept")
            return FAILED
        merged = os.path.join(scratch, "merged")
        sort_unique(available, merged, merge=True)
        candidates = [os.path.join(scratch, name) for name in FILES]
        with open(merged, encoding="ascii") as lines, \
                open(candidates[0], "w", encoding="ascii") as zones, \
                open(candidates[1], "w", encoding="ascii") as rules:
            zone_count, rule_count = merge.write(lines, zones, rules)
            for handle in (zones, rules):
                handle.flush()
                os.fsync(handle.fileno())
        total = zone_count + rule_count
        units = merge.cost(zone_count, rule_count)
        if units > max_names:
            needed = units * resources.BYTES_PER_BLOCKED_NAME // resources.MIB
            log.warn(f"blocklist: {total} rules may need {needed} MiB, more than is "
                     "comfortable here; loading anyway")

        # Drop caches of sources that are no longer configured.
        wanted = {os.path.basename(source_path(directory, u)) for u in urls}
        for name in os.listdir(os.path.join(directory, "sources")):
            if name not in wanted:
                os.unlink(os.path.join(directory, "sources", name))

        meta = os.path.join(scratch, "meta.json")
        with open(meta, "w", encoding="ascii") as out:
            json.dump({"urls": list(urls), "count": units, "domains": total,
                       "failed": failed, "format": FORMAT}, out)
        os.replace(meta, os.path.join(directory, "meta.json"))

        targets = [os.path.join(directory, name) for name in FILES]
        if all(file_digest(new) == file_digest(old) for new, old in zip(candidates, targets)):
            log.info(f"blocklist: unchanged, {total} rules")
            return UNCHANGED
        for new, old in zip(candidates, targets):
            os.chmod(new, 0o644)
            if os.path.exists(old):
                previous = os.path.join(scratch, "previous")
                os.link(old, previous)
                os.replace(previous, old + ".prev")
            os.replace(new, old)
    log.info(f"blocklist: built {total} rules ({zone_count} with subdomains) "
             f"from {len(available)}/{len(urls)} sources")
    return CHANGED


def main():
    log.expendable()
    directory, max_names = sys.argv[1], int(sys.argv[2])
    sys.exit(update(load(os.environ).blocklist_urls, directory, max_names))


if __name__ == "__main__":
    main()
