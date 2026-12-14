"""Download blocklists and build the RPZ zone.

Run as a short-lived process (as the unbound user) so that downloaded data is
never parsed by root and its memory is returned when it exits.

The previous zone is replaced only by a complete, validated one, with a rename.
"""

import hashlib
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

from . import log
from .blocklist_names import LOCAL_NAMES, normalise
from .config import load, redact

CHANGED, UNCHANGED, FAILED = 0, 10, 1

MAX_DOWNLOAD = 128 * 1024 * 1024
TIMEOUT = 30            # per socket operation
DEADLINE = 180          # per source, against a trickling server
SINK_ADDRESSES = {"0.0.0.0", "127.0.0.1", "::", "::1", "0"}
ZONE_HEADER = (
    "$ORIGIN rpz.sdns.\n"
    "@ 3600 IN SOA localhost. root.localhost. 1 3600 600 86400 60\n"
    "@ 3600 IN NS localhost.\n"
)


def _is_address(token):
    try:
        ipaddress.ip_address(token.split("%", 1)[0])
        return True
    except ValueError:
        return False


def parse_line(line):
    """Return (domains, bad) for one hosts-format or plain-domain line."""
    tokens = line.split("#", 1)[0].split()
    if not tokens or tokens[0].startswith("!"):
        return [], False
    if len(tokens) == 1:
        if _is_address(tokens[0]):
            return [], False
        name = normalise(tokens[0])
        return ([name], False) if name else ([], tokens[0].lower() not in LOCAL_NAMES)
    if tokens[0] in SINK_ADDRESSES:
        names = [n for n in map(normalise, tokens[1:]) if n and not _is_address(n)]
        return names, False
    # A real host mapping is not a block rule; anything else is junk.
    return [], not _is_address(tokens[0])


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
    return os.path.join(directory, "sources", hashlib.sha256(url.encode()).hexdigest()[:32])


def fetch_source(url, directory, scratch):
    """Refresh one source's cached domain list.  Raises on any problem."""
    raw = os.path.join(scratch, "raw")
    parsed = os.path.join(scratch, "parsed")
    with open(raw, "wb") as handle:
        download(url, handle)
    good = bad = 0
    with open(raw, encoding="utf-8", errors="replace") as lines, \
            open(parsed, "w", encoding="ascii") as out:
        for line in lines:
            names, is_bad = parse_line(line.lstrip("﻿"))
            bad += is_bad
            good += len(names)
            out.writelines(f"{name}\n" for name in names)
    if not good:
        raise ValueError("no valid domains found")
    if bad > good:
        raise ValueError(f"mostly invalid content ({bad} bad lines, {good} domains)")
    ordered = os.path.join(scratch, "ordered")
    sort_unique([parsed], ordered)
    os.replace(ordered, source_path(directory, url))
    log.info(f"blocklist: {redact(url)}: {good} entries, {bad} malformed lines ignored")


def read_meta(directory):
    try:
        with open(os.path.join(directory, "meta.json"), encoding="ascii") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def file_digest(path):
    try:
        with open(path, "rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()
    except OSError:
        return None


def update(urls, directory, max_names):
    zone = os.path.join(directory, "rpz.zone")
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
        total = count_lines(merged)
        if total > max_names:
            log.error(
                f"blocklist: {total} domains exceeds the {max_names} that fit in this "
                "memory limit; existing list kept. Use smaller lists or more memory."
            )
            return FAILED
        candidate = os.path.join(scratch, "rpz.zone")
        with open(merged, encoding="ascii") as names, open(candidate, "w", encoding="ascii") as out:
            out.write(ZONE_HEADER)
            out.writelines(f"{name.rstrip()} CNAME .\n" for name in names)
            out.flush()
            os.fsync(out.fileno())

        # Drop caches of sources that are no longer configured.
        wanted = {os.path.basename(source_path(directory, u)) for u in urls}
        for name in os.listdir(os.path.join(directory, "sources")):
            if name not in wanted:
                os.unlink(os.path.join(directory, "sources", name))

        meta = os.path.join(scratch, "meta.json")
        with open(meta, "w", encoding="ascii") as out:
            json.dump({"urls": list(urls), "count": total, "failed": failed}, out)
        os.replace(meta, os.path.join(directory, "meta.json"))

        if file_digest(candidate) == file_digest(zone):
            log.info(f"blocklist: unchanged, {total} domains")
            return UNCHANGED
        os.chmod(candidate, 0o644)
        if os.path.exists(zone):
            previous = os.path.join(scratch, "previous")
            os.link(zone, previous)
            os.replace(previous, zone + ".prev")
        os.replace(candidate, zone)
    log.info(f"blocklist: built {total} unique domains from {len(available)}/{len(urls)} sources")
    return CHANGED


def main():
    log.expendable()
    directory, max_names = sys.argv[1], int(sys.argv[2])
    sys.exit(update(load(os.environ).blocklist_urls, directory, max_names))


if __name__ == "__main__":
    main()
