"""Hostname validation."""

import re

LOCAL_NAMES = {
    "localhost", "localhost.localdomain", "local", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
    "ip6-allnodes", "ip6-allrouters", "ip6-allhosts",
}
LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")

def normalise_suffix(name):
    """Like normalise, but a single label (a top level domain) is allowed."""
    name = name.strip().lower().rstrip(".")
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    # 240 leaves room for the ".rpz.sdns" suffix inside the 255 octet limit.
    if not name or len(name) > 240 or name in LOCAL_NAMES:
        return None
    labels = name.split(".")
    if labels[-1].isdigit() or not all(LABEL.fullmatch(label) for label in labels):
        return None
    return name


def normalise(name):
    """Return the canonical form of a blockable hostname, or None."""
    name = normalise_suffix(name)
    return name if name and "." in name else None
