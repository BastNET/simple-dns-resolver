"""Reading RPZ blocklists, the only supported format.

A line becomes entries (kind, name, allow):

    EXACT  the name itself
    BELOW  its subdomains only           (a "*." rule without its parent)
    TREE   the name and its subdomains   (made from a pair of the above)

Only blocking and exception rules are taken.  Redirects and rules on addresses
or name servers are ignored: a downloaded list may block names, never decide
where they point.
"""

from .blocklist_names import LOCAL_NAMES, normalise, normalise_suffix

EXACT, BELOW, TREE = "E", "W", "S"

NULL_ADDRESSES = {"0.0.0.0", "::"}
RPZ_BLOCK = {".", "*.", "rpz-drop."}
# Owner names under these labels are triggers on something other than the name.
OTHER_TRIGGERS = {"rpz-ip", "rpz-nsip", "rpz-nsdname", "rpz-client-ip"}


def _entry(kind, text, allow=False):
    """([entry], bad) for a name; subtree rules may name a top level domain."""
    name = normalise(text) if kind == EXACT and not allow else normalise_suffix(text)
    if name:
        return [(kind, name, allow)], False
    return [], text.lower().rstrip(".") not in LOCAL_NAMES


class RpzParser:
    def __init__(self):
        self.origin = ""      # without the trailing dot
        self.depth = 0        # inside the parentheses of a multi line record

    def parse_line(self, line):
        text = line.split(";", 1)[0]
        inside = self.depth > 0
        self.depth = max(0, self.depth + text.count("(") - text.count(")"))
        tokens = text.split()
        # Continuation lines and records that repeat the previous owner.
        if not tokens or inside or text[0].isspace():
            return [], False
        if tokens[0].startswith("$"):
            if tokens[0].upper() == "$ORIGIN" and len(tokens) > 1:
                self.origin = tokens[1].lower().rstrip(".")
            return [], False
        owner, rest = tokens[0].lower(), tokens[1:]
        while rest and (rest[0].isdigit() or rest[0].lower() == "in"):
            rest = rest[1:]
        if len(rest) < 2:
            return [], True
        kind, value = rest[0].upper(), rest[1].lower()
        if kind == "SOA":
            if owner.endswith("."):
                self.origin = owner.rstrip(".")
            return [], False
        if kind == "CNAME" and value in RPZ_BLOCK:
            allow = False
        elif kind == "CNAME" and value == "rpz-passthru.":
            allow = True
        elif kind in ("A", "AAAA") and value in NULL_ADDRESSES:
            allow = False
        else:
            return [], False  # NS, redirects, local data

        if owner.endswith("."):
            owner = owner.rstrip(".")
            if self.origin and owner.endswith("." + self.origin):
                owner = owner[: -len(self.origin) - 1]
        below = owner.startswith("*.")
        bare = owner[2:] if below else owner
        if OTHER_TRIGGERS.intersection(bare.split(".")):
            return [], False
        return _entry(BELOW if below else EXACT, bare, allow)
