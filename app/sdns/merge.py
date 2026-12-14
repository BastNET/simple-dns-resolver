"""Merging parsed entries into what Unbound loads.

A blocked name with its subdomains becomes one "local-zone", which costs about
a third of the two RPZ rules that would express the same.  Only names that must
be blocked exactly, or only below, go into the RPZ zone.

Entries are handled as sortable lines: the labels reversed and joined by "!",
which sorts before every character a label can contain, so that everything
under a name follows it directly.
"""

from .rpz import BELOW, EXACT, TREE

ZONE_HEADER = (
    "$ORIGIN rpz.sdns.\n"
    "@ 3600 IN SOA localhost. root.localhost. 1 3600 600 86400 60\n"
    "@ 3600 IN NS localhost.\n"
)
ALLOW = "A"
# Peak memory of one local-zone, relative to one RPZ rule.
ZONE_COST = 0.75


def sort_key(kind, name, allow):
    return f"{'!'.join(reversed(name.split('.')))} {ALLOW if allow else kind}\n"


def _groups(lines):
    """(key, {kinds}) for each name in the sorted lines."""
    key, kinds = None, set()
    for line in lines:
        current, kind = line.split()
        if current != key:
            if key is not None:
                yield key, kinds
            key, kinds = current, set()
        kinds.add(kind)
    if key is not None:
        yield key, kinds


def write(lines, zones, rpz):
    """Write the local-zone file and the RPZ zone.  Returns (zones, rules).

    A name that some list blocks stays blocked even if another excepts that very
    name; an exception carves a name and its subdomains out of a wider block.
    """
    rpz.write(ZONE_HEADER)
    zone_count = rule_count = 0
    # Enclosing names: (key prefix, blocks its subtree?, has rules below it?)
    stack = []
    for key, kinds in _groups(lines):
        while stack and not key.startswith(stack[-1][0]):
            stack.pop()
        in_tree = stack[-1][1] if stack else False
        in_below = stack[-1][2] if stack else False
        name = ".".join(reversed(key.split("!")))
        tree = TREE in kinds or (EXACT in kinds and BELOW in kinds)

        if tree or EXACT in kinds or BELOW in kinds:
            if in_tree:
                continue  # already covered by a wider block
            if tree:
                zones.write(f'local-zone: "{name}." always_nxdomain\n')
                zone_count += 1
                stack.append((key + "!", True, in_below))
                continue
            owner = name if EXACT in kinds else f"*.{name}"
            rpz.write(f"{owner} CNAME .\n")
            rule_count += 1
            if BELOW in kinds:
                stack.append((key + "!", False, True))
        elif ALLOW in kinds and (in_tree or in_below):
            if in_tree:
                zones.write(f'local-zone: "{name}." transparent\n')
                zone_count += 1
            if in_below:
                rpz.write(f"{name} CNAME rpz-passthru.\n*.{name} CNAME rpz-passthru.\n")
                rule_count += 2
            stack.append((key + "!", False, False))
    return zone_count, rule_count


def cost(zones, rules):
    """Memory use in units of one RPZ rule."""
    return int(zones * ZONE_COST) + rules
