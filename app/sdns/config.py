"""Parsing and validation of the public environment variables."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .blocklist_names import normalise

# Accepted spellings of settings that are fixed on purpose.  Setting one of
# them to anything else only produces a warning.
FIXED = {"DNSSEC_ENABLED": "true", "CACHE_PREFETCH": "true", "UDP_MAX_SIZE": "1232"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    allow_v4: tuple
    allow_v6: tuple
    max_qps: int
    blocklist_urls: tuple
    blocklist_interval: int
    workers: object  # int, or None for automatic
    log_level: int
    update_day: int
    warnings: tuple = ()
    allow_hosts: tuple = ()  # ((name, IPv6 prefix length), ...)


def parse_cidrs(name, value, version):
    """Parse a comma separated CIDR list.  A bare address means one host."""
    result = []
    for item in (part.strip() for part in value.split(",")):
        if not item:
            continue
        _, slash, prefix = item.partition("/")
        if "%" in item or (slash and not re.fullmatch(r"[0-9]{1,3}", prefix)):
            raise ConfigError(f"{name}: malformed CIDR {item!r}")
        try:
            network = ipaddress.ip_network(item, strict=True)
        except ValueError as exc:
            raise ConfigError(f"{name}: invalid CIDR {item!r}: {exc}") from None
        if network.version != version:
            raise ConfigError(f"{name}: {item!r} is not an IPv{version} range")
        if str(network) not in result:
            result.append(str(network))
    return tuple(result)


def parse_hostnames(value):
    """"name" or "name/64": the suffix widens the name's IPv6 addresses."""
    hosts = {}
    for item in (part.strip() for part in value.split(",")):
        if not item:
            continue
        text, slash, prefix = item.partition("/")
        name = normalise(text)
        if not name:
            raise ConfigError(f"ALLOWLIST_HOSTNAMES: not a hostname: {item!r}")
        if slash and not (re.fullmatch(r"[0-9]{1,3}", prefix) and 48 <= int(prefix) <= 128):
            raise ConfigError(f"ALLOWLIST_HOSTNAMES: the IPv6 prefix must be 48 to 128: {item!r}")
        hosts[name] = int(prefix) if slash else 128
    return tuple(hosts.items())


def parse_int(name, value, low, high):
    if not re.fullmatch(r"[0-9]{1,9}", value) or not low <= int(value) <= high:
        raise ConfigError(f"{name}: expected a number from {low} to {high}, got {value!r}")
    return int(value)


def parse_interval(value):
    match = re.fullmatch(r"([0-9]{1,6})([smhd])", value)
    if not match:
        raise ConfigError(f"BLOCKLIST_UPDATE_INTERVAL: expected e.g. 30m, 12h or 1d, got {value!r}")
    seconds = int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
    if seconds < 60:
        raise ConfigError("BLOCKLIST_UPDATE_INTERVAL: the minimum is 60s")
    return seconds


def redact(url):
    """A URL safe for logs: no credentials, no query string."""
    parts = urlsplit(url)
    host = parts.netloc.rsplit("@", 1)[-1]
    query = "..." if parts.query else ""
    return urlunsplit((parts.scheme, host, parts.path, query, ""))


def parse_urls(value):
    urls = []
    for url in (part.strip() for part in value.split(",")):
        if not url:
            continue
        parts = urlsplit(url)
        valid = (parts.scheme in ("http", "https") and parts.netloc) or (
            parts.scheme == "file" and parts.path
        )
        if not valid or any(c.isspace() for c in url):
            raise ConfigError(f"BLOCKLIST_URLS: not an http, https or file URL: {redact(url)!r}")
        if url not in urls:
            urls.append(url)
    return tuple(urls)


def load(env):
    def get(name, default):
        return env.get(name, "").strip() or default

    warnings = []
    for name, fixed in FIXED.items():
        if env.get(name, "").strip().lower() not in ("", fixed):
            warnings.append(f"{name} is fixed at {fixed}; the supplied value is ignored")

    # For the allowlists, "unset" and "set but empty" differ: an operator who
    # sets an empty list gets the closed result, never a public resolver.
    # Restricting any of the three means "only what is listed": the public
    # default then applies to nothing.
    hosts = parse_hostnames(env.get("ALLOWLIST_HOSTNAMES", ""))
    listed_v4 = parse_cidrs("ALLOWLIST_IPV4", env.get("ALLOWLIST_IPV4", ""), 4)
    listed_v6 = parse_cidrs("ALLOWLIST_IPV6", env.get("ALLOWLIST_IPV6", ""), 6)
    restricted = bool(hosts) or any(
        ranges and everyone not in ranges
        for ranges, everyone in ((listed_v4, "0.0.0.0/0"), (listed_v6, "::/0")))
    # A list that is set, even to nothing, is taken as written.
    allow_v4 = listed_v4 if "ALLOWLIST_IPV4" in env or restricted else ("0.0.0.0/0",)
    allow_v6 = listed_v6 if "ALLOWLIST_IPV6" in env or restricted else ("::/0",)
    public_v4 = "0.0.0.0/0" in allow_v4
    public_v6 = "::/0" in allow_v6
    if public_v4 != public_v6 and restricted:
        open_family = "IPv4" if public_v4 else "IPv6"
        warnings.append(f"{open_family} is open to everyone although other access is "
                        "restricted")

    max_qps = parse_int("MAX_QPS", get("MAX_QPS", "100"), 0, 1_000_000)
    if max_qps == 0:
        warnings.append("MAX_QPS=0 disables per-client rate limiting")

    workers = get("WORKERS", "auto").lower()
    return Config(
        allow_v4=allow_v4,
        allow_v6=allow_v6,
        max_qps=max_qps,
        blocklist_urls=parse_urls(env.get("BLOCKLIST_URLS", "")),
        blocklist_interval=parse_interval(get("BLOCKLIST_UPDATE_INTERVAL", "12h")),
        workers=None if workers == "auto" else parse_int("WORKERS", workers, 1, 64),
        log_level=parse_int("LOG_LEVEL", get("LOG_LEVEL", "1"), 0, 5),
        update_day=parse_int("AUTO_UPDATE_DAY", get("AUTO_UPDATE_DAY", "7"), 1, 28),
        warnings=tuple(warnings),
        allow_hosts=hosts,
    )
