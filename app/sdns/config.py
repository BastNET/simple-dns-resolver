"""Parsing and validation of the public environment variables."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .blocklist_names import normalise
from .certificate import LETS_ENCRYPT, STAGING
from .cluster import MAX_PEERS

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
    update_day: object  # 1-28, or None to have one picked at random
    stats_interval: int = 300  # seconds, 0 for none
    tls_domain: str = ""      # empty: plain DNS only
    acme_server: str = LETS_ENCRYPT
    cluster_secret: str = ""  # shared by the nodes of tls_domain
    cluster_peers: tuple = () # their addresses; empty: what tls_domain resolves to
    warnings: tuple = ()
    allow_hosts: tuple = ()  # ((name, IPv6 prefix length), ...)
    panel_user: str = ""      # empty: the panel is off
    panel_password: str = ""
    panel_allow_v4: tuple = ()
    panel_allow_v6: tuple = ()
    panel_allow_hosts: tuple = ()


def shareable(config):
    """This node's settings worth comparing against its peers': no secrets."""
    def cidrs(v4, v6, hosts):
        return sorted(v4) + sorted(v6) + sorted(f"{name}/{prefix}" for name, prefix in hosts)
    return {
        "allow": cidrs(config.allow_v4, config.allow_v6, config.allow_hosts),
        "panel_allow": cidrs(config.panel_allow_v4, config.panel_allow_v6,
                             config.panel_allow_hosts),
        "cluster_peers": sorted(config.cluster_peers) or "dynamic (DNS)",
        "blocklist_urls": sorted(config.blocklist_urls),
        "blocklist_interval": config.blocklist_interval,
        "stats_interval": config.stats_interval,
        "update_day": config.update_day,
        "acme_server": config.acme_server,
        "max_qps": config.max_qps,
    }


def parse_allow(value):
    """The ALLOW list: IPv4 and IPv6 addresses or CIDRs, and (dynamic) DNS names.

    Returns (IPv4 ranges, IPv6 ranges, ((name, IPv6 prefix length), ...)).
    A bare address means one host; "name/64" widens the name's IPv6 addresses.
    """
    ranges, hosts = {4: {}, 6: {}}, {}
    for item in (part.strip() for part in value.split(",")):
        if not item:
            continue
        text, slash, prefix = item.partition("/")
        if "%" in item or (slash and not re.fullmatch(r"[0-9]{1,3}", prefix)):
            raise ConfigError(f"ALLOW: malformed entry {item!r}")
        try:
            ipaddress.ip_address(text)
        except ValueError:
            name = normalise(text)
            if not name:
                raise ConfigError(f"ALLOW: not an address, range or hostname: {item!r}") from None
            if slash and not 48 <= int(prefix) <= 128:
                raise ConfigError(f"ALLOW: a hostname's IPv6 prefix must be 48 to 128: {item!r}")
            hosts[name] = int(prefix) if slash else 128
            continue
        try:
            network = ipaddress.ip_network(item, strict=True)
        except ValueError as exc:
            raise ConfigError(f"ALLOW: invalid CIDR {item!r}: {exc}") from None
        ranges[network.version][str(network)] = None
    return tuple(ranges[4]), tuple(ranges[6]), tuple(hosts.items())


def parse_int(name, value, low, high):
    if not re.fullmatch(r"[0-9]{1,9}", value) or not low <= int(value) <= high:
        raise ConfigError(f"{name}: expected a number from {low} to {high}, got {value!r}")
    return int(value)


def parse_interval(name, value):
    match = re.fullmatch(r"([0-9]{1,6})([smhd])", value)
    if not match:
        raise ConfigError(f"{name}: expected e.g. 30m, 12h or 1d, got {value!r}")
    seconds = int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
    if seconds < 60:
        raise ConfigError(f"{name}: the minimum is 60s")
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


def parse_domain(value):
    value = value.strip()
    if not value:
        return ""
    name = normalise(value)
    if not name:
        raise ConfigError(f"TLS_DOMAIN: not a hostname: {value!r}")
    return name


def parse_acme_server(value):
    value = value.strip()
    if value in ("", "staging"):
        return STAGING if value else LETS_ENCRYPT
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.netloc or any(c.isspace() for c in value):
        raise ConfigError(f'ACME_SERVER: expected "staging" or an https URL, got {value!r}')
    return value


def parse_secret(value):
    value = value.strip()
    # It guards the private key and can be attacked offline, so no short ones.
    if value and len(value) < 32:
        raise ConfigError("CLUSTER_SECRET: too short; use at least 32 characters, "
                          "e.g. from: openssl rand -hex 32")
    return value


def parse_peers(value):
    """Addresses of the nodes, for a name that does not answer with all of them."""
    found = []
    for item in value.replace(",", " ").split():
        try:
            address = str(ipaddress.ip_address(item))
        except ValueError:
            raise ConfigError(f"CLUSTER_PEERS: not an IP address: {item!r}") from None
        if address not in found:
            found.append(address)
    if len(found) > MAX_PEERS:
        raise ConfigError(f"CLUSTER_PEERS: at most {MAX_PEERS} addresses")
    return tuple(found)


def load(env):
    def get(name, default):
        return env.get(name, "").strip() or default

    warnings = []
    for name, fixed in FIXED.items():
        if env.get(name, "").strip().lower() not in ("", fixed):
            warnings.append(f"{name} is fixed at {fixed}; the supplied value is ignored")

    # ALLOW is required, so that nobody runs a public resolver by accident, and
    # is taken as written: empty lets nobody in.
    if "ALLOW" not in env:
        raise ConfigError("ALLOW is not set.  List who may query, or use "
                          "ALLOW=0.0.0.0/0,::/0 for a public resolver")
    allow_v4, allow_v6, hosts = parse_allow(env["ALLOW"])
    if not (allow_v4 or allow_v6 or hosts):
        warnings.append("ALLOW is empty: every client is blocked")
    # Narrower than "listed": naming everyone is not restricting.
    restricted = bool(hosts) or any(
        ranges and everyone not in ranges
        for ranges, everyone in ((allow_v4, "0.0.0.0/0"), (allow_v6, "::/0")))
    public_v4 = "0.0.0.0/0" in allow_v4
    public_v6 = "::/0" in allow_v6
    if public_v4 != public_v6 and restricted:
        open_family = "IPv4" if public_v4 else "IPv6"
        warnings.append(f"{open_family} is open to everyone although other access is "
                        "restricted")

    max_qps = parse_int("MAX_QPS", get("MAX_QPS", "200"), 0, 1_000_000)
    if max_qps == 0:
        warnings.append("MAX_QPS=0 disables per-client rate limiting")

    workers = get("WORKERS", "auto").lower()
    day = get("AUTO_UPDATE_DAY", "")
    stats = get("STATS_INTERVAL", "5m")
    cluster_secret = parse_secret(env.get("CLUSTER_SECRET", ""))
    cluster_peers = parse_peers(env.get("CLUSTER_PEERS", ""))
    if cluster_peers and not cluster_secret:
        raise ConfigError("CLUSTER_PEERS needs CLUSTER_SECRET, the same on every node")
    tls_domain = parse_domain(env.get("TLS_DOMAIN", ""))

    # The panel is off unless both of a pair are set, so that a username typed
    # without a password (or the reverse) is never silently ignored.
    panel_user = get("PANEL_USER", "")
    panel_password = env.get("PANEL_PASSWORD", "").strip()
    if bool(panel_user) != bool(panel_password):
        raise ConfigError("PANEL_USER and PANEL_PASSWORD must be set together, "
                          "to turn the read-only panel on")
    panel_allow_v4, panel_allow_v6, panel_allow_hosts = (), (), ()
    if panel_user:
        if not tls_domain:
            raise ConfigError("PANEL_USER needs TLS_DOMAIN: the panel is served over HTTPS, "
                              "on the shared certificate")
        if "PANEL_ALLOW" not in env:
            raise ConfigError("PANEL_ALLOW is not set.  List who may open the panel, or use "
                              "PANEL_ALLOW=0.0.0.0/0,::/0 to allow everyone")
        panel_allow_v4, panel_allow_v6, panel_allow_hosts = parse_allow(env["PANEL_ALLOW"])
        if not (panel_allow_v4 or panel_allow_v6 or panel_allow_hosts):
            warnings.append("PANEL_ALLOW is empty: the panel is unreachable")
    return Config(
        allow_v4=allow_v4,
        allow_v6=allow_v6,
        max_qps=max_qps,
        blocklist_urls=parse_urls(env.get("BLOCKLIST_URLS", "")),
        blocklist_interval=parse_interval(
            "BLOCKLIST_UPDATE_INTERVAL", get("BLOCKLIST_UPDATE_INTERVAL", "12h")),
        stats_interval=0 if stats == "0" else parse_interval("STATS_INTERVAL", stats),
        workers=None if workers == "auto" else parse_int("WORKERS", workers, 1, 64),
        log_level=parse_int("LOG_LEVEL", get("LOG_LEVEL", "0"), 0, 5),
        update_day=parse_int("AUTO_UPDATE_DAY", day, 1, 28) if day else None,
        tls_domain=tls_domain,
        acme_server=parse_acme_server(env.get("ACME_SERVER", "")),
        cluster_secret=cluster_secret,
        cluster_peers=cluster_peers,
        warnings=tuple(warnings),
        allow_hosts=hosts,
        panel_user=panel_user,
        panel_password=panel_password,
        panel_allow_v4=panel_allow_v4,
        panel_allow_v6=panel_allow_v6,
        panel_allow_hosts=panel_allow_hosts,
    )
