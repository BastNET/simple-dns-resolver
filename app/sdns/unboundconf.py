"""Generation of unbound.conf."""

RUN_DIR = "/run/sdns"
STATE_DIR = "/var/lib/sdns"
CONF_PATH = f"{RUN_DIR}/unbound.conf"
CONTROL_SOCKET = f"{RUN_DIR}/unbound.ctl"
TRUST_ANCHOR = f"{STATE_DIR}/root.key"
RPZ_PATH = f"{STATE_DIR}/blocklist/rpz.zone"
ZONES_PATH = f"{STATE_DIR}/blocklist/zones.conf"
BLOCKLIST_PATHS = (ZONES_PATH, RPZ_PATH)
EXTRA_CONF_DIR = "/etc/sdns/conf.d"

PRIVATE_RANGES = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "fd00::/8", "fe80::/10", "::ffff:0:0/96",
)


def access_control(config, dynamic=()):
    """Ordered {netblock: action}.  Anything not allowed is silently dropped."""
    rules = {"0.0.0.0/0": "deny", "::/0": "deny"}
    for network in config.allow_v4 + config.allow_v6 + tuple(dynamic):
        rules[network] = "allow"
    # Loopback is needed by the health check.
    rules["127.0.0.0/8"] = "allow"
    rules["::1/128"] = "allow"
    return rules


def without_zones(text):
    """The configuration minus the blocklist files."""
    result, skipping = [], False
    for line in text.splitlines(keepends=True):
        if not line.startswith(" "):
            skipping = line.startswith("rpz:")
        if not skipping and ZONES_PATH not in line:
            result.append(line)
    return "".join(result)


def anonymous_qps(max_qps):
    """The limit for queries without a valid DNS cookie.  Never 0: that is unlimited."""
    return max(1, max_qps // 2)


def render(config, sizing, *, blocking, listen_v6, query_v6, control_socket=CONTROL_SOCKET,
           dynamic=(), tls=None):
    """tls is the certificate to serve DoT and DoH with, once there is one."""
    server = [
        ("username", '"unbound"'),
        ("chroot", '""'),
        ("directory", f'"{RUN_DIR}"'),
        ("pidfile", f'"{RUN_DIR}/unbound.pid"'),
        ("use-syslog", "no"),
        ("logfile", '""'),
        ("log-time-ascii", "yes"),
        ("log-queries", "no"),
        ("log-replies", "no"),
        ("statistics-interval", "0"),
        # Response code counts for the periodic stats line.
        ("extended-statistics", "yes" if config.stats_interval else "no"),
        # Unbound counts RPZ blocks but not local zone ones, so it reports each
        # and log.relay counts and discards the reports.
        ("log-local-actions", "yes" if blocking and config.stats_interval else "no"),
        ("verbosity", config.log_level),

        ("port", "53"),
        ("do-ip4", "yes"),
        ("do-ip6", "yes" if listen_v6 else "no"),
        ("do-udp", "yes"),
        ("do-tcp", "yes"),
        # Reply from the address a query arrived on (needed with host networking).
        ("interface-automatic", "yes"),
        ("so-reuseport", "yes"),
        # What an unprivileged container gets with stock kernel limits (twice
        # net.core.[rw]mem_max); asking for more only logs a warning per thread.
        ("so-rcvbuf", "425984"),
        ("so-sndbuf", "425984"),

        ("num-threads", sizing.threads),
        ("msg-cache-slabs", sizing.slabs),
        ("rrset-cache-slabs", sizing.slabs),
        ("infra-cache-slabs", sizing.slabs),
        ("key-cache-slabs", sizing.slabs),
        ("msg-cache-size", f"{sizing.msg_mib}m"),
        ("rrset-cache-size", f"{sizing.rrset_mib}m"),
        ("key-cache-size", f"{sizing.key_mib}m"),
        ("neg-cache-size", f"{sizing.neg_mib}m"),
        ("outgoing-range", "4096"),
        ("num-queries-per-thread", "2048"),
        ("incoming-num-tcp", sizing.tcp_per_thread),
        ("outgoing-num-tcp", "16"),

        ("prefetch", "yes"),
        ("prefetch-key", "yes"),
        ("serve-expired", "yes"),
        ("serve-expired-ttl", "86400"),
        ("serve-expired-reply-ttl", "30"),
        # RFC 8767: try to resolve first, answer stale only if that is slow.
        ("serve-expired-client-timeout", "1800"),

        ("edns-buffer-size", "1232"),
        ("max-udp-size", "1232"),
        ("minimal-responses", "yes"),
        ("deny-any", "yes"),
        ("answer-cookie", "yes"),

        ("auto-trust-anchor-file", f'"{TRUST_ANCHOR}"'),
        ("harden-glue", "yes"),
        ("harden-dnssec-stripped", "yes"),
        ("harden-below-nxdomain", "yes"),
        ("aggressive-nsec", "yes"),
        ("qname-minimisation", "yes"),
        ("unwanted-reply-threshold", "10000000"),
        ("hide-identity", "yes"),
        ("hide-version", "yes"),
        ("module-config", '"respip validator iterator"' if blocking else '"validator iterator"'),
    ]
    if config.max_qps:
        anonymous = anonymous_qps(config.max_qps)
        server += [
            # A valid cookie shows the client really is at its address, so it
            # gets the whole of MAX_QPS; without one, half.  Unbound does not
            # limit cookie clients at all unless told to.
            ("ip-ratelimit", anonymous),
            ("ip-ratelimit-cookie", config.max_qps),
            ("ip-ratelimit-factor", "10"),
            ("ip-ratelimit-size", "4m"),
            ("ip-ratelimit-slabs", sizing.slabs),
        ]
        wait = min(1000, max(100, anonymous * 2))
    else:
        wait = 1000
    server += [
        # Queries one client may have waiting on recursion at once.
        ("wait-limit", wait),
        ("wait-limit-cookie", wait * 5),
    ]
    server += [("private-address", network) for network in PRIVATE_RANGES]
    # A dynamic DNS name may point at a LAN address; do not strip it.
    server += [("private-domain", f'"{name}"') for name, _ in config.allow_hosts]
    if tls:
        server += [
            ("tls-service-pem", f'"{tls.chain}"'),
            ("tls-service-key", f'"{tls.key}"'),
            ("tls-port", "853"),
            ("https-port", "443"),
            ("http-endpoint", '"/dns-query"'),
            ("interface-automatic-ports", '"53 443 853"'),
        ]
    # The certificate name may point at private addresses, in a LAN setup.
    if config.tls_domain:
        server.append(("private-domain", f'"{config.tls_domain}"'))
    server += [("access-control", f"{net} {action}")
               for net, action in access_control(config, dynamic).items()]
    if not query_v6:
        server.append(("do-not-query-address", "::/0"))

    lines = ["# Generated at container start.  Edits are overwritten.", "server:"]
    lines += [f"    {key}: {value}" for key, value in server]
    if blocking:
        lines.append(f'    include: "{ZONES_PATH}"')
    lines += [
        "remote-control:",
        "    control-enable: yes",
        f'    control-interface: "{control_socket}"',
        "    control-use-cert: no",
    ]
    if blocking:
        lines += [
            "rpz:",
            '    name: "rpz.sdns."',
            f'    zonefile: "{RPZ_PATH}"',
        ]
    lines.append(f'include-toplevel: "{EXTRA_CONF_DIR}/*.conf"')
    return "\n".join(lines) + "\n"
