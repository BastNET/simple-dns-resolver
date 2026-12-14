# sdns: a small public recursive DNS resolver

Unbound in one container: full recursion from the root (no forwarders), DNSSEC
validation, per-client rate limiting, optional blocklists, cache sizing from
the memory limit, and monthly in-container updates.

## Quick start

```sh
cp .env.example .env    # optional
docker compose up -d
dig @127.0.0.1 example.com
docker compose logs -f
```

**With no settings this is a public resolver** for anyone who can reach port
53.  Restrict it with the allowlists if that is not what you want.

## Settings

| Variable | Default | |
|---|---|---|
| `ALLOWLIST_IPV4` | `0.0.0.0/0` | Comma separated CIDRs.  A bare address means one host |
| `ALLOWLIST_IPV6` | `::/0` | Same for IPv6 |
| `ALLOWLIST_HOSTNAMES` | empty | Comma separated (dynamic) DNS names to allow |
| `MAX_QPS` | `100` | Queries per second **per client IP**, not for the server.  `0` disables |
| `BLOCKLIST_URLS` | empty | Comma separated `http`, `https` or `file` URLs.  Empty disables filtering |
| `BLOCKLIST_UPDATE_INTERVAL` | `12h` | `s`, `m`, `h`, `d`; minimum `60s` |
| `WORKERS` | `auto` | Unbound threads |
| `LOG_LEVEL` | `1` | Unbound verbosity, 0 to 5 |
| `AUTO_UPDATE_DAY` | `7` | Day of month, 1 to 28 |

Fixed on purpose: DNSSEC validation, cache prefetch, TCP, and a 1232 byte UDP
response limit.

An invalid value stops the container with exit status 2 and a message naming
the variable.

### Access control

With none of the three set, everyone is allowed.  **Restrict any one of them
and only what you list is allowed**: `ALLOWLIST_IPV4=203.0.113.5` alone also
closes IPv6.  To keep one protocol public, say so (`ALLOWLIST_IPV6=::/0`); the
log warns about it.

Everyone else gets **no answer** (dropped, not refused, so the server cannot be
used for reflection).  Loopback is always allowed for the health check.

### Allowing a dynamic DNS name

```sh
ALLOWLIST_HOSTNAMES=home.example.com/64
```

* Only the name and any ranges you also list are allowed.
* The name's A and AAAA records are looked up through this resolver every 60
  seconds; a change is applied without a restart.  Allow for the record's TTL
  and your DDNS client's delay.  Until then a new address is locked out and the
  old one is still allowed.
* **IPv6:** devices behind your router each have their own address, and the
  name usually gives only one.  `/64` (or `/56`, down to `/48`) allows that
  whole network.  Without a suffix only the exact address is allowed.
* If lookups fail, the last known addresses are kept for 24 hours, also across
  restarts, then dropped.  A name that no longer exists is removed at once.
* Whoever controls the name, or its DNS zone, controls who gets in.  A DNSSEC
  signed zone helps.
* A household shares one IPv4 address, so all its devices share `MAX_QPS`.

## Networking

### Host networking (default, recommended)

`docker-compose.yml` uses it.  Unbound sees real client addresses.  Port 53
must be free on the host; on systems running `systemd-resolved`, set
`DNSStubListener=no` in `/etc/systemd/resolved.conf`.

### Bridge networking

```sh
docker compose -f docker-compose.bridge.yml up -d
```

The allowlists and rate limit work only if Unbound sees the real source
address.  Docker's userland proxy replaces it with the bridge gateway, which
happens for IPv6 when Docker is not managing ip6tables, and for connections
from the host itself.  Then **all such clients share one rate limit**, and an
allowlist containing private ranges admits them all.

IPv6 on a bridge may also not work at all: on a host that filters bridged
traffic (`net.bridge.bridge-nf-call-ip6tables=1`) while Docker does not manage
ip6tables, packets are dropped before they reach the container.  This was seen
on the development host (Docker 26.1), which is why the tests use a macvlan
network for IPv6.

Before relying on bridge mode, query from another machine over each protocol
with `LOG_LEVEL=3` and check the client address in the log.  Docker 27 and
later manage ip6tables by default; older versions need `"ip6tables": true` (and
`"experimental": true`) in `daemon.json`.

## Abuse protection

| Measure | Effect |
|---|---|
| `ip-ratelimit` = `MAX_QPS` | Above the limit, 9 of 10 queries from that IP are dropped |
| `ip-ratelimit-cookie` = `MAX_QPS` | Same for clients with a valid DNS cookie, which would otherwise be unlimited |
| `wait-limit` | Caps queries one IP has waiting on recursion |
| 1232 byte UDP limit | Larger answers are truncated; clients retry over TCP |
| `deny-any`, `minimal-responses` | Smaller answers |
| DNS cookies | Lets clients prove their address |

What this does **not** do: Unbound's rate limiting is marked experimental and
is not authoritative-style Response Rate Limiting.  It works per single IP, not
per prefix, and does not "slip" truncated answers to limited clients the way
Knot does.  A client with many addresses (any IPv6 /64) gets a fresh limit for
each one, and spoofed queries spread over many victim addresses stay under it.
A public resolver should also have monitoring, and upstream or firewall
protection against volumetric attacks.

Clients behind one NAT share a limit; raise `MAX_QPS` for large networks.

Answers that point public names at private addresses are stripped (DNS
rebinding protection).

## Blocklists

Accepted lines: hosts format (`0.0.0.0 name`, `127.0.0.1 name`, `::`, `::1`) or
a bare domain.  Comments, addresses, real host mappings, `localhost` and invalid
names are ignored.  Adblock syntax is not supported.

A listed name is blocked **exactly** (subdomains are not implied) and answers
NXDOMAIN.

* Each source is cached separately.  If one fails, its last good copy is used.
* A download that is empty, mostly junk, truncated or too large is rejected.
* The zone file is replaced by rename, then loaded with Unbound's
  `fast_reload`: queries keep being answered and the cache is kept.
* Saved lists are used immediately after a restart.
* If nothing has **ever** been downloaded, the resolver starts **unfiltered**
  and retries every 5 minutes.
* Refresh now: `docker kill -s HUP sdns`

A blocked name costs about 1.3 KB (Unbound holds the old and new list during a
reload and keeps that memory).  Large lists shrink the caches, and a list that
cannot fit is rejected with an error.  **512 MB holds about 125,000 domains,
1 GB about 450,000.**  Many popular lists are bigger than 125,000: use 1 GB for
those.  Cache sizes are set at startup, so restart after switching to much
bigger lists.

## Memory and CPU

The limit is the smallest of host RAM and the cgroup (v1 or v2) limit.  Caches
get 3/8 of it, one third message cache and two thirds RRset cache:

| Limit | msg-cache | rrset-cache |
|---|---|---|
| 512 MB | 64 MB | 128 MB |
| 1 GB | 128 MB | 256 MB |

With blocklists on, room for at least 100,000 domains is set aside whatever the
list's size, so it can grow without a restart.  At 512 MB that leaves caches of
32 MB and 64 MB.  256 MB plus 1/16 of the limit is
always kept free for Unbound itself, DNSSEC and the package updater (about
125 MB while it runs).  If memory does run out, the kernel is told to kill the
update or download job, not the resolver.

The supported minimum is 512 MB.  Threads default to the CPUs available (cpuset
and CPU quota respected), at most 16 and at most one per 128 MB.

## Package updates

On `AUTO_UPDATE_DAY`, or at the next start if the container was stopped that
day, the running container upgrades **all its packages** from the official
Debian repositories (`apt-get dist-upgrade`), staying on the release the image
was built with: security and point release fixes.  No reboot or container
restart is needed; the kernel belongs to the host and is not touched.  An upgrade that would remove Unbound,
Python or another part of the resolver is refused.

Afterwards the configuration is checked with the new version, then the
supervisor and Unbound restart inside the container.  That empties the cache and
interrupts service briefly.  A failed update is logged, retried after 6 hours,
and leaves the running resolver alone.

* Dates are UTC unless `TZ` is set.
* Run one now: `docker kill -s USR1 sdns`
* Updates live in the container.  Recreating it goes back to the image's
  packages, and it then updates again if the image predates the last scheduled
  day.
* Only `tini`, the few-kilobyte init process, keeps its old files until the
  container restarts.
* The resolver's own code changes only with a rebuild:
  `docker compose build --pull && docker compose up -d`
* Neither updates nor rebuilds move to another Debian release.  Fixes stop when
  Debian 13 leaves support (June 2030); change the `FROM` line before then.
* If a container misbehaves after an update, recreate it from a freshly built
  image (`docker compose build --pull && docker compose up -d --force-recreate`).
  Blocklists are in the volume.
* See [docs/base-os.md](docs/base-os.md).

A day is long for an urgent security fix on a monthly schedule.  For one, send
`USR1` or rebuild.

## Publishing images

`.github/workflows/publish.yml` rebuilds every three months (and on demand),
builds for `linux/amd64` and `linux/arm64` on native runners, and runs the unit
and integration tests on each.  Only if both pass do `latest` and a dated tag
(`2027-01-01`) move to the new pair.  There are no other tags; the dated ones are
for going back.  Setup is described at the top of that file.

Publishing does not update running containers.  On each node, pull and recreate
on a schedule, for example weekly from cron:

```sh
docker compose pull && docker compose up -d
```

with `image:` in `docker-compose.yml` set to the published name and `build:`
removed.  To go back, set the previous dated tag.

## Health

The check resolves a random name under `root-servers.net` through the local
server, so it fails when recursion fails, not only when the process is gone.
It needs internet access.  Note that Docker marks a container unhealthy but
does not restart it by itself.

## Tuning the host

For heavy traffic raise the socket buffer limits on the host
(`net.core.rmem_max`, `net.core.wmem_max`); the container asks for the stock
maximum.  With bridge networking, watch the `nf_conntrack` table.

## Extra Unbound settings

Files in `/etc/sdns/conf.d/*.conf` (mount them) are included at the end of the
generated configuration.  This is an escape hatch, used by the tests; settings
added there are your responsibility.

## Tests

```sh
python3 -m unittest discover -s tests/unit -t tests/unit
DOCKER="sudo docker" tests/integration/run.py       # all, or name a few
DOCKER="sudo docker" tests/bench/run.py
```

The integration tests and benchmarks name what they create `sdns-test*` /
`sdns-it-*` and publish nothing beyond `127.0.0.1`.  One run at a time.  The
update test downloads an old system from snapshot.debian.org.  Results:
[docs/testing.md](docs/testing.md).

## License

MIT, see [LICENSE](LICENSE).  Unbound, Debian and the other software in the
image keep their own licenses.
