# sdns: a small public recursive DNS resolver

Unbound in one container: full recursion from the root (no forwarders), DNSSEC
validation, per-client rate limiting, optional blocklists, cache sizing from
the memory limit, and monthly in-container updates.

## Quick start

```sh
cp .env.example .env    # then set ALLOW in it
docker compose up -d
dig @127.0.0.1 example.com
docker compose logs -f
```

**`ALLOW` is required**: it says who may query.  The container does not start
without it, and an empty value blocks everyone.

## Setting up a new node

On a fresh Debian host, as root:

```sh
curl -fsSLO https://raw.githubusercontent.com/BastNET/simple-dns-resolver/main/scripts/setup-node.sh && bash setup-node.sh
```

[scripts/setup-node.sh](scripts/setup-node.sh) asks first, then runs unattended:

| Question | Empty answer |
|---|---|
| Turn off password logins? (if root has a key) | No: SSH stays as it is.  `y` turns them off for every user |
| SSH public key for root (if it has none) | SSH stays as it is.  A pasted key is added and password logins are turned off for every user |
| Name for DoT and DoH | Plain DNS only |
| Who may query (`ALLOW`) | **Everyone** (`0.0.0.0/0`, IPv4) |
| Blocklist size: 1 full, 2 medium, 3 mini | **Full** (846,000 domains, about 2 GB of memory).  Medium (289,000) fits 1 GB, mini (127,000) fits 512 MB |
| Day of the month (1-28) for package updates in the container | A random day, kept |
| `CLUSTER_SECRET` | One node |
| `CLUSTER_PEERS`, asked if there is a secret | The addresses the name resolves to |

It installs Docker and starts the published image from `/root/sdns` with the two
HaGeZi threat list you chose, and sets up:

* **Firewall** (`ufw`, IPv4 only): 53, 80, 443, 853 and 8443 open, SSH on 22
  rate limited; also CrowdSec.
* **Updates**: Debian's automatic upgrades, and a new image is pulled daily
  between 04:00 and 05:00 UTC.
* **Reboots**: only when an update needs one, on a day picked for the host
  (1st to 14th) or two weeks after it, within 6 hours of midnight UTC.
* **Host**: UTC, `systemd-timesyncd`, swap, and port 53 freed from
  `systemd-resolved`.

Run again, it keeps `/root/sdns/.env` and writes `docker-compose.yml` anew.  It
shows the package update day and the reboot day in use and asks only for those
two: Enter keeps a day, a number changes it (update day 1-28, reboot day 1-14,
and 14 days later).  Keep your SSH session open until a second login
works.  A provider's own firewall has to allow the same ports.

## Settings

| Variable | Default | |
|---|---|---|
| `ALLOW` | **required** | Who may query: comma separated IPv4 and IPv6 addresses, CIDRs and (dynamic) DNS names |
| `MAX_QPS` | `200` | Queries per second **per client IP**, not for the server.  Clients without a DNS cookie get half.  `0` disables |
| `BLOCKLIST_URLS` | empty | Comma separated `http`, `https` or `file` URLs.  Empty disables filtering |
| `BLOCKLIST_UPDATE_INTERVAL` | `12h` | `s`, `m`, `h`, `d`; minimum `60s` |
| `WORKERS` | `auto` | Unbound threads |
| `LOG_LEVEL` | `0` | Unbound verbosity, 0 to 5.  From 1 up it [logs client addresses](docs/logging.md#log-levels) |
| `STATS_INTERVAL` | `5m` | How often to log a summary line; minimum `60s`, `0` off |
| `AUTO_UPDATE_DAY` | random | Day of month, 1 to 28, for package updates |
| `TLS_DOMAIN` | empty | Turns on DNS-over-TLS and DNS-over-HTTPS for this name |
| `CLUSTER_SECRET` | empty | Shared by the nodes of `TLS_DOMAIN`; at least 32 characters |
| `CLUSTER_PEERS` | the addresses of `TLS_DOMAIN` | All nodes' IP addresses, for a name that [answers by location](#answers-by-location-geodns) |
| `ACME_SERVER` | Let's Encrypt | `staging`, or the directory URL of another ACME authority |
| `PANEL_USER`, `PANEL_PASSWORD` | empty (off) | Turn on the [read-only panel](#panel), needs `TLS_DOMAIN` |
| `PANEL_ALLOW` | **required if `PANEL_USER` is set** | Who may open the panel, same form as `ALLOW` |

Fixed on purpose: DNSSEC validation, cache prefetch, TCP, and a 1232 byte UDP
response limit.

An invalid value stops the container with exit status 2 and a message naming
the variable.

### Access control

```sh
ALLOW=0.0.0.0/0,::/0                                      # everyone: a PUBLIC resolver
ALLOW=203.0.113.5,2001:db8:1::/48,home.example.com/64     # only these
ALLOW=                                                    # nobody
```

**Only what is listed gets in**, over both protocols: `ALLOW=203.0.113.5` alone
also closes IPv6.  A bare address means one host.  `0.0.0.0/0` or `::/0` means
everyone on that protocol.  An empty value blocks every client, and without
`ALLOW` the container exits with status 2.

Everyone else gets **no answer** (dropped, not refused, so the server cannot be
used for reflection).  Loopback is always allowed for the health check.

### Allowing a dynamic DNS name

```sh
ALLOW=home.example.com/64
```

* Put the name in `ALLOW`, alongside any addresses or ranges.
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

## Encrypted DNS (DoT and DoH)

```sh
TLS_DOMAIN=resolve.example.com
CLUSTER_SECRET=<openssl rand -hex 32>    # the same on every node; not needed for one node
```

The container gets a certificate from Let's Encrypt itself, renews it, and then
answers DNS-over-TLS on port 853 and DNS-over-HTTPS on
`https://resolve.example.com/dns-query` (port 443).  Plain DNS works from the
start, also while there is no certificate yet.  The first certificate restarts
Unbound once, to open the two ports; a renewed one is loaded while queries go on
being answered.  `ALLOW` and `MAX_QPS` apply to
both.  Setting `TLS_DOMAIN` accepts the authority's terms of service.

**Needed:** every address of the name (A and AAAA) is a node, and ports 80, 443
and 853 reach it.

### Answers by location (GeoDNS)

Nodes find each other by looking up the name.  If your DNS answers it by
location or leaves out nodes that are down, a node sees only some of the others,
so list them all, the same on every node:

```sh
CLUSTER_PEERS=192.0.2.10,198.51.100.20,203.0.113.30
CLUSTER_SECRET=<the same on every node>
```

A node may be in its own list.  For health checks: DoH speaks only HTTP/2, and
`/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE` answers 200 while the
resolver works, while `/` answers 404.

### Port 80

It hangs up on everyone without a reply, except while a certificate is being
issued.  A node about to ask for one first tells the others (a message only the
secret can make), so that all of them answer the authority's checks, and tells
them to close again afterwards (or they close by themselves after 10 minutes).
A node that is asked for a token it does not have fetches it from the node that
does.  A port scanner still sees the port as open.

### Sharing the certificate

A node that needs a certificate first asks the other nodes and copies theirs;
only if none has a good one does it ask Let's Encrypt.  New nodes, also ones
without a volume, therefore cost nothing against Let's Encrypt's limits.  Both
ends log it: `sent the certificate ... to` on one, `took the certificate` on the
other.  A node with a different `CLUSTER_SECRET` is warned about.

* The certificate and private key travel over port 80 **encrypted and
  authenticated** with `CLUSTER_SECRET`.  Whoever has the secret can fetch the
  key: keep it as a platform secret, and after a node is compromised change it
  and the certificate.
* Node clocks must agree within 5 minutes.
* If **every** node restarts at once and none has a volume, a new certificate is
  requested.  Let's Encrypt allows 5 identical ones a week.
* Give at least one node a volume where you can.
* Try a new setup with `ACME_SERVER=staging` first.

## Panel

A read-only page of this node's own stats and, with `CLUSTER_SECRET` also set,
every reachable peer's: a Nodes table (the [statistics](#statistics) line per
node plus its load/memory/disk/network, and a combined row) and a Settings
table that puts this node's non-secret settings next to each peer's -- its
blocklist (sources, domain count, size), configured `CLUSTER_PEERS` (or
"dynamic (DNS)" if unset), and TLS certificate (domain, days left, whether
it is the one currently served) among them -- with a mismatch between nodes
called out, plus a tail of this node's own log. If this node's own public
address is one of the peers (usually true with host networking, the
default: it is what `TLS_DOMAIN` resolves to), its row is labelled "that
address (local)" rather than listed twice; behind a NAT or in bridge mode
this does not apply, and the two rows just stay separate. Off unless both
`PANEL_USER` and `PANEL_PASSWORD` are set; `PANEL_ALLOW` is then required
too, in the same form as `ALLOW`:

```sh
PANEL_USER=admin
PANEL_PASSWORD=<a long, random one; it is sent as HTTP basic auth, so use HTTPS only>
PANEL_ALLOW=203.0.113.9/32          # who may open the panel; 0.0.0.0/0,::/0 for everyone
```

It is served on `https://TLS_DOMAIN:8443/`, on the same certificate as DoT and
DoH, so it needs `TLS_DOMAIN` set.  `https://TLS_DOMAIN:8443/healthz` needs no
credentials and is served whenever `TLS_DOMAIN` alone is set, even without
`PANEL_USER`: the same recursion check as [Health](#health), for an external
monitor to poll (200 if it resolved, 503 otherwise, plain text body).  Port
8443 is open automatically with host networking; with [bridge
networking](#bridge-networking) publish it too.  Stats
history (14 days) is kept in the state volume, so it survives a restart; a
node or peer not written to in a while (3 of its own report intervals) drops
off the page itself, rather than wait out the 14 days.  The log tail is not
kept and starts empty each time.  No styling, no JavaScript: it reloads
itself every 60s with a plain `<meta http-equiv="refresh">` tag, and says so
in plain text at the top of the page along with when it last loaded.  Read
only: it cannot change a setting or restart anything.

## Networking

### Host networking (default, recommended)

`docker-compose.yml` uses it.  Unbound sees real client addresses.  Port 53
must be free on the host; on systems running `systemd-resolved`, set
`DNSStubListener=no` in `/etc/systemd/resolved.conf`.

### Bridge networking

```sh
docker compose -f docker-compose.bridge.yml up -d
```

`ALLOW` and the rate limit work only if Unbound sees the real source
address.  Docker's userland proxy replaces it with the bridge gateway, which
happens for IPv6 when Docker is not managing ip6tables, and for connections
from the host itself.  Then **all such clients share one rate limit**, and an
`ALLOW` containing private ranges admits them all.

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
| `ip-ratelimit` = half of `MAX_QPS` | For clients without a valid DNS cookie: above the limit, 9 of 10 queries from that IP are dropped |
| `ip-ratelimit-cookie` = `MAX_QPS` | The same, at twice the rate, for clients with a valid cookie, which would otherwise be unlimited |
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

Clients behind one NAT share a limit; raise `MAX_QPS` for large networks.  Many
devices, among them most home routers and phones, send no cookie, so the half
limit is the one that usually applies.

Answers that point public names at private addresses are stripped (DNS
rebinding protection).

## Blocklists

Lists must be in **RPZ** format, which HaGeZi, OISD and most other large
publishers offer.  Paste the full URL of the RPZ file:

```sh
BLOCKLIST_URLS=https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/rpz/tif.medium.txt,https://big.oisd.nl/rpz
```

Hosts files, plain domain lists, AdBlock and dnsmasq lists are **not**
supported: such a source is rejected with an error in the log.

* Block rules (`CNAME .`, `CNAME *.`, `rpz-drop.`, or `0.0.0.0` / `::`) and
  exceptions (`rpz-passthru.`) are applied.  Redirects and IP or name server
  triggers are ignored, so a downloaded list can never decide where a name
  points.
* Blocked names answer NXDOMAIN.
* All lists are merged.  Duplicates, and rules already covered by a wider block,
  are dropped.  A name together with its `*.` rule is stored as one entry.
* An exception allows a name and its subdomains inside a wider block, but never
  unblocks a name that some list blocks by that very name.

* Each source is cached separately.  If one fails, its last good copy is used.
* A download that is empty, mostly junk, truncated or over 128 MiB is rejected.
* The zone file is replaced by rename, then loaded with Unbound's
  `fast_reload`: queries keep being answered and the cache is kept.
* Saved lists are used immediately after a restart.
* If nothing has **ever** been downloaded, the resolver starts **unfiltered**
  and retries every 5 minutes.
* Refresh now: `docker kill -s HUP sdns`

### How much memory lists need

| Memory limit | Room for | Lists that fit |
|---|---|---|
| 512 MB | about 165,000 entries | OISD small (65,000), HaGeZi light (90,000) |
| 1 GB | about 600,000 entries | HaGeZi pro (235,000), OISD big (215,000), HaGeZi TIF medium (265,000), or TIF medium and OISD big together (400,000 after merging) |

Entry counts are as of December 2026 and lists grow.  An entry is a name,
usually with its subdomains; names that come without their `*.` rule take a
third more room.  Unbound holds the old and new list during a reload and keeps
that memory, which is included here.  Large lists shrink the caches.

The table is advice, not a limit.  A bigger list is **loaded anyway**, with a
warning in the log, and the caches shrink to 16 MB.  That works
on a host with memory or swap to spare.  Where neither is left, the kernel kills
the resolver, and it is killed again at each restart until the lists are made
smaller.  A container memory limit with no swap (`--memory-swap` equal to
`--memory`) rules out swap.  Cache sizes are set at startup, so
restart after switching to much bigger lists.

## Memory and CPU

The limit is the smallest of host RAM and the cgroup (v1 or v2) limit.  The
message and RRset caches together come in fixed sizes: 16, 32, 64, 128, 256,
512 MB or 1 GB.  The largest one within 3/8 of the limit is used, one
third for messages and two thirds for RRsets:

| Limit | Both caches |
|---|---|
| 512 MB | 128 MB |
| 1 GB | 256 MB |
| 2 GB | 512 MB |
| 3 GB or more | 1 GB |

With blocklists on, room for at least 100,000 domains is set aside whatever the
list's size, so it can grow without a restart.  At 512 MB that leaves 64 MB for
the caches.  A list larger than memory comfortably holds leaves 16 MB, the
smallest size.  256 MB plus 1/16 of the limit is always kept free for Unbound
itself, DNSSEC and the package updater (about 125 MB while it runs).  If memory
does run out, the kernel is told to kill the update or download job, not the
resolver.

The supported minimum is 512 MB.  Threads default to the CPUs available (cpuset
and CPU quota respected), at most 16 and at most one per 128 MB.

Docker often starts a container with only 1024 open files, which every lookup in
progress counts against.  The resolver raises its own limit to 65536, or to the
hard limit where that is lower.

## Package updates

Left empty, `AUTO_UPDATE_DAY` is picked at random and saved in the volume, so
nodes do not all restart on the same day.  On that day, or at the next start if the container was stopped that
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
and integration tests on each.  Only if both pass does `latest`, the only tag,
move to the new pair.  Setup is described at the top of that file.

Publishing does not update running containers.  `docker-compose.yml` uses the
published image with `pull_policy: always`, so on each node, from cron for
example, this pulls a newer image and recreates the container only if there is
one:

```sh
docker compose up -d --quiet-pull
```

To be able to go back, note the digest you are running (`docker images
--digests`) and set `image: bastnet/sdns-res@sha256:...`.

## Logs

Every line in `docker logs` has one form, whichever program wrote it:

```
2026-12-14T15:02:16+0000 [unbound] INFO  start of service (unbound 1.26.3).
```

Time, program (`sdns`, `unbound`, `apt` or `certbot`), level (`INFO`, `WARN`,
`ERROR`, `DEBUG`), message.

**No client address or queried name is logged at the default `LOG_LEVEL=0`.**
[docs/logging.md](docs/logging.md) shows what each level prints and how to get
more statistics.

## Statistics

Every `STATS_INTERVAL` one line goes to `docker logs`, covering the time since
the previous one:

```
stats 5m: q=1500  qps=5.0   blocked=180(12%)   hit=80%  nx=45    fail=2    limited=7     rec=82ms   cache=2600/16700  3.5M/16M  mem=153M
```

| | |
|---|---|
| `q`, `qps` | Queries, and queries per second |
| `blocked` | Queries the blocklists answered, and their share of all queries |
| `hit` | Answered from the cache or the blocklist |
| `nx` | NXDOMAIN answers for names that do not exist; blocked names are not included |
| `fail` | SERVFAIL answers |
| `limited` | Queries over `MAX_QPS` |
| `rec` | Average recursion time, for answers that were not cached |
| `cache` | Answers/record sets cached now, then the memory they use and their limit |
| `mem` | Unbound's memory |

Totals only: no client addresses or query names.  The resolver's own health
checks are included, a handful per interval.

A second line, same interval, covers the host itself:

```
system: load=0.42 mem=612/967MiB disk=8/20GiB net(rx/tx)=12/3KiB/s
```

With `CLUSTER_SECRET` set, each node also asks every peer for its own latest
numbers (the same message channel as the certificate, so nothing new to open),
plus the peer's blocklist and a few non-secret settings, to show on the
[panel](#panel) -- a 3-node `docker logs` was mostly other nodes' lines
otherwise, so none of this goes to the log, only this node's own two lines
above do.

## Health

The check resolves a random name under `root-servers.net` through the local
server, so it fails when recursion fails, not only when the process is gone.
It needs internet access.  Note that Docker marks a container unhealthy but
does not restart it by itself.  The same check is also reachable over HTTPS,
for an external monitor, as [the panel's `/healthz`](#panel).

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
