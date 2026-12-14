# Logging and statistics

Everything goes to `docker logs`; nothing is sent off the host.  Every line has
one form: time, program (`sdns`, `unbound`, `apt` or `certbot`), level (`INFO`,
`WARN`, `ERROR`, `DEBUG`), message.

The samples below were captured from the image with Unbound 1.26.3 on
2026-12-14, apart from the field descriptions' example line.  Client addresses are replaced by `192.0.2.7`.

## Log levels

`LOG_LEVEL` sets how much **Unbound** says (its `verbosity`, 0 to 5; default 0).
The resolver's own `[sdns]` lines, the statistics line among them, are the same
at every level.

| `LOG_LEVEL` | Unbound logs | Client addresses | Queried names |
|---|---|---|---|
| `0` (default) | Errors only, without failed handshakes | **No** | **No** |
| `1` | Also startup, rate limiting, failed handshakes | Yes, in those two | Yes, for rate limited clients |
| `2` | Also every step of resolving | As at 1 | **Yes, every name looked up** |
| `3` to `5` | Debugging detail | Yes | Yes |

**Leave it at `0` on a public resolver** unless you are troubleshooting: higher
levels record who asked for what.  Rate limiting still shows as `limited=` in
the statistics line.

To change it, set `LOG_LEVEL` in `.env` (or `environment:`) and run
`docker compose up -d`.

### The same traffic at each level

Two lookups and one client far over the rate limit.  The failed TLS handshakes
were provoked in a second run and added here.

`LOG_LEVEL=0`:

```
[sdns]    INFO  rate limit: per client IP (not a server total), 4 queries/s with a valid DNS cookie, 2 without; UDP responses capped at 1232 bytes
[sdns]    INFO  unbound: starting version 1.26.3-0+deb13u1
[unbound] INFO  start of service (unbound 1.26.3).
[sdns]    INFO  ready: listening on port 53, UDP and TCP
[sdns]    INFO  health: OK (resolving)
[sdns]    INFO  stats 1m: q=65    qps=1.1   blocked=0(0%)      hit=91%  nx=3     fail=0    limited=55    rec=44ms   mem=111M
```

`LOG_LEVEL=1` adds:

```
[unbound] INFO  init module 0: validator
[unbound] INFO  init module 1: iterator
[unbound] INFO  ip_ratelimit exceeded 192.0.2.7 2 over-the-limit.example.com. IN A
[unbound] ERROR ssl handshake failed: channel closed
[unbound] INFO  ssl handshake failed 192.0.2.7 port 59652
[unbound] ERROR ssl handshake failed crypto error:0A000418:SSL routines::tlsv1 alert unknown ca
```

It also prints Unbound's counters and a latency histogram for each thread when
it stops.

`LOG_LEVEL=2` adds lines like these for each lookup that is not cached (162
lines in all for this traffic, against 44 at level 1):

```
[unbound] INFO  resolving example.com. A IN
[unbound] INFO  response for example.com. A IN
[unbound] INFO  reply from <example.com.> 172.64.32.162#53
[unbound] INFO  query response was ANSWER
[unbound] INFO  validation success example.com. A IN
```

### Other lines with addresses

At every level, `[sdns] tls:` lines about certificates name the address of
another node, or of whoever sends a message that does not match
`CLUSTER_SECRET`.  These are not DNS clients.

A failed handshake is nearly always the other side's doing: a port scanner, a
client that gave up, or one that does not trust the certificate.  `LOG_LEVEL=0`
leaves these lines out; if clients cannot connect over DoT or DoH, set `1` to
see them.

## Statistics

### The statistics line (default)

Every `STATS_INTERVAL` (default `5m`, at least `60s`, `0` turns it off) one
line covers the time since the previous one:

```
[sdns]    INFO  stats 5m: q=1500  qps=5.0   blocked=180(12%)   hit=80%  nx=45    fail=2    limited=7     rec=82ms   cache=2600/16700  3.5M/16M  mem=153M
```

| | |
|---|---|
| `q`, `qps` | Queries, and queries per second |
| `blocked` | Queries the blocklists answered, and their share of all queries |
| `hit` | Answered from the cache or the blocklist |
| `nx` | NXDOMAIN answers for names that do not exist; blocked names are not included |
| `fail` | SERVFAIL answers |
| `limited` | Queries over the rate limit |
| `rec` | Average recursion time, for answers that were not cached |
| `cache` | Answers/record sets cached now, then the memory they use and their limit |
| `mem` | Unbound's memory |

Most blocks are Unbound local zones, which it does not count.  To count them it
is set to report each one (`log-local-actions`).  The container counts the
reports and discards them: they hold the client address and the name, and are
never written to the log, at any `LOG_LEVEL`.  This is off when `STATS_INTERVAL`
is `0` or no blocklist is set.

Totals only: no addresses or names.  The resolver's own health checks are
included, a handful per interval.

### All the counters, on demand

While `STATS_INTERVAL` is not `0`, Unbound keeps its extended counters:

```sh
docker exec sdns unbound-control -c /run/sdns/unbound.conf stats_noreset
```

Some of the lines:

```
total.num.queries=2
total.num.queries_ip_ratelimited=0
total.num.cachehits=0
total.num.cachemiss=2
total.recursion.time.avg=0.024991
num.answer.rcode.NXDOMAIN=2
num.query.type.A=2
num.query.tls=0
num.query.https=0
mem.cache.message=134163
mem.cache.rrset=152927
msg.cache.count=26
rrset.cache.count=167
key.cache.count=9
infra.cache.count=44
```

`*.cache.count` is what is cached now (`msg`: answers, `rrset`: record sets,
`infra`: authoritative servers remembered) and `mem.cache.*` the bytes used.  The
other counters run since the last statistics line.  Use `stats_noreset`: plain
`stats` clears them, and the next line would then miss what you read.

### Unbound's own statistics logging

Unbound can print statistics itself (`statistics-interval`, off by default).
It is not needed, but can be added through
[extra settings](../README.md#extra-unbound-settings).  Mount a directory with a
file such as `stats.conf`:

```
server:
  statistics-interval: 3600
```

```yaml
    volumes:
      - sdns-state:/var/lib/sdns
      - ./conf.d:/etc/sdns/conf.d:ro
```

It prints even at `LOG_LEVEL=0`, **for every thread**, also idle ones:

```
[unbound] INFO  server stats for thread 6: 80 queries, 79 answers from cache, 1 recursions, 0 prefetch, 0 rejected by ip ratelimiting
[unbound] INFO  server stats for thread 6: requestlist max 0 avg 0 exceeded 0 jostled 0
[unbound] INFO  average recursion processing time 0.014907 sec
[unbound] INFO  histogram of recursion processing times
[unbound] INFO  [25%]=0 median[50%]=0 [75%]=0
[unbound] INFO  lower(secs) upper(secs) recursions
[unbound] INFO     0.008192    0.016384 1
```

**It clears the counters, so the statistics line then reads wrong.**  In the run
above, with those 80 lookups, the resolver's own line came out as:

```
[sdns]    INFO  stats 1m: q=0     qps=0.0   blocked=0          hit=-    nx=1     fail=0    limited=0     rec=-      mem=68M
```

Set `STATS_INTERVAL=0` if you use it.  The related `statistics-cumulative` and
`statistics-inhibit-zero` settings have not been tried with this image.

## Log size

The Compose files keep three files of 10 MB.  With `docker run`, pass
`--log-opt max-size=10m --log-opt max-file=3`, or Docker keeps every line.
