# Test results

Run on 2026-12-14 on a Debian 13 host (kernel 6.12, Docker 26.1, 8 CPUs,
cgroup v2) with `debian:trixie-slim` and Unbound 1.26.3.

## Unit tests

`tests/unit`: settings and CIDR validation, configuration output, cgroup v1/v2
CPU and memory detection, cache sizing, blocklist parsing and atomic update,
update schedule, hostname allowlisting.

## Integration tests

`tests/integration/run.py`, numbered after the scenarios in the brief (24 to 27
are additions).

| # | Scenario | What is checked |
|---|---|---|
| 1-4 | Public default, IPv4-only, IPv6-only, several CIDRs | Who gets an answer, per protocol; everyone else gets none; unbound not running as root |
| 1c | ALLOW not set | Exit status 2 naming the variable |
| 2b | Empty ALLOW | Nobody gets an answer |
| 5 | Invalid CIDR | Exit status 2 naming the variable |
| 6-8 | Blocklists off, one, several | NXDOMAIN for listed names only; RPZ pairs, exact and wildcard-only rules, exceptions, ignored redirects; deduplication |
| 9 | Download failure | Other sources still apply; a hosts file is refused; unfiltered start if nothing was ever fetched |
| 10 | Atomic replacement and graceful reload | No query lost and none over 0.5 s during a 50,000 name swap; old list kept after failure and restart |
| 11-12 | DNSSEC, prefetch | `ad` flag, SERVFAIL on a bogus signature; prefetch counter |
| 13-14 | Rate limit, cookies | Excess dropped, other clients unaffected, valid cookies limited too |
| 15-16 | UDP size, TCP | Never over 1232 bytes, truncation, TCP answers |
| 17-18 | 512 MiB, 1 GiB | Cache filled, no swap, no OOM kill |
| 19 | CPU limit | Quota and cpuset respected |
| 20 | Scheduled update | A real August 2025 Debian 13 system upgrades 50 packages (Unbound 1.22.0 to 1.26.3), restarts in under a second, does not repeat |
| 21 | Missed schedule | Update at start after "downtime" |
| 22 | Failed update | Resolver unaffected |
| 22b | Random update day | Picked once, the same after the container is recreated |
| 22c | Periodic stats | A line with the counts appears; no addresses or names in it |
| 23 | Shutdown | Clean exit status 0 in under 5 s |
| 24 | Published ports | Answers through `-p`, Docker health |
| 25 | Worst-case memory | 122,000 blocked names and full cache: two reloads, then a real full upgrade; nothing killed (peak about 500 of 512 MiB, including reclaimable file cache) |
| 26 | Dynamic DNS allowlist | A record moves from one client to another: access follows, no restart |
| 27 | Recursion over IPv6 | An answer fetched from an authoritative server known only by IPv6 address |
| 28 | DoT and DoH certificates | Two nodes against Pebble (Let's Encrypt's test server): one request, the other node copies it; port 80 silent to strangers; `ALLOW` and `MAX_QPS` apply to DoT/DoH; reuse from the volume; a new node copies; one node alone |
| 29 | Panel | Basic auth required; `PANEL_ALLOW` denies silently, same as port 80; the password is never logged; a node's own address merges into "local", a peer's does not |
| 00 | Unit tests in the image | The certificate tests, which need the image's cryptography package |

The brief's "graceful reload" (22) is covered by test 10.

### Found by testing

* Unbound's `auth_zone_reload` and `reload_keep_cache` stalled queries for up to
  5 s with 500,000 names and lost some; `fast_reload` did not (30 ms worst).
* Clients with a valid DNS cookie bypass `ip-ratelimit` unless
  `ip-ratelimit-cookie` is also set.
* `unbound-checkconf` loads the zone files, costing 118 MiB for 190,000 names;
  validation now uses a copy without the zone section.
* A fresh build shipped without pending security updates (libc6, OpenSSL):
  the Dockerfile did not upgrade the base image.  It does now, and a test checks
  that nothing is left to upgrade.
* With 190,000 names at 512 MiB the kernel killed Unbound when a package update
  started.  The memory reserve was raised, and jobs are now killed first.
* The larger reserve then left room for only 25,000 names when the list was
  small at startup.  Room for 100,000 is now always kept when blocking is on.

The last full run (RPZ-only blocklists) passed 27 of 28; the one failure was
wrong expected counts in test 7, which was corrected and passed on its own.

The publish workflow ran on 2026-12-14: the tests of that day's commit passed on
`linux/amd64` and `linux/arm64`, and both images reached Docker Hub.

## Benchmarks

`tests/bench/run.py`.  Resolver on 2 CPUs with 512 MiB and `MAX_QPS=0`;
dnsperf on other CPUs of the **same host**; upstream is a local authoritative
server, so this excludes internet latency.  Treat the numbers as relative, not
as capacity on your hardware.

| Workload | IP | QPS | p50 ms | p95 ms | p99 ms | CPU (of 200%) | Memory MiB | Lost | Responses |
|---|---|---|---|---|---|---|---|---|---|
| Cache-heavy (warm-up) | IPv4 | 2,581 | 2.53 | 10.56 | 1549.25 | 16% | 34 | 200 | NOERROR=9800 |
| Cache-heavy | IPv4 | 64,660 | 1.57 | 6.68 | 12.06 | 168% | 40 | 0 | NOERROR=1293337 |
| Cache-cold | IPv4 | 5,369 | 45.69 | 74.56 | 89.54 | 170% | 122 | 0 | NOERROR=107580 |
| Mixed, 90% cached | IPv4 | 31,499 | 3.88 | 29.58 | 52.00 | 186% | 175 | 0 | NOERROR=630331 |
| DNSSEC, cold (validating) | IPv4 | 3,094 | 58.43 | 134.96 | 195.70 | 194% | 79 | 0 | NOERROR=62082 |
| DNSSEC, cached | IPv4 | 77,934 | 1.52 | 5.38 | 9.12 | 179% | 79 | 0 | NOERROR=1558998 |
| Blocklist 100k, half blocked | IPv4 | 62,743 | 1.76 | 6.96 | 12.57 | 174% | 97 | 0 | NOERROR=627492,NXDOMAIN=627491 |
| Cache-heavy (warm-up) | IPv6 | 44,393 | 1.09 | 25.88 | 66.24 | 83% | 34 | 0 | NOERROR=10000 |
| Cache-heavy | IPv6 | 94,524 | 1.16 | 4.41 | 7.82 | 178% | 41 | 0 | NOERROR=1891218 |
| Cache-cold | IPv6 | 5,714 | 40.66 | 70.93 | 84.42 | 173% | 128 | 0 | NOERROR=114459 |
| Mixed, 90% cached | IPv6 | 37,028 | 2.44 | 26.86 | 46.67 | 192% | 193 | 0 | NOERROR=741745 |
| DNSSEC, cold (validating) | IPv6 | 4,280 | 42.52 | 107.27 | 134.88 | 193% | 98 | 0 | NOERROR=85842 |
| DNSSEC, cached | IPv6 | 106,924 | 1.13 | 4.04 | 5.85 | 185% | 98 | 0 | NOERROR=2138677 |
| Blocklist 100k, half blocked | IPv6 | 73,570 | 1.56 | 6.00 | 11.46 | 175% | 96 | 0 | NOERROR=735775,NXDOMAIN=735774 |

Host: 8 CPUs.  Resolver: 2 CPUs, 512 MiB.  20s per run at most, 200 queries outstanding.
Unbound: 1.26.3-0+deb13u1

"Cold" means every name is new to the cache.  CPU is of 200% (two cores).
Memory is the container's use at the end of the run.

Two things in the table are not explained:

* The very first run (IPv4 warm-up on a fresh resolver) lost 200 queries, one
  full batch of outstanding queries.  The IPv6 warm-up, run later, lost none.
* IPv6 is faster than IPv4 throughout.  A likely cause, not verified, is IPv4
  connection tracking inside the container's network namespace.

## Not tested

* Host networking on a real server, and IPv6 from outside the host.
* cgroup v1 on a real v1 host (unit tests only).
* A real dynamic DNS provider.
* The real Let's Encrypt, and a certificate renewal end to end (renewal logic is
  unit tested only).
* Recursion over IPv6 to the real internet (only to a local server).
