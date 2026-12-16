#!/usr/bin/env python3
"""Integration tests.  Usage: DOCKER="sudo docker" tests/integration/run.py [name ...]

Needs IPv4 internet access from containers for the DNSSEC and health checks.
"""

import datetime
import io
import json
import os
import re
import subprocess
import tarfile
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib import (DOCKER, A4, A6, AUTH4, B4, B6, CAPS, CLIENT_IMAGE, IMAGE, RES4, RES6, ROOT, Lab, docker, logs,  # noqa: E402
                 remove, running, wait_for, wait_log)

lab = Lab()
RES = "sdns-it-res"
TESTS = []


def test(function):
    TESTS.append(function)
    return function


def expect(actual, wanted, what):
    assert actual == wanted, f"{what}: expected {wanted!r}, got {actual!r}"


def answers(client, server, name="n1.bench.test"):
    return lab.status(name, client=client, server=server)


def conf():
    return docker("exec", RES, "cat", "/run/sdns/unbound.conf").stdout


def zone(*names):
    """An RPZ list blocking exactly these names."""
    return "".join(f"{name} CNAME .\n" for name in names)


@test
def t01_default_public_resolver():
    # Start as Docker often does, with 1024 open files.
    lab.resolver(extra=("--ulimit", "nofile=1024:524288"))
    limits = docker("exec", RES, "sh", "-c", 'cat /proc/$(pidof unbound)/limits').stdout
    expect(re.search(r"Max open files\s+(\d+)", limits)[1], "65536", "unbound's open file limit")
    assert "ulimit" not in logs(RES), "unbound ran short of open files\n" + logs(RES)
    for client, server in (("a", RES4), ("b", RES4), ("a", RES6), ("b", RES6)):
        expect(answers(client, server), "NOERROR", f"{client} via {server}")
    assert "rpz:" not in conf()
    log = logs(RES)
    for text in ("cgroup v2 memory.max", "cache 128 MiB (msg 42, rrset 86)",
                 "IPv4 allow 0.0.0.0/0", "IPv6 allow ::/0", "200 queries/s with a valid DNS cookie, 100 without",
                 "config: unbound-checkconf: no errors"):
        assert text in log, text
    assert "[unbound] WARN " not in log, "unbound warnings at startup"
    assert "[unbound] INFO  start of service" in log, "unbound messages in the common format"
    assert " unbound[" not in log, "an unbound line in its own format"
    ps = docker("top", RES, "-o", "pid,user,comm").stdout
    users = [line.split()[1] for line in ps.splitlines()[1:] if line.split()[2] == "unbound"]
    assert users and "root" not in users, ps


@test
def t01b_image_has_no_pending_upgrades():
    out = docker("run", "--rm", "--name", "sdns-it-pending", "--entrypoint", "sh", IMAGE, "-c",
                 "apt-get update -qq && apt-get -s dist-upgrade").stdout
    pending = [line for line in out.splitlines() if line.startswith("Inst ")]
    assert not pending, pending


@test
def t01c_allow_is_required():
    out = docker("run", "--rm", "--name", "sdns-it-noallow", IMAGE, check=False)
    expect(out.returncode, 2, "exit status without ALLOW")
    assert "ALLOW is not set" in out.stdout + out.stderr, out.stderr


@test
def t02_ipv4_only_allowlist():
    lab.resolver({"ALLOW": f"{A4}/32"})
    expect(answers("a", RES4), "NOERROR", "allowed v4")
    expect(answers("b", RES4), "TIMEOUT", "other v4")
    expect(answers("a", RES6), "TIMEOUT", "v6 closed")
    expect(lab.status("+tcp", "n1.bench.test", client="b"), "TIMEOUT", "other v4 over TCP")


@test
def t02b_empty_allow_blocks_everyone():
    lab.resolver({"ALLOW": ""})  # healthy all the same: loopback is allowed
    for client, server in (("a", RES4), ("b", RES4), ("a", RES6)):
        expect(answers(client, server), "TIMEOUT", f"{client} via {server}")
    assert "every client is blocked" in logs(RES)


@test
def t03_ipv6_only_allowlist():
    lab.resolver({"ALLOW": f"{A6}/128"})
    expect(answers("a", RES6), "NOERROR", "allowed v6")
    expect(answers("b", RES6), "TIMEOUT", "other v6")
    expect(answers("a", RES4), "TIMEOUT", "v4 closed")


@test
def t04_multiple_ranges():
    lab.resolver({"ALLOW": f"192.0.2.0/24,{A4}/32,{B4}/32,2001:db8::/32, {B6}"})
    expect(answers("a", RES4), "NOERROR", "first range")
    expect(answers("b", RES4), "NOERROR", "second range")
    expect(answers("b", RES6), "NOERROR", "listed v6")
    expect(answers("a", RES6), "TIMEOUT", "unlisted v6")


@test
def t05_invalid_cidr_stops_the_container():
    for value in ("10.0.0.0/33", "10.1.1.1/8", "nonsense"):
        lab.resolver({"ALLOW": value}, wait=False)
        wait_for(lambda: not running(RES), "exit")
        expect(docker("inspect", "-f", "{{.State.ExitCode}}", RES).stdout.strip(), "2", value)
        assert "ALLOW: " in logs(RES), logs(RES)


@test
def t06_blocklists_disabled():
    lab.write("lists/a.rpz", zone("n1.bench.test"))
    lab.resolver({"BLOCKLIST_URLS": ""})
    expect(answers("a", RES4), "NOERROR", "nothing blocked")
    assert "blocklist: disabled" in logs(RES)
    assert "rpz:" not in conf() and "respip" not in conf()


@test
def t07_one_blocklist():
    # A header, a pair, exact and wildcard-only rules, an exception, a redirect.
    lab.write("lists/a.rpz", "$TTL 60\n@ SOA localhost. root.localhost. 1 60 60 60 60\n"
              "  NS localhost.\nn1.bench.test CNAME .\nw.bench.test CNAME .\n"
              "*.w.bench.test CNAME .\nok.w.bench.test CNAME rpz-passthru.\n"
              "n2.bench.test CNAME .\n*.n3.bench.test CNAME .\n"
              "n5.bench.test CNAME elsewhere.example.\n")
    lab.resolver({"BLOCKLIST_URLS": f"http://{AUTH4}:8000/a.rpz"})
    expect(answers("a", RES4), "NXDOMAIN", "blocked")
    expect(answers("a", RES6, "n2.bench.test"), "NXDOMAIN", "blocked over v6")
    expect(lab.status("+tcp", "n1.bench.test"), "NXDOMAIN", "blocked over TCP")
    expect(lab.status("N1.Bench.TEST"), "NXDOMAIN", "case")
    expect(answers("a", RES4, "n4.bench.test"), "NOERROR", "not listed")
    expect(answers("a", RES4, "x.n3.bench.test"), "NXDOMAIN", "below only")
    expect(answers("a", RES4, "n3.bench.test"), "NOERROR", "below only spares the name")
    expect(lab.status("w.bench.test"), "NXDOMAIN", "pair: the name")
    expect(lab.status("u1.w.bench.test", "TXT"), "NXDOMAIN", "pair: subdomain")
    expect(lab.status("a.b.w.bench.test", "TXT"), "NXDOMAIN", "pair: deeper")
    expect(lab.status("ok.w.bench.test", "TXT"), "NOERROR", "exception")
    out = lab.dig("n5.bench.test")
    assert "203.0.113.6" in out and "elsewhere" not in out, "a redirect was applied: " + out
    assert "a.rpz: 6 entries" in logs(RES), logs(RES)
    assert "built 5 rules (2 with subdomains)" in logs(RES), logs(RES)


@test
def t08_multiple_blocklists():
    lab.write("lists/a.rpz", zone("n1.bench.test", "n2.bench.test"))
    lab.write("lists/b.rpz", zone("N2.bench.test", "n3.bench.test"))
    lab.resolver({"BLOCKLIST_URLS": f"http://{AUTH4}:8000/a.rpz,http://{AUTH4}:8000/b.rpz"})
    for name in ("n1", "n2", "n3"):
        expect(answers("a", RES4, f"{name}.bench.test"), "NXDOMAIN", name)
    expect(answers("a", RES4, "n4.bench.test"), "NOERROR", "not listed")
    assert "built 3 rules (0 with subdomains) from 2/2 sources" in logs(RES)


@test
def t09_download_failure():
    lab.write("lists/a.rpz", zone("n1.bench.test"))
    lab.write("lists/hosts", "0.0.0.0 n2.bench.test\n")
    lab.resolver({"BLOCKLIST_URLS": ",".join(
        f"http://{AUTH4}:8000/{name}" for name in ("a.rpz", "missing", "hosts"))})
    expect(answers("a", RES4), "NXDOMAIN", "good source still applies")
    expect(answers("a", RES4, "n2.bench.test"), "NOERROR", "a hosts file is refused")
    assert "missing failed: HTTP Error 404" in logs(RES), logs(RES)
    assert "hosts failed: no RPZ rules found" in logs(RES), logs(RES)
    # Nothing reachable at first start: resolve unfiltered rather than not at all.
    lab.resolver({"BLOCKLIST_URLS": "http://172.31.53.250:8000/x"})
    expect(answers("a", RES4), "NOERROR", "unfiltered")
    assert "resolving UNFILTERED" in logs(RES)


@test
def t10_atomic_replacement_and_graceful_reload():
    url = f"http://{AUTH4}:8000/a.rpz"
    lab.write("lists/a.rpz", zone("n1.bench.test"))
    lab.resolver({"BLOCKLIST_URLS": url, "MAX_QPS": "0"})
    expect(answers("a", RES4), "NXDOMAIN", "before")
    expect(answers("a", RES4, "n2.bench.test"), "NOERROR", "before")

    lab.write("lists/a.rpz", zone("n2.bench.test", *(f"x{i}.invalid.test" for i in range(50000))))
    lab.run("a", "sh", "-c", "echo 'n3.bench.test A' > /tmp/q")
    import threading
    load = {}
    thread = threading.Thread(target=lambda: load.update(out=lab.run(
        "a", "dnsperf", "-s", RES4, "-d", "/tmp/q", "-l", "8", "-Q", "200", "-t", "2").stdout))
    thread.start()
    time.sleep(1)
    docker("kill", "-s", "HUP", RES)
    wait_log(RES, "new list is live", timeout=30)
    thread.join()
    lost = int(re.search(r"Queries lost:\s+(\d+)", load["out"])[1])
    expect(lost, 0, "queries lost during reload")
    worst = float(re.search(r"max ([0-9.]+)\)", load["out"])[1])
    assert worst < 0.5, f"a query waited {worst}s during reload"
    expect(answers("a", RES4), "NOERROR", "n1 unblocked")
    expect(answers("a", RES4, "n2.bench.test"), "NXDOMAIN", "n2 blocked")

    os.unlink(os.path.join(lab.lists, "a.rpz"))
    docker("kill", "-s", "HUP", RES)
    wait_log(RES, "keeping its last good copy", timeout=30)
    time.sleep(2)
    expect(answers("a", RES4, "n2.bench.test"), "NXDOMAIN", "kept after failed download")

    # A restart with the list server gone still filters.
    docker("restart", RES)
    wait_log(RES, "health: OK", count=2)
    expect(answers("a", RES4, "n2.bench.test"), "NXDOMAIN", "kept across restart")
    assert running(RES)


@test
def t11_dnssec():
    lab.resolver()
    good = lab.dig("cloudflare.com", "A", "+dnssec")
    assert re.search(r"flags:[^;]* ad[ ;]", good), good
    expect(lab.status("dnssec-failed.org"), "SERVFAIL", "bogus signature")
    expect(lab.status("dnssec-failed.org", "+cd"), "NOERROR", "checking disabled")


@test
def t12_cache_prefetch():
    lab.resolver()
    expect(answers("a", RES4, "pf.bench.test"), "NOERROR", "first")
    time.sleep(18.5)  # TTL 20: inside the last 10%
    expect(answers("a", RES4, "pf.bench.test"), "NOERROR", "second")
    stats = docker("exec", RES, "unbound-control", "-c", "/run/sdns/unbound.conf",
                   "stats_noreset").stdout
    count = int(re.search(r"total\.num\.prefetch=(\d+)", stats)[1])
    assert count >= 1, "no prefetch happened"


def flood(server, name="n1.bench.test", qps=200, seconds=5, client="a"):
    """Return (sent, answered)."""
    lab.run(client, "sh", "-c", f"echo '{name} A' > /tmp/q")
    out = lab.run(client, "dnsperf", "-s", server, "-d", "/tmp/q", "-l", str(seconds),
                  "-Q", str(qps), "-t", "1", "-q", "2000").stdout
    return (int(re.search(r"Queries sent:\s+(\d+)", out)[1]),
            int(re.search(r"Queries completed:\s+(\d+)", out)[1]))


@test
def t13_rate_limit():
    lab.resolver({"MAX_QPS": "20"})
    for server in (RES4, RES6):
        sent, done = flood(server)
        # Half of MAX_QPS without a cookie: 10/s plus a tenth of the excess, ~15% of 200/s.
        assert 0.05 < done / sent < 0.35, f"{server}: {done}/{sent} answered"
    expect(answers("b", RES4), "NOERROR", "another client is unaffected")
    # By default nothing says who was limited, or what they asked for.
    log = logs(RES)
    assert A4 not in log and "bench.test" not in log and "ip_ratelimit" not in log, log
    lab.resolver({"MAX_QPS": "1000"})
    sent, done = flood(RES4)
    assert done / sent > 0.98, f"under the limit: {done}/{sent}"


COOKIE_FLOOD = r'''
import os, socket, struct, sys, time
def query(ident, cookie):
    opt = struct.pack(">HH", 10, len(cookie)) + cookie
    name = b"".join(bytes([len(p)]) + p.encode() for p in "n1.bench.test".split("."))
    return (struct.pack(">HHHHHH", ident, 0x100, 1, 0, 0, 1) + name + b"\0\0\1\0\1"
            + b"\0" + struct.pack(">HHIH", 41, 1232, 0, len(opt)) + opt)
def cookie_in(reply):
    at = reply.rfind(struct.pack(">HH", 10, 24))
    return reply[at + 4:at + 28] if at >= 0 else None
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((sys.argv[1], 53)); s.settimeout(2)
s.send(query(1, os.urandom(8))); full = cookie_in(s.recv(4096))
assert full, "no server cookie"
time.sleep(1.5); s.setblocking(False); done = 0
def drain():
    global done
    while True:
        try: s.recv(4096); done += 1
        except BlockingIOError: return
for i in range(1000):
    s.send(query(i + 2, full)); time.sleep(0.005); drain()
time.sleep(1); drain(); print(1000, done)
'''


@test
def t14_dns_cookies():
    lab.resolver({"MAX_QPS": "20"})
    out = lab.dig("n1.bench.test", "+cookie")
    assert re.search(r"COOKIE: [0-9a-f]+ \(good\)", out), out
    result = lab.run("a", "python3", "-", RES4, stdin=COOKIE_FLOOD)
    assert result.returncode == 0, result.stderr
    sent, done = map(int, result.stdout.split())
    # The whole of MAX_QPS with one: 20/s plus a tenth of the excess, ~19%.
    assert 0.05 < done / sent < 0.35, f"valid-cookie client not limited: {done}/{sent}"


SIZE_PROBE = r'''
import socket, struct, sys
def udp(name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    msg = (struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 1) + q + b"\0" + struct.pack(">HH", 16, 1)
           + b"\0" + struct.pack(">HHIH", 41, 4096, 0, 0))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5); s.sendto(msg, (sys.argv[1], 53))
    r = s.recv(65535); print(name, len(r), int(bool(r[2] & 2)))
udp("mid.bench.test"); udp("big.bench.test")
'''


@test
def t15_udp_response_size():
    lab.resolver()
    out = lab.run("a", "python3", "-", RES4, stdin=SIZE_PROBE).stdout.split()
    _, mid_len, mid_tc, _, big_len, big_tc = out
    assert int(mid_len) <= 1232 and mid_tc == "0", out
    assert int(big_len) <= 1232 and big_tc == "1", out


@test
def t16_tcp():
    lab.resolver()
    for server in (RES4, RES6):
        out = lab.dig("+tcp", "big.bench.test", "TXT", server=server)
        assert "status: NOERROR" in out and "(TCP)" in out, out
        assert int(re.search(r"MSG SIZE\s+rcvd: (\d+)", out)[1]) > 3000, out
    # A client offering a small buffer is told to retry, and does so over TCP.
    assert "(TCP)" in lab.dig("big.bench.test", "TXT", "+bufsize=1232")


def fill_cache(memory, expected_sizes):
    lab.resolver({"MAX_QPS": "0"}, memory=memory)
    assert expected_sizes in logs(RES), logs(RES)
    lab.run("a", "python3", "-c",
            "open('/tmp/q','w').writelines(f'u{i}.w.bench.test TXT\\n' for i in range(600000))")
    lab.run("a", "dnsperf", "-s", RES4, "-d", "/tmp/q", "-n", "1", "-c", "4", "-q", "200",
            "-l", "60")
    state = docker("inspect", "-f", "{{.State.OOMKilled}} {{.State.Running}}", RES).stdout.strip()
    expect(state, "false true", "after filling the cache")
    peak = int(docker("exec", RES, "cat", "/sys/fs/cgroup/memory.peak").stdout) // 2**20
    swap = docker("exec", RES, "cat", "/sys/fs/cgroup/memory.swap.current").stdout.strip()
    expect(swap, "0", "swap")
    expect(answers("a", RES4), "NOERROR", "still resolving")
    print(f"      {memory}: peak {peak} MiB after filling the cache")


@test
def t17_memory_512m():
    fill_cache("512m", "cache 128 MiB (msg 42, rrset 86)")


@test
def t18_memory_1g():
    fill_cache("1g", "cache 256 MiB (msg 85, rrset 171)")


@test
def t19_cpu_limit():
    lab.resolver(extra=("--cpus", "1"))
    assert "1 CPU(s) (cgroup v2 cpu.max)" in logs(RES) and "1 thread(s)" in logs(RES), logs(RES)
    lab.resolver(extra=("--cpuset-cpus", "0,1"))
    assert "2 CPU(s) (CPU affinity)" in logs(RES), logs(RES)


def restart_seconds():
    """From Docker's timestamps: stopping the old Unbound to the new one ready."""
    result = docker("logs", "-t", RES)
    stamps = {}
    for line in sorted((result.stdout + result.stderr).splitlines()):
        stamp, _, text = line.partition(" ")
        for key in ("update: restarting", "ready: listening"):
            if key in text:
                stamps[key] = datetime.datetime.fromisoformat(stamp[:26] + "+00:00")
    return (stamps["ready: listening"] - stamps["update: restarting"]).total_seconds()


def wait_update_settled():
    """Wait for an update and, if it changed packages, the restart that follows."""
    wait_log(RES, "update: finished", timeout=600)
    time.sleep(1)
    if "update: restarting" in logs(RES):
        wait_log(RES, "ready: listening", count=logs(RES).count("update: restarting") + 1)


def unbound_version():
    return docker("exec", RES, "dpkg-query", "-W", "-f", "${Version}", "unbound").stdout


@test
def t20_scheduled_package_update():
    """A container built from a Debian 13 snapshot of August 2025 upgrades itself."""
    docker("build", "-q", "-t", "sdns-test:old", "-f",
           os.path.join(ROOT, "tests", "Dockerfile.old"), ROOT, timeout=1800)
    today = min(datetime.datetime.now(datetime.timezone.utc).day, 28)
    lab.resolver({"AUTO_UPDATE_DAY": str(today)}, image="sdns-test:old", wait=False)
    wait_log(RES, "update: starting, unbound", timeout=60)
    before = docker("exec", RES, "sh", "-c", "python3 -V; dpkg-query -W libc6").stdout
    wait_log(RES, "update: restarting the resolver", timeout=900)
    wait_log(RES, "ready: listening", count=2)
    wait_log(RES, "health: OK", count=2)
    downtime = restart_seconds()
    log = logs(RES)
    match = re.search(r"update: finished, unbound (\S+) -> (\S+)", log)
    assert match and match[1] != match[2], log
    expect(unbound_version(), match[2], "installed version")
    wait_log(RES, f"unbound: starting version {match[2]}")
    expect(answers("a", RES4), "NOERROR", "after the update")
    expect(answers("a", RES6), "NOERROR", "after the update, IPv6")
    state = docker("inspect", "-f", "{{.State.OOMKilled}} {{.RestartCount}}", RES).stdout.strip()
    expect(state, "false 0", "OOM, container restarts")
    after = docker("exec", RES, "sh", "-c", "python3 -V; dpkg-query -W libc6").stdout
    changed = len(re.findall(r"update: \S+ \S+ -> \S+", log))
    print(f"      unbound {match[1]} -> {match[2]}, {changed} packages changed, "
          f"about {downtime:.1f}s to restart\n      before: {before.split()}\n"
          f"      after:  {after.split()}")
    # Done for this period: a restart must not update again.
    count = logs(RES).count("update: starting")
    docker("restart", RES)
    wait_log(RES, "health: OK", count=3)
    time.sleep(3)
    expect(logs(RES).count("update: starting"), count, "updates run")


@test
def t21_missed_update_after_downtime():
    lab.resolver()
    assert "update: starting" not in logs(RES), "a fresh image must not update"
    docker("stop", RES)
    # Pretend the last update was long ago, as after weeks of downtime.
    stale = os.path.join(lab.dir, "baseline")
    lab.write("baseline", "2000-01-01\n")
    docker("cp", stale, f"{RES}:/var/lib/sdns-pkg/baseline")
    docker("start", RES)
    wait_update_settled()
    expect(answers("a", RES4), "NOERROR", "after the update")


@test
def t22_failed_update_keeps_resolving():
    lab.resolver()
    docker("exec", RES, "sh", "-c",
           "echo 'URIs: http://127.0.0.1:9/debian' > /dev/null; "
           "sed -i 's|^URIs:.*|URIs: http://127.0.0.1:9/debian|' /etc/apt/sources.list.d/*.sources")
    docker("kill", "-s", "USR1", RES)
    wait_log(RES, "update: failed, the running resolver is unaffected", timeout=300)
    expect(answers("a", RES4), "NOERROR", "after a failed update")


@test
def t22b_random_update_day_survives_recreation():
    volume = ("-v", "sdns-it-state:/var/lib/sdns")
    docker("volume", "rm", "-f", "sdns-it-state")
    try:
        days = []
        for _ in range(2):
            lab.resolver({"AUTO_UPDATE_DAY": ""}, extra=volume)
            days.append(re.search(r"on day (\d+) of each month \(.*picked at random",
                                  logs(RES))[1])
        expect(days[1], days[0], "the same day after recreating the container")
    finally:
        remove(RES)
        docker("volume", "rm", "-f", "sdns-it-state")


@test
def t22c_periodic_stats():
    # n1 alone becomes an RPZ rule, n3 with its subdomains a local zone.
    lab.write("lists/a.rpz", zone("n1.bench.test", "n3.bench.test", "*.n3.bench.test"))
    lab.resolver({"BLOCKLIST_URLS": f"http://{AUTH4}:8000/a.rpz", "STATS_INTERVAL": "60s"})
    for _ in range(5):
        expect(answers("a", RES4), "NXDOMAIN", "blocked")
        expect(answers("a", RES4, "n3.bench.test"), "NXDOMAIN", "blocked with subdomains")
        expect(answers("a", RES4, "x.n3.bench.test"), "NXDOMAIN", "a blocked subdomain")
        expect(answers("a", RES4, "n2.bench.test"), "NOERROR", "resolved")
    answers("a", RES4, "localhost")
    wait_log(RES, "stats 1m:", timeout=90)
    line = next(line for line in logs(RES).splitlines() if "stats 1m:" in line)
    queries = int(re.search(r" q=(\d+)", line)[1])
    assert queries >= 10 and "mem=" in line, line
    missing = int(re.search(r" nx=(\d+)", line)[1])
    # Past the twenty lookups above are health checks, whose names do not exist.
    assert queries >= 20 and missing <= queries - 20, "blocked answers counted in nx: " + line
    counted = int(re.search(r" blocked=(\d+)\(\d+%\) ", line)[1])
    assert counted == 15, "queries answered by the blocklist: " + line
    cache = re.search(r" cache=(\d+)/(\d+) +[0-9.]+M/\d+M ", line)
    assert cache and int(cache[1]) > 0 and int(cache[2]) > 0, "cache use: " + line
    assert A4 not in line and "bench" not in line, "addresses or names in the stats: " + line
    log = logs(RES)
    for private in (A4, "n3.bench.test", "localhost.", "always_nxdomain"):
        assert private not in log, f"{private} was logged"


@test
def t23_graceful_shutdown():
    lab.write("lists/a.rpz", zone("n1.bench.test"))
    lab.resolver({"BLOCKLIST_URLS": f"http://{AUTH4}:8000/a.rpz"})
    start = time.monotonic()
    docker("stop", "-t", "30", RES)
    took = time.monotonic() - start
    expect(docker("inspect", "-f", "{{.State.ExitCode}}", RES).stdout.strip(), "0", "exit code")
    assert took < 5, f"stop took {took:.1f}s"
    assert "shutdown: complete" in logs(RES)


@test
def t24_published_ports_on_the_bridge():
    remove("sdns-it-pub")
    docker("run", "-d", "--name", "sdns-it-pub", "-p", "127.0.0.1:15353:53/udp",
           "-p", "127.0.0.1:15353:53/tcp", "-e", "ALLOW=0.0.0.0/0,::/0", IMAGE)
    wait_log("sdns-it-pub", "health: OK")
    sys.path.insert(0, os.path.join(ROOT, "app"))
    from sdns import health
    healthy, why = health.check(port=15353)
    assert healthy, why
    wait_for(lambda: docker("inspect", "-f", "{{.State.Health.Status}}",
                            "sdns-it-pub").stdout.strip() == "healthy", "docker health", 90)
    remove("sdns-it-pub")


@test
def t25_large_blocklist_full_cache_at_512m():
    """Worst case for memory: a full list, a full cache, reloads and updates."""
    names = 122_000
    env = {"MAX_QPS": "0", "BLOCKLIST_URLS": f"http://{AUTH4}:8000/big.rpz"}

    def publish(prefix):
        lab.write("lists/big.rpz", zone(*(f"{prefix}{i}.blocked.test" for i in range(names))))

    def fill():
        lab.run("a", "python3", "-c",
                "open('/tmp/q','w').writelines(f'u{i}.w.bench.test TXT\\n' for i in range(600000))")
        lab.run("a", "dnsperf", "-s", RES4, "-d", "/tmp/q", "-n", "1", "-c", "4", "-q", "200",
                "-l", "40")

    def healthy(what):
        state = docker("inspect", "-f", "{{.State.OOMKilled}} {{.RestartCount}} "
                       "{{.State.Running}}", RES).stdout.strip()
        expect(state, "false 0 true", what)
        events = docker("exec", RES, "cat", "/sys/fs/cgroup/memory.events").stdout
        expect(re.search(r"oom_kill (\d+)", events)[1], "0", f"{what}: processes killed")
        return int(docker("exec", RES, "cat", "/sys/fs/cgroup/memory.peak").stdout) // 2**20

    # Current image: two reloads, then an update check.
    publish("a")
    lab.resolver(env)
    fill()
    for number, prefix in enumerate("bc", start=1):
        publish(prefix)
        docker("kill", "-s", "HUP", RES)
        wait_log(RES, "new list is live", timeout=120, count=number)
    docker("kill", "-s", "USR1", RES)
    wait_update_settled()
    time.sleep(3)
    expect(answers("a", RES4, "c5.blocked.test"), "NXDOMAIN", "newest list")
    peak = healthy("reloads and update check")

    # Old image: a real upgrade of dozens of packages while loaded.
    lab.write("baseline", datetime.date.today().isoformat() + "\n")
    lab.resolver(env, image="sdns-test:old",
                 extra=("-v", f"{lab.dir}/baseline:/var/lib/sdns-pkg/baseline:ro"))
    fill()
    assert "update: starting" not in logs(RES)
    docker("kill", "-s", "USR1", RES)
    wait_log(RES, "update: restarting the resolver", timeout=900)
    wait_log(RES, "health: OK", count=2)
    expect(answers("a", RES4), "NOERROR", "after the upgrade")
    upgrade_peak = healthy("full upgrade")
    print(f"      {names} domains, peak MiB of 512: {peak} with reloads, "
          f"{upgrade_peak} during a full upgrade")


@test
def t26_dynamic_dns_allowlist():
    zone = os.path.join(lab.dir, "bench.zone")
    with open(zone) as handle:
        base = handle.read()

    def point_home_at(v4, v6):
        lab.write("bench.zone", base + f"home 5 A {v4}\nhome 5 AAAA {v6}\n")
        docker("restart", "sdns-it-auth")

    point_home_at(A4, A6)
    try:
        lab.resolver({"ALLOW": "home.bench.test"})
        wait_log(RES, "hostnames now allow", timeout=30)
        for server in (RES4, RES6):
            expect(answers("a", server), "NOERROR", f"home via {server}")
            expect(answers("b", server), "TIMEOUT", f"stranger via {server}")
        point_home_at(B4, B6)
        wait_log(RES, "hostnames now allow", timeout=100, count=2)
        for server in (RES4, RES6):
            expect(answers("b", server), "NOERROR", f"new address via {server}")
            expect(answers("a", server), "TIMEOUT", f"old address via {server}")
        state = docker("inspect", "-f", "{{.RestartCount}}", RES).stdout.strip()
        expect(state, "0", "restarts")
    finally:
        lab.write("bench.zone", base)


@test
def t27_recursion_over_ipv6():
    """Unbound asks an authoritative server that is only given by IPv6 address.

    A holder container owns the network namespace and adds the IPv6 default route
    the resolver looks for, which Docker does not set here.  There is no internet.
    """
    network, auth6, res6, client6 = "sdns-test6r", "fd53:66::2", "fd53:66::100", "fd53:66::11"
    conf = os.path.join(lab.dir, "conf6")
    os.makedirs(conf, exist_ok=True)
    lab.write("conf6/bench.conf", f"""server:
    local-zone: "test." nodefault
    domain-insecure: "bench.test"
stub-zone:
    name: "bench.test"
    stub-addr: {auth6}
""")
    docker("network", "create", "-d", "macvlan", "--ipv6", "--subnet", "172.31.66.0/24",
           "--subnet", "fd53:66::/64", "--gateway", "fd53:66::1", network)
    try:
        docker("network", "connect", "--ip6", auth6, network, "sdns-it-auth")
        docker("network", "connect", "--ip6", client6, network, "sdns-it-b")
        docker("run", "-d", "--name", "sdns-it-netns", "--network", network, "--ip6", res6,
               "--cap-add", "NET_ADMIN", CLIENT_IMAGE, "sleep", "infinity")
        docker("exec", "sdns-it-netns", "ip", "-6", "route", "add", "default",
               "via", "fd53:66::1", "dev", "eth0")
        docker("run", "-d", "--name", RES, "--network", "container:sdns-it-netns",
               "--memory", "512m", *CAPS, "-v", f"{conf}:/etc/sdns/conf.d:ro",
               "-e", "ALLOW=0.0.0.0/0,::/0", IMAGE)
        wait_log(RES, "ready: listening")
        assert "no IPv6 route" not in logs(RES), logs(RES)
        time.sleep(2)
        expect(answers("b", res6, "n7.bench.test"), "NOERROR", "answer fetched over IPv6")
    finally:
        remove(RES, "sdns-it-netns")
        for container in ("sdns-it-auth", "sdns-it-b"):
            docker("network", "disconnect", network, container, check=False)
        docker("network", "rm", network, check=False)


PEBBLE_IMAGE = "ghcr.io/letsencrypt/pebble:latest"
TLS_NAME, PEBBLE, RES_B = "tls.bench.test", "172.31.53.5", "172.31.53.101"
CERT_OF = r"""
import hashlib, socket, ssl, sys
context = ssl._create_unverified_context()
port = int(sys.argv[3]) if len(sys.argv) > 3 else 853
with socket.create_connection((sys.argv[1], port), 5) as raw:
    with context.wrap_socket(raw, server_hostname=sys.argv[2]) as tls:
        print(hashlib.sha256(tls.getpeercert(True)).hexdigest())
"""
STRANGER = r"""
import http.client, sys
for method, path in (("GET", "/"), ("GET", "/.well-known/acme-challenge/abc"),
                     ("POST", "/.well-known/sdns"), ("POST", "/local/open")):
    connection = http.client.HTTPConnection(sys.argv[1], 80, timeout=5)
    try:
        connection.request(method, path, body=b"x" * 64 if method == "POST" else None)
        print("REPLY", method, path, connection.getresponse().status)
    except (http.client.RemoteDisconnected, ConnectionResetError):
        print("silent")
"""


def certificate_authority():
    """Pebble, Let's Encrypt's test server, checking on port 80 like the real one.

    Returns the directory holding the root that signs its own HTTPS certificate.
    """
    source = os.path.join(lab.dir, "pebble")
    os.makedirs(source, exist_ok=True)
    remove("sdns-it-pebble")
    docker("create", "--name", "sdns-it-pebble", PEBBLE_IMAGE)
    archive = subprocess.run([*DOCKER, "cp", "sdns-it-pebble:/test/certs/pebble.minica.pem", "-"],
                             capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        root = tar.extractfile("pebble.minica.pem").read().decode()
    lab.write("pebble/root.pem", root)
    lab.write("pebble/pebble.json", json.dumps({"pebble": {
        "listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000",
        "certificate": "test/certs/localhost/cert.pem",
        "privateKey": "test/certs/localhost/key.pem", "httpPort": 80, "tlsPort": 5001}}))
    remove("sdns-it-pebble")
    docker("run", "-d", "--name", "sdns-it-pebble", "--network", "sdns-test", "--ip", PEBBLE,
           "-v", f"{source}/pebble.json:/pebble.json:ro", "-e", "PEBBLE_VA_NOSLEEP=1",
           PEBBLE_IMAGE, "-config", "/pebble.json", "-dnsserver", f"{AUTH4}:53")
    return source


def tls_node(name, address, source, volume=None, **env):
    remove(name)
    settings = {"ALLOW": "0.0.0.0/0", "TLS_DOMAIN": TLS_NAME, "CLUSTER_SECRET": "c0ffee" * 8,
                "ACME_SERVER": "https://pebble:14000/dir", "MAX_QPS": "0",
                "REQUESTS_CA_BUNDLE": "/pebble/root.pem", **env}
    args = [x for k, v in settings.items() for x in ("-e", f"{k}={v}")]
    if volume:
        args += ["-v", f"{volume}:/var/lib/sdns"]
    docker("run", "-d", "--name", name, "--network", "sdns-test", "--ip", address,
           "--add-host", f"pebble:{PEBBLE}", "--memory", "512m", *CAPS,
           "-v", f"{source}:/pebble:ro", "-v", f"{lab.conf}:/etc/sdns/conf.d:ro", *args, IMAGE)
    wait_log(name, "health: OK")


def served(address, port=853):
    return lab.run("a", "python3", "-", address, TLS_NAME, str(port),
                   stdin=CERT_OF).stdout.strip()


PANEL_CHECK = r"""
import base64, http.client, ssl, sys
context = ssl._create_unverified_context()


def get(auth=None):
    headers = {}
    if auth:
        headers["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    connection = http.client.HTTPSConnection(sys.argv[1], 8443, timeout=5, context=context)
    try:
        connection.request("GET", "/", headers=headers)
        response = connection.getresponse()
        return response.status, response.read().decode()
    except Exception as exc:  # a closed connection, of whatever flavour
        return None, repr(exc)
    finally:
        connection.close()


user, password = sys.argv[2], sys.argv[3]
print("NOAUTH", get()[0])
print("WRONG", get(f"{user}:wrong")[0])
status, body = get(f"{user}:{password}")
print("RIGHT", status, "Nodes" in body, "local" in body, "" if status == 200 else body)
"""

# Like PANEL_CHECK, but prints the body itself, for a test that needs more
# than NOAUTH/WRONG/RIGHT's three yes/no checks.
PANEL_BODY = r"""
import base64, http.client, ssl, sys
context = ssl._create_unverified_context()
auth = base64.b64encode(f"{sys.argv[2]}:{sys.argv[3]}".encode()).decode()
connection = http.client.HTTPSConnection(sys.argv[1], 8443, timeout=5, context=context)
connection.request("GET", "/", headers={"Authorization": "Basic " + auth})
print(connection.getresponse().read().decode())
"""

# /healthz, with no credentials at all: what an external monitor would send.
HEALTHZ = r"""
import http.client, ssl, sys
context = ssl._create_unverified_context()
connection = http.client.HTTPSConnection(sys.argv[1], 8443, timeout=5, context=context)
connection.request("GET", "/healthz")
response = connection.getresponse()
print(response.status, response.read().decode().strip())
"""


# Put another certificate where the node's own is, as a renewal does.
REPLACE_CERTIFICATE = r"""
import datetime, glob, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sdns.certificate import Certificate
active = glob.glob("/var/lib/sdns/acme/*/active")[0]
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, sys.argv[1])])
now = datetime.datetime.now(datetime.timezone.utc)
chain = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
         .sign(key, hashes.SHA256()))
holder = Certificate(sys.argv[1], "https://ca.invalid", "/nowhere")
holder.active, holder.chain, holder.key = active, active + "/fullchain.pem", active + "/privkey.pem"
holder.install(chain.public_bytes(serialization.Encoding.PEM).decode(),
               key.private_bytes(serialization.Encoding.PEM,
                                 serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode())
"""


@test
def t28_certificates_are_issued_shared_and_guarded():
    zone_file = os.path.join(lab.dir, "bench.zone")
    with open(zone_file) as handle:
        base = handle.read()
    lab.write("bench.zone", base + f"tls 5 A {RES4}\ntls 5 A {RES_B}\n")
    docker("restart", "sdns-it-auth")
    nodes, volume = ("sdns-it-res", "sdns-it-res2"), "sdns-it-tls"
    docker("volume", "rm", "-f", volume)
    try:
        source = certificate_authority()
        tls_node(nodes[0], RES4, source, volume)
        tls_node(nodes[1], RES_B, source)
        for name in nodes:
            wait_log(name, "tls: DoT on port 853", timeout=300)
        both = logs(nodes[0]) + logs(nodes[1])
        expect(both.count("tls: new certificate for"), 1, "requests to the authority\n" + both)
        expect(both.count("tls: took the certificate"), 1, "copies between nodes\n" + both)
        assert "tls: sent the certificate" in both, "the sending node says so\n" + both
        assert "PRIVATE KEY" not in both and "c0ffee" not in both, "a secret in the log"
        first = served(RES4)
        assert first and served(RES_B) == first, "the nodes serve different certificates"
        for server in (RES4, RES_B):
            for transport in ("+tls", "+https"):
                expect(lab.status(transport, "n1.bench.test", server=server), "NOERROR",
                       f"{transport} on {server}")
        # Nothing is said to strangers, not even an error.
        time.sleep(2)
        for server in (RES4, RES_B):
            out = lab.run("b", "python3", "-", server, stdin=STRANGER).stdout.split()
            expect(out, ["silent"] * 4, f"port 80 of {server}")

        # The same volume again: no new request.  ALLOW applies to DoT and DoH.
        tls_node(nodes[0], RES4, source, volume, ALLOW=f"{A4}/32")
        wait_log(nodes[0], "tls: serving")
        expect(served(RES4), first, "certificate after recreation")
        for transport in ("+tls", "+https"):
            expect(lab.status(transport, "n1.bench.test"), "NOERROR", f"allowed, {transport}")
            status = lab.status(transport, "n1.bench.test", client="b")
            assert status in ("TIMEOUT", "REFUSED"), f"not allowed, {transport}: {status}"

        # A new node with nothing stored copies it.
        tls_node(nodes[1], RES_B, source)
        wait_log(nodes[1], "tls: DoT on port 853", timeout=300)
        assert "tls: took the certificate" in logs(nodes[1]), logs(nodes[1])
        expect(served(RES_B), first, "copied certificate")

        # A name that answers one node only, as answers by location do.  The first
        # node cannot ask for a certificate itself, so the second one does, and
        # the authority's checks arrive at the first.
        remove(*nodes)
        lab.write("bench.zone", base + f"tls 5 A {RES4}\n")
        docker("restart", "sdns-it-auth")
        listed = {"CLUSTER_PEERS": f"{RES4},{RES_B}"}
        tls_node(nodes[0], RES4, source, ACME_SERVER="https://pebble:9/dir", **listed)
        tls_node(nodes[1], RES_B, source, **listed)
        wait_log(nodes[1], "tls: DoT on port 853", timeout=300)
        assert "tls: new certificate for" in logs(nodes[1]), logs(nodes[1])
        assert "passed on a certificate check" in logs(nodes[0]), logs(nodes[0])

        # One node alone, without a secret.
        remove(*nodes)
        tls_node(nodes[0], RES4, source, CLUSTER_SECRET="", MAX_QPS="20")
        wait_log(nodes[0], "tls: DoT on port 853", timeout=300)
        out = lab.run("a", "sh", "-c", "echo 'n1.bench.test A' > /tmp/q && dnsperf -s "
                      f"{RES4} -m dot -d /tmp/q -l 5 -Q 200 -t 1 -q 2000").stdout
        sent = int(re.search(r"Queries sent:\s+(\d+)", out)[1])
        done = int(re.search(r"Queries completed:\s+(\d+)", out)[1])
        print(f"      DoT with MAX_QPS=20: {done} of {sent} answered")
        assert done / sent < 0.5, f"the rate limit does not apply to DoT: {done}/{sent}"

        # Clients that fail the handshake are not reported by default.
        lab.run("b", "python3", "-c", "import socket, time\n"
                f"for port in (853, 443):\n    s = socket.create_connection(('{RES4}', port), 3)\n"
                "    s.send(bytes((22, 3, 1, 2, 0, 1))); time.sleep(0.5); s.close()\n")
        time.sleep(2)
        assert "handshake" not in logs(nodes[0]), logs(nodes[0])

        # What a renewal relies on: fast_reload alone serves the new files.
        before = served(RES4), served(RES4, 443)
        assert before[0] and before[0] == before[1], before
        result = docker("exec", "-i", "--user", "unbound",
                        nodes[0], "python3", "-", TLS_NAME, stdin=REPLACE_CERTIFICATE)
        assert result.returncode == 0, result.stderr
        out = docker("exec", nodes[0], "unbound-control", "-c", "/run/sdns/unbound.conf",
                     "fast_reload").stdout
        assert "ok" in out, out
        after = served(RES4), served(RES4, 443)
        assert after[0] != before[0] and after[0] == after[1], (before, after)
    finally:
        remove(*nodes, "sdns-it-pebble")
        docker("volume", "rm", "-f", volume)
        lab.write("bench.zone", base)


@test
def t29_panel():
    zone_file = os.path.join(lab.dir, "bench.zone")
    with open(zone_file) as handle:
        base = handle.read()
    lab.write("bench.zone", base + f"tls 5 A {RES4}\n")
    docker("restart", "sdns-it-auth")
    nodes = ("sdns-it-res",)
    user, password = "admin", "a very long panel password"
    try:
        source = certificate_authority()
        tls_node(nodes[0], RES4, source, PANEL_USER=user, PANEL_PASSWORD=password,
                 PANEL_ALLOW=f"{A4}/32", STATS_INTERVAL="60s")
        wait_log(nodes[0], "tls: DoT on port 853", timeout=300)
        wait_log(nodes[0], "stats 1m:", timeout=90)
        out = lab.run("a", "python3", "-", RES4, user, password, stdin=PANEL_CHECK).stdout
        expect("NOAUTH 401" in out, True, "no credentials\n" + out)
        expect("WRONG 401" in out, True, "wrong password\n" + out)
        expect("RIGHT 200 True True" in out, True, "allowed and authorized\n" + out)
        # PANEL_ALLOW denies "b"; not even an error, same as a stranger on port 80.
        out = lab.run("b", "python3", "-", RES4, user, password, stdin=PANEL_CHECK).stdout
        expect("NOAUTH None" in out, True, "denied by PANEL_ALLOW\n" + out)
        log = logs(nodes[0])
        assert password not in log and "PANEL_PASSWORD" not in log, "the password was logged"

        # /healthz needs no credentials, and PANEL_ALLOW does not apply to it
        # either: an external monitor is not a panel user.
        out = lab.run("b", "python3", "-", RES4, stdin=HEALTHZ).stdout
        expect(out.strip(), "200 resolving", "healthz, no credentials\n" + out)

        # TLS_NAME resolves to just this node here, so it ends up asking
        # itself for stats too; that must fold into one row, not two.
        body = lab.run("a", "python3", "-", RES4, user, password, stdin=PANEL_BODY).stdout
        expect(f"{RES4} (local)" in body, True, "own address merges into local\n" + body)
        expect("<td>local</td>" in body, False, "a bare local row remains\n" + body)

        # A real second node: now each one's own address must fold into
        # "local", but the other one's must not.  CLUSTER_PEERS is given
        # explicitly on both, as t28 does, instead of relying on DNS to
        # pick up a new record in time.
        remove(nodes[0])
        nodes = ("sdns-it-res", "sdns-it-res2")
        peers = {"CLUSTER_PEERS": f"{RES4},{RES_B}"}
        tls_node(nodes[0], RES4, source, PANEL_USER=user, PANEL_PASSWORD=password,
                 PANEL_ALLOW=f"{A4}/32", STATS_INTERVAL="60s", **peers)
        tls_node(nodes[1], RES_B, source, PANEL_USER=user, PANEL_PASSWORD=password,
                 PANEL_ALLOW=f"{A4}/32", STATS_INTERVAL="60s", **peers)
        wait_log(nodes[0], "tls: DoT on port 853", timeout=300)
        wait_log(nodes[1], "tls: DoT on port 853", timeout=300)
        wait_log(nodes[0], "stats 1m:", timeout=90)
        wait_log(nodes[1], "stats 1m:", timeout=90)
        body0 = lab.run("a", "python3", "-", RES4, user, password, stdin=PANEL_BODY).stdout
        body1 = lab.run("a", "python3", "-", RES_B, user, password, stdin=PANEL_BODY).stdout
        expect(f"{RES4} (local)" in body0, True, "node 1's own address\n" + body0)
        expect(RES_B in body0 and f"{RES_B} (local)" not in body0, True,
              "node 2 stays a plain peer on node 1\n" + body0)
        expect(f"{RES_B} (local)" in body1, True, "node 2's own address\n" + body1)
        expect(RES4 in body1 and f"{RES4} (local)" not in body1, True,
              "node 1 stays a plain peer on node 2\n" + body1)
        expect("cluster_peers" in body0 and RES4 in body0 and RES_B in body0, True,
              "configured cluster_peers shown\n" + body0)
        expect("certificate_days_left" in body0, True, "certificate info shown\n" + body0)

        # /healthz works even with no PANEL_USER at all; the dashboard does not.
        remove(*nodes)
        nodes = ("sdns-it-res",)
        tls_node(nodes[0], RES4, source)
        wait_log(nodes[0], "tls: DoT on port 853", timeout=300)
        out = lab.run("a", "python3", "-", RES4, stdin=HEALTHZ).stdout
        expect(out.strip(), "200 resolving", "healthz without PANEL_USER\n" + out)
        out = lab.run("a", "python3", "-", RES4, "x", "x", stdin=PANEL_CHECK).stdout
        expect("NOAUTH None" in out, True, "dashboard off without PANEL_USER\n" + out)
    finally:
        remove(*nodes, "sdns-it-pebble")
        lab.write("bench.zone", base)


@test
def t00_unit_tests_inside_the_image():
    """The certificate tests need the image's cryptography package."""
    result = docker("run", "--rm", "--name", "sdns-it-unit", "-v", f"{ROOT}:/repo:ro", "-w",
                    "/repo", "--entrypoint", "python3", IMAGE, "-m", "unittest", "discover",
                    "-s", "tests/unit", "-t", "tests/unit", check=False)
    assert result.returncode == 0 and "skipped" not in result.stderr, result.stderr[-4000:]


def main():
    wanted = sys.argv[1:]
    selected = [t for t in TESTS if not wanted or any(w in t.__name__ for w in wanted)]
    failed = []
    lab.up()
    try:
        for function in selected:
            start = time.monotonic()
            try:
                function()
                print(f"PASS  {function.__name__} ({time.monotonic() - start:.0f}s)", flush=True)
            except Exception:
                failed.append(function.__name__)
                print(f"FAIL  {function.__name__}\n{traceback.format_exc()}", flush=True)
                print(docker("logs", "--tail", "40", RES, check=False).stderr, flush=True)
            remove(RES)
    finally:
        lab.cleanup()
    print(f"\n{len(selected) - len(failed)}/{len(selected)} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
