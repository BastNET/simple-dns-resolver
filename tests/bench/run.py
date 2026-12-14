#!/usr/bin/env python3
"""dnsperf benchmarks.  Usage: DOCKER="sudo docker" tests/bench/run.py > result.md

The resolver is pinned to 2 CPUs with a 512 MiB limit and MAX_QPS=0; dnsperf
runs on other CPUs of the same host.  Upstream is a local authoritative server
(unsigned and signed zones), so results measure the resolver, not the internet.
Both protocols run over the same macvlan network, which has no NAT or firewall.
Needs at least 4 CPUs.
"""

import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib import AUTH4, RES4M, RES6, Lab, docker, logs  # noqa: E402

RES = "sdns-it-res"
SECONDS = 20
NAMES = 200_000
lab = Lab()

PERCENTILES = r'''
import re, sys
times, codes = [], {}
for line in open("/tmp/out", errors="replace"):
    # "> RCODE name type seconds"; timeouts and interrupted queries differ.
    match = re.match(r"> (\w+) \S+ \S+ ([0-9]+\.[0-9]+)$", line.rstrip())
    if match:
        codes[match[1]] = codes.get(match[1], 0) + 1
        times.append(float(match[2]))
times.sort()
def at(p): return times[min(len(times) - 1, int(len(times) * p))] * 1000 if times else 0
print(at(.5), at(.95), at(.99), ",".join(f"{k}={v}" for k, v in sorted(codes.items())))
'''


def sign_zone():
    """A signed bench zone, plus the trust anchor the resolver needs for it."""
    zone = ["$ORIGIN signed.test.", "$TTL 3600",
            "@ SOA ns.signed.test. host.signed.test. 1 3600 600 86400 60", "@ NS ns",
            f"ns A {AUTH4}"]
    zone += [f"s{i} A 203.0.113.{i % 250 + 1}" for i in range(NAMES)]
    lab.write("signed.zone", "\n".join(zone) + "\n")
    print("signing test zone...", file=sys.stderr)
    out = docker("run", "--rm", "--name", "sdns-it-sign", "-v", f"{lab.dir}:/lab", "-w", "/tmp",
                 "sdns-test:client", "sh", "-c",
                 "K=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK signed.test) && "
                 "Z=$(dnssec-keygen -q -a ECDSAP256SHA256 signed.test) && "
                 "cat /lab/signed.zone $K.key $Z.key > in && "
                 "dnssec-signzone -q -n 8 -N keep -o signed.test -f /lab/signed.zone.signed "
                 "-k $K in $Z >/dev/null 2>&1 && chmod 644 /lab/signed.zone.signed && cat $K.key",
                 timeout=1800).stdout
    key = next(line for line in out.splitlines() if "DNSKEY" in line)
    with open(os.path.join(lab.dir, "auth.conf"), "a") as handle:
        handle.write('auth-zone:\n    name: "signed.test"\n    zonefile: "/lab/signed.zone.signed"\n'
                     "    for-downstream: yes\n    for-upstream: no\n")
    lab.write("conf.d/signed.conf", f"""server:
    trust-anchor: "{key}"
stub-zone:
    name: "signed.test"
    stub-addr: {AUTH4}
""")
    docker("restart", "sdns-it-auth")


def stats(path):
    return docker("exec", RES, "cat", f"/sys/fs/cgroup/{path}").stdout


def queries(name, lines):
    """Write a dnsperf input file inside client a."""
    program = f"open('/tmp/{name}','w').writelines(f'{{n}}\\n' for n in ({lines}))"
    lab.run("a", "python3", "-c", program, check=True)


def measure(label, data, server, extra=(), once=False):
    family = "inet6" if ":" in server else "inet"
    command = ["dnsperf", "-f", family, "-s", server, "-d", f"/tmp/{data}", "-c", "20", "-T", "4",
               "-q", "200", "-t", "2", "-v", "-l", str(SECONDS), *extra]
    if once:
        command += ["-n", "1"]
    cpu_before = int(re.search(r"usage_usec (\d+)", stats("cpu.stat"))[1])
    started = time.monotonic()
    lab.run("a", "sh", "-c", " ".join(command) + " > /tmp/out", check=True)
    elapsed = time.monotonic() - started
    cpu = int(re.search(r"usage_usec (\d+)", stats("cpu.stat"))[1]) - cpu_before
    memory = int(stats("memory.current")) / 2**20
    summary = lab.run("a", "grep", "-E", "Queries (per second|lost|completed)", "/tmp/out").stdout
    qps = float(re.search(r"Queries per second:\s+([0-9.]+)", summary)[1])
    lost = int(re.search(r"Queries lost:\s+(\d+)", summary)[1])
    result = lab.run("a", "python3", "-", stdin=PERCENTILES)
    if result.returncode:
        raise RuntimeError(result.stderr)
    p50, p95, p99, codes = result.stdout.split()
    print(f"| {label} | {'IPv6' if family == 'inet6' else 'IPv4'} | {qps:,.0f} | {float(p50):.2f} "
          f"| {float(p95):.2f} | {float(p99):.2f} | {cpu / 1e6 / elapsed * 100:.0f}% "
          f"| {memory:.0f} | {lost} | {codes} |", flush=True)


def resolver(env=None):
    lab.resolver({"MAX_QPS": "0", **(env or {})}, extra=("--cpuset-cpus", "0,1"))


def main():
    cpus = os.cpu_count()
    lab.up()
    try:
        for name in ("sdns-it-a", "sdns-it-auth"):
            docker("update", "--cpuset-cpus", f"2-{cpus - 1}", name)
        sign_zone()
        docker("update", "--cpuset-cpus", f"2-{cpus - 1}", "sdns-it-auth")
        lab.write("lists/big.txt",
                  "".join(f"0.0.0.0 b{i}.blocked.test\n" for i in range(100_000)))
        queries("hot", "f'n{i % 1000}.bench.test A' for i in range(10000)")
        queries("cold", f"f'u{{i}}.w.bench.test TXT' for i in range({NAMES * 3})")
        queries("cold6", f"f'v{{i}}.w.bench.test TXT' for i in range({NAMES * 3})")
        queries("mixed", "f'n{i % 1000}.bench.test A' if i % 10 else f'm{i}.w.bench.test TXT' "
                         f"for i in range({NAMES * 5})")
        queries("signed", f"f's{{i}}.signed.test A' for i in range({NAMES})")
        queries("blocked", "f'b{i}.blocked.test A' if i % 2 else f'n{i % 1000}.bench.test A' "
                           "for i in range(20000)")
        lab.run("b", "true")

        print("| Workload | IP | QPS | p50 ms | p95 ms | p99 ms | CPU (of 200%) | Memory MiB "
              "| Lost | Responses |")
        print("|---|---|---|---|---|---|---|---|---|---|")
        for server, cold in ((RES4M, "cold"), (RES6, "cold6")):
            resolver()
            measure("Cache-heavy (warm-up)", "hot", server, once=True)
            measure("Cache-heavy", "hot", server)
            measure("Cache-cold", cold, server, once=True)
            measure("Mixed, 90% cached", "mixed", server, once=True)
            resolver()
            measure("DNSSEC, cold (validating)", "signed", server, ["-D"], once=True)
            queries("signedhot", "f's{i % 1000}.signed.test A' for i in range(10000)")
            measure("DNSSEC, cached", "signedhot", server, ["-D"])
            resolver({"BLOCKLIST_URLS": f"http://{AUTH4}:8000/big.txt"})
            measure("Blocklist 100k, half blocked", "blocked", server)
        print()
        print(f"Host: {cpus} CPUs.  Resolver: 2 CPUs, 512 MiB.  {SECONDS}s per run at most, "
              "200 queries outstanding.")
        print("Unbound: " + re.search(r"starting version (\S+)", logs(RES))[1])
    finally:
        lab.cleanup()


if __name__ == "__main__":
    main()
