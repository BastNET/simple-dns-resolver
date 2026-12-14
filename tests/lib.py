"""Docker plumbing shared by the integration tests and benchmarks.

Everything created here is named sdns-it-* on the networks sdns-test (IPv4,
with internet) and sdns-test6 (IPv6, isolated macvlan).  macvlan, because hosts
where Docker does not manage ip6tables drop IPv6 between bridged containers.
No port is published on the host except on 127.0.0.1.
Set DOCKER="sudo docker" if your user needs it.
"""

import fcntl
import os
import shutil
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCKER = os.environ.get("DOCKER", "docker").split()
IMAGE = "sdns:dev"
CLIENT_IMAGE = "sdns-test:client"
NETWORK, NETWORK6 = "sdns-test", "sdns-test6"
AUTH4 = "172.31.53.2"
RES4, RES6 = "172.31.53.100", "fd53:53::100"
A4, A6 = "172.31.53.10", "fd53:53::10"
B4, B6 = "172.31.53.11", "fd53:53::11"
# IPv4 addresses on the macvlan network, for like-for-like benchmarks.
RES4M, A4M, B4M = "172.31.55.100", "172.31.55.10", "172.31.55.11"
CAPS = ["--cap-drop", "ALL", *(x for c in ("NET_BIND_SERVICE", "SETUID", "SETGID", "CHOWN",
                                         "DAC_OVERRIDE", "FOWNER", "KILL")
                               for x in ("--cap-add", c)),
        "--security-opt", "no-new-privileges"]


def docker(*args, check=True, timeout=600, stdin=None):
    result = subprocess.run([*DOCKER, *args], capture_output=True, text=True,
                            timeout=timeout, input=stdin)
    if check and result.returncode:
        raise RuntimeError(f"docker {' '.join(args)} failed: {result.stderr.strip()}")
    return result


def logs(name):
    result = docker("logs", name)
    return result.stdout + result.stderr


def remove(*names):
    for name in names:
        docker("rm", "-f", "-v", name, check=False)


def wait_for(predicate, what, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.3)
    raise AssertionError(f"timed out waiting for {what}")


def running(name):
    return docker("inspect", "-f", "{{.State.Running}}", name).stdout.strip() == "true"


def wait_log(name, text, timeout=90, count=1):
    def found():
        output = logs(name)
        if output.count(text) >= count:
            return True
        if not running(name):
            raise AssertionError(f"{name} exited while waiting for {text!r}:\n{output[-2000:]}")
        return False
    wait_for(found, f"{text!r} in the log of {name}", timeout)


class Lab:
    """The authoritative server, list web server and two clients."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="sdns-lab-")
        os.chmod(self.dir, 0o755)
        self.lists = os.path.join(self.dir, "lists")
        self.conf = os.path.join(self.dir, "conf.d")
        os.makedirs(self.lists)
        os.makedirs(self.conf)

    def write(self, relative, text):
        path = os.path.join(self.dir, relative)
        with open(path + ".tmp", "w") as handle:
            handle.write(text)
        os.chmod(path + ".tmp", 0o644)
        os.replace(path + ".tmp", path)

    def up(self):
        # Runs share container names, so a second one would sabotage the first.
        self.lock = open(os.path.join(tempfile.gettempdir(), "sdns-tests.lock"), "w")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SystemExit("another test or benchmark run is in progress") from None
        self.down()
        if not os.environ.get("SDNS_SKIP_BUILD"):
            docker("build", "-q", "-t", IMAGE, ROOT)
        docker("build", "-q", "-t", CLIENT_IMAGE, "-f",
               os.path.join(ROOT, "tests", "Dockerfile.client"), os.path.join(ROOT, "tests"))
        docker("network", "create", "--subnet", "172.31.53.0/24", NETWORK)
        docker("network", "create", "-d", "macvlan", "--internal", "--ipv6",
               "--subnet", "172.31.55.0/24", "--subnet", "fd53:53::/64", NETWORK6)

        zone = ["$ORIGIN bench.test.", "$TTL 3600",
                "@ SOA ns.bench.test. host.bench.test. 1 3600 600 86400 60", "@ NS ns",
                f"ns A {AUTH4}", "pf 20 A 203.0.113.9",
                "*.w TXT \"" + "w" * 200 + "\"",
                "mid TXT " + " ".join(['"' + "m" * 250 + '"'] * 4),
                "big TXT " + " ".join(['"' + "b" * 250 + '"'] * 12)]
        zone += [f"n{i} A 203.0.113.{i % 250 + 1}" for i in range(2000)]
        self.write("bench.zone", "\n".join(zone) + "\n")
        self.write("auth.conf", """server:
    username: ""
    chroot: ""
    interface: 0.0.0.0
    interface: ::0
    access-control: 0.0.0.0/0 allow
    access-control: ::/0 allow
    module-config: "iterator"
    local-zone: "test." nodefault
auth-zone:
    name: "bench.test"
    zonefile: "/lab/bench.zone"
    for-downstream: yes
    for-upstream: no
""")
        self.write("conf.d/bench.conf", f"""server:
    local-zone: "test." nodefault
    domain-insecure: "bench.test"
stub-zone:
    name: "bench.test"
    stub-addr: {AUTH4}
""")
        docker("run", "-d", "--name", "sdns-it-auth", "--network", NETWORK,
               "--ip", AUTH4, "-v", f"{self.dir}:/lab:ro", CLIENT_IMAGE,
               "sh", "-c", "python3 -m http.server -d /lab/lists 8000 & "
                           "exec unbound -d -c /lab/auth.conf")
        for name, v4, v4m, v6 in (("sdns-it-a", A4, A4M, A6), ("sdns-it-b", B4, B4M, B6)):
            self.dual(name, v4, v4m, v6, ["-v", f"{self.dir}:/lab:ro"], CLIENT_IMAGE,
                      ["sleep", "infinity"])

    def dual(self, name, v4, v4m, v6, options, image, command=()):
        """Create a container on both networks, then start it."""
        docker("create", "--name", name, "--network", NETWORK, "--ip", v4, *options,
               image, *command)
        docker("network", "connect", "--ip", v4m, "--ip6", v6, NETWORK6, name)
        docker("start", name)

    def down(self):
        names = docker("ps", "-aq", "--filter", "name=^sdns-it-").stdout.split()
        remove(*names)
        for network in (NETWORK, NETWORK6):
            docker("network", "rm", network, check=False)

    def cleanup(self):
        self.down()
        shutil.rmtree(self.dir, ignore_errors=True)

    # -- resolver ------------------------------------------------------

    def resolver(self, env=None, memory="512m", image=IMAGE, extra=(), wait=True,
                 name="sdns-it-res"):
        remove(name)
        args = ["--memory", memory, "--memory-swap", memory, *CAPS,
                "-v", f"{self.conf}:/etc/sdns/conf.d:ro", *extra]
        for key, value in {"ALLOW": "0.0.0.0/0,::/0", **(env or {})}.items():
            args += ["-e", f"{key}={value}"]
        self.dual(name, RES4, RES4M, RES6, args, image)
        if wait:
            wait_log(name, "health: OK")
        return name

    # -- clients -------------------------------------------------------

    def run(self, client, *command, check=False, stdin=None):
        args = ["exec", *(["-i"] if stdin else []), f"sdns-it-{client}", *command]
        return docker(*args, check=check, stdin=stdin)

    def dig(self, *args, client="a", server=RES4):
        result = self.run(client, "dig", f"@{server}", "+tries=1", "+time=3", *args)
        return result.stdout

    def status(self, *args, **kwargs):
        """NOERROR / NXDOMAIN / SERVFAIL / REFUSED, or TIMEOUT."""
        output = self.dig(*args, **kwargs)
        for line in output.splitlines():
            if "status:" in line:
                return line.split("status:")[1].split(",")[0].strip()
        return "TIMEOUT"
