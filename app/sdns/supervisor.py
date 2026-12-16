"""Main process: configure and run Unbound, and schedule the periodic jobs."""

import json
import os
import random
import pwd
import resource
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

from . import (blocklist, certificate, cluster, dynamic, health, log, merge, panel, pkgupdate,
               resources, stats, sysinfo, unboundconf)
from . import config
from .config import ConfigError, load, redact

BLOCKLIST_DIR = f"{unboundconf.STATE_DIR}/blocklist"
ROOT_KEY_SOURCE = "/usr/share/dns/root.key"

HEALTH_EVERY = 60
OPEN_FILES = 65536
# Unbound reports these as errors at every verbosity.  On a public server they
# are port scanners and clients that hang up, so LOG_LEVEL=0 leaves them out.
HANDSHAKE_NOISE = "ssl handshake failed"
UPDATE_CHECK_EVERY = 3600
UPDATE_RETRY_AFTER = 6 * 3600
BLOCKLIST_RETRY_AFTER = 300
RESOLVE_EVERY = 60
JOB_TIMEOUT = {"blocklist": 900, "update": 1800, "certificate": 600}
CERTIFICATE_CHECK_EVERY = 12 * 3600
# After failures.  Let's Encrypt allows 5 failed checks an hour.
CERTIFICATE_RETRY_AFTER = (60, 600, 1800, 3600)


def ipv6_available():
    """(can listen, has a route to the IPv6 internet)."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.bind(("::1", 0))
    except OSError:
        return False, False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.connect(("2001:503:ba3e::2:30", 53))  # a.root-servers.net; sends nothing
    except OSError:
        return True, False
    return True, True


def raise_open_files(wanted=OPEN_FILES):
    """Docker often starts a container with 1024, too few for Unbound's sockets.

    Raising as far as the hard limit needs no privilege; children inherit it.
    """
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY:
        wanted = min(wanted, hard)
    if soft != resource.RLIM_INFINITY and soft < wanted:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
        except (OSError, ValueError) as exc:
            log.warn(f"resources: could not raise the open file limit from {soft}: {exc}")


class Supervisor:
    def __init__(self, config):
        self.config = config
        self.blocking = bool(config.blocklist_urls)
        self.unbound = None
        self.job = None          # (name, Popen, deadline)
        self.unbound_log = None  # the thread passing on Unbound's messages
        self.stopping = False
        self.requested = set()
        self.healthy = None
        now = time.monotonic()
        self.next_health = now + 2
        self.next_update_check = now
        self.next_blocklist = None
        self.hostnames = None
        self.next_resolve = now
        self.update_day = config.update_day
        self.next_stats = None
        self.zone_blocks = log.Counter()
        self.zone_blocks_reported = 0
        self.sys_previous = None
        self.certificate = certificate.Certificate(
            config.tls_domain, config.acme_server,
            unboundconf.STATE_DIR) if config.tls_domain else None
        self.serving = None      # digest of the certificate Unbound has loaded
        self.responder = None
        self.certificate_failures = 0
        self.next_certificate = now + 5
        self.peers = (cluster.Peers(config.tls_domain, config.cluster_secret,
                                    cluster.finder(config.cluster_peers))
                     if config.cluster_secret else None)
        self.panel_hostnames = (dynamic.Hostnames(config.panel_allow_hosts,
                                                   f"{unboundconf.STATE_DIR}/panel_hostnames.json")
                                if config.panel_allow_hosts else None)
        self.panel = None

    # -- setup ---------------------------------------------------------

    def prepare_directories(self):
        owner = pwd.getpwnam("unbound")
        for path in (unboundconf.RUN_DIR, unboundconf.STATE_DIR, BLOCKLIST_DIR):
            os.makedirs(path, exist_ok=True)
            os.chown(path, owner.pw_uid, owner.pw_gid)
            os.chmod(path, 0o755)
        if not os.path.exists(unboundconf.TRUST_ANCHOR):
            shutil.copyfile(ROOT_KEY_SOURCE, unboundconf.TRUST_ANCHOR)
        os.chown(unboundconf.TRUST_ANCHOR, owner.pw_uid, owner.pw_gid)
        if self.certificate:
            for path in self.certificate.directories():
                os.makedirs(path, exist_ok=True)
                os.chown(path, owner.pw_uid, owner.pw_gid)
                os.chmod(path, 0o755)
        # Scratch space left behind if a container was killed mid-update.
        for name in os.listdir(BLOCKLIST_DIR):
            if name.startswith(".work-"):
                shutil.rmtree(os.path.join(BLOCKLIST_DIR, name), ignore_errors=True)

    def blocklist_command(self, max_names):
        return [sys.executable, "-m", "sdns.blocklist", BLOCKLIST_DIR, str(max_names)]

    def prepare_blocklist(self, memory):
        """Before Unbound starts: make sure a zone file exists."""
        if not self.blocking:
            log.info("blocklist: disabled (BLOCKLIST_URLS is empty)")
            return 0
        for url in self.config.blocklist_urls:
            log.info(f"blocklist: source {redact(url)}")
        cached = all(map(os.path.exists, unboundconf.BLOCKLIST_PATHS))
        meta = blocklist.read_meta(BLOCKLIST_DIR)
        if (cached and meta.get("format") == blocklist.FORMAT
                and meta.get("urls") == list(self.config.blocklist_urls)):
            log.info("blocklist: starting with the saved list, refreshing in the background")
            self.next_blocklist = time.monotonic() + 5
        else:
            log.info("blocklist: initial download before the resolver starts")
            status = self.run_blocklist_now(resources.startup_name_cap(memory))
            ok = status in (blocklist.CHANGED, blocklist.UNCHANGED)
            self.next_blocklist = time.monotonic() + self.blocklist_delay(ok)
        if not all(map(os.path.exists, unboundconf.BLOCKLIST_PATHS)):
            log.warn("blocklist: nothing downloaded yet; resolving UNFILTERED and retrying")
            for path, text in ((unboundconf.ZONES_PATH, ""),
                               (unboundconf.RPZ_PATH, merge.ZONE_HEADER)):
                with open(path, "w", encoding="ascii") as handle:
                    handle.write(text)
                os.chmod(path, 0o644)
            return 0
        meta = blocklist.read_meta(BLOCKLIST_DIR)
        return meta.get("count", 0)

    def run_blocklist_now(self, max_names):
        """Run the download job to completion, still honouring a stop request."""
        self.start_job("blocklist", max_names)
        _, process, deadline = self.job
        while process.poll() is None and not self.stopping and time.monotonic() < deadline:
            time.sleep(0.2)
        if process.poll() is None:
            log.warn("blocklist: initial download interrupted or timed out")
            self.kill_job(grace=2)
        self.job = None
        return process.returncode

    def blocklist_delay(self, succeeded):
        failed = not succeeded or blocklist.read_meta(BLOCKLIST_DIR).get("failed")
        if failed:
            return min(BLOCKLIST_RETRY_AFTER, self.config.blocklist_interval)
        return self.config.blocklist_interval

    def configure(self):
        config = self.config
        memory, memory_source = resources.memory_limit()
        cpus, cpu_source = resources.cpu_limit()
        log.info(f"resources: {memory // resources.MIB} MiB ({memory_source}), "
                 f"{cpus} CPU(s) ({cpu_source})")
        if memory < 256 * resources.MIB:
            log.warn("resources: less than 256 MiB; the supported minimum is 512 MiB")
        names = self.prepare_blocklist(memory)
        sizing = resources.size(memory, cpus, config.workers, names, self.blocking)
        self.sizing = sizing
        log.info(f"sizing: {sizing.threads} thread(s), cache {sizing.msg_mib + sizing.rrset_mib} MiB "
                 f"(msg {sizing.msg_mib}, rrset {sizing.rrset_mib}), key-cache {sizing.key_mib} MiB")
        if self.blocking:
            # names is a weight: a domain with its subdomains is under one rule.
            domains = blocklist.read_meta(BLOCKLIST_DIR).get("domains", 0) if names else 0
            log.info(f"sizing: {domains} blocked domains loaded; in memory they weigh as "
                     f"{names} RPZ rules, and there is room for {sizing.max_blocked_names}")
            if names > sizing.max_blocked_names:
                log.warn("sizing: the blocklist is larger than this memory comfortably holds")

        log.info(f"acl: IPv4 allow {', '.join(config.allow_v4) or 'nobody'}")
        log.info(f"acl: IPv6 allow {', '.join(config.allow_v6) or 'nobody'}")
        log.info("acl: loopback is always allowed; all other clients are dropped")
        if config.max_qps:
            log.info(f"rate limit: per client IP (not a server total), {config.max_qps} queries/s "
                     f"with a valid DNS cookie, {unboundconf.anonymous_qps(config.max_qps)} without; "
                     "UDP responses capped at 1232 bytes")

        self.listen_v6, self.query_v6 = ipv6_available()
        if not self.query_v6:
            log.info("network: no IPv6 route; recursion will use IPv4 only")
        if config.allow_hosts:
            self.hostnames = dynamic.Hostnames(config.allow_hosts,
                                               f"{unboundconf.STATE_DIR}/hostnames.json")
            for name, prefix in config.allow_hosts:
                log.info(f"acl: allow the addresses of {name} (IPv6 as /{prefix})")
        for name, prefix in config.panel_allow_hosts:
            log.info(f"panel: allow the addresses of {name} (IPv6 as /{prefix})")
        self.write_config()

    def write_config(self):
        text = unboundconf.render(
            self.config, self.sizing, blocking=self.blocking, listen_v6=self.listen_v6,
            query_v6=self.query_v6, tls=self.certificate if self.serving else None,
            dynamic=self.hostnames.networks() if self.hostnames else ())
        with open(unboundconf.CONF_PATH, "w", encoding="ascii") as handle:
            handle.write(text)
        os.chmod(unboundconf.CONF_PATH, 0o644)

    # -- unbound -------------------------------------------------------

    def check_config(self):
        # unbound-checkconf loads every zone file it is told about, which costs
        # as much memory as the blocklist itself.  Validate without that section;
        # the zone is our own generated file.
        with open(unboundconf.CONF_PATH, encoding="ascii") as handle:
            text = handle.read()
        check_path = unboundconf.CONF_PATH + ".check"
        with open(check_path, "w", encoding="ascii") as handle:
            handle.write(unboundconf.without_zones(text))
        result = subprocess.run(["unbound-checkconf", check_path],
                                capture_output=True, text=True, check=False)
        output = (result.stdout + result.stderr).strip()
        if result.returncode:
            log.error(f"config: validation failed: {output}")
            return False
        log.info(f"config: {output}")
        return True

    def start_unbound(self):
        version = pkgupdate.installed().get("unbound")
        log.info(f"unbound: starting version {version}")
        self.unbound = subprocess.Popen(
            ["unbound", "-d", "-c", unboundconf.CONF_PATH],
            env={**os.environ, "MALLOC_ARENA_MAX": "2"}, stderr=subprocess.PIPE)
        self.zone_blocks_reported = self.zone_blocks.total
        skip = HANDSHAKE_NOISE if self.config.log_level == 0 else None
        self.unbound_log = threading.Thread(
            target=log.relay, args=(self.unbound.stderr, "unbound", skip, self.zone_blocks), daemon=True)
        self.unbound_log.start()

    def finish_unbound_log(self):
        """Wait for the last lines of an Unbound that has exited."""
        if self.unbound_log:
            self.unbound_log.join(timeout=5)

    def stop_unbound(self):
        if not self.unbound or self.unbound.poll() is not None:
            self.finish_unbound_log()
            return
        self.unbound.terminate()
        try:
            self.unbound.wait(timeout=10)
        except subprocess.TimeoutExpired:
            log.warn("unbound: did not stop in time, killing it")
            self.unbound.kill()
            self.unbound.wait()
        self.finish_unbound_log()

    def control(self, *command):
        try:
            result = subprocess.run(
                ["unbound-control", "-c", unboundconf.CONF_PATH, *command],
                capture_output=True, text=True, timeout=300, check=False)
        except subprocess.TimeoutExpired:
            return False, "timed out"
        return result.returncode == 0, (result.stdout + result.stderr).strip()

    def reload_blocklist(self):
        """Swap in the new zone while queries keep being answered."""
        if not self.check_config():
            return False
        ok, output = self.control("fast_reload")
        if ok and "ok" in output.split():
            log.info("blocklist: new list is live (fast_reload, cache kept)")
            return True
        log.error(f"blocklist: reload failed: {output}")
        if all(os.path.exists(p + ".prev") for p in unboundconf.BLOCKLIST_PATHS):
            for path in unboundconf.BLOCKLIST_PATHS:
                os.replace(path + ".prev", path)
            log.warn("blocklist: restored the previous list")
            self.control("fast_reload")
        return False

    def refresh_hostnames(self):
        """Apply changed addresses of the allowlisted names without a restart."""
        self.next_resolve = time.monotonic() + RESOLVE_EVERY
        if not self.hostnames:
            return
        self.hostnames.refresh(log)
        networks = self.hostnames.networks()
        if networks == self.applied_networks:
            return
        self.write_config()
        if not self.check_config():
            return
        ok, output = self.control("fast_reload")
        if ok and "ok" in output.split():
            self.applied_networks = networks
            log.info(f"acl: hostnames now allow {', '.join(networks) or 'nobody'}")
        else:
            log.error(f"acl: reload failed: {output}")

    # -- jobs ----------------------------------------------------------

    def start_job(self, name, max_names=None):
        unprivileged = {"user": "unbound", "group": "unbound", "extra_groups": []}
        if name == "blocklist":
            command = self.blocklist_command(max_names or self.sizing.max_blocked_names)
            drop = unprivileged
        elif name == "certificate":
            # Under memory pressure the kernel should take certbot, not Unbound.
            command = ["sh", "-c", 'echo 1000 > /proc/self/oom_score_adj; exec "$@"', "sh",
                       sys.executable, "-m", "sdns.certificate"]
            drop = unprivileged
        else:
            command, drop = [sys.executable, "-m", "sdns.pkgupdate"], {}
        process = subprocess.Popen(command, start_new_session=True, **drop)
        self.job = (name, process, time.monotonic() + JOB_TIMEOUT[name])

    def kill_job(self, grace):
        name, process, _ = self.job
        for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 5)):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                break
            try:
                process.wait(timeout=wait)
                break
            except subprocess.TimeoutExpired:
                log.warn(f"{name}: job did not stop after {sig.name}")

    def finish_job(self, name, status):
        now = time.monotonic()
        if name == "blocklist":
            if status == blocklist.CHANGED:
                ok = self.reload_blocklist()
            else:
                ok = status == blocklist.UNCHANGED
            self.next_blocklist = now + self.blocklist_delay(ok)
            return
        if name == "certificate":
            self.finish_certificate(status)
            return
        if status not in (pkgupdate.CHANGED, pkgupdate.UNCHANGED):
            self.next_update_check = now + UPDATE_RETRY_AFTER
            return
        self.next_update_check = now + UPDATE_CHECK_EVERY
        if status == pkgupdate.CHANGED:
            self.restart_after_update()

    def restart_after_update(self):
        """Replace this process and Unbound so both run the new files.

        A Python upgrade removes the old standard library from under the
        running supervisor, so restarting Unbound alone is not enough.
        """
        python = shutil.which("python3")
        usable = python and subprocess.run(
            [python, "-c", "import sdns.supervisor"], check=False).returncode == 0
        if not usable or not self.check_config():
            log.error("update: the new packages cannot run this resolver; the old process "
                      "keeps running. Recreate the container from a fresh image.")
            return
        log.info("update: restarting the resolver to run the new packages")
        self.stop_responder()
        self.stop_unbound()
        os.execv(python, [python, "-m", "sdns"])

    def run_jobs(self):
        now = time.monotonic()
        if self.job:
            name, process, deadline = self.job
            status = process.poll()
            if status is None:
                if now < deadline:
                    return
                log.error(f"{name}: job timed out")
                self.kill_job(grace=10)
                status = 1
            self.job = None
            self.finish_job(name, status)
            return
        # One job at a time keeps the memory peak predictable.
        if "update" in self.requested or now >= self.next_update_check:
            forced = "update" in self.requested
            self.requested.discard("update")
            self.next_update_check = now + UPDATE_CHECK_EVERY
            if forced or pkgupdate.due(self.update_day):
                self.start_job("update")
                return
        if self.blocking and ("blocklist" in self.requested or now >= self.next_blocklist):
            self.requested.discard("blocklist")
            self.start_job("blocklist")
            return
        if self.certificate and now >= self.next_certificate:
            self.start_job("certificate")

    # -- certificate ---------------------------------------------------

    def start_responder(self):
        self.responder = subprocess.Popen(
            [sys.executable, "-m", "sdns.challenge"])

    def stop_responder(self):
        if self.responder and self.responder.poll() is None:
            self.responder.terminate()
            try:
                self.responder.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.responder.kill()
                self.responder.wait()

    def finish_certificate(self, status):
        domain = self.certificate.domain
        if status == certificate.BUSY:
            delay = 60
        elif status in (certificate.DONE, certificate.UNCHANGED):
            self.certificate_failures = 0
            # Spread out, so that nodes do not all ask at the same moment.
            delay = CERTIFICATE_CHECK_EVERY + random.randrange(3600)
        else:
            delay = CERTIFICATE_RETRY_AFTER[
                min(self.certificate_failures, len(CERTIFICATE_RETRY_AFTER) - 1)]
            self.certificate_failures += 1
            days = certificate.days_left(self.certificate)
            have = f"the current one has {days:.0f} days left" if days is not None \
                else "DoT and DoH stay off"
            log.warn(f"tls: no certificate for {domain} this time; {have}. Retrying in "
                     f"{delay // 60} min. Check that port 80 is open on every node it names.")
        self.next_certificate = time.monotonic() + delay
        digest = self.certificate.digest()
        if not digest or digest == self.serving:
            return
        previous, self.serving = self.serving, digest
        self.write_config()
        if not self.check_config():
            self.serving = previous
            self.write_config()
            return
        if previous:
            # The ports are open already, and fast_reload reads the new files
            # while queries go on being answered.
            ok, output = self.control("fast_reload")
            if ok and "ok" in output.split():
                days = certificate.days_left(self.certificate)
                log.info(f"tls: the new certificate is live, without a restart; "
                         f"valid for {days or 0:.0f} more days")
                return
            log.error(f"tls: reload failed: {output}; restarting Unbound instead")
        else:
            log.info("tls: restarting Unbound to open the DoT and DoH ports")
        self.stop_unbound()
        self.start_unbound()
        if self.wait_until_ready():
            days = certificate.days_left(self.certificate)
            log.info(f"tls: DoT on port 853 and DoH on https://{domain}/dns-query; "
                     f"certificate valid for {days or 0:.0f} more days")

    # -- health --------------------------------------------------------

    def wait_until_ready(self, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.unbound.poll() is None and not self.stopping:
            if os.path.exists(unboundconf.CONTROL_SOCKET) and self.control("status")[0]:
                return True
            time.sleep(0.2)
        return False

    def report_health(self):
        healthy, description = health.check()
        if healthy != self.healthy:
            (log.info if healthy else log.warn)(
                f"health: {'OK' if healthy else 'FAILING'} ({description})")
        self.healthy = healthy
        self.next_health = time.monotonic() + (HEALTH_EVERY if healthy else 10)

    def report_stats(self):
        ok, output = self.control("stats")  # also resets the counters
        if not ok:
            log.warn(f"stats: unavailable: {output}")
            self.next_stats = time.monotonic() + self.config.stats_interval
            return
        total = self.zone_blocks.total
        values = stats.snapshot(output, stats.read_rss_mib(self.unbound.pid),
                                self.sizing.msg_mib + self.sizing.rrset_mib,
                                total - self.zone_blocks_reported)
        self.zone_blocks_reported = total
        log.info(stats.format_line(f"stats {values['seconds'] / 60:.0f}m: ", values))
        system, self.sys_previous = sysinfo.report(self.sys_previous)
        log.info(sysinfo.format_line(system))
        payload = {"stats": values, "settings": config.shareable(self.config),
                   "blocklist": blocklist.summary(BLOCKLIST_DIR), "system": system}
        # Peers' numbers go to the panel only, not to this node's own log: a
        # 3-node docker-compose logs quickly turns into mostly other nodes'
        # noise otherwise.  pull_stats() still runs so the panel has them.
        rows = {"local": payload}
        if self.peers:
            self.peers.push_stats(payload)
            for address, peer_payload in self.peers.pull_stats():
                # The cluster's own address list usually includes this node's
                # public address, which then answers its own request with the
                # very values just pushed above: the same row as "local", so
                # merge them under that address instead of showing it twice.
                # Compared as JSON, not as Python objects: payload still has
                # the tuples stats.snapshot() made, peer_payload only ever had
                # the lists a JSON round-trip turns them into, even when it
                # is this node answering itself.
                same = (json.dumps(peer_payload, sort_keys=True) ==
                       json.dumps(payload, sort_keys=True, default=list))
                if same:
                    rows[f"{address} (local)"] = rows.pop("local", payload)
                    continue
                rows[address] = peer_payload
        if self.panel:
            panel.record(self.panel.db_path, rows)
        self.next_stats = time.monotonic() + self.config.stats_interval

    # -- main loop -----------------------------------------------------

    def on_signal(self, number, _frame):
        if number == signal.SIGHUP:
            self.requested.add("blocklist")
        elif number == signal.SIGUSR1:
            self.requested.add("update")
        else:
            self.stopping = True

    def run(self):
        raise_open_files()
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGUSR1):
            signal.signal(number, self.on_signal)
        for warning in self.config.warnings:
            log.warn(warning)
        self.prepare_directories()
        picked = ""
        if self.update_day is None:
            self.update_day = pkgupdate.chosen_day(f"{unboundconf.STATE_DIR}/update-day")
            picked = ", picked at random"
        log.info(f"schedule: package updates on day {self.update_day} of each month "
                 f"(timezone {time.strftime('%Z')}{picked})")
        if self.certificate:
            self.serving = self.certificate.digest()
        self.configure()
        if not self.check_config():
            return 1
        if self.stopping:
            return 0
        self.applied_networks = self.hostnames.networks() if self.hostnames else ()
        if self.certificate:
            self.start_responder()
            state = "serving" if self.serving else "waiting for a certificate for"
            log.info(f"tls: {state} {self.certificate.domain}")
            # A moment of chance, so nodes started together do not all ask at once.
            if self.config.cluster_secret and not self.serving:
                self.next_certificate = time.monotonic() + 5 + random.randrange(60)
        if self.config.panel_user:
            self.panel = panel.start(self.config, self.certificate,
                                     f"{unboundconf.STATE_DIR}/panel.db", self.panel_hostnames)
        self.start_unbound()
        if self.wait_until_ready():
            log.info("ready: listening on port 53, UDP and TCP")
        if self.config.stats_interval:
            self.next_stats = time.monotonic() + self.config.stats_interval
        status = 0
        while not self.stopping:
            if self.unbound.poll() is not None:
                self.finish_unbound_log()  # its reason comes first
                log.error(f"unbound: exited unexpectedly with status {self.unbound.returncode}")
                status = 1
                break
            self.run_jobs()
            if self.responder and self.responder.poll() is not None:
                self.start_responder()
            if (self.hostnames or self.panel_hostnames) and time.monotonic() >= self.next_resolve:
                self.refresh_hostnames()
                if self.panel_hostnames:
                    self.panel_hostnames.refresh(log)
            if time.monotonic() >= self.next_health:
                self.report_health()
            if self.next_stats and time.monotonic() >= self.next_stats:
                self.report_stats()
            time.sleep(0.5)
        log.info("shutdown: stopping")
        if self.job:
            self.kill_job(grace=8)
        self.stop_responder()
        self.stop_unbound()
        log.info("shutdown: complete")
        return status


def main():
    try:
        config = load(os.environ)
    except ConfigError as exc:
        log.error(f"configuration: {exc}")
        sys.exit(2)
    sys.exit(Supervisor(config).run())
