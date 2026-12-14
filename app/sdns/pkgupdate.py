"""Monthly in-container upgrade of all packages from the Debian repositories.

The image's sources are pinned to one stable release, so this brings security and
point release fixes.  An upgrade that would remove anything the resolver is made
of is refused.

State lives in the container's own filesystem, next to the packages it
describes: a recreated container gets the image's packages back, and the
image's build date then shows whether an update is owed.
"""

import datetime
import fcntl
import json
import os
import secrets
import subprocess
import sys

from . import log

STATE_DIR = "/var/lib/sdns-pkg"
CHANGED, UNCHANGED, FAILED, BUSY = 0, 10, 1, 11
APT = ["apt-get", "-o", "Dpkg::Options::=--force-confdef",
       "-o", "Dpkg::Options::=--force-confold", "-o", "Acquire::Retries=3",
       "-o", "Acquire::http::Timeout=60"]
ESSENTIAL = {"unbound", "dns-root-data", "python3", "tini", "ca-certificates", "tzdata",
             "certbot", "python3-cryptography"}


def last_scheduled(today, day):
    """The most recent date on or before today that falls on the given day."""
    if today.day >= day:
        return today.replace(day=day)
    return (today.replace(day=1) - datetime.timedelta(days=1)).replace(day=day)


def is_due(today, day, baseline, last_success):
    """True when no update or image build has happened since the scheduled day.

    This also covers a container that was stopped on that day.
    """
    current = max((d for d in (baseline, last_success) if d), default=None)
    return current is None or current < last_scheduled(today, day)


def _read_date(path):
    try:
        with open(path, encoding="ascii") as handle:
            return datetime.date.fromisoformat(handle.read().strip())
    except (OSError, ValueError):
        return None


def due(day, directory=STATE_DIR, today=None):
    return is_due(
        today or datetime.date.today(), day,
        _read_date(os.path.join(directory, "baseline")),
        _read_date(os.path.join(directory, "last-success")),
    )


def chosen_day(path):
    """The random update day: picked once, then read back from path.

    Kept with the blocklists in the volume, so it stays the same when the
    container is restarted or recreated.
    """
    try:
        with open(path, encoding="ascii") as handle:
            day = int(handle.read())
        if 1 <= day <= 28:
            return day
    except (OSError, ValueError):
        pass
    day = secrets.randbelow(28) + 1
    with open(path, "w", encoding="ascii") as handle:
        handle.write(f"{day}\n")
    return day


def installed():
    """{package: version} for everything installed."""
    output = subprocess.run(
        ["dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev} ${Version}\n"],
        check=True, capture_output=True, text=True).stdout
    rows = (line.split() for line in output.splitlines())
    return {row[0]: row[2] for row in rows if len(row) == 3 and row[1] == "ii"}


def removals(simulation):
    """Package names a simulated apt run says it would remove."""
    return {line.split()[1].split(":")[0]
            for line in simulation.splitlines() if line.startswith(("Remv ", "Purg "))}


def upgrade():
    command = [*APT, "-y", "--no-install-recommends", "--auto-remove", "dist-upgrade"]
    plan = subprocess.run([*command, "--simulate"], check=True, capture_output=True, text=True)
    lost = sorted(removals(plan.stdout) & ESSENTIAL)
    if lost:
        raise RuntimeError(f"the upgrade would remove {', '.join(lost)}; rebuild the image")
    _run(command)


def _run(command):
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    status = log.run(command, "apt", env=env, stdin=subprocess.DEVNULL)
    if status:
        raise subprocess.CalledProcessError(status, command)


def update(directory=STATE_DIR):
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "lock"), "w", encoding="ascii") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log.warn("update: another package update is already running")
            return BUSY
        try:
            before = installed()
            log.info(f"update: starting, unbound {before.get('unbound')}")
            # Finish anything an interrupted earlier run left half done.
            _run(["dpkg", "--configure", "-a", "--force-confdef", "--force-confold"])
            _run([*APT, "-q", "-o", "APT::Update::Error-Mode=any",
                  "--allow-releaseinfo-change", "update"])
            upgrade()
            after = installed()
        except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
            log.error(f"update: failed, the running resolver is unaffected: {exc}")
            return FAILED
        finally:
            subprocess.run(["apt-get", "clean"], check=False)
            subprocess.run("rm -rf /var/lib/apt/lists/*", shell=True, check=False)
        with open(os.path.join(directory, "last-success"), "w", encoding="ascii") as handle:
            handle.write(datetime.date.today().isoformat() + "\n")
        changed = sorted(n for n in set(before) | set(after) if before.get(n) != after.get(n))
        for name in changed:
            log.info(f"update: {name} {before.get(name)} -> {after.get(name)}")
        log.info(f"update: finished, unbound {before.get('unbound')} -> {after.get('unbound')}")
        return CHANGED if changed else UNCHANGED


def main():
    log.expendable()
    sys.exit(update())


if __name__ == "__main__":
    main()
