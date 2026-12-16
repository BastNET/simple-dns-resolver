"""Every line the container logs: time, [program], level, message.

Program and level are padded, so that the messages line up.
"""

import re
import subprocess
import sys
import time

# "Dec 14 15:02:16 unbound[11:0] notice: init module 0: respip"
_UNBOUND = re.compile(r"^(?:.*? )?unbound\[\d+:[0-9a-f]+\] "
                      r"(fatal error|error|warning|notice|info|debug): (.*)$")
_LEVELS = {"fatal error": "ERROR", "error": "ERROR", "warning": "WARN",
           "notice": "INFO", "info": "INFO", "debug": "DEBUG"}
# What "log-local-actions" prints: zone, type, client@port, name, type, class.
# It is on only to count blocks, so these lines are never written: they name
# clients.  "inform" zones are left, being lines someone asked Unbound for.
_LOCAL_ACTION = re.compile(
    r"^\S+ (deny|refuse|static|transparent|typetransparent|redirect|nodefault|"
    r"always_[a-z_]+|noview|block_a|truncate) \S+@\d+ ")


class Counter:
    """Written by one thread, read by another."""

    total = 0


sink = None  # set by the panel, to also keep each line for its own page


def _emit(level, msg, tag="sdns"):
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    for line in str(msg).splitlines() or [""]:
        text = f"{stamp} {f'[{tag}]':<9} {level:<5} {line}\n"
        # One write, so that lines from two threads do not run together.
        sys.stderr.write(text)
        if sink:
            try:
                sink(text)
            except Exception:
                pass
    sys.stderr.flush()


def info(msg):
    _emit("INFO", msg)


def warn(msg):
    _emit("WARN", msg)


def error(msg):
    _emit("ERROR", msg)


def relay(stream, tag, skip=None, blocked=None):
    """Log another program's output, a line at a time, until it closes.

    Lines containing skip are dropped, and so are Unbound's reports of local
    zone answers, after adding those that were blocks to the blocked counter.
    """
    for raw in stream:
        line = raw.decode("utf-8", "replace").rstrip()
        if not line or (skip and skip in line):
            continue
        match = _UNBOUND.match(line)
        action = match and _LOCAL_ACTION.match(match[2])
        if action:
            if action[1] == "always_nxdomain" and blocked:
                blocked.total += 1
        elif match:
            _emit(_LEVELS[match[1]], match[2], "unbound")
        else:
            _emit("INFO", line, tag)


def run(command, tag, **options):
    """Run a command with its output logged under tag; return its exit status."""
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          **options) as process:
        relay(process.stdout, tag)
    return process.returncode


def expendable():
    """Have the kernel kill this job, not the resolver, if memory runs out."""
    try:
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as handle:
            handle.write("1000")
    except OSError as exc:
        warn(f"could not lower this job's memory priority: {exc}")
