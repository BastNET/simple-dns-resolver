import sys
import time


def _emit(level, msg):
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    print(f"{stamp} [sdns] {level} {msg}", file=sys.stderr, flush=True)


def info(msg):
    _emit("INFO", msg)


def warn(msg):
    _emit("WARN", msg)


def error(msg):
    _emit("ERROR", msg)


def expendable():
    """Have the kernel kill this job, not the resolver, if memory runs out."""
    try:
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as handle:
            handle.write("1000")
    except OSError as exc:
        warn(f"could not lower this job's memory priority: {exc}")
