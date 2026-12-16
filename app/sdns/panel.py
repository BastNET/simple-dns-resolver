"""A read-only panel: this node's and its peers' stats, and a log tail.

Off unless TLS_DOMAIN is set.  Runs inside the main process, on the same
certificate as DoT and DoH, on its own port (8443).  /healthz needs no
credentials, for an external monitor; the rest of the page needs PANEL_USER
and PANEL_PASSWORD too, checked with HTTP basic auth and the PANEL_ALLOW
list, same shape as ALLOW.  No styling, no JavaScript: one page, built from
the stats/settings/blocklist history kept in a small SQLite file (so it
survives a restart) and a tail of this node's own log kept in memory.
"""

import base64
import hmac
import html
import ipaddress
import json
import sqlite3
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import health
from . import log
from . import stats as stats_module
from . import sysinfo
from .challenge import listen

PORT = 8443
KEEP_DAYS = 14
HISTORY_ROWS = 48  # per node, on the page
REFRESH_SECONDS = 60  # the page reloads itself this often


def record(path, rows, when=None):
    """Append one row per node of rows = {node: stats.snapshot() dict}."""
    when = time.time() if when is None else when
    connection = sqlite3.connect(path, timeout=5)
    try:
        connection.execute("CREATE TABLE IF NOT EXISTS stats (node TEXT, at REAL, data TEXT)")
        connection.execute("CREATE INDEX IF NOT EXISTS stats_at ON stats (at)")
        connection.executemany("INSERT INTO stats (node, at, data) VALUES (?, ?, ?)",
                               [(node, when, json.dumps(values)) for node, values in rows.items()])
        connection.execute("DELETE FROM stats WHERE at < ?", (when - KEEP_DAYS * 86400,))
        connection.commit()
    finally:
        connection.close()


STALE_AFTER = 3  # a row older than this many of its own report intervals is dropped
DEFAULT_INTERVAL = 300  # assumed when a row predates "settings" or omits it


def latest(path, now=None):
    """{node: (at, values)}, the newest row of each node; {} if there is none yet.

    A node key that stops being written to -- a retired peer, or (as when this
    changed) a node's own address no longer shown apart from "local" -- would
    otherwise sit here, unchanged, for up to KEEP_DAYS: its last row is still
    the newest one under that key.  Drop rows too old for their own report
    interval to explain, instead of waiting for the day-based prune.
    """
    now = time.time() if now is None else now
    try:
        connection = sqlite3.connect(path, timeout=5)
    except sqlite3.OperationalError:
        return {}
    try:
        rows = connection.execute(
            "SELECT node, at, data FROM stats WHERE at IN "
            "(SELECT MAX(at) FROM stats GROUP BY node)").fetchall()
    except sqlite3.OperationalError:
        return {}
    finally:
        connection.close()
    result = {}
    for node, at, data in rows:
        values = json.loads(data)
        interval = values.get("settings", {}).get("stats_interval") or DEFAULT_INTERVAL
        if now - at <= STALE_AFTER * interval:
            result[node] = (at, values)
    return result


def check_auth(header, user, password):
    """Whether an "Authorization" header value matches, in constant time."""
    if not header or not header.startswith("Basic "):
        return False
    try:
        got_user, _, got_password = base64.b64decode(header[6:]).decode().partition(":")
    except (ValueError, UnicodeError):
        return False
    return hmac.compare_digest(got_user, user) and hmac.compare_digest(got_password, password)


def allowed(address, v4, v6, hostnames):
    """Whether address is in v4/v6 (CIDR strings) or a current address of hostnames."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    ranges = v4 if ip.version == 4 else v6
    if any(ip in ipaddress.ip_network(cidr) for cidr in ranges):
        return True
    for cidr in (hostnames.networks() if hostnames else ()):
        network = ipaddress.ip_network(cidr)
        if network.version == ip.version and ip in network:
            return True
    return False


def _node_row(label, at, payload):
    age = f"{int(time.time() - at)}s ago" if at else "-"
    line = html.escape(stats_module.format_line("", payload.get("stats", {})))
    info = sysinfo.describe(payload.get("system") or {})
    return (f"<tr><td>{html.escape(label)}</td><td>{age}</td><td>{line}</td>"
           f"<td>{info['load']}</td><td>{info['memory']}</td><td>{info['disk']}</td>"
           f"<td>{info['network']}</td></tr>")


def _nodes_table(rows):
    body = ["<table border=1 cellpadding=4><tr><th>node</th><th>as of</th><th></th>"
           "<th>load (1m)</th><th>memory</th><th>disk</th><th>network (rx/tx)</th></tr>"]
    for node in sorted(rows):
        at, payload = rows[node]
        body.append(_node_row(node, at, payload))
    if len(rows) > 1:
        combined = stats_module.combine([payload.get("stats", {}) for _, payload in rows.values()])
        body.append(_node_row(f"all {len(rows)} nodes", time.time(), {"stats": combined}))
    body.append("</table>")
    return "".join(body)


# Always different between nodes (a timestamp or a countdown, essentially),
# so flagging them as a mismatch to fix would be noise, not a finding.
NOISY_SETTINGS = {"blocklist_built", "certificate_days_left"}


def _format_setting(value):
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value) if value else "-"
    return "-" if value is None else str(value)


def _effective_settings(payload):
    """This node's settings plus its blocklist and certificate, as one flat dict."""
    settings = dict(payload.get("settings", {}))
    info = payload.get("blocklist") or {}
    updated = info.get("updated")
    settings["blocklist_domains"] = info.get("domains")
    settings["blocklist_weight"] = info.get("weight")
    settings["blocklist_sources"] = len(info["urls"]) if "urls" in info else None
    settings["blocklist_built"] = f"{int(time.time() - updated)}s ago" if updated else None
    cert = payload.get("certificate") or {}
    settings["certificate_domain"] = cert.get("domain")
    days = cert.get("days_left")
    settings["certificate_days_left"] = f"{days:.1f}" if days is not None else None
    settings["certificate_serving"] = cert.get("serving") if "serving" in cert else None
    return settings


def _settings_table(rows):
    """This node's settings and blocklist next to each peer's; a mismatch is marked."""
    nodes = sorted(rows)
    merged = {node: _effective_settings(payload) for node, (_, payload) in rows.items()}
    keys = sorted({key for settings in merged.values() for key in settings})
    body = ["<table border=1 cellpadding=4><tr><th>setting</th>"]
    body += [f"<th>{html.escape(node)}</th>" for node in nodes]
    body.append("</tr>")
    for key in keys:
        values = [merged[node].get(key) for node in nodes]
        differs = (key not in NOISY_SETTINGS and len(nodes) > 1
                  and any(v != values[0] for v in values[1:]))
        label = f"<b>{html.escape(key)} (differs)</b>" if differs else html.escape(key)
        cells = "".join(f"<td>{html.escape(_format_setting(v))}</td>" for v in values)
        body.append(f"<tr><td>{label}</td>{cells}</tr>")
    body.append("</table>")
    return "".join(body)


def render(db_path, log_lines, domain):
    rows = latest(db_path)
    body = [f"<h1>{html.escape(domain)}</h1>",
           f"<p>Refreshes every {REFRESH_SECONDS}s; last loaded "
           f"{time.strftime('%H:%M:%S', time.gmtime())} UTC.</p>",
           "<h2>Nodes</h2>", _nodes_table(rows)]
    if rows:
        body.append("<h2>Settings</h2>")
        body.append(_settings_table(rows))
    body.append("<h2>Recent log (this node)</h2><pre>")
    body.append(html.escape("".join(log_lines)))
    body.append("</pre>")
    return ("<!DOCTYPE html><html><head><title>" + html.escape(domain) +
           f'</title><meta http-equiv="refresh" content="{REFRESH_SECONDS}">' +
           "</head><body>" + "".join(body) + "</body></html>").encode()


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def do_GET(self):
        panel = self.server.panel
        if self.path == "/healthz":
            # Open to anyone: an external monitor has no panel credentials,
            # and this is the same recursion check as Docker's own, over
            # HTTPS instead of a shell exec.
            healthy, description = health.check()
            body = (description + "\n").encode()
            self.send_response(200 if healthy else 503)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if not panel.config.panel_user:
            self.close_connection = True  # the dashboard itself is off
            return
        if not allowed(self.client_address[0], panel.config.panel_allow_v4,
                      panel.config.panel_allow_v6, panel.hostnames):
            self.close_connection = True  # no hint that anything is here
            return
        if not check_auth(self.headers.get("Authorization"), panel.config.panel_user,
                          panel.config.panel_password):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="panel"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = render(panel.db_path, panel.recent_log(), panel.config.tls_domain)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # no client addresses in the log


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, panel, sock):
        super().__init__(sock.getsockname()[:2], Handler, bind_and_activate=False)
        self.socket.close()
        self.panel = panel
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.socket = self._context.wrap_socket(sock, server_side=True)
        self._loaded = None
        self._reload_certificate()

    def _reload_certificate(self):
        digest = self.panel.certificate.digest()
        if digest and digest != self._loaded:
            self._context.load_cert_chain(self.panel.certificate.chain, self.panel.certificate.key)
            self._loaded = digest

    def get_request(self):
        # A renewed certificate takes effect on the next connection, not mid-handshake.
        self._reload_certificate()
        return super().get_request()


class Panel:
    """Everything the handler needs, and the log lines kept for it."""

    LOG_LINES = 200

    def __init__(self, config, certificate, db_path, hostnames=None):
        self.config, self.certificate, self.db_path = config, certificate, db_path
        self.hostnames = hostnames
        self._lines = []
        self._lock = threading.Lock()

    def sink(self, line):
        """A log.sink: keeps the last lines for the page, from any thread."""
        with self._lock:
            self._lines.append(line)
            if len(self._lines) > self.LOG_LINES:
                del self._lines[:-self.LOG_LINES]

    def recent_log(self):
        with self._lock:
            return list(self._lines)

    def run(self):
        """Serve the panel until the process exits.  Call in its own thread."""
        try:
            server = Server(self, listen(PORT))
        except OSError as exc:
            log.error(f"panel: cannot listen on port {PORT}: {exc}")
            return
        log.info(f"panel: https://{self.config.tls_domain}:{PORT}/")
        server.serve_forever()


def start(config, certificate, db_path, hostnames=None):
    """Build the panel, start it in a background thread, and start logging to it.

    /healthz is served whenever TLS_DOMAIN is set, with no credentials, for
    an external monitor; the rest of the page needs PANEL_USER and
    PANEL_PASSWORD too.  Returns None if TLS_DOMAIN is not set.
    """
    if not config.tls_domain:
        return None
    panel = Panel(config, certificate, db_path, hostnames)
    if config.panel_user:
        log.sink = panel.sink
    threading.Thread(target=panel.run, daemon=True).start()
    return panel
