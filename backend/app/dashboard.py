"""Local-only SOC dashboard. Explicit stores; no packages or automatic startup."""

import argparse
import json
import secrets
import sqlite3
import sys
import threading
import time
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from .dashboard_service import APIError, BUILD, DashboardApplication, DashboardConfig, LIMITATIONS
from .investigation.evidence import alert_snapshot
from . import alert_store
from .investigation import store as cases
from .detection.events import load_events


MAX_BODY = 1024 * 1024
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/styles.css": ("styles.css", "text/css; charset=utf-8"),
          "/static/app.js": ("app.js", "text/javascript; charset=utf-8"), "/static/styles.css": ("styles.css", "text/css; charset=utf-8")}
CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"


def parse_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result: raise APIError("Duplicate JSON fields are not allowed")
            result[key] = value
        return result
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=lambda value: (_ for _ in ()).throw(APIError("Nonfinite JSON numbers are not allowed")))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise APIError("Invalid JSON request body") from exc


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, app, port):
        self.application = app
        self.sessions = {}
        self.session_lock = threading.Lock()
        super().__init__(("127.0.0.1", port), DashboardHandler)


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "AEGIS-Local/1"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, format, *args):
        # Do not log source evidence, session tokens, request bodies or query text.
        return

    def send_payload(self, status, raw, content_type="application/json; charset=utf-8", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Connection", "close")
        for name, value in (extra or {}).items(): self.send_header(name, value)
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(raw)

    def json(self, result, status=200, extra=None):
        self.send_payload(status, json.dumps(result, ensure_ascii=True, allow_nan=False).encode("utf-8"), extra=extra)

    def security(self, mutation=False):
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if len(self.headers.get_all("Host", [])) != 1 or self.headers.get("Host") not in hosts:
            raise APIError("Host is not an allowed loopback address", 403)
        expected = "http://" + self.headers["Host"]
        origins = self.headers.get_all("Origin", [])
        if len(origins) > 1 or origins and origins[0] != expected:
            raise APIError("Cross-origin request rejected", 403)
        if self.headers.get("Sec-Fetch-Site", "") not in ("", "same-origin", "none"):
            raise APIError("Cross-site request rejected", 403)
        if mutation:
            if origins != [expected]: raise APIError("State changes require a same-origin request", 403)
            if len(self.headers.get_all("Cookie", [])) != 1 or len(self.headers.get_all("X-AEGIS-CSRF", [])) != 1:
                raise APIError("One session cookie and CSRF header are required", 403)
            try:
                cookie = SimpleCookie(); cookie.load(self.headers.get("Cookie", ""))
                identifier = cookie["aegis_session"].value
            except (KeyError, ValueError, CookieError):
                raise APIError("Local session required", 403)
            with self.server.session_lock:
                session = self.server.sessions.get(identifier)
            token = self.headers.get("X-AEGIS-CSRF", "")
            if not session or session[1] <= time.monotonic() or not secrets.compare_digest(session[0], token):
                raise APIError("Invalid or expired session/CSRF token", 403)

    def bootstrap(self):
        identifier, token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.server.session_lock:
            expired = [key for key, value in self.server.sessions.items() if value[1] <= time.monotonic()]
            for key in expired: del self.server.sessions[key]
            if len(self.server.sessions) >= 64:
                # Bound session memory; reopening the page establishes a new session.
                self.server.sessions.pop(next(iter(self.server.sessions)))
            self.server.sessions[identifier] = (token, time.monotonic()+8*3600)
        self.json({"schema_version": 1, "csrf_token": token, "dataset": self.server.application._dataset(), "build": BUILD,
                   "limitations": LIMITATIONS}, extra={"Set-Cookie": f"aegis_session={identifier}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"})

    def route(self):
        self.security(self.command == "POST")
        if len(self.path) > 8192: raise APIError("Request target too long", 414)
        url = urlsplit(self.path)
        if url.scheme or url.netloc or url.fragment or "\\" in self.path:
            raise APIError("Invalid request target")
        path = unquote(url.path)
        if "\x00" in path or "\\" in path or any(piece in (".", "..") for piece in path.split("/")):
            raise APIError("Path traversal rejected", 403)
        try:
            values = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True, max_num_fields=32)
        except ValueError as exc:
            raise APIError("Invalid query string") from exc
        if len(dict(values)) != len(values): raise APIError("Duplicate query fields are not allowed")
        query = dict(values)
        if self.command == "GET":
            if path == "/api/bootstrap":
                if query: raise APIError("Unknown bootstrap fields")
                return self.bootstrap()
            if path in STATIC:
                if query: raise APIError("Unknown static query fields")
                name, mime = STATIC[path]
                file = Path(__file__).parent/"dashboard_static"/name
                if file.is_symlink(): raise APIError("Unsafe asset", 403)
                return self.send_payload(200, file.read_bytes(), mime)
            import re
            match = re.fullmatch(r"/api/reports/([a-f0-9]{32})/(markdown|json)", path)
            if match:
                if query: raise APIError("Unknown download fields")
                raw, name = self.server.application.download(*match.groups())
                return self.send_payload(200, raw, "application/octet-stream", {"Content-Disposition": 'attachment; filename="'+name+'"'})
            return self.json(self.server.application.get(path, query))
        if self.command == "POST":
            if query: raise APIError("Mutation query fields are not allowed")
            lengths = self.headers.get_all("Content-Length", [])
            if self.headers.get_all("Transfer-Encoding") or len(lengths) != 1 or not lengths[0].isdigit():
                raise APIError("Ambiguous or unsupported request framing")
            length = int(lengths[0])
            if length > MAX_BODY: raise APIError("Request body exceeds 1 MiB", 413)
            if self.headers.get_content_type() != "application/json": raise APIError("JSON Content-Type required", 415)
            raw = self.rfile.read(length)
            if len(raw) != length: raise APIError("Incomplete request body")
            return self.json(self.server.application.post(path, parse_json(raw)))
        raise APIError("Method not allowed", 405)

    def handle_request(self):
        try:
            self.route()
        except APIError as exc:
            self.json({"schema_version": 1, "error": str(exc)}, exc.status)
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
            message = str(exc)
            status = 409 if "stale" in message.casefold() else 404 if "not found" in message.casefold() else 400
            self.json({"schema_version": 1, "error": message}, status)
        except (OSError, sqlite3.Error):
            self.json({"schema_version": 1, "error": "Configured store or file unavailable; check local paths and health"}, 503)

    do_GET = handle_request
    do_POST = handle_request
    do_HEAD = handle_request
    do_PUT = handle_request
    do_DELETE = handle_request
    do_PATCH = handle_request
    do_OPTIONS = handle_request


def make_server(application, port=0):
    if type(port) is not int or not 0 <= port <= 65535: raise ValueError("Invalid localhost port")
    return DashboardServer(application, port)


def initialize_exercise(directory):
    """New isolated state only; reuse existing synthetic generator and engine."""
    from . import exercise
    from .detection.config import load
    from .detection.engine import run
    from .investigation import iocs
    directory = Path(directory).resolve()
    exercise.create(directory)  # Refuses existing/protected paths.
    events, _, _ = load_events(directory/"events.db")
    config = load(directory/"tuning.json")
    result = run(events, config)
    with alert_store.open_store(directory/"alerts.db", source=directory/"events.db", writable=True) as connection:
        run_id = alert_store.start_run(connection, directory/"events.db", config)
        alert_store.complete_run(connection, run_id, result["findings"], result["statistics"])
        replay = alert_store.start_run(connection, directory/"events.db", config)
        alert_store.complete_run(connection, replay, result["findings"], result["statistics"])
    with cases.open_store(directory/"cases.db", writable=True, create=True, sources=[directory/"events.db", directory/"alerts.db"]) as connection:
        case = cases.create_case(connection, title="SYNTHETIC dashboard investigation", owner="synthetic-student", actor="synthetic-student",
                                 severity="Critical", priority="P1", evidence_label="synthetic")
        cases.link_alert(connection, case["id"], alert_snapshot(directory/"alerts.db", 18), expected_version=1, actor="synthetic-student", note="SYNTHETIC dashboard starting evidence")
        iocs.import_iocs(connection, [{"type": "ip", "value": "198.51.100.8", "confidence": 80, "provenance": "SYNTHETIC local exercise"},
                                     {"type": "domain", "value": "example.invalid", "confidence": 60, "provenance": "SYNTHETIC local exercise"}], "synthetic-student")
    return DashboardConfig(directory/"events.db", directory/"alerts.db", directory/"cases.db", directory/"reports", directory/"tuning.json", "synthetic")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exercise-dir", type=Path, help="Existing isolated dashboard exercise directory")
    parser.add_argument("--init-exercise", action="store_true", help="Create a NEW synthetic exercise directory, then launch")
    parser.add_argument("--events-db", type=Path); parser.add_argument("--alerts-db", type=Path)
    parser.add_argument("--cases-db", type=Path); parser.add_argument("--report-root", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--dataset-label", choices=cases.LABELS, default="unverified")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    try:
        explicit = any((args.events_db, args.alerts_db, args.cases_db, args.report_root, args.config))
        if args.exercise_dir:
            if explicit: parser.error("Exercise and explicit store options cannot be combined")
            if args.init_exercise:
                config = initialize_exercise(args.exercise_dir)
            else:
                root = args.exercise_dir.resolve()
                config = DashboardConfig(root/"events.db", root/"alerts.db", root/"cases.db", root/"reports", root/"tuning.json", "synthetic")
        else:
            if args.init_exercise or not all((args.events_db, args.alerts_db, args.cases_db, args.report_root)):
                parser.error("Use --exercise-dir or all four explicit store/report paths")
            config = DashboardConfig(args.events_db, args.alerts_db, args.cases_db, args.report_root, args.config, args.dataset_label)
        server = make_server(DashboardApplication(config), args.port)
        print(f"AEGIS local dashboard: http://127.0.0.1:{server.server_address[1]}/", flush=True)
        print("Local single-operator exercise; Ctrl+C stops the server. No VM deployment or collector changes.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("Dashboard stopped; stores and reports preserved.")
        finally:
            server.server_close()
        return 0
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"Dashboard startup failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
