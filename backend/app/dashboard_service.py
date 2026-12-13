"""Local dashboard adapter over existing APIs; no duplicated detection/case engines."""

import json
import os
import re
import sqlite3
import threading
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import alert_store
from .detection import ENGINE_VERSION
from .detection.catalogue import RULES, ATTACK, ATTACK_RELEASE
from .detection.config import load
from .detection.events import load_events
from .detection.models import canonical, utc, timestamp
from .investigation import store as cases, hunting, iocs, reporting
from .investigation.evidence import alert_snapshot
from .runtime import default_database


BUILD = "AEGIS Phase 5 / dashboard schema 1"
LIMITATIONS = ["Local single-operator lab; no authenticated user accounts or role-based access control",
               "Session/CSRF checks protect browser requests, not against other local OS users or malware",
               "Development HTTP server: no production rate limiting or denial-of-service guarantees",
               "Independent read-only store snapshots are not a cross-database atomic snapshot",
               "Read-only source snapshots; no collector/detection execution or VM validation from this dashboard",
               "IOC sightings and detection risk are investigation leads, not proof of compromise",
               "Operational acceptance is deferred to Phase 6; not enterprise production-ready"]


class APIError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class DashboardConfig:
    events_db: Path
    alerts_db: Path
    cases_db: Path
    report_root: Path
    config_path: Path | None = None
    dataset_label: str = "unverified"


def fields(data, allowed, required=()):
    if not isinstance(data, dict) or set(data) - set(allowed) or set(required) - set(data):
        raise APIError("Missing or unknown request fields")
    return data


def integer(value, name, minimum=0, maximum=2**63-1):
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
        value = int(value)
    if type(value) is not int or not minimum <= value <= maximum:
        raise APIError("Invalid integer: " + name)
    return value


class DashboardApplication:
    def __init__(self, config):
        if config.dataset_label not in cases.LABELS:
            raise ValueError("Dataset label must be synthetic, genuine or unverified")
        self.config = DashboardConfig(*[Path(getattr(config, name)).resolve() for name in ("events_db", "alerts_db", "cases_db", "report_root")],
                                      Path(config.config_path).resolve() if config.config_path else None, config.dataset_label)
        c = self.config
        for path in (c.events_db, c.alerts_db, c.cases_db):
            if not path.is_file():
                raise ValueError("Explicit existing event, alert and case databases are required")
        if any(os.path.samefile(a, b) for a, b in ((c.events_db, c.alerts_db), (c.events_db, c.cases_db), (c.alerts_db, c.cases_db))):
            raise ValueError("Source, alert and case databases must be separate")
        alert_store.guard_path(c.alerts_db, c.events_db)
        cases.guard_path(c.cases_db, [c.events_db, c.alerts_db])
        for root in (default_database().parent, Path("C:/AEGIS-Transfer"), Path(__file__).resolve().parents[2]):
            if c.report_root == root.resolve() or c.report_root.is_relative_to(root.resolve()):
                raise ValueError("Report root must be outside project/runtime/incoming evidence directories")
        if c.report_root.exists() and not c.report_root.is_dir():
            raise ValueError("Report root must be a directory")
        # Validate schema using read-only connections before any future mutation.
        with alert_store.open_store(c.alerts_db) as connection:
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if tables != alert_store.TABLES:
                raise ValueError("Unexpected alert schema")
        with cases.open_store(c.cases_db) as connection:
            cases._schema(connection)
        self.policy = load(c.config_path)
        self._reports = {}
        self._report_lock = threading.Lock()
        self.dataset = self._dataset()

    def _events(self):
        values, stats, notices = load_events(self.config.events_db)
        if stats["invalid_rows"]:
            raise APIError("Source evidence verification failed; no partial dashboard statistics", 422)
        return values, stats

    def _dataset(self, events=None):
        if events is None:
            events, _ = self._events()
        # A genuine source declaration cannot hide synthetic alert/case evidence.
        # Conservative text markers are warnings, not authenticated provenance.
        markers = ["synthetic" in canonical(event.original).casefold() for event in events]
        evidence_markers = list(markers)
        genuine_case = False
        with self._alert_store() as connection:
            connection.execute("BEGIN")
            for query in ("SELECT details_json FROM alerts", "SELECT event_json FROM alert_evidence"):
                values = ["synthetic" in row[0].casefold() for row in connection.execute(query)]
                markers.extend(values)
                if "event_json" in query:
                    evidence_markers.extend(values)
        with self._case_store() as connection:
            for title, declaration in connection.execute("SELECT title,evidence_label FROM cases"):
                markers.append(declaration == "synthetic" or "synthetic" in title.casefold())
                evidence_markers.append(declaration == "synthetic")
                genuine_case = genuine_case or declaration == "genuine"
            for query in ("SELECT snapshot_json FROM case_alerts", "SELECT snapshot_json FROM case_bookmarks",
                          "SELECT entry_json FROM case_entries", "SELECT indicator_json FROM iocs"):
                values = ["synthetic" in row[0].casefold() for row in connection.execute(query)]
                markers.extend(values)
                if "case_bookmarks" in query:
                    evidence_markers.extend(values)
        marked = sum(markers)
        label = ("MIXED_SYNTHETIC_UNVERIFIED" if marked and (not all(evidence_markers) or genuine_case) else
                 "SYNTHETIC" if marked or self.config.dataset_label == "synthetic" else
                 "GENUINE_DECLARED" if self.config.dataset_label == "genuine" else "UNVERIFIED")
        return {"label": label, "declared_label": self.config.dataset_label, "synthetic_marker_records": marked,
                "genuine_operational_acceptance": False,
                "events_file": self.config.events_db.name, "alerts_file": self.config.alerts_db.name,
                "cases_file": self.config.cases_db.name}

    def _case_store(self, writable=False):
        c = self.config
        return cases.open_store(c.cases_db, writable=writable, sources=[c.events_db, c.alerts_db])

    def _alert_store(self, writable=False):
        return alert_store.open_store(self.config.alerts_db, source=self.config.events_db, writable=writable)

    def overview(self):
        events, stats = self._events()
        windows = sum(event.source == "windows_sysmon" for event in events)
        activity = {}
        for event in events:
            if event.time:
                key = event.time.replace(minute=0, second=0, microsecond=0)
                activity[(utc(key), event.source)] = activity.get((utc(key), event.source), 0) + 1
        with self._alert_store() as connection:
            connection.execute("BEGIN")
            severity = dict(connection.execute("SELECT severity,COUNT(*) FROM alerts GROUP BY severity"))
            statuses = dict(connection.execute("SELECT status,COUNT(*) FROM alerts GROUP BY status"))
            runs = alert_store.list_runs(connection, 5)
        with self._case_store() as connection:
            case_status = dict(connection.execute("SELECT status,COUNT(*) FROM cases GROUP BY status"))
            indicator_count = connection.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
            observations = iocs.match(connection, self.config.events_db, limit=1)
        last = max((event.time for event in events if event.time), default=None)
        now = datetime.now(timezone.utc)
        return {"schema_version": 1, "dataset": self._dataset(events), "counts": {"events": len(events), "windows": windows,
                "linux": len(events)-windows, "alerts": sum(severity.values()), "cases": sum(case_status.values()),
                "rules": len(RULES), "iocs": indicator_count}, "severity_counts": severity, "status_counts": statuses,
                "case_status_counts": case_status, "activity": [{"time": t, "source": s, "count": n} for (t, s), n in sorted(activity.items())],
                "freshness": {"checked_at_utc": utc(now), "last_source_time": utc(last),
                              "source_age_seconds": round((now-last).total_seconds()) if last else None,
                              "missing_source_timestamps": stats["missing_timestamps"], "warning": "Source age is not collector heartbeat"},
                "ioc_observations": {"total": observations["total"], "as_of": observations["as_of"]}, "recent_runs": runs,
                "health": {"source_verified": True, "operational_acceptance": "pending Phase 6"}}

    def health(self):
        stores = {}
        for role, path in (("events", self.config.events_db), ("alerts", self.config.alerts_db), ("cases", self.config.cases_db)):
            with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=10)) as connection:
                connection.execute("BEGIN")
                stores[role] = {"available": True, "integrity": [row[0] for row in connection.execute("PRAGMA integrity_check")],
                                "foreign_key_errors": len(connection.execute("PRAGMA foreign_key_check").fetchall())}
        with self._alert_store() as connection:
            duplicates = connection.execute("SELECT COUNT(*) FROM (SELECT fingerprint FROM alerts GROUP BY fingerprint HAVING COUNT(*)>1)").fetchone()[0]
            counts = dict(connection.execute("SELECT status,COUNT(*) FROM detection_runs GROUP BY status"))
            runs = alert_store.list_runs(connection, 10)
            replayed = connection.execute("SELECT COUNT(*) FROM run_alerts WHERE was_duplicate=1").fetchone()[0]
        events, stats = self._events()
        with self._case_store() as connection:
            for (identifier,) in connection.execute("SELECT id FROM cases"):
                cases.get_case(connection, identifier)
            iocs.list_iocs(connection, limit=1)
        return {"schema_version": 1, "build": BUILD, "engine_version": ENGINE_VERSION, "stores": stores,
                "ok": all(value["integrity"] == ["ok"] and value["foreign_key_errors"] == 0 for value in stores.values()),
                "event_counts": {"total": len(events), "windows": sum(e.source == "windows_sysmon" for e in events),
                                 "linux": sum(e.source == "linux_journal" for e in events)},
                "source_statistics": stats, "duplicate_alert_groups": duplicates, "recognized_replay_observations": replayed,
                "execution_status_counts": counts, "runs": runs, "dataset": self._dataset(events), "limitations": LIMITATIONS}

    def get(self, path, query):
        if path in ("/api/overview", "/api/health", "/api/rules", "/api/dataset"):
            fields(query, ())
            if path == "/api/dataset": return {"schema_version": 1, "dataset": self._dataset()}
            if path == "/api/overview": return self.overview()
            if path == "/api/health": return self.health()
            return {"schema_version": 1, "engine_version": ENGINE_VERSION, "attack_release": ATTACK_RELEASE, "attack": ATTACK,
                    "rules": {key: dict(value, tuning=self.policy["rules"][key]) for key, value in RULES.items()},
                    "coverage_basis": "Possible implemented rule associations, not validated adversary or operational coverage"}
        if path == "/api/alerts":
            fields(query, ("severity", "status", "rule_id", "hostname", "account", "source", "since", "until", "query", "min_score", "max_score", "limit", "offset"))
            values = dict(query)
            low = integer(values.pop("min_score", 0), "min_score", maximum=100)
            high = integer(values.pop("max_score", 100), "max_score", maximum=100)
            if low > high: raise APIError("min_score must not exceed max_score")
            limit = integer(values.pop("limit", 100), "limit", 1, 1000)
            offset = integer(values.pop("offset", 0), "offset")
            results = []
            with self._alert_store() as connection:
                connection.execute("BEGIN")
                if connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] > 10000:
                    raise APIError("Dashboard alert scan ceiling exceeded")
                position = 0
                while True:
                    batch = alert_store.list_alerts(connection, **values, limit=1000, offset=position)
                    results.extend(item for item in batch if low <= item["score"] <= high)
                    if len(batch) < 1000: break
                    position += 1000
            return {"schema_version": 1, "alerts": results[offset:offset+limit], "total": len(results), "limit": limit, "offset": offset}
        match = re.fullmatch(r"/api/alerts/([0-9]+)", path)
        if match:
            fields(query, ())
            with self._alert_store() as connection:
                connection.execute("BEGIN")
                return alert_store.get_alert(connection, integer(match[1], "alert ID", 1))
        if path == "/api/cases":
            fields(query, ("status", "owner", "severity", "classification", "limit", "offset"))
            values = dict(query)
            limit = integer(values.pop("limit", 100), "limit", 1, 1000)
            offset = integer(values.pop("offset", 0), "offset")
            with self._case_store() as connection:
                total = len(cases.list_cases(connection, **values, limit=1000))
                if connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0] > 1000:
                    raise APIError("Dashboard case inventory ceiling exceeded")
                return {"schema_version": 1, "cases": cases.list_cases(connection, **values, limit=limit, offset=offset), "total": total}
        match = re.fullmatch(r"/api/cases/(AEGIS-CASE-[a-f0-9]{32})(?:/(timeline|related))?", path)
        if match:
            fields(query, ("limit", "offset", "min_reasons") if match[2] == "related" else ())
            with self._case_store() as connection:
                case = cases.get_case(connection, match[1])
            if match[2] == "timeline": return reporting.timeline(case)
            if match[2] == "related":
                values = {key: integer(value, key, minimum=0) for key, value in query.items()}
                return reporting.related_alerts(case, self.config.alerts_db, **values)
            return case
        if path == "/api/hunt":
            fields(query, ("source", "endpoint", "account", "ip", "process", "command_line", "hash", "fingerprint", "event_type", "since", "until", "limit", "offset"))
            values = dict(query)
            for key in ("limit", "offset"):
                if key in values: values[key] = integer(values[key], key)
            return hunting.search(self.config.events_db, **values)
        if path in ("/api/iocs", "/api/iocs/matches"):
            allowed = ("as_of", "min_confidence", "limit", "offset") if path.endswith("matches") else ("kind", "value", "active_at", "min_confidence", "limit", "offset")
            fields(query, allowed)
            values = dict(query)
            for key in ("limit", "offset", "min_confidence"):
                if key in values: values[key] = integer(values[key], key)
            with self._case_store() as connection:
                return iocs.match(connection, self.config.events_db, **values) if path.endswith("matches") else iocs.list_iocs(connection, **values)
        if path == "/api/runs":
            fields(query, ("limit",))
            with self._alert_store() as connection:
                return {"schema_version": 1, "runs": alert_store.list_runs(connection, integer(query.get("limit", 20), "limit", 1, 1000))}
        match = re.fullmatch(r"/api/runs/([a-f0-9]{32})", path)
        if match:
            fields(query, ())
            with self._alert_store() as connection:
                connection.execute("BEGIN")
                return alert_store.get_run(connection, match[1])
        raise APIError("API route not found", 404)

    def post(self, path, data):
        if path == "/api/cases":
            fields(data, ("title", "owner", "actor", "severity", "priority", "evidence_label"), ("title", "owner", "actor", "evidence_label"))
            with self._case_store(True) as connection:
                return cases.create_case(connection, **data)
        match = re.fullmatch(r"/api/alerts/([0-9]+)/transition", path)
        if match:
            fields(data, ("target", "actor", "note", "expected_version"), ("target", "actor", "note", "expected_version"))
            if type(data["expected_version"]) is not int: raise APIError("expected_version must be an integer")
            with self._alert_store(True) as connection:
                return alert_store.transition(connection, integer(match[1], "alert ID", 1), **data)
        match = re.fullmatch(r"/api/cases/(AEGIS-CASE-[a-f0-9]{32})/(update|entry|link-alert|bookmark|report)", path)
        if match:
            identifier, action = match.groups()
            if action == "report":
                fields(data, ())
                report_id = uuid.uuid4().hex
                with self._case_store() as connection:
                    result = reporting.export_report(connection, identifier, self.config.report_root/report_id)
                with self._report_lock:
                    self._reports[report_id] = {"directory": Path(result["directory"]), "sha256": result["sha256"]}
                return {"schema_version": 1, "report_id": report_id, "case_version": result["case_version"],
                        "files": {"markdown": f"/api/reports/{report_id}/markdown", "json": f"/api/reports/{report_id}/json"}}
            common = ("actor", "note", "expected_version")
            extra = {"update": ("changes",), "entry": ("kind", "body"), "link-alert": ("alert_id",), "bookmark": ("source", "fingerprint")}[action]
            fields(data, (*common, *extra), (*common, *extra))
            if type(data["expected_version"]) is not int: raise APIError("expected_version must be an integer")
            edit = {key: data[key] for key in common}
            snapshot = alert_snapshot(self.config.alerts_db, integer(data["alert_id"], "alert ID", 1)) if action == "link-alert" else None
            event = None
            if action == "bookmark":
                found = hunting.search(self.config.events_db, source=data["source"], fingerprint=data["fingerprint"], limit=2)
                if found["total"] != 1: raise APIError("One exact source identity is required")
                event = found["events"][0].copy(); event.pop("event_type")
            with self._case_store(True) as connection:
                if action == "update": return cases.update_case(connection, identifier, data["changes"], **edit)
                if action == "entry": return cases.add_entry(connection, identifier, data["kind"], data["body"], **edit)
                if action == "link-alert": return cases.link_alert(connection, identifier, snapshot, **edit)
                return cases.bookmark(connection, identifier, event, self.config.events_db, **edit)
        if path == "/api/iocs/import":
            fields(data, ("indicators", "data", "actor"), ("actor",))
            if ("indicators" in data) == ("data" in data): raise APIError("Supply indicators or data, not both")
            with self._case_store(True) as connection:
                return {"schema_version": 1, **iocs.import_iocs(connection, data.get("data", data.get("indicators")), data["actor"])}
        raise APIError("API route not found", 404)

    def download(self, identifier, kind):
        import hashlib
        with self._report_lock:
            record = self._reports.get(identifier)
        if record is None or kind not in {"markdown", "json"}:
            raise APIError("Report not found", 404)
        name = "report.md" if kind == "markdown" else "report.json"
        path = record["directory"]/name
        if path.is_symlink() or record["directory"].is_symlink() or not path.resolve().is_relative_to(self.config.report_root):
            raise APIError("Unsafe report path", 403)
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != record["sha256"][name]:
            raise APIError("Report checksum mismatch", 422)
        return raw, name
