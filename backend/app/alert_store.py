"""Separate additive alert store. No function writes to an event/source database."""

import json
import os
import sqlite3
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .detection import ENGINE_VERSION
from .detection.catalogue import RULES, ATTACK
from .detection.config import digest, validate
from .detection.events import adapt_linux, adapt_windows
from .detection.models import SEVERITIES, canonical, timestamp, utc
from .runtime import default_database


STATES = ("open", "acknowledged", "in_progress", "resolved", "false_positive")
TRANSITIONS = {"open": {"acknowledged", "in_progress", "resolved", "false_positive"},
               "acknowledged": {"in_progress", "resolved", "false_positive"},
               "in_progress": {"resolved", "false_positive"},
               "resolved": {"open"}, "false_positive": {"open"}}
TABLES = {"aegis_alert_schema", "detection_runs", "alerts", "alert_evidence", "alert_entities", "run_alerts", "alert_history"}
SCHEMA = [
    "CREATE TABLE IF NOT EXISTS aegis_alert_schema (version INTEGER NOT NULL CHECK(version=1))",
    """CREATE TABLE IF NOT EXISTS detection_runs (
        id TEXT PRIMARY KEY, engine_version TEXT NOT NULL, started_at_utc TEXT NOT NULL,
        completed_at_utc TEXT, status TEXT NOT NULL CHECK(status IN ('running','completed','failed')),
        source_database TEXT NOT NULL, config_json TEXT NOT NULL, config_sha256 TEXT NOT NULL,
        options_json TEXT NOT NULL DEFAULT '{}',
        statistics_json TEXT NOT NULL DEFAULT '{}', error TEXT)""",
    """CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE, rule_id TEXT NOT NULL,
        rule_version INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('detection','correlation')),
        title TEXT NOT NULL, explanation TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('Informational','Low','Medium','High','Critical')),
        score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 100),
        status TEXT NOT NULL CHECK(status IN ('open','acknowledged','in_progress','resolved','false_positive')),
        version INTEGER NOT NULL DEFAULT 1, first_run_id TEXT NOT NULL REFERENCES detection_runs(id),
        created_at_utc TEXT NOT NULL, updated_at_utc TEXT NOT NULL, closed_at_utc TEXT,
        first_event_utc TEXT, last_event_utc TEXT, details_json TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS alert_evidence (
        alert_id INTEGER NOT NULL REFERENCES alerts(id), source TEXT NOT NULL,
        source_event_id INTEGER NOT NULL, source_fingerprint TEXT NOT NULL, event_json TEXT NOT NULL,
        PRIMARY KEY(alert_id,source,source_fingerprint))""",
    """CREATE TABLE IF NOT EXISTS alert_entities (
        alert_id INTEGER NOT NULL REFERENCES alerts(id), entity_type TEXT NOT NULL,
        entity_value TEXT NOT NULL, PRIMARY KEY(alert_id,entity_type,entity_value))""",
    """CREATE TABLE IF NOT EXISTS run_alerts (
        run_id TEXT NOT NULL REFERENCES detection_runs(id), alert_id INTEGER NOT NULL REFERENCES alerts(id),
        was_duplicate INTEGER NOT NULL CHECK(was_duplicate IN (0,1)), observation_json TEXT NOT NULL,
        PRIMARY KEY(run_id,alert_id))""",
    """CREATE TABLE IF NOT EXISTS alert_history (
        id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL REFERENCES alerts(id),
        from_status TEXT, to_status TEXT NOT NULL, actor TEXT NOT NULL, note TEXT NOT NULL,
        changed_at_utc TEXT NOT NULL, version INTEGER NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS alert_filter ON alerts(status,severity,rule_id,score)",
    "CREATE INDEX IF NOT EXISTS alert_entity_lookup ON alert_entities(entity_type,entity_value,alert_id)",
    "CREATE INDEX IF NOT EXISTS evidence_identity ON alert_evidence(source,source_fingerprint)",
]


def now():
    return utc(datetime.now(timezone.utc))


def guard_path(path, source=None):
    path = Path(path).resolve()
    protected = [default_database().resolve()]
    if source is not None:
        protected.append(Path(source).resolve())
    for other in protected:
        if path == other or (path.exists() and other.exists() and os.path.samefile(path, other)):
            raise ValueError("Alert output must be separate from the runtime and source event databases")
    return path


def initialize(connection):
    if connection.in_transaction:
        raise ValueError("Alert initialization requires no pending transaction")
    connection.execute("PRAGMA foreign_keys=ON")
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables and ("aegis_alert_schema" not in tables or tables - TABLES):
            raise ValueError("Refusing a source/unrecognized database as alert storage")
        if "aegis_alert_schema" in tables and connection.execute("SELECT version FROM aegis_alert_schema").fetchall() != [(1,)]:
            raise ValueError("Unsupported alert schema version")
        for statement in SCHEMA:
            connection.execute(statement)
        if "aegis_alert_schema" not in tables:
            connection.execute("INSERT INTO aegis_alert_schema(version) VALUES (1)")


@contextmanager
def open_store(path, *, source=None, writable=False):
    path = guard_path(path, source) if writable else Path(path).resolve()
    if writable:
        path.parent.mkdir(parents=True, exist_ok=True)
    location = path if writable else path.as_uri() + "?mode=ro"
    with closing(sqlite3.connect(location, uri=not writable, timeout=10)) as connection:
        if writable:
            initialize(connection)
        elif connection.execute("SELECT version FROM aegis_alert_schema").fetchall() != [(1,)]:
            raise ValueError("Unsupported alert schema version")
        yield connection


def start_run(connection, source_database, config, options=None):
    if connection.in_transaction:
        raise ValueError("Execution history requires no pending transaction")
    config = validate(config)
    run_id = uuid.uuid4().hex
    with connection:
        connection.execute("""INSERT INTO detection_runs
            (id,engine_version,started_at_utc,status,source_database,config_json,config_sha256,options_json)
            VALUES (?,?,?,'running',?,?,?,?)""",
            (run_id, ENGINE_VERSION, now(), str(Path(source_database).resolve()), canonical(config), digest(config), canonical(options or {})))
    return run_id


def validate_finding(candidate):
    if candidate.rule_id not in RULES or type(candidate.rule_version) is not int or candidate.rule_version != 1 or not candidate.evidence:
        raise ValueError("Invalid finding rule/version/evidence")
    if (not candidate.explanation or not isinstance(candidate.explanation, str) or
            any(technique not in ATTACK for technique in candidate.techniques) or
            any(not isinstance(reason, str) or not reason.strip() or type(points) is not int or points < 0
                for reason, points in candidate.risk_factors)):
        raise ValueError("Invalid finding explanation/mapping/risk")
    if len({event.key for event in candidate.evidence}) != len(candidate.evidence):
        raise ValueError("Duplicate evidence in one finding")
    for event in candidate.evidence:
        if event.source == "windows_sysmon":
            rebuilt = adapt_windows({"id": event.record_id, "event_id": 1, "source_json": canonical(event.original), "fingerprint": event.fingerprint})
        elif event.source == "linux_journal":
            rebuilt = adapt_linux({"id": event.record_id, "original_json": canonical(event.original), "fingerprint": event.fingerprint})
        else:
            raise ValueError("Unsupported evidence source")
        if canonical(rebuilt.to_dict()) != canonical(event.to_dict()):
            raise ValueError("Evidence snapshot differs from its verified original source")


def complete_run(connection, run_id, findings, statistics):
    """All alerts, snapshots, links and completion status commit together."""
    if connection.in_transaction:
        raise ValueError("Alert persistence requires no pending transaction")
    inserted = duplicates = 0
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT status FROM detection_runs WHERE id=?", (run_id,)).fetchone()
        if row != ("running",):
            raise ValueError("Execution is missing or already completed")
        seen = set()
        for candidate in findings:
            validate_finding(candidate)
            for event in candidate.evidence:
                previous = connection.execute("SELECT event_json FROM alert_evidence WHERE source=? AND source_fingerprint=? LIMIT 1",
                                              (event.source, event.fingerprint)).fetchone()
                if previous:
                    original = json.loads(previous[0])["original"]
                    current = event.original
                    if event.source == "windows_sysmon":
                        # Phase 1 Windows fingerprints intentionally exclude derived warnings.
                        original = {k: v for k, v in original.items() if k != "Warnings"}
                        current = {k: v for k, v in current.items() if k != "Warnings"}
                    if canonical(original) != canonical(current):
                        raise ValueError("Conflicting original evidence for an existing source fingerprint")
            if candidate.fingerprint in seen:
                raise ValueError("Duplicate finding in one execution")
            seen.add(candidate.fingerprint)
            data = candidate.to_dict()
            evidence = data.pop("evidence")
            moments = [event.time for event in candidate.evidence if event.time is not None]
            stamp = now()
            cursor = connection.execute("""INSERT INTO alerts
                (fingerprint,rule_id,rule_version,kind,title,explanation,severity,score,status,first_run_id,
                 created_at_utc,updated_at_utc,first_event_utc,last_event_utc,details_json)
                VALUES (?,?,?,?,?,?,?,?,'open',?,?,?,?,?,?) ON CONFLICT(fingerprint) DO NOTHING""",
                (candidate.fingerprint, candidate.rule_id, candidate.rule_version, candidate.kind, candidate.title,
                 candidate.explanation, candidate.severity, candidate.score, run_id, stamp, stamp,
                 utc(min(moments)) if moments else None, utc(max(moments)) if moments else None, canonical(data)))
            alert_id = connection.execute("SELECT id FROM alerts WHERE fingerprint=?", (candidate.fingerprint,)).fetchone()[0]
            duplicate = cursor.rowcount == 0
            if duplicate:
                duplicates += 1
            else:
                inserted += 1
                connection.execute("""INSERT INTO alert_history
                    (alert_id,to_status,actor,note,changed_at_utc,version) VALUES (?,'open','detection-engine','Initial finding',?,1)""", (alert_id, stamp))
                for event, snapshot in zip(sorted(candidate.evidence, key=lambda e: e.key), evidence):
                    connection.execute("INSERT INTO alert_evidence VALUES (?,?,?,?,?)",
                                       (alert_id, event.source, event.record_id, event.fingerprint, canonical(snapshot)))
                    for entity_type, value in (("source", event.source), ("hostname", event.hostname), ("account", event.account),
                                               ("endpoint", event.endpoint), ("remote_ip", event.remote_ip)):
                        if value is not None:
                            connection.execute("INSERT INTO alert_entities VALUES (?,?,?) ON CONFLICT DO NOTHING", (alert_id, entity_type, value))
            observation = dict(data, evidence=[{key: item[key] for key in ("source", "record_id", "fingerprint")} for item in evidence])
            connection.execute("INSERT INTO run_alerts VALUES (?,?,?,?)", (run_id, alert_id, int(duplicate), canonical(observation)))
        result = {"inserted": inserted, "duplicates": duplicates}
        stats = dict(statistics, persistence=result)
        connection.execute("UPDATE detection_runs SET status='completed',completed_at_utc=?,statistics_json=? WHERE id=?",
                           (now(), canonical(stats), run_id))
    return result


def fail_run(connection, run_id, error, statistics=None):
    if connection.in_transaction:
        raise ValueError("Failure recording requires no pending transaction")
    with connection:
        cursor = connection.execute("UPDATE detection_runs SET status='failed',completed_at_utc=?,error=?,statistics_json=? WHERE id=? AND status='running'",
                                    (now(), str(error), canonical(statistics or {}), run_id))
        if cursor.rowcount != 1:
            raise ValueError("Cannot fail an execution that is not running")


def _positive_int(value, name, maximum=None, minimum=1):
    maximum = maximum if maximum is not None else 2**63 - 1
    if type(value) is not int or value < minimum or value > maximum:
        raise ValueError(name + " is outside its allowed integer range")


def _rows(cursor):
    return [dict(zip([col[0] for col in cursor.description], row)) for row in cursor.fetchall()]


def list_alerts(connection, *, severity=None, status=None, rule_id=None, hostname=None, account=None,
                source=None, since=None, until=None, query=None, limit=100, offset=0):
    _positive_int(limit, "limit", 1000)
    _positive_int(offset, "offset", minimum=0)
    clauses, parameters = [], []
    for name, value, allowed in (("severity", severity, SEVERITIES), ("status", status, STATES), ("rule_id", rule_id, RULES)):
        if value is not None:
            if value not in allowed:
                raise ValueError("Unknown " + name)
            clauses.append("a." + name + "=?")
            parameters.append(value)
    for entity_type, value in (("hostname", hostname), ("account", account), ("source", source)):
        if value is not None:
            clauses.append("EXISTS (SELECT 1 FROM alert_entities e WHERE e.alert_id=a.id AND e.entity_type=? AND e.entity_value=?)")
            parameters.extend((entity_type, value))
    for operator, value in ((">=", since), ("<", until)):
        if value is not None:
            moment = timestamp(value)
            if moment is None:
                raise ValueError("Alert time filter requires a valid explicit timezone")
            clauses.append("a.last_event_utc " + operator + " ?")
            parameters.append(utc(moment))
    if since and until and timestamp(since) >= timestamp(until):
        raise ValueError("since must precede until")
    if query is not None:
        clauses.append("instr(lower(a.title || ' ' || a.details_json),lower(?))>0")
        parameters.append(query)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return _rows(connection.execute("""SELECT a.id,a.fingerprint,a.rule_id,a.kind,a.title,a.severity,a.score,
        a.status,a.version,a.created_at_utc,a.first_event_utc,a.last_event_utc,
        (SELECT COUNT(*) FROM alert_evidence e WHERE e.alert_id=a.id) AS evidence_count
        FROM alerts a""" + where + " ORDER BY a.score DESC,a.id DESC LIMIT ? OFFSET ?", (*parameters, limit, offset)))


def get_alert(connection, alert_id):
    _positive_int(alert_id, "alert ID")
    rows = _rows(connection.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)))
    if not rows:
        raise ValueError("Alert not found")
    alert = rows[0]
    alert["details"] = json.loads(alert.pop("details_json"))
    alert["evidence"] = [json.loads(row[0]) for row in connection.execute("SELECT event_json FROM alert_evidence WHERE alert_id=? ORDER BY source,source_fingerprint", (alert_id,))]
    alert["history"] = _rows(connection.execute("SELECT * FROM alert_history WHERE alert_id=? ORDER BY id", (alert_id,)))
    return {"schema_version": 1, **alert}


def transition(connection, alert_id, target, *, actor, note, expected_version):
    _positive_int(alert_id, "alert ID")
    _positive_int(expected_version, "expected version")
    if target not in STATES or any(not isinstance(v, str) or not v.strip() or len(v) > 2048 for v in (actor, note)):
        raise ValueError("Transition requires a known status and nonempty actor/note")
    if connection.in_transaction:
        raise ValueError("Transition requires no pending transaction")
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT status,version FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            raise ValueError("Alert not found")
        previous, version = row
        if version != expected_version:
            raise ValueError("Stale alert version; retrieve the alert before changing it")
        if target not in TRANSITIONS[previous]:
            raise ValueError("Unsupported lifecycle transition")
        stamp = now()
        connection.execute("UPDATE alerts SET status=?,version=version+1,updated_at_utc=?,closed_at_utc=? WHERE id=? AND version=?",
                           (target, stamp, stamp if target in {"resolved", "false_positive"} else None, alert_id, version))
        connection.execute("INSERT INTO alert_history (alert_id,from_status,to_status,actor,note,changed_at_utc,version) VALUES (?,?,?,?,?,?,?)",
                           (alert_id, previous, target, actor, note, stamp, version + 1))
    return get_alert(connection, alert_id)


def list_runs(connection, limit=20):
    _positive_int(limit, "limit", 1000)
    rows = _rows(connection.execute("SELECT id,engine_version,started_at_utc,completed_at_utc,status,source_database,config_sha256,statistics_json,error FROM detection_runs ORDER BY started_at_utc DESC,id DESC LIMIT ?", (limit,)))
    for row in rows:
        row["statistics"] = json.loads(row.pop("statistics_json"))
    return rows


def get_run(connection, run_id):
    rows = _rows(connection.execute("SELECT * FROM detection_runs WHERE id=?", (run_id,)))
    if not rows:
        raise ValueError("Execution not found")
    row = rows[0]
    row["config"] = json.loads(row.pop("config_json"))
    row["statistics"] = json.loads(row.pop("statistics_json"))
    row["options"] = json.loads(row.pop("options_json"))
    row["observations"] = [dict(alert_id=item[0], duplicate=bool(item[1]), finding=json.loads(item[2])) for item in
                           connection.execute("SELECT alert_id,was_duplicate,observation_json FROM run_alerts WHERE run_id=? ORDER BY alert_id", (run_id,))]
    return {"schema_version": 1, **row}
