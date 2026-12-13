"""Separate versioned case store; source events and alerts are never written."""

import json
import os
import re
import sqlite3
import uuid
from contextlib import closing, contextmanager
from pathlib import Path

from ..alert_store import now
from ..detection.models import canonical, SEVERITIES
from ..runtime import default_database
from .evidence import digest, verify_alert, verify_event, stable_original


STATUSES = ("open", "in_progress", "escalated", "resolved", "closed")
CLASSIFICATIONS = ("unclassified", "true_positive", "false_positive", "benign_positive", "inconclusive")
PRIORITIES = ("P1", "P2", "P3", "P4")
LABELS = ("synthetic", "genuine", "unverified")
ENTRY_KINDS = ("note", "hypothesis", "finding", "recommendation", "summary")
TRANSITIONS = {"open": {"in_progress", "escalated", "resolved"}, "in_progress": {"escalated", "resolved"},
               "escalated": {"in_progress", "resolved"}, "resolved": {"closed", "in_progress"}, "closed": {"in_progress"}}
TABLES = {"aegis_case_schema", "cases", "case_alerts", "case_bookmarks", "case_entries", "case_audit", "iocs", "ioc_imports"}
SCHEMA = [
    "CREATE TABLE IF NOT EXISTS aegis_case_schema(version INTEGER NOT NULL CHECK(version=1))",
    """CREATE TABLE IF NOT EXISTS cases (
      id TEXT PRIMARY KEY,title TEXT NOT NULL,severity TEXT NOT NULL,priority TEXT NOT NULL,status TEXT NOT NULL,
      owner TEXT NOT NULL,classification TEXT NOT NULL,resolution TEXT NOT NULL,evidence_label TEXT NOT NULL,
      version INTEGER NOT NULL,created_at_utc TEXT NOT NULL,updated_at_utc TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS case_alerts(case_id TEXT NOT NULL REFERENCES cases(id),
      fingerprint TEXT NOT NULL,snapshot_json TEXT NOT NULL,sha256 TEXT NOT NULL,PRIMARY KEY(case_id,fingerprint))""",
    """CREATE TABLE IF NOT EXISTS case_bookmarks(case_id TEXT NOT NULL REFERENCES cases(id),
      event_key TEXT NOT NULL,snapshot_json TEXT NOT NULL,sha256 TEXT NOT NULL,PRIMARY KEY(case_id,event_key))""",
    """CREATE TABLE IF NOT EXISTS case_entries(case_id TEXT NOT NULL REFERENCES cases(id),
      id TEXT NOT NULL,entry_json TEXT NOT NULL,sha256 TEXT NOT NULL,PRIMARY KEY(case_id,id))""",
    """CREATE TABLE IF NOT EXISTS case_audit(case_id TEXT NOT NULL REFERENCES cases(id),version INTEGER NOT NULL,
      action TEXT NOT NULL,actor TEXT NOT NULL,note TEXT NOT NULL,at_utc TEXT NOT NULL,payload_json TEXT NOT NULL,
      previous_sha256 TEXT NOT NULL,sha256 TEXT NOT NULL,PRIMARY KEY(case_id,version))""",
    """CREATE TABLE IF NOT EXISTS iocs(id INTEGER PRIMARY KEY,type TEXT NOT NULL,value TEXT NOT NULL,
      provenance TEXT NOT NULL,indicator_json TEXT NOT NULL,sha256 TEXT NOT NULL,
      UNIQUE(type,value,provenance))""",
    """CREATE TABLE IF NOT EXISTS ioc_imports(id TEXT PRIMARY KEY,at_utc TEXT NOT NULL,actor TEXT NOT NULL,
      payload_sha256 TEXT NOT NULL,inserted INTEGER NOT NULL,duplicates INTEGER NOT NULL)""",
]


def text(value, name, maximum=10000):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ValueError(name + " requires nonempty text within " + str(maximum) + " characters")
    return value


def case_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"AEGIS-CASE-[a-f0-9]{32}", value):
        raise ValueError("Invalid case identifier")


def guard_path(path, sources=()):
    path = Path(path).resolve()
    for source in (default_database(), *sources):
        other = Path(source).resolve()
        if path == other or (path.exists() and other.exists() and os.path.samefile(path, other)):
            raise ValueError("Case store must be separate from runtime/source/alert databases")
    return path


def _schema(connection):
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if tables and ("aegis_case_schema" not in tables or tables - TABLES):
        raise ValueError("Refusing a source/alert/unrecognized database as case storage")
    if "aegis_case_schema" in tables and [tuple(row) for row in connection.execute("SELECT version FROM aegis_case_schema")] != [(1,)]:
        raise ValueError("Unsupported case schema version")
    return tables


def initialize(connection):
    if connection.in_transaction:
        raise ValueError("Case initialization requires no pending transaction")
    connection.execute("PRAGMA foreign_keys=ON")
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        tables = _schema(connection)
        for statement in SCHEMA:
            connection.execute(statement)
        if not tables:
            connection.execute("INSERT INTO aegis_case_schema VALUES (1)")


@contextmanager
def open_store(path, *, writable=False, create=False, sources=()):
    if create and not writable:
        raise ValueError("Read-only access cannot create a case store")
    path = guard_path(path, sources) if writable else Path(path).resolve()
    if not create and not path.is_file():
        raise ValueError("Case store missing; initialize explicitly first")
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
    if writable and path.is_file():
        # Inspect existing files read-only before allowing SQLite recovery/schema writes.
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=10)) as probe:
            tables = _schema(probe)
            if not create and "aegis_case_schema" not in tables:
                raise ValueError("Uninitialized case store; use explicit init")
    location = path if create else path.as_uri() + ("?mode=rw" if writable else "?mode=ro")
    with closing(sqlite3.connect(location, uri=not create, timeout=10)) as connection:
        if writable:
            initialize(connection)
        elif [tuple(row) for row in connection.execute("SELECT version FROM aegis_case_schema")] != [(1,)]:
            raise ValueError("Unsupported case schema version")
        if not writable:
            connection.execute("BEGIN")
        yield connection


def rows(cursor):
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, row)) for row in cursor.fetchall()]


def _case(connection, identifier):
    case_id(identifier)
    values = rows(connection.execute("SELECT * FROM cases WHERE id=?", (identifier,)))
    if not values:
        raise ValueError("Case not found")
    return values[0]


def _audit(connection, case, action, actor, note, details):
    previous = connection.execute("SELECT sha256 FROM case_audit WHERE case_id=? ORDER BY version DESC LIMIT 1", (case["id"],)).fetchone()
    previous = previous[0] if previous else ""
    payload = {"case_after": case, "details": details}
    record = [case["id"], case["version"], action, actor, note, case["updated_at_utc"], payload, previous]
    connection.execute("INSERT INTO case_audit VALUES (?,?,?,?,?,?,?,?,?)", (*record[:6], canonical(payload), previous, digest(record)))


def _get_case(connection, identifier):
    case = _case(connection, identifier)
    audit = rows(connection.execute("SELECT * FROM case_audit WHERE case_id=? ORDER BY version", (identifier,)))
    previous = ""
    for version, item in enumerate(audit, 1):
        payload = json.loads(item.pop("payload_json"))
        record = [identifier, version, item["action"], item["actor"], item["note"], item["at_utc"], payload, previous]
        if item["version"] != version or item["previous_sha256"] != previous or item["sha256"] != digest(record):
            raise ValueError("Case audit integrity failure")
        item["payload"] = payload
        previous = item["sha256"]
    if len(audit) != case["version"] or not audit or audit[-1]["payload"]["case_after"] != case:
        raise ValueError("Case version/audit snapshot mismatch")
    collections = {}
    for name, table, column in (("alerts", "case_alerts", "snapshot_json"), ("bookmarks", "case_bookmarks", "snapshot_json"), ("entries", "case_entries", "entry_json")):
        values = []
        for item in rows(connection.execute("SELECT * FROM " + table + " WHERE case_id=? ORDER BY rowid", (identifier,))):
            value = json.loads(item[column])
            if digest(value) != item["sha256"]:
                raise ValueError("Case evidence/entry checksum mismatch")
            if name == "alerts":
                verify_alert(value["alert"])
                if item["fingerprint"] != value["alert"]["fingerprint"]:
                    raise ValueError("Alert locator mismatch")
            elif name == "bookmarks":
                if verify_event(value["event"]).key != item["event_key"]:
                    raise ValueError("Bookmark locator mismatch")
            elif item["id"] != value["id"]:
                raise ValueError("Analyst entry locator mismatch")
            values.append(value)
        collections[name] = values
    # Check audit references as well: deleting/replacing an archived item cannot hide it.
    details = [item["payload"]["details"] for item in audit]
    expected = {name: {d["item_sha256"] for d in details if d.get("collection") == name} for name in collections}
    if any(expected[name] != {digest(value) for value in collections[name]} for name in collections):
        raise ValueError("Case audit/evidence membership mismatch")
    return {"schema_version": 1, **case, **collections, "audit": audit}


def get_case(connection, identifier):
    if connection.in_transaction:
        return _get_case(connection, identifier)
    with connection:
        connection.execute("BEGIN")
        return _get_case(connection, identifier)


def create_case(connection, *, title, owner, actor, severity="Medium", priority="P3", evidence_label="unverified"):
    text(title, "title", 500); text(owner, "owner", 256); text(actor, "actor", 256)
    if severity not in SEVERITIES or priority not in PRIORITIES or evidence_label not in LABELS:
        raise ValueError("Invalid severity, priority or evidence label")
    if connection.in_transaction:
        raise ValueError("Case creation requires no pending transaction")
    identifier, stamp = "AEGIS-CASE-" + uuid.uuid4().hex, now()
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("INSERT INTO cases VALUES (?,?,?,?,?,?,?,?,?,1,?,?)",
                           (identifier, title, severity, priority, "open", owner, "unclassified", "", evidence_label, stamp, stamp))
        _audit(connection, _case(connection, identifier), "create", actor, "Case created", {})
    return get_case(connection, identifier)


@contextmanager
def mutation(connection, identifier, expected_version, actor, note):
    if type(expected_version) is not int or not 1 <= expected_version <= 2**63-2:
        raise ValueError("Expected version must be a positive SQLite integer")
    text(actor, "actor", 256); text(note, "audit note")
    if connection.in_transaction:
        raise ValueError("Case mutation requires no pending transaction")
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        case = get_case(connection, identifier)
        if case["version"] != expected_version:
            raise ValueError("Stale case version; retrieve the case before editing")
        yield case


def _finish(connection, case, action, actor, note, details):
    connection.execute("UPDATE cases SET version=version+1,updated_at_utc=? WHERE id=? AND version=?",
                       (now(), case["id"], case["version"]))
    _audit(connection, _case(connection, case["id"]), action, actor, note, details)


def update_case(connection, identifier, changes, *, expected_version, actor, note):
    allowed = {"title", "owner", "severity", "priority", "status", "classification", "resolution"}
    if not isinstance(changes, dict) or not changes or set(changes) - allowed:
        raise ValueError("Case update requires known fields")
    with mutation(connection, identifier, expected_version, actor, note) as case:
        current = {key: case[key] for key in allowed}
        current.update(changes)
        text(current["title"], "title", 500); text(current["owner"], "owner", 256)
        if current["severity"] not in SEVERITIES or current["priority"] not in PRIORITIES or current["status"] not in STATUSES or current["classification"] not in CLASSIFICATIONS:
            raise ValueError("Unknown case severity/priority/status/classification")
        if not isinstance(current["resolution"], str) or len(current["resolution"]) > 10000:
            raise ValueError("Invalid resolution")
        if case["status"] == "closed" and current["status"] != "in_progress":
            raise ValueError("Reopen a closed case before editing")
        if current["status"] != case["status"] and current["status"] not in TRANSITIONS[case["status"]]:
            raise ValueError("Unsupported case lifecycle transition")
        if current["status"] in {"resolved", "closed"}:
            if current["classification"] == "unclassified" or not current["resolution"].strip() or not any(e["kind"] == "finding" for e in case["entries"]):
                raise ValueError("Resolution requires classification, resolution text and an analyst finding")
        connection.execute("UPDATE cases SET " + ",".join(key + "=?" for key in sorted(changes)) + " WHERE id=?",
                           (*[changes[key] for key in sorted(changes)], identifier))
        _finish(connection, case, "update", actor, note, {"changes": changes})
    return get_case(connection, identifier)


def add_entry(connection, identifier, kind, body, *, expected_version, actor, note):
    if kind not in ENTRY_KINDS:
        raise ValueError("Unknown analyst entry kind")
    text(body, "analyst entry")
    with mutation(connection, identifier, expected_version, actor, note) as case:
        if case["status"] == "closed":
            raise ValueError("Reopen a closed case before adding entries")
        entry = {"id": uuid.uuid4().hex, "kind": kind, "body": body, "actor": actor, "at_utc": now()}
        connection.execute("INSERT INTO case_entries VALUES (?,?,?,?)", (identifier, entry["id"], canonical(entry), digest(entry)))
        _finish(connection, case, "entry", actor, note, {"collection": "entries", "item_sha256": digest(entry), "entry": entry})
    return get_case(connection, identifier)


def _check_originals(case, events):
    previous = [item for linked in case["alerts"] for item in linked["alert"]["evidence"]] + [b["event"] for b in case["bookmarks"]]
    known = {verify_event(item).key: verify_event(item) for item in previous}
    for event in events:
        if event.key in known and canonical(stable_original(event)) != canonical(stable_original(known[event.key])):
            raise ValueError("Conflicting original source content under an archived identity")


def link_alert(connection, identifier, snapshot, *, expected_version, actor, note):
    events = verify_alert(snapshot["alert"])
    # Deep copy the caller's values through canonical JSON before persistence.
    snapshot = json.loads(canonical(snapshot))
    fingerprint = snapshot["alert"]["fingerprint"]
    with mutation(connection, identifier, expected_version, actor, note) as case:
        if case["status"] == "closed":
            raise ValueError("Reopen a closed case before linking evidence")
        _check_originals(case, events)
        existing = connection.execute("SELECT 1 FROM case_alerts WHERE case_id=? AND fingerprint=?", (identifier, fingerprint)).fetchone()
        if not existing:
            connection.execute("INSERT INTO case_alerts VALUES (?,?,?,?)", (identifier, fingerprint, canonical(snapshot), digest(snapshot)))
            _finish(connection, case, "link_alert", actor, note, {"collection": "alerts", "item_sha256": digest(snapshot), "fingerprint": fingerprint})
    return dict(get_case(connection, identifier), linked=not bool(existing))


def bookmark(connection, identifier, event, source_database, *, expected_version, actor, note):
    rebuilt = verify_event(event)
    snapshot = {"source_database": str(Path(source_database).resolve()), "event": event, "analyst_note": note}
    with mutation(connection, identifier, expected_version, actor, note) as case:
        if case["status"] == "closed":
            raise ValueError("Reopen a closed case before bookmarking")
        _check_originals(case, [rebuilt])
        existing = connection.execute("SELECT 1 FROM case_bookmarks WHERE case_id=? AND event_key=?", (identifier, rebuilt.key)).fetchone()
        if not existing:
            connection.execute("INSERT INTO case_bookmarks VALUES (?,?,?,?)", (identifier, rebuilt.key, canonical(snapshot), digest(snapshot)))
            _finish(connection, case, "bookmark", actor, note, {"collection": "bookmarks", "item_sha256": digest(snapshot), "event_key": rebuilt.key})
    return dict(get_case(connection, identifier), bookmarked=not bool(existing))


def list_cases(connection, *, status=None, owner=None, severity=None, classification=None, limit=100, offset=0):
    from .hunting import page
    page(limit, offset)
    clauses, parameters = [], []
    for key, value, allowed in (("status", status, STATUSES), ("severity", severity, SEVERITIES), ("classification", classification, CLASSIFICATIONS), ("owner", owner, None)):
        if value is not None:
            if allowed and value not in allowed:
                raise ValueError("Invalid case filter")
            text(value, key)
            clauses.append(key + "=?"); parameters.append(value)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return rows(connection.execute("SELECT * FROM cases" + where + " ORDER BY created_at_utc,id LIMIT ? OFFSET ?", (*parameters, limit, offset)))
