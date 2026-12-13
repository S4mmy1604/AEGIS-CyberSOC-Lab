"""Local IOC provenance/expiry and text-observation matching; no network I/O."""

import json
import uuid
from datetime import datetime, timezone

from ..alert_store import now
from ..detection.events import load_events
from ..detection.models import canonical, timestamp, utc
from .evidence import digest
from .hunting import indicator, entities, page
from .store import text, rows


def normalize(item):
    if not isinstance(item, dict) or set(item) - {"type", "value", "provenance", "confidence", "expires_at"}:
        raise ValueError("Unknown IOC fields or invalid indicator object")
    value = indicator(item.get("type"), item.get("value"))
    text(item.get("provenance"), "IOC provenance", 2000)
    confidence = item.get("confidence")
    if type(confidence) is not int or not 0 <= confidence <= 100:
        raise ValueError("IOC confidence must be an integer 0..100")
    expires = item.get("expires_at")
    if expires is not None and timestamp(expires) is None:
        raise ValueError("IOC expiry must be an aware ISO timestamp")
    return dict(type=item["type"], value=value, provenance=item["provenance"], confidence=confidence,
                expires_at=utc(timestamp(expires)) if expires is not None else None)


def import_iocs(connection, data, actor):
    text(actor, "actor", 256)
    if isinstance(data, dict):
        if set(data) != {"version", "indicators"} or type(data["version"]) is not int or data["version"] != 1:
            raise ValueError("Expected version-1 IOC envelope")
        data = data["indicators"]
    if not isinstance(data, list) or len(data) > 10000:
        raise ValueError("IOC import requires an array of at most 10000 indicators")
    if connection.in_transaction:
        raise ValueError("IOC import requires no pending transaction")
    inserted = duplicates = 0
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        for raw in data:
            item = normalize(raw)
            previous = connection.execute("SELECT indicator_json,sha256 FROM iocs WHERE type=? AND value=? AND provenance=?",
                                          (item["type"], item["value"], item["provenance"])).fetchone()
            if previous:
                if previous[1] != digest(json.loads(previous[0])) or json.loads(previous[0]) != item:
                    raise ValueError("IOC provenance conflict; retain original and import an explicit revised provenance")
                duplicates += 1
            else:
                connection.execute("INSERT INTO iocs(type,value,provenance,indicator_json,sha256) VALUES (?,?,?,?,?)",
                                   (item["type"], item["value"], item["provenance"], canonical(item), digest(item)))
                inserted += 1
        connection.execute("INSERT INTO ioc_imports VALUES (?,?,?,?,?,?)", (uuid.uuid4().hex, now(), actor, digest(data), inserted, duplicates))
    return dict(inserted=inserted, duplicates=duplicates)


def list_iocs(connection, *, kind=None, value=None, active_at=None, min_confidence=0, limit=100, offset=0):
    page(limit, offset)
    if kind is not None and kind not in {"ip", "domain", "hash"}:
        raise ValueError("Unknown IOC type")
    if value is not None and kind is None:
        raise ValueError("IOC value search requires its type")
    normalized = indicator(kind, value) if value is not None else None
    if type(min_confidence) is not int or not 0 <= min_confidence <= 100:
        raise ValueError("Invalid minimum confidence")
    moment = timestamp(active_at) if active_at is not None else None
    if active_at is not None and moment is None:
        raise ValueError("active_at requires an explicit timezone")
    clauses, values = [], []
    for key, entry in (("type", kind), ("value", normalized)):
        if entry is not None:
            clauses.append(key + "=?"); values.append(entry)
    query = "SELECT * FROM iocs" + (" WHERE " + " AND ".join(clauses) if clauses else "") + " ORDER BY id"
    result = []
    for row in rows(connection.execute(query, values)):
        item = json.loads(row["indicator_json"])
        if digest(item) != row["sha256"] or normalize(item) != item or any(item[key] != row[key] for key in ("type", "value", "provenance")):
            raise ValueError("IOC integrity failure")
        if item["confidence"] < min_confidence or moment and item["expires_at"] and timestamp(item["expires_at"]) <= moment:
            continue
        result.append(dict(id=row["id"], **item))
    return {"schema_version": 1, "total": len(result), "indicators": result[offset:offset+limit]}


def match(connection, database, *, as_of=None, min_confidence=0, limit=100, offset=0, max_events=100000, max_matches=100000):
    page(limit, offset)
    as_of = as_of or utc(datetime.now(timezone.utc))
    if timestamp(as_of) is None:
        raise ValueError("as_of requires an aware ISO timestamp")
    as_of = utc(timestamp(as_of))
    if type(max_matches) is not int or not 1 <= max_matches <= 1000000:
        raise ValueError("Invalid match ceiling")
    if connection.execute("SELECT COUNT(*) FROM iocs").fetchone()[0] > 10000:
        raise ValueError("IOC matching supports at most 10000 local indicator records")
    # Internal paging avoids silently restricting matching to the first 1000 indicators.
    all_iocs, position = [], 0
    while True:
        batch = list_iocs(connection, active_at=as_of, min_confidence=min_confidence, limit=1000, offset=position)
        all_iocs.extend(batch["indicators"])
        if len(all_iocs) >= batch["total"]:
            break
        position += 1000
    lookup = {}
    for item in all_iocs:
        lookup.setdefault((item["type"], item["value"]), []).append(item)
    events, stats, notices = load_events(database, max_events=max_events)
    if stats["invalid_rows"]:
        raise ValueError("Invalid source evidence; no partial IOC match: " + str(notices[:5]))
    matches = []
    for event in sorted(events, key=lambda e: e.key):
        for kind, values in entities(event).items():
            for value in sorted(values):
                for item in lookup.get((kind, value), []):
                    matches.append({"indicator": item, "event": event.to_dict(), "explanation":
                                    "Local exact text/address/hash observation; not proof of contact, execution or compromise"})
                    if len(matches) > max_matches:
                        raise ValueError("IOC matches exceed explicit ceiling; no truncated result")
    return {"schema_version": 1, "as_of": as_of, "total": len(matches), "matches": matches[offset:offset+limit], "statistics": stats}
