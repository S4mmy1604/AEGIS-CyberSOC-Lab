"""Verified portable evidence and read-only alert snapshot interfaces."""

import hashlib
import json
from pathlib import Path

from .. import alert_store
from ..detection.events import adapt_linux, adapt_windows
from ..detection.models import canonical, severity, utc
from ..detection.catalogue import ATTACK, RULES


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def verify_event(data):
    if not isinstance(data, dict):
        raise ValueError("Evidence must be a common event object")
    source, original = data.get("source"), data.get("original")
    row = {"id": data.get("record_id"), "fingerprint": data.get("fingerprint")}
    if source == "windows_sysmon":
        event = adapt_windows(dict(row, event_id=1, source_json=canonical(original)))
    elif source == "linux_journal":
        event = adapt_linux(dict(row, original_json=canonical(original)))
    else:
        raise ValueError("Unknown evidence source")
    if canonical(event.to_dict()) != canonical(data):
        raise ValueError("Evidence snapshot differs from its verified original")
    return event


def alert_snapshot(database, alert_id):
    with alert_store.open_store(database) as connection:
        connection.execute("BEGIN")
        alert = alert_store.get_alert(connection, alert_id)
        run = alert_store.get_run(connection, alert["first_run_id"])
    verify_alert(alert)
    return {"alerts_database": str(Path(database).resolve()), "alert": alert,
            "execution": {key: run[key] for key in ("id", "source_database", "engine_version", "config_sha256", "options")}}


def verify_alert(alert):
    if not isinstance(alert, dict) or not isinstance(alert.get("evidence"), list) or not alert["evidence"]:
        raise ValueError("Alert requires original evidence")
    events = [verify_event(item) for item in alert["evidence"]]
    keys = sorted({event.key for event in events})
    details = alert["details"]
    if alert["rule_id"] not in RULES or type(alert["rule_version"]) is not int or alert["rule_version"] != 1:
        raise ValueError("Unsupported alert rule/version")
    expected = digest([1, alert["rule_id"], alert["rule_version"], keys])
    if len(keys) != len(events) or expected != alert["fingerprint"] or details["fingerprint"] != expected:
        raise ValueError("Alert fingerprint/evidence mismatch")
    for field in ("rule_id", "rule_version", "title", "explanation", "kind", "score", "severity"):
        if alert[field] != details[field]:
            raise ValueError("Alert metadata mismatch: " + field)
    factors = details["risk_factors"]
    if (not isinstance(factors, list) or any(type(item.get("points")) is not int for item in factors) or
            min(100, max(0, sum(item["points"] for item in factors))) != alert["score"] or
            severity(alert["score"]) != alert["severity"]):
        raise ValueError("Alert risk factors mismatch")
    times = [event.time for event in events if event.time is not None]
    first, last = (utc(min(times)), utc(max(times))) if times else (None, None)
    if alert["first_event_utc"] != first or alert["last_event_utc"] != last or details["timestamp_utc"] != last:
        raise ValueError("Alert source timestamp mismatch")
    if not isinstance(details["techniques"], list) or any(item not in ATTACK for item in details["techniques"]):
        raise ValueError("Unsupported ATT&CK mapping")
    return events


def stable_original(event):
    return {k: v for k, v in event.original.items() if k != "Warnings"} if event.source == "windows_sysmon" else event.original
