"""Source-time timelines, related alerts and exclusive local Markdown/JSON reports."""

import html
import json
import re
from pathlib import Path

from .. import alert_store
from ..detection.models import canonical, timestamp, utc
from ..runtime import default_database
from .evidence import digest, verify_alert, verify_event
from .hunting import page
from .store import get_case


def timeline(case):
    records, events = [], {}
    for linked in case["alerts"]:
        alert = linked["alert"]
        records.append({"kind": "alert", "time": alert["last_event_utc"], "time_basis": "source_activity",
                        "recorded_at_utc": alert["created_at_utc"], "fingerprint": alert["fingerprint"],
                        "rule_id": alert["rule_id"], "source_reference": linked["alerts_database"], "title": alert["title"]})
        for action in alert["history"]:
            records.append({"kind": "alert_action", "time": action["changed_at_utc"], "time_basis": "recorded_alert_action",
                            "alert_fingerprint": alert["fingerprint"], "actor": action["actor"], "note": action["note"],
                            "to_status": action["to_status"], "alert_version": action["version"]})
        for item in alert["evidence"]:
            event = verify_event(item)
            entry = events.setdefault(event.key, dict(kind="source_event", time=item["time"], time_basis="source_evidence",
                                                     source=item["source"], record_id=item["record_id"], fingerprint=item["fingerprint"],
                                                     hostname=item["hostname"], account=item["account"], references=[]))
            entry["references"].append({"alert_fingerprint": alert["fingerprint"], "source_database": linked["execution"]["source_database"], "record_id": item["record_id"]})
    for bookmark in case["bookmarks"]:
        item = bookmark["event"]
        event = verify_event(item)
        entry = events.setdefault(event.key, dict(kind="source_event", time=item["time"], time_basis="source_evidence",
                                                 source=item["source"], record_id=item["record_id"], fingerprint=item["fingerprint"],
                                                 hostname=item["hostname"], account=item["account"], references=[]))
        entry["references"].append({"bookmark": True, "source_database": bookmark["source_database"], "record_id": item["record_id"]})
    records.extend(events.values())
    for action in case["audit"]:
        records.append({"kind": "analyst_action", "time": action["at_utc"], "time_basis": "recorded_analyst_action",
                        "version": action["version"], "action": action["action"], "actor": action["actor"],
                        "note": action["note"], "details": action["payload"]["details"], "sha256": action["sha256"]})
    records.sort(key=lambda item: (timestamp(item["time"]) is None, utc(timestamp(item["time"])) or "", item["kind"], canonical(item)))
    return {"schema_version": 1, "case_id": case["id"], "timeline": records}


def related_alerts(case, alerts_database, *, min_reasons=1, limit=100, offset=0, max_alerts=10000):
    page(limit, offset)
    if type(min_reasons) is not int or not 1 <= min_reasons <= 4 or type(max_alerts) is not int or not 1 <= max_alerts <= 100000:
        raise ValueError("Invalid discovery bounds")
    known = {"endpoint": set(), "account": set(), "ip": set(), "evidence": set()}
    def add(event, target):
        for key, value in (("endpoint", event.endpoint), ("account", event.account_key), ("ip", event.remote_ip), ("evidence", event.key)):
            if value:
                target[key].add(value)
    for linked in case["alerts"]:
        for event in verify_alert(linked["alert"]):
            add(event, known)
    for item in case["bookmarks"]:
        add(verify_event(item["event"]), known)
    already = {item["alert"]["fingerprint"] for item in case["alerts"]}
    result = []
    with alert_store.open_store(alerts_database) as connection:
        connection.execute("BEGIN")
        if connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] > max_alerts:
            raise ValueError("Alert discovery exceeds explicit scan ceiling")
        for alert_id, in connection.execute("SELECT id FROM alerts ORDER BY score DESC,id"):
            alert = alert_store.get_alert(connection, alert_id)
            if alert["fingerprint"] in already:
                continue
            current = {key: set() for key in known}
            for event in verify_alert(alert):
                add(event, current)
            reasons = {key: sorted(known[key] & current[key]) for key in known if known[key] & current[key]}
            if len(reasons) >= min_reasons:
                result.append({"id": alert_id, "fingerprint": alert["fingerprint"], "rule_id": alert["rule_id"],
                               "severity": alert["severity"], "score": alert["score"], "reasons": reasons,
                               "caution": "Shared entities are leads, not causal or actor attribution"})
    return {"schema_version": 1, "total": len(result), "alerts": result[offset:offset+limit]}


def build_report(connection, identifier):
    case = get_case(connection, identifier)
    techniques = sorted({technique for item in case["alerts"] for technique in item["alert"]["details"]["techniques"]})
    observed = {"alerts": case["alerts"], "bookmarks": case["bookmarks"]}
    markers = "synthetic" in canonical(observed).casefold()
    label = "SYNTHETIC EXERCISE" if case["evidence_label"] == "synthetic" or markers else case["evidence_label"].upper() + " (ANALYST DECLARATION)"
    entries = case["entries"]
    moments = [event.time for linked in case["alerts"] for event in verify_alert(linked["alert"]) if event.time is not None]
    moments += [verify_event(item["event"]).time for item in case["bookmarks"] if verify_event(item["event"]).time is not None]
    return {"schema_version": 1, "case": {key: case[key] for key in ("id", "title", "severity", "priority", "owner", "status", "classification", "resolution", "version")},
            "evidence_label": label, "analyst_evidence_label": case["evidence_label"], "synthetic_markers_present": markers,
            "executive_summary": {"observed_facts": {"linked_alerts": len(case["alerts"]), "bookmarks": len(case["bookmarks"]),
                                  "first_known_source_time": utc(min(moments)) if moments else None,
                                  "last_known_source_time": utc(max(moments)) if moments else None},
                                  "analyst_assessment": [e for e in entries if e["kind"] == "summary"]},
            "observed_evidence": observed, "timeline": timeline(case)["timeline"], "mitre_attack": techniques,
            "analyst_conclusions": [e for e in entries if e["kind"] in {"finding", "hypothesis", "note"}],
            "recommended_actions": [e for e in entries if e["kind"] == "recommendation"], "audit": case["audit"],
            "limitations": ["Analyst assessments are distinct from observed source evidence",
                            "Checksums detect inconsistency, not source authenticity or analyst authorization",
                            "Missing timestamps remain unknown; no automatic response or external transmission"]}


def _md(value):
    return re.sub(r"([\\`*_{}\[\]()#+.!|>~-])", r"\\\1", html.escape(str(value)))


def markdown(report):
    lines = ["# AEGIS investigation report", "", _md(report["evidence_label"]), "", "## Case", ""]
    lines.extend(_md(key) + ": " + _md(value) + "  " for key, value in report["case"].items())
    for title, key in (("Executive summary - analyst assessment", "executive_summary"), ("Observed evidence", "observed_evidence"),
                       ("Investigation timeline", "timeline"), ("MITRE ATT&CK mappings from linked detections", "mitre_attack"),
                       ("Findings and hypotheses - analyst conclusions", "analyst_conclusions"), ("Recommended actions - not executed", "recommended_actions"),
                       ("Audit history", "audit"), ("Limitations", "limitations")):
        content = json.dumps(report[key], ensure_ascii=False, indent=2)
        longest = max((len(run) for run in re.findall(r"`+", content)), default=0)
        fence = "`" * max(3, longest+1)
        lines.extend(["", "## " + title, "", fence + "json", content, fence])
    return "\n".join(lines) + "\n"


def export_report(connection, identifier, directory):
    report = build_report(connection, identifier)
    directory = Path(directory).resolve()
    protected = [default_database().parent, Path("C:/AEGIS-Transfer"), Path(__file__).resolve().parents[3]]
    if any(directory == root.resolve() or directory.is_relative_to(root.resolve()) for root in protected):
        raise ValueError("Reports must be outside project/runtime/incoming evidence directories")
    directory.mkdir(parents=True, exist_ok=False)
    contents = {"report.json": json.dumps(report, indent=2, ensure_ascii=False) + "\n", "report.md": markdown(report)}
    checksums = {}
    import hashlib
    for name, content in contents.items():
        raw = content.encode("utf-8")
        with (directory/name).open("xb") as stream:
            stream.write(raw)
        checksums[name] = hashlib.sha256(raw).hexdigest()
    with (directory/"checksums.json").open("x", encoding="utf-8") as stream:
        json.dump(checksums, stream, indent=2)
    return {"schema_version": 1, "directory": str(directory), "case_version": report["case"]["version"], "sha256": checksums}
