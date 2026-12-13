"""Read-only adapters for the actual Phase 1 tables; no source schema changes."""

import hashlib
import ipaddress
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import Event, canonical, timestamp


SSH_RESULT = re.compile(r"^(Accepted|Failed) (password|publickey|keyboard-interactive(?:/pam)?) for "
                        r"(?:invalid user )?(\S+) from (\S+) port ([0-9]+)(?:\s|$)")
PAM_FAILURE = re.compile(r"^pam_[a-z0-9_]+\(([^():\s]+):auth\):.*\bauthentication (?:failure|failed|error)\b", re.I)


def text(value):
    return value if isinstance(value, str) and value.strip() else None


def address(value):
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None


def _source(row, column):
    if type(row.get("id")) is not int or row["id"] < 1:
        raise ValueError("Invalid source row ID")
    if not isinstance(row.get("fingerprint"), str) or not re.fullmatch(r"[a-f0-9]{64}", row["fingerprint"]):
        raise ValueError("Missing/invalid source fingerprint")
    source = json.loads(row.get(column, ""))
    if not isinstance(source, dict):
        raise ValueError("Original source must be a JSON object")
    canonical(source)
    return source


def adapt_windows(row):
    source = _source(row, "source_json")
    if (type(row.get("event_id")) is not int or row["event_id"] != 1 or
            type(source.get("EventId")) is not int or source["EventId"] != 1):
        raise ValueError("Only stored Sysmon Event ID 1 is supported")
    stable = {key: value for key, value in source.items() if key != "Warnings"}
    if hashlib.sha256(canonical(stable).encode("utf-8")).hexdigest() != row["fingerprint"]:
        raise ValueError("Windows source fingerprint mismatch")
    host, account = text(source.get("Computer")), text(source.get("User"))
    moment = timestamp(source.get("UtcTime") or source.get("TimeCreated"))
    notices = [] if moment else ["Missing/invalid aware source timestamp; temporal rules ineligible"]
    for key in ("Computer", "User", "Image", "CommandLine", "ParentImage", "Message"):
        if source.get(key) is not None and not isinstance(source[key], str):
            notices.append("Non-string " + key + " retained in original")
    return Event("windows_sysmon", row["id"], row["fingerprint"], moment, host,
                 "windows:" + host.casefold() if host else None, account, None, None, None,
                 text(source.get("Image")), text(source.get("CommandLine")),
                 text(source.get("ParentImage")), text(source.get("Message")), None, source, tuple(notices))


def adapt_linux(row):
    source = _source(row, "original_json")
    cursor = text(source.get("__CURSOR"))
    if not cursor:
        raise ValueError("Original journal cursor missing")
    host, machine, boot = (text(source.get(key)) for key in ("_HOSTNAME", "_MACHINE_ID", "_BOOT_ID"))
    identity = ["linux_journal", *[source.get(key) if isinstance(source.get(key), str) else None
                                 for key in ("_MACHINE_ID", "_HOSTNAME", "_BOOT_ID")], cursor]
    if hashlib.sha256(canonical(identity).encode("utf-8")).hexdigest() != row["fingerprint"]:
        raise ValueError("Linux source fingerprint mismatch")
    moment = None
    raw_time = source.get("__REALTIME_TIMESTAMP")
    if isinstance(raw_time, str) and re.fullmatch(r"[0-9]+", raw_time):
        try:
            moment = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(raw_time))
        except (OverflowError, ValueError):
            pass
    notices = [] if moment else ["Missing/invalid journal timestamp; temporal rules ineligible"]
    for key in ("_HOSTNAME", "_MACHINE_ID", "_BOOT_ID", "_COMM", "SYSLOG_IDENTIFIER", "_SYSTEMD_UNIT", "MESSAGE"):
        if source.get(key) is not None and not isinstance(source[key], str):
            notices.append("Non-string " + key + " retained in original")
    message = text(source.get("MESSAGE"))
    identifiers = {text(source.get(key)) for key in ("_COMM", "SYSLOG_IDENTIFIER")}
    ssh = bool(identifiers & {"sshd", "sshd-session"}) or bool(re.fullmatch(
        r"sshd?(?:@[^/]+)?\.service", text(source.get("_SYSTEMD_UNIT")) or ""))
    account = remote = service = outcome = command = target = None
    match = SSH_RESULT.match(message or "") if ssh else None
    if match:
        outcome = "success" if match[1] == "Accepted" else "failure"
        account, remote, service = match[3], address(match[4]), "ssh"
        if not 1 <= int(match[5]) <= 65535:
            remote = None
        if remote is None:
            notices.append("Malformed SSH source address; remote correlation ineligible")
    else:
        pam = PAM_FAILURE.match(message or "")
        if pam:
            service, outcome = "pam:" + pam[1], "failure"
            user = re.search(r"(?:^|[;\s])user=([^;\s]+)", message)
            rhost = re.search(r"(?:^|[;\s])rhost=([^;\s]+)", message)
            account = user[1] if user else None
            remote = address(rhost[1]) if rhost else None
    if identifiers & {"sudo", "sudo-i"}:
        origin = re.match(r"^\s*([^:\s]+)\s*:\s+", message or "")
        privilege = re.search(r";\s*USER=([^;\s]+)\s*;", message or "")
        executed = re.search(r";\s*COMMAND=(.+)$", message or "")
        if origin and privilege and executed:
            account, target, command = origin[1], privilege[1], executed[1]
    endpoint = "linux:" + ("machine:" + machine if machine else "host:" + host.casefold()) if machine or host else None
    return Event("linux_journal", row["id"], row["fingerprint"], moment, host, endpoint, account,
                 remote, service, outcome, None, command, None, message, target, source, tuple(notices),
                 match[2] if match else None)


def load_events(database, *, since=None, until=None, max_events=100000):
    """Consistent RO snapshot. [since, until); never silently truncate a dataset."""
    if type(max_events) is not int or not 1 <= max_events <= 1000000:
        raise ValueError("max_events must be between 1 and 1000000")
    if (since is not None and since.utcoffset() is None) or (until is not None and until.utcoffset() is None):
        raise ValueError("Time bounds must have explicit timezone offsets")
    if since and until and since >= until:
        raise ValueError("since must precede until")
    stats = dict(rows_read=0, events_loaded=0, invalid_rows=0, filtered_events=0, missing_timestamps=0, events_with_notices=0)
    notices, events = [], []
    with closing(sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=10)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        readers = [(name, reader) for name, reader in (("events", adapt_windows), ("linux_events", adapt_linux)) if name in tables]
        if not readers:
            raise ValueError("Source has neither Phase 1 event table")
        if sum(connection.execute("SELECT COUNT(*) FROM " + table).fetchone()[0] for table, _ in readers) > max_events:
            raise ValueError("Source exceeds max_events; refusing incomplete correlation. Use an isolated bounded dataset or raise the limit")
        for table, reader in readers:
            for raw in connection.execute("SELECT * FROM " + table + " ORDER BY id"):
                stats["rows_read"] += 1
                try:
                    event = reader(dict(raw))
                except (ValueError, TypeError, OverflowError) as exc:
                    stats["invalid_rows"] += 1
                    notices.append({"table": table, "id": raw["id"], "reason": str(exc)})
                    continue
                if event.time is None:
                    stats["missing_timestamps"] += 1
                if event.notices:
                    stats["events_with_notices"] += 1
                if ((since is not None and (event.time is None or event.time < since)) or
                        (until is not None and (event.time is None or event.time >= until))):
                    stats["filtered_events"] += 1
                    continue
                events.append(event)
    stats["events_loaded"] = len(events)
    return events, stats, notices
