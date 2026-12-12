"""Shared standard-library journal validation/filtering. Copy with the exporter."""

import json
import re
import warnings
from datetime import datetime, timedelta, timezone


FILTER_VERSION = 1

# Recognize PAM operation syntax rather than mentions of PAM as a capability,
# package or documentation topic. Journal MESSAGE normally omits syslog headers.
_PAM_MODULE_EVENT = re.compile(
    r"^\s*pam_[a-z0-9_]+\([^()\s:]+:(?:auth|account|password|session)\)\s*:\s*\S",
    re.IGNORECASE)
_PAM_TEXT_EVENT = re.compile(
    r"^\s*PAM(?:\s*:\s*|\s+)"
    r"(?:authentication\s+(?:failure|failed|error|success(?:ful)?|succeeded)\b"
    r"|session\s+(?:opened|closed)\b|account\s+(?:expired|locked|disabled|denied)\b"
    r"|user\s+(?:unknown|not\s+known)\b|permission\s+denied\b"
    r"|pam_(?:authenticate|acct_mgmt|setcred|open_session|close_session|chauthtok)\(\)\s*:\s*\S)",
    re.IGNORECASE)
_PAM_KEYRING_EVENT = re.compile(
    r"^\s*gkr-pam:\s*(?:unlocked login keyring|stashed password to try later in open session"
    r"|unable to locate daemon control file)\b", re.IGNORECASE)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":"))


def text(record, key):
    value = record.get(key)
    return value if isinstance(value, str) else None


def validate_record(record):
    if not isinstance(record, dict):
        raise ValueError("Journal record must be an object")
    cursor = text(record, "__CURSOR")
    if not cursor or not cursor.strip():
        raise ValueError("Journal record requires a nonempty string __CURSOR")
    canonical(record)  # Reject non-JSON values/NaN; retain every source field.


def category(record):
    """Classify a selected record, independent of its position in the journal.

    sudo's _COMM is sufficient even when SYSLOG_IDENTIFIER is missing and its
    unit is a session scope. SSH units still require an auth/session message;
    merely belonging to ssh.service does not qualify a service announcement.
    """
    message = text(record, "MESSAGE") or ""
    identifiers = {(text(record, key) or "").lower() for key in ("SYSLOG_IDENTIFIER", "_COMM")}
    if identifiers & {"sudo", "sudo-i"}:
        return "sudo"
    if any(pattern.search(message) for pattern in
           (_PAM_MODULE_EVENT, _PAM_TEXT_EVENT, _PAM_KEYRING_EVENT)):
        return "pam"
    unit = text(record, "_SYSTEMD_UNIT") or ""
    ssh_source = bool(identifiers & {"sshd", "sshd-session"}) or bool(
        re.fullmatch(r"sshd?(?:@[^/]+)?\.service", unit))
    if ssh_source and re.search(
            r"accepted |failed |invalid user|authenticat|session |preauth|publickey|password|"
            r"disconnect|connection (?:closed|reset|from)", message, re.IGNORECASE):
        return "ssh"
    return None


def selection_summary(records):
    """Content-free diagnostic counts; never change records or cursor state."""
    counts = {"sudo": 0, "pam": 0, "ssh": 0}
    sources = {"_COMM=sudo": 0, "SYSLOG_IDENTIFIER=sudo": 0, "_SYSTEMD_UNIT=ssh.service": 0}
    for record in records:
        validate_record(record)
        selected = category(record)
        if selected is not None:
            counts[selected] += 1
        for label in sources:
            key, expected = label.split("=", 1)
            if text(record, key) == expected:
                sources[label] += 1
    matched = sum(counts.values())
    return {"scanned": len(records), "matched": matched,
            "unrelated": len(records) - matched, "categories": counts, "source_fields": sources}


def normalize_record(record):
    validate_record(record)
    event_category = category(record)
    if event_category is None:
        raise ValueError("Record is outside the Linux authentication filter")
    timestamp = None
    notices = []
    raw_time = text(record, "__REALTIME_TIMESTAMP")
    if raw_time and re.fullmatch(r"[0-9]+", raw_time):
        try:
            timestamp = (datetime(1970, 1, 1, tzinfo=timezone.utc) +
                         timedelta(microseconds=int(raw_time))).isoformat(timespec="microseconds").replace("+00:00", "Z")
        except (ValueError, OverflowError):
            pass
    if timestamp is None:
        notices.append("Missing or invalid __REALTIME_TIMESTAMP")
    for key in ("_HOSTNAME", "_BOOT_ID", "_MACHINE_ID", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER", "MESSAGE"):
        if record.get(key) is not None and not isinstance(record[key], str):
            notices.append(f"Non-string {key} retained in original_json")
    return {
        "event_source": "linux_journal", "hostname": text(record, "_HOSTNAME"),
        "timestamp_utc": timestamp, "category": event_category,
        "message": text(record, "MESSAGE"), "journal_cursor": record["__CURSOR"],
        "machine_id": text(record, "_MACHINE_ID"), "boot_id": text(record, "_BOOT_ID"),
        "systemd_unit": text(record, "_SYSTEMD_UNIT"),
        "syslog_identifier": text(record, "SYSLOG_IDENTIFIER"),
        "original_json": record, "warnings": notices,
    }


def parse_batch(data):
    if (not isinstance(data, dict) or data.get("event_source") != "linux_journal" or
            type(data.get("schema_version")) is not int or data["schema_version"] != 1 or
            type(data.get("filter_version")) is not int or data["filter_version"] != FILTER_VERSION or
            not isinstance(data.get("records"), list)):
        raise ValueError("Expected version-1 linux_journal batch envelope")
    events = []
    for index, record in enumerate(data["records"]):
        validate_record(record)  # Malformed records still reject the batch.
        if category(record) is None:
            # Legacy version-1 batches may contain the old +PAM false positive.
            # Preserve their raw files, without blocking genuine records or
            # rewriting any historical event already stored under the old rule.
            warnings.warn(f"Skipping non-authentication journal record at index {index}",
                          RuntimeWarning, stacklevel=2)
            continue
        events.append(normalize_record(record))
    return events
