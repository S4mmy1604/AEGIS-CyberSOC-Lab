"""Parse PowerShell ConvertTo-Json exports of Sysmon process creation events.

Output retains the named Sysmon fields, Computer, Message, EventId and TimeCreated.
Missing/invalid values are None; Warnings describes recoverable problems.
Missing, invalid, conflicting or unsupported event IDs are skipped with a
RuntimeWarning; only confirmed Event ID 1 events are parsed.
"""

import json
import re
import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path


FIELDS = ("Image", "CommandLine", "ParentImage", "ProcessGuid", "ProcessId", "User", "UtcTime")
_PS_DATE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")
_FIELD_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9]*):[ \t]?(.*)$")


def _event_id(event: dict) -> int | None:
    """Validate all supplied aliases rather than silently choosing a conflict."""
    aliases = [key for key in ("EventID", "EventId", "Id") if key in event]
    if not aliases:
        warnings.warn("Skipping event: missing event ID", RuntimeWarning, stacklevel=3)
        return None
    ids = []
    for key in aliases:
        value = event[key]
        if type(value) is int and value >= 0:
            ids.append(value)
        elif isinstance(value, str) and re.fullmatch(r"[0-9]+", value.strip()):
            try:
                ids.append(int(value.strip()))
            except ValueError:
                warnings.warn(f"Skipping event: invalid event ID in {key}", RuntimeWarning, stacklevel=3)
                return None
        else:
            warnings.warn(f"Skipping event: invalid event ID in {key}", RuntimeWarning, stacklevel=3)
            return None
    if len(set(ids)) != 1:
        warnings.warn("Skipping event: conflicting event ID aliases", RuntimeWarning, stacklevel=3)
        return None
    if ids[0] != 1:
        warnings.warn(f"Skipping event: unsupported event ID {ids[0]}", RuntimeWarning, stacklevel=3)
        return None
    return ids[0]


def normalize_timestamp(value: object) -> str | None:
    """Return ISO 8601 UTC, treating timezone-free Sysmon times as UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    value = value.strip()
    try:
        match = _PS_DATE.fullmatch(value)
        if match:
            timestamp = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
                milliseconds=int(match.group(1))
            )
        else:
            timestamp = datetime.fromisoformat(value)
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
        return timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError):
        return None


def parse_event(event: object) -> dict | None:
    """Parse one event; tolerate missing metadata and malformed message fields."""
    if not isinstance(event, dict):
        raise ValueError("Each event must be a JSON object")
    event_id = _event_id(event)
    if event_id is None:
        return None

    warnings = []
    computer = event.get("Computer")
    if computer is not None and not isinstance(computer, str):
        warnings.append("Invalid Computer; expected a string or null")
        computer = None
    result = {field: None for field in FIELDS}
    result.update(EventId=event_id, Computer=computer,
                  TimeCreated=normalize_timestamp(event.get("TimeCreated")),
                  Message=event.get("Message"), Warnings=warnings)
    if result["TimeCreated"] is None:
        warnings.append("Missing or invalid TimeCreated")

    message = event.get("Message")
    if isinstance(message, str):
        # Match whole line labels so colons in paths/commands remain intact.
        for line in message.splitlines():
            match = _FIELD_LINE.match(line)
            if match and match.group(1) in FIELDS:
                field, value = match.groups()
                if result[field] is None:
                    result[field] = value if value.strip() else None
    else:
        warnings.append("Missing or non-string Message")

    for field in FIELDS:
        if result[field] is None:
            warnings.append(f"Missing or empty {field}")
    if result["ProcessId"] is not None:
        raw_pid = result["ProcessId"].strip()
        try:
            # Windows PIDs are unsigned decimal integers.
            result["ProcessId"] = int(raw_pid) if re.fullmatch(r"[0-9]+", raw_pid) else None
        except ValueError:
            result["ProcessId"] = None
        if result["ProcessId"] is None:
            warnings.append("Invalid ProcessId")
    if result["UtcTime"] is not None:
        result["UtcTime"] = normalize_timestamp(result["UtcTime"])
        if result["UtcTime"] is None:
            warnings.append("Invalid UtcTime")
    return result


def parse_events(data: object) -> list[dict]:
    """Accept a single exported event or an array; always return an array."""
    if not isinstance(data, (dict, list)):
        raise ValueError("Input JSON must be an event object or an array of events")
    results = []
    for index, event in enumerate(data if isinstance(data, list) else [data]):
        try:
            parsed = parse_event(event)
        except ValueError as exc:
            raise ValueError(f"Event at index {index}: {exc}") from exc
        if parsed is not None:
            results.append(parsed)
    return results


def load_events(input_path: str | Path) -> list[dict]:
    """Read UTF-8 (with optional BOM) or BOM-marked PowerShell UTF-16 JSON."""
    raw = Path(input_path).read_bytes()
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return parse_events(json.loads(raw.decode(encoding)))
