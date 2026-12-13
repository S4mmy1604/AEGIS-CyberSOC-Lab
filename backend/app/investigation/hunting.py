"""Bounded, literal threat hunting over read-only verified Phase 1 snapshots."""

import ipaddress
import re
from urllib.parse import urlsplit

from ..detection.events import load_events
from ..detection.models import timestamp


HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}


def indicator(kind, value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Indicator value must be a nonempty string")
    value = value.strip()
    if kind == "ip":
        return str(ipaddress.ip_address(value))
    if kind == "domain":
        value = value.rstrip(".").encode("idna").decode("ascii").lower()
        if len(value) > 253 or "." not in value or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in value.split(".")):
            raise ValueError("Invalid domain indicator")
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return value
        raise ValueError("An IP address is not a domain indicator")
    if kind == "hash":
        algorithm, separator, raw = value.lower().partition(":")
        if not separator:
            raw = algorithm
            algorithm = next((name for name, size in HASH_LENGTHS.items() if len(raw) == size), "")
        if algorithm not in HASH_LENGTHS or not re.fullmatch("[a-f0-9]{" + str(HASH_LENGTHS[algorithm]) + "}", raw):
            raise ValueError("Hash must be MD5, SHA1 or SHA256 hexadecimal, optionally prefixed by algorithm:")
        return algorithm + ":" + raw
    raise ValueError("Indicator type must be ip, domain or hash")


def entities(event):
    """Text observations, never DNS resolution or proof of network contact."""
    ips = {event.remote_ip} if event.remote_ip else set()
    domains, hashes = set(), set()
    content = "\n".join(value for value in (event.command_line, event.message) if value)
    for url in re.findall(r"https?://[^\s\"'<>]+", content, re.I):
        try:
            host = urlsplit(url).hostname
            if host:
                try:
                    ips.add(indicator("ip", host))
                except ValueError:
                    domains.add(indicator("domain", host))
        except ValueError:
            pass
    for token in re.findall(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.])|(?<!\w)[a-fA-F0-9]*:[a-fA-F0-9:]+(?!\w)", content):
        try:
            ips.add(indicator("ip", token))
        except ValueError:
            pass
    for token in re.findall(r"(?<![\w.@-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}(?![\w.-])", content):
        try:
            domains.add(indicator("domain", token))
        except ValueError:
            pass
    for value in (event.hostname,):
        if value:
            try:
                domains.add(indicator("domain", value))
            except ValueError:
                pass
    hash_text = content + "\n" + str(event.original.get("Hashes", ""))
    for algorithm, raw in re.findall(r"\b(MD5|SHA1|SHA256)=([a-fA-F0-9]+)\b", hash_text, re.I):
        try:
            hashes.add(indicator("hash", algorithm + ":" + raw))
        except ValueError:
            pass
    return {"ip": ips, "domain": domains, "hash": hashes}


def bounds(since=None, until=None):
    values = [timestamp(value) if value is not None else None for value in (since, until)]
    if any(raw is not None and parsed is None for raw, parsed in zip((since, until), values)):
        raise ValueError("Time filters require ISO 8601 with an explicit offset")
    if all(values) and values[0] >= values[1]:
        raise ValueError("since must precede until")
    return values


def page(limit, offset):
    if type(limit) is not int or not 1 <= limit <= 1000 or type(offset) is not int or not 0 <= offset <= 2**63-1:
        raise ValueError("limit must be 1..1000 and offset a nonnegative SQLite integer")


def search(database, *, source=None, endpoint=None, account=None, ip=None, process=None,
           command_line=None, hash=None, fingerprint=None, event_type=None, since=None, until=None,
           limit=100, offset=0, max_events=100000):
    page(limit, offset)
    filters = locals().copy()
    for key in ("source", "endpoint", "account", "process", "command_line", "fingerprint", "event_type"):
        if filters[key] is not None and (not isinstance(filters[key], str) or not filters[key].strip()):
            raise ValueError("Search filters must be nonempty strings")
    if source is not None and source not in ("windows_sysmon", "linux_journal"):
        raise ValueError("Unknown event source")
    if event_type is not None and event_type not in ("process_creation", "auth_failure", "auth_success", "sudo_command", "journal_record"):
        raise ValueError("Unknown event type")
    ip_value = indicator("ip", ip) if ip is not None else None
    hash_value = indicator("hash", hash) if hash is not None else None
    events, stats, notices = load_events(database, since=bounds(since, until)[0], until=bounds(since, until)[1], max_events=max_events)
    if stats["invalid_rows"]:
        raise ValueError("Invalid source evidence; no partial hunt: " + str(notices[:5]))
    matches = []
    for event in events:
        kind = ("process_creation" if event.source == "windows_sysmon" else
                "auth_" + event.outcome if event.outcome else "sudo_command" if event.command_line else "journal_record")
        if source and event.source != source or event_type and kind != event_type:
            continue
        if endpoint and endpoint.casefold() not in {(event.endpoint or "").casefold(), (event.hostname or "").casefold()}:
            continue
        if account and (event.account.casefold() if event.account and event.source == "windows_sysmon" else event.account) != (account.casefold() if event.source == "windows_sysmon" else account):
            continue
        if process:
            names = [event.image] if event.source == "windows_sysmon" else [event.original.get(key) for key in ("_EXE", "_COMM")]
            names = [value for value in names if isinstance(value, str)]
            needle = process.casefold() if event.source == "windows_sysmon" else process
            if not any(needle in (value.casefold() if event.source == "windows_sysmon" else value) for value in names):
                continue
        if command_line and command_line not in (event.command_line or ""):
            continue
        if fingerprint and event.fingerprint != fingerprint:
            continue
        extracted = entities(event) if ip_value or hash_value else None
        if ip_value and ip_value not in extracted["ip"] or hash_value and hash_value not in extracted["hash"]:
            continue
        matches.append(dict(event.to_dict(), event_type=kind))
    matches.sort(key=lambda e: (e["time"] is None, e["time"] or "", e["source"], e["fingerprint"]))
    return {"schema_version": 1, "total": len(matches), "limit": limit, "offset": offset,
            "events": matches[offset:offset+limit], "statistics": stats}
