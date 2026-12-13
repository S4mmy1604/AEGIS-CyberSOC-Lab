"""Portable event, finding and explainable risk contracts (schema version 1)."""

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from .catalogue import ATTACK_RELEASE


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def timestamp(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(timezone.utc) if parsed.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def utc(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z") if value else None


SEVERITIES = ("Informational", "Low", "Medium", "High", "Critical")


def severity(score):
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Risk score must be an integer between 0 and 100")
    return SEVERITIES[sum(score >= floor for floor in (10, 30, 60, 85))]


@dataclass(frozen=True)
class Event:
    source: str
    record_id: int
    fingerprint: str
    time: datetime | None
    hostname: str | None
    endpoint: str | None
    account: str | None
    remote_ip: str | None
    service: str | None
    outcome: str | None
    image: str | None
    command_line: str | None
    parent_image: str | None
    message: str | None
    target_account: str | None
    original: dict
    notices: tuple = ()
    auth_method: str | None = None

    @property
    def key(self):
        return self.source + ":" + self.fingerprint

    @property
    def account_key(self):
        if self.account is None:
            return None
        return self.source + ":" + (self.account.casefold() if self.source == "windows_sysmon" else self.account)

    def to_dict(self):
        data = asdict(self)
        data["time"] = utc(self.time)
        data["notices"] = list(self.notices)
        return data


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    explanation: str
    evidence: tuple[Event, ...]
    techniques: tuple[str, ...]
    risk_factors: tuple[tuple[str, int], ...]
    kind: str = "detection"
    rule_version: int = 1

    @property
    def score(self):
        return max(0, min(100, sum(points for _, points in self.risk_factors)))

    @property
    def severity(self):
        return severity(self.score)

    @property
    def time(self):
        known = [event.time for event in self.evidence if event.time is not None]
        return max(known) if known else None

    @property
    def fingerprint(self):
        identity = [1, self.rule_id, self.rule_version, sorted({e.key for e in self.evidence})]
        return hashlib.sha256(canonical(identity).encode("utf-8")).hexdigest()

    def to_dict(self):
        return {"schema_version": 1, "attack_release": ATTACK_RELEASE, "fingerprint": self.fingerprint, "rule_id": self.rule_id,
                "rule_version": self.rule_version, "kind": self.kind, "title": self.title,
                "explanation": self.explanation, "timestamp_utc": utc(self.time),
                "score": self.score, "severity": self.severity, "techniques": list(self.techniques),
                "risk_factors": [{"reason": reason, "points": points} for reason, points in self.risk_factors],
                "evidence": [event.to_dict() for event in sorted(self.evidence, key=lambda e: e.key)]}
