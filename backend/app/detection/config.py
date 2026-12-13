"""Strict JSON tuning, scoped suppressions and explicit identity aliases."""

import copy
import fnmatch
import hashlib
import ipaddress
import json
from pathlib import Path

from .catalogue import RULES
from .models import canonical, timestamp


def _strings(value, name):
    if not isinstance(value, list) or any(not isinstance(v, str) or not v.strip() or len(v) > 2048 for v in value):
        raise ValueError(name + " must be a list of nonempty strings")
    return value


def validate(raw=None):
    raw = {} if raw is None else copy.deepcopy(raw)
    if not isinstance(raw, dict) or set(raw) - {"version", "rules", "suppressions", "ssh_policy", "account_aliases"}:
        raise ValueError("Unknown configuration fields or non-object configuration")
    if type(raw.get("version", 1)) is not int or raw.get("version", 1) != 1:
        raise ValueError("Configuration version must be integer 1")
    overrides = raw.get("rules", {})
    if not isinstance(overrides, dict) or set(overrides) - RULES.keys():
        raise ValueError("Unknown rule IDs")
    effective = {}
    for rule_id, spec in RULES.items():
        values = overrides.get(rule_id, {})
        allowed = {"enabled", "score"} | ({"threshold"} if "threshold" in spec else set()) | ({"window_seconds"} if "window_seconds" in spec else set())
        if not isinstance(values, dict) or set(values) - allowed:
            raise ValueError("Unknown tuning fields for " + rule_id)
        value = dict(enabled=True, score=spec["score"])
        value.update({key: spec[key] for key in ("threshold", "window_seconds") if key in spec})
        value.update(values)
        if type(value["enabled"]) is not bool or type(value["score"]) is not int or not 0 <= value["score"] <= 100:
            raise ValueError("Invalid enabled/score setting for " + rule_id)
        if "threshold" in value and (type(value["threshold"]) is not int or not 2 <= value["threshold"] <= 1000):
            raise ValueError("Threshold must be an integer from 2 to 1000")
        if "window_seconds" in value and (type(value["window_seconds"]) is not int or not 1 <= value["window_seconds"] <= 86400):
            raise ValueError("Window must be an integer from 1 to 86400 seconds")
        effective[rule_id] = value
    policy = raw.get("ssh_policy", {})
    if not isinstance(policy, dict) or set(policy) - {"trusted_networks", "denied_networks", "sensitive_accounts"}:
        raise ValueError("Invalid SSH policy")
    policy = dict(trusted_networks=[], denied_networks=[], sensitive_accounts=["root"]) | policy
    for key, values in policy.items():
        _strings(values, "ssh_policy." + key)
        if key.endswith("networks"):
            for value in values:
                ipaddress.ip_network(value, strict=True)
    aliases = raw.get("account_aliases", {})
    if (not isinstance(aliases, dict) or any(not isinstance(k, str) or
            not k.startswith(("windows_sysmon:", "linux_journal:")) or
            not isinstance(v, str) or not v.strip() or len(v) > 256 for k, v in aliases.items())):
        raise ValueError("Account aliases must explicitly map source-prefixed account keys to nonempty identities")
    for key in aliases:
        account = key.split(":", 1)[1]
        if not account.strip() or (key.startswith("windows_sysmon:") and account != account.casefold()):
            raise ValueError("Alias account must be nonempty; Windows account keys must be casefolded")
    suppressions = raw.get("suppressions", [])
    if not isinstance(suppressions, list):
        raise ValueError("Suppressions must be a list")
    for item in suppressions:
        if (not isinstance(item, dict) or set(item) - {"rule_ids", "reason", "expires_at", "hostname", "account", "image", "command_contains"} or
                not isinstance(item.get("reason"), str) or not item["reason"].strip()):
            raise ValueError("Suppression requires a reason and known fields")
        ids = _strings(item.get("rule_ids"), "suppression.rule_ids")
        if not ids or set(ids) - RULES.keys():
            raise ValueError("Suppression requires explicit known rule IDs")
        matchers = set(item) & {"hostname", "account", "image", "command_contains"}
        if not matchers or any(not isinstance(item[k], str) or not item[k].strip() or len(item[k]) > 2048 for k in matchers):
            raise ValueError("Suppression requires nonempty scoped matchers")
        if "expires_at" in item and timestamp(item["expires_at"]) is None:
            raise ValueError("Suppression expiry must have a valid explicit timezone")
    return {"version": 1, "rules": effective, "ssh_policy": policy, "account_aliases": aliases, "suppressions": suppressions}


def load(path=None):
    if path is None:
        return validate()
    with Path(path).open(encoding="utf-8-sig") as stream:
        return validate(json.load(stream))


def digest(config):
    return hashlib.sha256(canonical(config).encode("utf-8")).hexdigest()


def suppression_reason(finding, config, now):
    for item in config["suppressions"]:
        if finding.rule_id not in item["rule_ids"]:
            continue
        if "expires_at" in item and timestamp(item["expires_at"]) <= now:
            continue

        def matches(event):
            for key in ("hostname", "account", "image", "command_contains"):
                if key not in item:
                    continue
                actual = event.command_line if key == "command_contains" else getattr(event, key)
                if actual is None:
                    return False
                expected = item[key]
                if key == "hostname" or event.source == "windows_sysmon":
                    actual, expected = actual.casefold(), expected.casefold()
                if key == "command_contains":
                    if expected not in actual:
                        return False
                elif not fnmatch.fnmatchcase(actual, expected):
                    return False
            return True

        if finding.evidence and all(matches(event) for event in finding.evidence):
            return item["reason"]
    return None
