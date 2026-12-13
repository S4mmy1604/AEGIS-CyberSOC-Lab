"""Pure offline execution with rule statistics, tuning and explainable suppression."""

import time
from dataclasses import replace
from datetime import datetime, timezone

from . import ENGINE_VERSION
from .catalogue import RULES
from .config import suppression_reason, validate
from .models import canonical
from .rules import SINGLE_RULES, repeated_failures


def run(events, config=None, *, correlate=True, now=None):
    config = validate(config)
    now = now or datetime.now(timezone.utc)
    if now.utcoffset() is None:
        raise ValueError("Execution time must have an explicit timezone")
    started = time.perf_counter()
    unique = {}
    duplicate_events = 0
    for event in events:
        if event.key in unique:
            old = unique[event.key]
            before, after = old.to_dict(), event.to_dict()
            before.pop("record_id"); after.pop("record_id")
            if canonical(before) != canonical(after):
                raise ValueError("Conflicting events for one source fingerprint")
            duplicate_events += 1
        else:
            unique[event.key] = event
    events = sorted(unique.values(), key=lambda e: (e.time is None, e.time or now, e.key))
    stats = {rule_id: dict(enabled=policy["enabled"], evaluated=0, matched=0, suppressed=0, emitted=0)
             for rule_id, policy in config["rules"].items()}
    results, suppressed, seen = [], [], set()

    def accept(candidate):
        if candidate is None:
            return
        rule_id = candidate.rule_id
        stats[rule_id]["matched"] += 1
        base = config["rules"][rule_id]["score"]
        if base != RULES[rule_id]["score"]:
            candidate = replace(candidate, risk_factors=(("Configured rule base score", base), *candidate.risk_factors[1:]))
        reason = suppression_reason(candidate, config, now)
        if reason:
            stats[rule_id]["suppressed"] += 1
            suppressed.append({"rule_id": rule_id, "fingerprint": candidate.fingerprint, "reason": reason})
        elif candidate.fingerprint not in seen:
            seen.add(candidate.fingerprint)
            stats[rule_id]["emitted"] += 1
            results.append(candidate)

    for rule_id, evaluator in SINGLE_RULES.items():
        if not config["rules"][rule_id]["enabled"]:
            continue
        for event in events:
            stats[rule_id]["evaluated"] += 1
            accept(evaluator(event, config))
    if config["rules"]["LIN-AUTH-002"]["enabled"]:
        stats["LIN-AUTH-002"]["evaluated"] = len(events)
        for candidate in repeated_failures(events, config):
            accept(candidate)
    if correlate:
        # Optional Phase 3 layer; Phase 2 rules remain independently usable.
        from .correlation import correlate_events
        for rule_id, candidates in correlate_events(events, tuple(results), config):
            if config["rules"][rule_id]["enabled"]:
                stats[rule_id]["evaluated"] = len(events)
                for candidate in candidates:
                    accept(candidate)
    return {"schema_version": 1, "engine_version": ENGINE_VERSION,
            "findings": sorted(results, key=lambda f: (f.time is None, f.time or now, f.rule_id, f.fingerprint)),
            "suppressed": suppressed,
            "statistics": {"input_events": len(events), "duplicate_input_events": duplicate_events, "correlation_enabled": correlate,
                           "findings": len(results), "suppressed": len(suppressed), "rules": stats,
                           "elapsed_seconds": round(time.perf_counter() - started, 6)}}
