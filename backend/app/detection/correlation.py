"""Deterministic source-time correlation; unknown identity/time is never guessed."""

from collections import defaultdict, deque
from datetime import timedelta

from .rules import auth_key, finding


def failure_then_success(events, config):
    rule_id = "CORR-AUTH-001"
    policy, failures = config["rules"][rule_id], defaultdict(deque)
    span = timedelta(seconds=policy["window_seconds"])
    for event in events:
        key = auth_key(event)
        if key is None or event.service != "ssh":
            continue
        queue = failures[key]
        while queue and event.time - queue[0].time > span:
            queue.popleft()
        if event.outcome == "failure":
            queue.append(event)
            while len(queue) > policy["threshold"]:
                queue.popleft()
        elif event.outcome == "success":
            preceding = [item for item in queue if item.time < event.time]
            if len(preceding) >= policy["threshold"]:
                techniques = ["T1021.004"]
                if all(item.auth_method == "password" for item in preceding):
                    techniques.append("T1110.001")
                yield finding(rule_id, f"{len(preceding)} primary SSH failures strictly precede a successful SSH "
                              f"authentication for the same endpoint/account/source IP within {policy['window_seconds']} "
                              "seconds. This can reflect a user correcting credentials; verify ownership and intent. "
                              "PAM session-open messages do not count as authentication success.", [*preceding, event],
                              techniques)
            # One completed sequence per success; don't reuse failures for later successes.
            queue.clear()


def account_identity(event, config):
    key = event.account_key
    if key is None:
        return None
    alias = config["account_aliases"].get(key)
    return "explicit-alias:" + alias if alias else key


def context(candidate, config):
    if candidate.kind != "detection" or candidate.score < 30 or not candidate.evidence:
        return None
    endpoints = {event.endpoint for event in candidate.evidence}
    accounts = {account_identity(event, config) for event in candidate.evidence}
    if (len(endpoints) != 1 or None in endpoints or len(accounts) != 1 or None in accounts or
            any(event.time is None for event in candidate.evidence)):
        return None
    return next(iter(endpoints)), next(iter(accounts))


def pair_finding(rule_id, first, second, config):
    evidence = {event.key: event for candidate in (first, second) for event in candidate.evidence}
    if len(evidence) < 2:
        return None
    moments = [event.time for event in evidence.values()]
    if any(moment is None for moment in moments):
        return None
    window = config["rules"][rule_id]["window_seconds"]
    if max(moments) - min(moments) > timedelta(seconds=window):
        return None
    techniques = set(first.techniques) | set(second.techniques)
    bonus = [("Higher-risk contributing behavior", max(0, max(first.score, second.score) - 60)),
             ("Two independently evidenced suspicious behaviors", 10)]
    explanation = (f"Rules {first.rule_id} and {second.rule_id} link distinct source events within {window} seconds. "
                   + ("Endpoint and account identities match. " if rule_id == "CORR-ENDPOINT-001" else
                      "The account identity matches across distinct endpoints; cross-source aliases must be explicitly configured. ")
                   + "This prioritizes investigation and does not establish compromise or lateral movement.")
    return finding(rule_id, explanation, list(evidence.values()), techniques, bonus)


def related_activity(base_findings, config, *, across_endpoints=False):
    rule_id = "CORR-ACCOUNT-001" if across_endpoints else "CORR-ENDPOINT-001"
    groups = defaultdict(dict)
    # Only base detections contribute. Correlation findings never amplify each other.
    ordered = sorted(base_findings, key=lambda f: (f.time is None, f.time, f.rule_id, f.fingerprint))
    for candidate in ordered:
        identity = context(candidate, config)
        if identity is None:
            continue
        endpoint, account = identity
        group = groups[account if across_endpoints else (endpoint, account)]
        # One latest representative per endpoint/rule avoids quadratic all-pairs output.
        for key in list(group):
            if candidate.time - group[key].time > timedelta(seconds=config["rules"][rule_id]["window_seconds"]):
                del group[key]
        partners = sorted(group.values(), key=lambda f: (f.time, f.rule_id, f.fingerprint), reverse=True)
        for partner in partners:
            other = context(partner, config)
            if (across_endpoints and other[0] == endpoint) or (not across_endpoints and partner.rule_id == candidate.rule_id):
                continue
            # The same event triggering two rules is not an independent sequence.
            if {event.key for event in candidate.evidence} == {event.key for event in partner.evidence}:
                continue
            linked = pair_finding(rule_id, partner, candidate, config)
            if linked:
                yield linked
                break
        group[endpoint if across_endpoints else candidate.rule_id] = candidate


def correlate_events(events, base_findings, config):
    yield "CORR-AUTH-001", failure_then_success(events, config)
    yield "CORR-ENDPOINT-001", related_activity(base_findings, config)
    yield "CORR-ACCOUNT-001", related_activity(base_findings, config, across_endpoints=True)
