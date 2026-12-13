"""Pure, modular rule evaluators. Commands are inspected as text, never executed."""

import base64
import binascii
import ipaddress
import ntpath
import re
from collections import defaultdict, deque
from datetime import timedelta

from .catalogue import RULES
from .models import Finding


POWERSHELL = {"powershell.exe", "pwsh.exe"}
ENCODED = re.compile(r"(?i)(?:^|\s)-(?:e|enc|encodedcommand)\s+[\"']?([a-z0-9+/=]+)(?:[\"']?(?:\s|$))")


def executable(value):
    return ntpath.basename(value or "").casefold()


def finding(rule_id, explanation, events, techniques=(), bonus=()):
    spec = RULES[rule_id]
    unique = {event.key: event for event in events}
    return Finding(rule_id, spec["title"], explanation, tuple(unique.values()), tuple(sorted(set(techniques))),
                   (("Rule base score", spec["score"]), *bonus),
                   "correlation" if spec["kind"] == "correlation" else "detection")


def ps_context(command):
    encoded = ENCODED.search(command)
    decoded = None
    if encoded and len(encoded[1]) <= 65536:
        try:
            decoded = base64.b64decode(encoded[1], validate=True).decode("utf-16-le")
        except (ValueError, UnicodeError, binascii.Error):
            pass
    content = (command + " " + (decoded or "")).casefold()
    download = bool(re.search(r"\b(?:downloadstring|downloadfile|invoke-webrequest|iwr|curl|wget)\b", content))
    execute = bool(re.search(r"\b(?:iex|invoke-expression)\b|\[scriptblock\]::create", content))
    evasion = bool(re.search(r"(?:^|\s)-(?:executionpolicy|ep)\s+bypass\b|(?:^|\s)-(?:windowstyle|w)\s+hidden\b", command, re.I))
    return decoded is not None, evasion, download and execute and bool(re.search(r"https?://", content))


def powershell(event, config):
    if event.source != "windows_sysmon" or executable(event.image) not in POWERSHELL or not event.command_line:
        return None
    encoded, evasive, delivery = ps_context(event.command_line)
    if delivery:
        return finding("WIN-PS-001", "PowerShell command contains a URL, download primitive and expression execution. "
                       "Static command evidence does not prove the download or execution succeeded.", [event],
                       ["T1059.001"], [("Download plus expression execution indicators", 30)])
    if encoded and evasive:
        return finding("WIN-PS-001", "A valid UTF-16LE encoded PowerShell command is combined with hidden-window or "
                       "execution-policy bypass flags. Approved automation can match; review decoded intent and context.",
                       [event], ["T1059.001"], [("Encoding combined with an evasion flag", 10)])
    return None


def log_clear(event, config):
    if event.source != "windows_sysmon":
        return None
    image, command = executable(event.image), event.command_line or ""
    if ((image == "wevtutil.exe" and re.search(r"\b(?:cl|clear-log)\s+\S+", command, re.I)) or
            (image in POWERSHELL and re.search(r"\b(?:clear-eventlog|remove-eventlog)\b.{0,120}-logname\b", command, re.I))):
        return finding("WIN-LOG-001", "The observed process command requests Windows event-log clearing/removal. "
                       "This is high-impact behavior requiring context, not proof that logs were cleared.", [event], ["T1685.005"])
    return None


def recovery(event, config):
    if event.source != "windows_sysmon":
        return None
    image, command = executable(event.image), event.command_line or ""
    if ((image == "vssadmin.exe" and re.search(r"\bdelete\s+shadows\b", command, re.I) and
            re.search(r"/all\b", command, re.I) and re.search(r"/quiet\b", command, re.I)) or
            (image == "bcdedit.exe" and re.search(r"/set\b", command, re.I) and re.search(r"\brecoveryenabled\s+no\b", command, re.I))):
        return finding("WIN-RECOVERY-001", "The command requests bulk quiet shadow-copy deletion or disables Windows recovery. "
                       "Verify approved maintenance; process creation alone does not establish successful impact.", [event], ["T1490"])
    return None


def office_shell(event, config):
    if event.source != "windows_sysmon" or executable(event.parent_image) not in {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}:
        return None
    image, command = executable(event.image), event.command_line or ""
    if image not in POWERSHELL | {"cmd.exe"}:
        return None
    _, _, delivery = ps_context(command)
    if ENCODED.search(command) or delivery:
        return finding("WIN-PROC-001", "An Office process is the recorded parent of a command interpreter carrying an "
                       "encoded-command or download/execution indicator. Review macro/add-in authorization.", [event],
                       ["T1059.001" if image in POWERSHELL else "T1059.003"])
    return None


def auth_failure(event, config):
    if event.source == "linux_journal" and event.outcome == "failure":
        return finding("LIN-AUTH-001", "One source authentication-failure record. This informational observation may be an "
                       "ordinary mistyped password; it does not establish brute force or malicious intent.", [event])
    return None


def sudo(event, config):
    if event.source != "linux_journal" or event.target_account not in {"root", "0"} or not event.command_line:
        return None
    command = event.command_line
    techniques = []
    if re.search(r"\b(?:curl|wget)\b.+https?://.+\|\s*(?:/[\w/-]+/)?(?:ba)?sh\b", command):
        techniques.append("T1059.004")
    if re.search(r"\bsystemctl\s+(?:stop|disable|mask)\s+auditd(?:\.service)?\b", command):
        techniques.append("T1685.004")
    if re.search(r"\bchmod\s+(?:[ug]\+s|[2467][0-7]{3})\s+\S+", command):
        techniques.append("T1548.001")
    if techniques:
        return finding("LIN-SUDO-001", "A root-targeted sudo COMMAND field contains remote content piped to a shell, "
                       "auditd stop/disable/mask, or a setuid/setgid permission change. Ordinary sudo is not flagged; "
                       "this observation does not prove sudo-policy exploitation or command success.", [event], techniques)
    return None


def ssh_policy(event, config):
    if event.source != "linux_journal" or event.service != "ssh" or event.outcome != "success" or not event.remote_ip:
        return None
    policy, ip = config["ssh_policy"], ipaddress.ip_address(event.remote_ip)
    denied = any(ip in ipaddress.ip_network(network) for network in policy["denied_networks"])
    outside = (event.account in policy["sensitive_accounts"] and bool(policy["trusted_networks"]) and
               not any(ip in ipaddress.ip_network(network) for network in policy["trusted_networks"]))
    if denied or outside:
        return finding("LIN-SSH-001", "Successful SSH authentication matches an explicitly denied source network or "
                       "a configured sensitive account outside its trusted networks. Review the declared policy; "
                       "successful SSH alone is not suspicious.", [event], ["T1021.004"])
    return None


SINGLE_RULES = {"WIN-PS-001": powershell, "WIN-LOG-001": log_clear, "WIN-RECOVERY-001": recovery,
                "WIN-PROC-001": office_shell, "LIN-AUTH-001": auth_failure,
                "LIN-SUDO-001": sudo, "LIN-SSH-001": ssh_policy}


def auth_key(event):
    if not event.endpoint or not event.account_key or not event.service or event.time is None:
        return None
    if event.service == "ssh":
        return (event.endpoint, event.account_key, "ssh", event.remote_ip) if event.remote_ip else None
    # Do not count PAM sshd companion records alongside the primary sshd result.
    if event.service in {"pam:sudo", "pam:login", "pam:lightdm"}:
        return event.endpoint, event.account_key, event.service, event.remote_ip
    return None


def repeated_failures(events, config):
    rule_id = "LIN-AUTH-002"
    policy, groups = config["rules"][rule_id], defaultdict(deque)
    span = timedelta(seconds=policy["window_seconds"])
    for event in events:
        key = auth_key(event)
        if event.outcome != "failure" or key is None:
            continue
        queue = groups[key]
        while queue and event.time - queue[0].time > span:
            queue.popleft()
        queue.append(event)
        while len(queue) > policy["threshold"]:
            queue.popleft()
        if len(queue) == policy["threshold"]:
            techniques = ["T1110.001"] if event.service == "ssh" and all(item.auth_method == "password" for item in queue) else []
            yield finding(rule_id, f"{len(queue)} distinct failure records for one endpoint/account/service/source "
                          f"within {policy['window_seconds']} seconds. Records are not guaranteed independent attempts; "
                          "PAM sshd companion records are excluded from this sequence rule.", list(queue), techniques)
