"""Clearly SYNTHETIC Phase 2/3 evidence helpers. Never call journals or runtime DB."""

import hashlib
from datetime import datetime, timedelta, timezone

from backend.app.detection.events import adapt_linux, adapt_windows
from backend.app.detection.models import canonical


BASE = datetime(2026, 12, 13, tzinfo=timezone.utc)


def windows_source(seconds=0, **changes):
    return dict({"EventId": 1, "Computer": "SYNTHETIC-WIN", "User": "LAB\\synthetic-alice",
                 "UtcTime": (BASE + timedelta(seconds=seconds)).isoformat(),
                 "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                 "CommandLine": "powershell.exe -NoProfile Get-Date", "ParentImage": r"C:\Windows\explorer.exe",
                 "Message": "SYNTHETIC TEST FIXTURE ONLY", "Warnings": []}, **changes)


def windows(seconds=0, row_id=1, **changes):
    source = windows_source(seconds, **changes)
    return adapt_windows({"id": row_id, "event_id": 1, "source_json": canonical(source),
                          "fingerprint": hashlib.sha256(canonical({k: v for k, v in source.items() if k != "Warnings"}).encode()).hexdigest()})


def linux_source(seconds=0, cursor=None, **changes):
    moment = BASE + timedelta(seconds=seconds)
    epoch = moment - datetime(1970, 1, 1, tzinfo=timezone.utc)
    micros = (epoch.days * 86400 + epoch.seconds) * 1000000 + epoch.microseconds
    return dict({"__CURSOR": cursor or "synthetic-cursor-" + str(seconds), "_HOSTNAME": "SYNTHETIC-KALI",
                 "_MACHINE_ID": "synthetic-machine", "_BOOT_ID": "synthetic-boot",
                 "__REALTIME_TIMESTAMP": str(micros), "SYSLOG_IDENTIFIER": "sshd", "_COMM": "sshd",
                 "_SYSTEMD_UNIT": "ssh.service",
                 "MESSAGE": "Failed password for synthetic-alice from 192.0.2.10 port 54321 ssh2"}, **changes)


def linux(seconds=0, row_id=1, **changes):
    source = linux_source(seconds, **changes)
    identity = ["linux_journal", *[source.get(k) if isinstance(source.get(k), str) else None
                                 for k in ("_MACHINE_ID", "_HOSTNAME", "_BOOT_ID")], source["__CURSOR"]]
    return adapt_linux({"id": row_id, "original_json": canonical(source),
                        "fingerprint": hashlib.sha256(canonical(identity).encode()).hexdigest()})
