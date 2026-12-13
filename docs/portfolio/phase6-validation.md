# Phase 6 laboratory validation summary

Laboratory operational acceptance passed on 14 December 2026 (Australia/Sydney).
Original telemetry, reports, inventories, screenshots and machine identifiers
remain private. This narrative does not substitute for signed source provenance.

- 2,777 source records: 2,374 Windows, 403 Linux; zero duplicate fingerprint groups.
- Four genuine alert rule IDs: WIN-PS-001, LIN-AUTH-001, LIN-AUTH-002, CORR-AUTH-001.
- Genuine encoded PowerShell positive and ordinary PowerShell negative control.
- Two primary SSH password failures followed by success within 13.77 seconds.
- PAM companion records excluded from independent password-attempt counting.
- Exact replay inserted no duplicate alerts; six alerts resolved by the analyst.
- Two cases closed benign_positive; 33 case audit and 20 alert history rows verified.
- Six evidence bookmarks and ten investigation entries preserved.

The review used explicitly configured two-failure/300-second thresholds, not the
higher default thresholds. Ordinary authorised activity is not proof of intrusion.
One historical capability-announcement false positive remains preserved.
An incorrect analyst note was clarified through an additive acceptance document,
without rewriting audit history or reopening cases. Report snapshots intentionally
retain link-time state; current lifecycle verification is separate.

Nmap and tcpdump exercises were operator-performed. Their supplied screenshots have now been inspected and redacted for the [public catalogue](evidence-catalogue.md); raw scan/PCAP artifacts were not supplied. Other rule positives remain synthetic coverage, not additional genuine attacks.
