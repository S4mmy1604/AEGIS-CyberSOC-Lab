# Dependencies and platform prerequisites

AEGIS CyberSOC Lab uses Python's standard library and local HTML/CSS/JavaScript.
No third-party Python runtime package, npm package, frontend build, CDN,
downloaded web font or external reputation API is required.

## Verified development baseline

| Component | Role | Verified scope |
|---|---|---|
| Python 3.12.3 | Host CLIs, SQLite, detection, investigation, dashboard and unittest | Existing recovered interpreter; baseline 472 tests |
| SQLite 3.45.1 | SQLite bundled with that interpreter | Observed local build, not an invented minimum version |
| Git | Local engineering and publication ignore-rule tests | Development tool; not required for ordinary ingestion/detection |
| Windows PowerShell 5.1 | Windows exporter and isolated exporter/task tests | Existing Windows platform component |
| Modern browser | Local dashboard | No extension or frontend package required |

The existing virtual environment contains pip as environment tooling. Pip is
not an application dependency and no pip installation command is needed.
The virtual environment, its executables and account-specific paths stay private.

## Existing lab platform prerequisites

- Windows HOST with the existing runtime store and writable transfer directory.
- Windows VM with Sysmon already generating genuine Event ID 1 telemetry and an
  account authorised to read the Sysmon Operational log and write the share.
- Kali/Linux with systemd journalctl and the existing Python 3 exporter runtime.
  The guest interpreter version was not rechecked in this host-only phase;
  compatibility must be verified before claiming a wider supported version range.
- Existing VirtualBox shared folders and guest integration for this lab's
  transfer mechanism. Other local completed-file delivery is architecturally
  possible, but no alternative deployment is certified here.
- The established Linux exporter account and checkpoint permissions; access
  controls and the journal cursor must not be reset to satisfy a prerequisite.

OpenSSH is needed only for authorised SSH exercises. Nmap and TCPdump belong to
operator-performed network practicals; they are not application dependencies.
Their private ChatGPT evidence archive is unavailable for independent laptop
inspection until the user supplies selected original artifacts separately.
Do not recreate exercises to replace missing evidence.

Node.js is optional for the existing dependency-free JavaScript DOM harness.
A browser such as Chrome was used for previous optional browser exercises;
neither Node nor Chrome is required by the Python test suite or backend.
No optional tool is installed by this phase.

## Installation and licensing boundary

These are prerequisites to document, not permission to install packages, Sysmon,
Guest Additions, SSH services, tools or scheduled tasks. Distribute source only;
do not bundle Python environments, vendor installers, Windows images or VMs.
See [third-party notices](THIRD_PARTY_NOTICES.md). Full portable quickstart and
CI documentation are deferred to Phase 7.3 or its separately approved successor.
