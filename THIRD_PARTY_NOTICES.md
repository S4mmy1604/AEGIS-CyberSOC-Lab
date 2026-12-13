# Third-party notices and ownership review

AEGIS CyberSOC Lab ? Automated Event Gathering and Investigation System.
Author identified by the owner: Swayam.

The owner approved MIT for original project code they have rights to license.
[The draft](docs/licensing/MIT-LICENSE-DRAFT.txt) records earlier preparation; root LICENSE is now adopted and does not replace upstream terms.

## MITRE ATT&CK?

The rule catalogue uses MITRE ATT&CK technique identifiers and short labels,
pinned by the existing code to Enterprise v19.0. Technique associations describe
behaviours, not proven compromise, complete defensive coverage or endorsement.
MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.

Source: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
Brand guidance: https://attack.mitre.org/resources/legal-and-branding/

The following upstream licence and copyright designation apply to reproduced
ATT&CK material, separately from any future project-code licence:

> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free
> license to use ATT&CK? for research, development, and commercial purposes.
> Any copy you make for such purposes is authorized provided that you reproduce
> MITRE's copyright designation and this license in any such copy.
>
> ? 2026 The MITRE Corporation. This work is reproduced and distributed with
> the permission of The MITRE Corporation.

The upstream terms also disclaim warranties and do not guarantee complete
coverage of adversary actions. Review the linked terms before reproducing
additional material, logos or full descriptions. No upstream endorsement is implied.

## External runtimes and tools, not vendored project code

| Component | Treatment |
|---|---|
| Python standard library | External runtime; its upstream PSF notices apply to distributed runtime copies |
| SQLite through sqlite3 | Bundled runtime component; no SQLite binaries are distributed here |
| Windows PowerShell and Sysmon | External Microsoft tools; do not redistribute installers or Windows images |
| VirtualBox and guest integration | External lab platform; review Oracle's terms for the actual distribution/components |
| systemd/journalctl and OpenSSH | Existing guest OS tools; not copied into this source repository |
| Git, optional Node.js/browser, Nmap/TCPdump | Engineering/practical tools; not application packages or bundled binaries |

References:
- Python: https://docs.python.org/3/license.html
- SQLite: https://www.sqlite.org/copyright.html
- Sysinternals: https://learn.microsoft.com/en-us/sysinternals/license-terms
- VirtualBox: https://www.virtualbox.org/wiki/Licensing_FAQ

Static assets use local code and system font names; no third-party web font,
CDN script or vendored frontend package was found. Mentioning an installed
system font is not redistribution of that font file.

No incompatible third-party source licence was identified in the audited
candidate/history. That scan does not prove authorship or legal ownership.
Before adopting MIT, the owner must confirm rights to all original contributions
and any employer/course obligations. Future copied code/assets need separate
provenance and licence review. Private evidence is not relicensed by a code licence.

## Reviewed screenshot derivatives

Selected portfolio images contain user-captured application and terminal output,
including Nmap, tcpdump, OpenSSH and operating-system interfaces. Tool names,
trademarks and third-party interface/artwork rights remain with their owners.
The original-code MIT grant does not relicense external tools or their artwork.
No tool executables, private raw logs, packet captures or original screenshots
are bundled. Redaction/provenance context is in the public evidence catalogue.
