# Publication approval gate

Local source candidate: main at tag v0.1.0-rc.2 after approved fast-forward integration.
Exact commit/file hashes and complete tracked inventory are in the private verification
summary supplied to the owner. No remote or push is authorised by this document.

## Proposed repository

Owner S4mmy1604; name AEGIS-CyberSOC-Lab. Create PRIVATE first, empty (no generated
README/licence), inspect all files and run applicable CI only after budget review.
Private CI may consume included minutes and become paid; no run has been started.
Workflow is manual-only to avoid automatic charges on initial push. Standard public
runners are free under current GitHub terms; larger runners/storage can incur costs.

Description: A Python-based, multi-platform SOC laboratory featuring Windows and
Linux telemetry ingestion, MITRE ATT&CK detection engineering, alert correlation,
threat hunting, incident investigation and an interactive SOC dashboard.

Topics: cybersecurity, soc, siem, detection-engineering, threat-hunting,
incident-response, mitre-attack, sysmon, linux, python, sqlite, security-operations,
blue-team, cybersecurity-portfolio.

## Authentication and commands ? DO NOT EXECUTE BEFORE OWNER APPROVAL

GitHub CLI is unavailable; installed Git Credential Manager can use browser-based
GitHub sign-in. Enter credentials only into the genuine GitHub authentication page,
never into chat or a command. Do not request/export tokens, keys or MFA codes.
From the isolated portfolio worktree, after the owner creates the empty private repo:

~~~powershell
git status --short --branch
git rev-parse main
git remote add origin https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab.git
git push -u origin main
git push origin v0.1.0-rc.2
~~~

Push only explicit reviewed refs. Never --mirror, --all, --force or internal refs.
No commands above were executed. Review private CI account allowances before manual
dispatch. Inspect hosted Windows/Linux results and skips; do not claim success early.
After owner approval of files/results, change visibility manually to public.
Then enable Private Vulnerability Reporting and confirm it is available; it remains
planned until actual configuration. Add a CI badge only when it represents real state.
In the profile, select Customize your pins and choose the approved repository.

## Evidence and remaining decisions

The original SVG and 17 individually reviewed screenshot derivatives are candidate
assets, including 12 README images. Their [catalogue](docs/portfolio/evidence-catalogue.md)
and [checksums](docs/portfolio/publication-images.json) are public; 93 originals and
private mappings remain outside Git. Nmap/tcpdump are screenshot-supported practicals,
not independently verified raw scan/capture artifacts. All final derivatives were
visually reviewed and metadata checked. Current Windows regression: 486 passed,
zero failures/errors/skips, 30.263 seconds; hosted CI remains unexecuted.
Historical commits retain old private-lab address examples; current published guides
use documentation examples. They are not credentials; the owner must inspect this
history disclosure before publication. No history rewrite was performed.

Owner decisions remaining: approve the exact publication commit/inventory, private
repository creation and explicit pushes, private-CI budget, later visibility change,
and the exact reviewed screenshot derivatives in this candidate. Licence and Git identity are already approved.
