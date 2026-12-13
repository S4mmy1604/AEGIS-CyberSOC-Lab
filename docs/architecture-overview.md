# AEGIS architecture overview

Original diagrams derived from the existing implementation. Arrows describe data/workflow, not automatic scheduling.

## VirtualBox laboratory topology

~~~mermaid
flowchart LR
Host[Windows HOST] -->|hosts transfer folders| Share[Completed-file shares]
Win[Windows VM] --> Share
Kali[Kali VM] --> Share
Share --> Collector[Host collector]
~~~

## Windows Sysmon ingestion

~~~mermaid
flowchart LR
Sysmon[Sysmon Event ID 1] --> Export[PowerShell exporter]
Export --> Anchor[Local EventRecordID checkpoint]
Export --> JSON[Unique completed JSON]
JSON --> Parser[Windows parser]
~~~

## Linux journald ingestion

~~~mermaid
flowchart LR
Journal[All-accessible journal] --> Filter[SSH sudo PAM selection]
Filter --> Publish[Atomic batch publication]
Publish --> Cursor[Advance local cursor only after success]
Publish --> Linux[Linux normalisation]
~~~

## Parser and collector pipeline

~~~mermaid
flowchart LR
Input[Completed files] --> Stable[Stability check]
Stable --> Route[Source isolation]
Route --> Win[Windows parser]
Route --> Lin[Linux adapter]
Win --> Store[Transactional import]
Lin --> Store
~~~

## SQLite event storage

~~~mermaid
flowchart LR
Store[Import] --> Windows[(events)]
Store --> Linux[(linux_events)]
Store --> Receipts[(Separate batch receipts)]
Windows --> Dedup[Unique source fingerprints]
Linux --> Dedup
~~~

## Detection and correlation

~~~mermaid
flowchart LR
Review[Read-only backup review] --> Common[Verified common events]
Common --> Rules[Modular rules]
Rules --> Correlation[UTC windows and explicit identities]
Correlation --> Alerts[(Separate alert store)]
~~~

## Alert lifecycle and investigation

~~~mermaid
flowchart LR
Open[Open alert] --> Ack[Acknowledged]
Ack --> Resolved[Resolved]
Open --> Case[Link immutable snapshot]
Case --> Finding[Analyst findings]
Finding --> Closed[Classified closed case]
~~~

## Threat hunting and IOC intelligence

~~~mermaid
flowchart LR
Events[Read-only source] --> Hunt[Typed bounded hunting]
Indicators[Local IOC import] --> Match[Local matching]
Events --> Match
Hunt --> Bookmarks[Evidence bookmarks]
Match --> Leads[Investigation leads]
~~~

## Dashboard architecture

~~~mermaid
flowchart LR
Browser[Local browser] --> HTTP[Loopback HTTP and CSRF]
HTTP --> Service[Existing API adapters]
Service --> Source[Read-only evidence]
Service --> Alert[Versioned alert API]
Service --> Case[Audited case API]
~~~

## Private and public evidence boundaries

~~~mermaid
flowchart LR
Original[Private original evidence] --> Sealed[Preserved reports and hashes]
Sealed --> Review[Explicit derivative review]
Review --> Public[Approved redacted public narrative]
Synthetic[Labelled synthetic examples] --> Public
~~~


The lifecycle diagram is a selected workflow, not the complete state machine.
In-progress, false-positive and audited reopening transitions also exist. Case
closure never automatically resolves linked alerts. Fingerprint uniqueness is
enforced during transactional insertion, not a later cleanup operation.
