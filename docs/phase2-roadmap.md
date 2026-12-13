# Phase 2/3 checkpoint and remaining roadmap

The latest 13 December 2026 user authorization permits isolated Phase 2/3 source
engineering now and explicitly defers Phase 1 live deployment to Phase 6. This
supersedes the earlier roadmap gate requiring live acceptance before source work.
It does not close any pending operational acceptance item.

| Phase | Current checkpoint |
|---|---|
| 1 | Source engineering complete; BUG-006 closed; BUG-001 through BUG-005 live acceptance pending |
| 2 | Modular common-event detections, tuning/suppression, statistics and CLI implemented/tested |
| 3 | Separate alert storage, risk, correlation, evidence, lifecycle, queries and run history implemented/tested |
| 4 | Ready for scoped investigation/case-management source engineering; not implemented |
| 5 | Dashboard/UI/API design and authenticated access not implemented |
| 6 | Consolidated deployment, genuine VM validation and operational sign-off prepared; not executed |

The full suite passes 339 tests, including all original 170. No source/runtime DB
migration, exporter deployment, cursor reset or collector restart occurred.
New source is on `feature/phase2-phase3-detection-alerts`; main/develop retain their
previous checkpoints. No remote publication is authorized or performed.

Next source work: investigation records and alert links, analyst notes, immutable
provenance and source-time timelines. Before a dashboard/API, review access control,
concurrency, redaction and resource bounds. Keep detection explanations visible;
normal sudo, SSH, maintenance and PAM sessions do not establish malicious intent.

See [architecture](architecture.md), [rule catalogue](rule-catalogue.md),
[Phase 2 report](phase2-completion.md), [Phase 3 report](phase3-completion.md),
[practical exercises](practical-exercises.md), [Phase 4 readiness](phase4-readiness.md),
and [Phase 6 validation](phase6-validation.md). Nothing in this roadmap starts jobs,
services, network listeners or attacks.
