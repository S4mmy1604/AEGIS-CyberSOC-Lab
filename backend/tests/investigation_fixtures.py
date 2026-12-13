"""Phase 4 SYNTHETIC fixtures; all SQLite files are under TemporaryDirectory."""

import tempfile
from pathlib import Path

from backend.app import alert_store, exercise
from backend.app.detection.config import load
from backend.app.detection.engine import run
from backend.app.detection.events import load_events
from backend.app.investigation import store
from backend.app.investigation.evidence import alert_snapshot


class InvestigationFixture:
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.lab = self.root / "synthetic-lab"
        exercise.create(self.lab)
        self.source, self.alerts, self.cases = self.lab / "events.db", self.lab / "alerts.db", self.root / "cases.db"
        self.events, _, _ = load_events(self.source)
        config = load(self.lab / "tuning.json")
        result = run(self.events, config)
        with alert_store.open_store(self.alerts, source=self.source, writable=True) as c:
            identifier = alert_store.start_run(c, self.source, config)
            alert_store.complete_run(c, identifier, result["findings"], result["statistics"])
        self.context = store.open_store(self.cases, writable=True, create=True)
        self.connection = self.context.__enter__()
        self.addCleanup(self.context.__exit__, None, None, None)
        self.case = store.create_case(self.connection, title="SYNTHETIC cross-platform review", owner="synthetic-analyst",
                                      actor="synthetic-analyst", severity="Critical", priority="P1", evidence_label="synthetic")
        self.identifier = self.case["id"]

    def edit(self, **extra):
        return dict(expected_version=store.get_case(self.connection, self.identifier)["version"], actor="synthetic-analyst", note="SYNTHETIC review", **extra)

    def link(self, alert_id=18):
        return store.link_alert(self.connection, self.identifier, alert_snapshot(self.alerts, alert_id), **self.edit())
