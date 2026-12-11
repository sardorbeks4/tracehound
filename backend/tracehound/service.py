"""The pipeline: parse -> store -> detect -> correlate -> (on demand) triage."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tracehound.correlate import correlate
from tracehound.detection import Rule, load_rules, run_rules
from tracehound.models import Event, Incident, Source, Triage
from tracehound.parsers import parse
from tracehound.parsers.web import parse_web_log
from tracehound.scenarios import LogFile, benign_noise, get_scenario
from tracehound.store import Store
from tracehound.triage import triage_incident


@dataclass
class IngestResult:
    source: str
    parsed: int
    new: int


class Tracehound:
    def __init__(self, store: Store | None = None, rules: list[Rule] | None = None) -> None:
        self.store = store or Store()
        self.rules = rules if rules is not None else load_rules()

    def parse(self, text: str, source: Source | None = None, host: str | None = None) -> list[Event]:
        if source == Source.WEB or (source is None and host):
            return parse_web_log(text, host=host or "web")
        return parse(text, source)

    def ingest(
        self, text: str, source: Source | None = None, host: str | None = None, *, analyze: bool = True
    ) -> IngestResult:
        events = self.parse(text, source, host)
        new = self.store.add_events(events)
        if analyze:
            self.analyze()
        detected = events[0].source.value if events else (source.value if source else "unknown")
        return IngestResult(source=detected, parsed=len(events), new=new)

    def ingest_files(self, files: list[LogFile]) -> list[IngestResult]:
        results = [self.ingest(f.content, f.source, f.host, analyze=False) for f in files]
        self.analyze()
        return results

    def replay(self, scenario_id: str, *, with_noise: bool = True) -> dict[str, Any]:
        scenario = get_scenario(scenario_id)
        files = scenario.files + (benign_noise() if with_noise else [])
        results = self.ingest_files(files)
        fired = {a.rule_id for a in self.store.alerts()}
        return {
            "scenario": scenario.id,
            "files": [r.__dict__ for r in results],
            "expected_rules": scenario.expected_rules,
            "missing_rules": sorted(set(scenario.expected_rules) - fired),
        }

    def analyze(self) -> None:
        alerts = run_rules(self.store.events(), self.rules)
        self.store.replace_findings(alerts, correlate(alerts))

    def timeline(self, incident: Incident) -> list[dict[str, Any]]:
        alerts = self.store.alerts(incident.alert_ids)
        event_ids = sorted({eid for a in alerts for eid in a.event_ids})
        by_event: dict[str, list[str]] = {}
        for a in alerts:
            for eid in a.event_ids:
                by_event.setdefault(eid, []).append(a.rule_id)
        return [
            {"event": e.model_dump(mode="json"), "rules": by_event.get(e.id, [])}
            for e in self.store.events(ids=event_ids)
        ]

    def triage(self, incident_id: str, *, client: Any = None, force_template: bool = False) -> Triage:
        incident = self.store.incident(incident_id)
        if incident is None:
            raise KeyError(incident_id)
        alerts = self.store.alerts(incident.alert_ids)
        ids = sorted({eid for a in alerts for eid in a.event_ids})
        events = {e.id: e for e in self.store.events(ids=ids)}
        result = triage_incident(incident, alerts, events, client=client, force_template=force_template)
        self.store.save_triage(incident_id, result)
        return result

    def coverage(self) -> list[dict[str, Any]]:
        return [
            {"rule_id": r.id, "title": r.title, "severity": r.severity.value, "type": r.type, **r.attack.model_dump()}
            for r in self.rules
        ]
