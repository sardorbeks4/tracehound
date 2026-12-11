"""Detection engine.

Rules are YAML files (see ``tracehound/rules``). Four rule types are supported:

``single``     one matching event raises an alert
``threshold``  at least N matching events per group inside a time window
``sequence``   ordered steps per group inside a time window, each with a min count
``new_value``  a field value never seen before for a group that has a baseline

Matching events for the same rule and group that arrive within ``suppress``
of an open alert are folded into that alert instead of raising a new one.
"""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from tracehound.models import Alert, Attack, Event, Severity

RULES_DIR = Path(__file__).parent / "rules"
DURATION = re.compile(r"^(\d+)([smhd])$")
UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
OPERATORS = {"eq", "in", "contains", "regex", "startswith", "endswith", "exists", "gte", "lte"}


class RuleError(ValueError):
    pass


def parse_duration(value: str | int) -> timedelta:
    if isinstance(value, int):
        return timedelta(seconds=value)
    m = DURATION.match(value.strip())
    if not m:
        raise RuleError(f"bad duration {value!r}; use e.g. 30s, 5m, 2h, 1d")
    return timedelta(**{UNITS[m[2]]: int(m[1])})


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: Any

    def test(self, event: Event) -> bool:
        actual = event.get(self.field)
        if self.op == "exists":
            return (actual not in (None, "")) == bool(self.value)
        if actual is None:
            return False
        if self.op in ("gte", "lte"):
            try:
                a, b = float(actual), float(self.value)
            except (TypeError, ValueError):
                return False
            return a >= b if self.op == "gte" else a <= b
        text = str(actual).lower()
        values = self.value if isinstance(self.value, list) else [self.value]
        if self.op == "regex":
            return any(_regex(str(v)).search(str(actual)) for v in values)
        lowered = [str(v).lower() for v in values]
        match self.op:
            case "eq" | "in":
                return text in lowered
            case "contains":
                return any(v in text for v in lowered)
            case "startswith":
                return any(text.startswith(v) for v in lowered)
            case "endswith":
                return any(text.endswith(v) for v in lowered)
        return False


@lru_cache(maxsize=512)
def _regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


@dataclass(frozen=True)
class Matcher:
    """All conditions must hold. A list of matchers in YAML means any-of."""

    conditions: tuple[Condition, ...]

    @classmethod
    def from_spec(cls, spec: dict[str, Any]) -> Matcher:
        conditions = []
        for key, value in spec.items():
            name, _, op = key.partition("|")
            op = op or ("in" if isinstance(value, list) else "eq")
            if op not in OPERATORS:
                raise RuleError(f"unknown operator {op!r} in {key!r}")
            if op == "regex":
                for v in value if isinstance(value, list) else [value]:
                    _regex(str(v))  # fail fast on a bad pattern
            conditions.append(Condition(name, op, value))
        return cls(tuple(conditions))

    def test(self, event: Event) -> bool:
        return all(c.test(event) for c in self.conditions)


def _matchers(spec: dict | list) -> tuple[Matcher, ...]:
    specs = spec if isinstance(spec, list) else [spec]
    return tuple(Matcher.from_spec(s) for s in specs)


def _any(matchers: tuple[Matcher, ...], event: Event) -> bool:
    return any(m.test(event) for m in matchers)


@dataclass
class Step:
    matchers: tuple[Matcher, ...]
    min_count: int = 1


@dataclass
class Rule:
    id: str
    title: str
    description: str
    severity: Severity
    attack: Attack
    type: str
    match: tuple[Matcher, ...] = ()
    group_by: tuple[str, ...] = ()
    threshold: int = 1
    window: timedelta = timedelta(minutes=5)
    suppress: timedelta = timedelta(minutes=30)
    steps: list[Step] = field(default_factory=list)
    new_value_field: str | None = None
    entities: tuple[str, ...] = ("user", "src_ip", "host")

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Rule:
        try:
            rule_type = d["type"]
            if rule_type not in ("single", "threshold", "sequence", "new_value"):
                raise RuleError(f"{d.get('id')}: unknown type {rule_type!r}")
            rule = cls(
                id=d["id"],
                title=d["title"],
                description=d.get("description", "").strip(),
                severity=Severity(d["severity"]),
                attack=Attack(**d["attack"]),
                type=rule_type,
                match=_matchers(d["match"]) if "match" in d else (),
                group_by=tuple(d.get("group_by", ())),
                threshold=int(d.get("threshold", 1)),
                window=parse_duration(d.get("window", "5m")),
                suppress=parse_duration(d.get("suppress", "30m")),
                steps=[Step(_matchers(s["match"]), int(s.get("min_count", 1))) for s in d.get("steps", [])],
                new_value_field=d.get("field"),
                entities=tuple(d.get("entities", ("user", "src_ip", "host"))),
            )
        except KeyError as exc:
            raise RuleError(f"{d.get('id', '?')}: missing key {exc}") from exc
        if rule.type == "sequence" and len(rule.steps) < 2:
            raise RuleError(f"{rule.id}: a sequence needs at least two steps")
        if rule.type != "sequence" and not rule.match:
            raise RuleError(f"{rule.id}: 'match' is required")
        if rule.type == "new_value" and not (rule.new_value_field and rule.group_by):
            raise RuleError(f"{rule.id}: new_value needs 'field' and 'group_by'")
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", rule.attack.technique):
            raise RuleError(f"{rule.id}: bad ATT&CK technique id {rule.attack.technique!r}")
        return rule

    def group_key(self, event: Event) -> tuple | None:
        key = tuple(event.get(g) for g in self.group_by)
        return None if any(k in (None, "") for k in key) else key


def load_rules(directory: Path = RULES_DIR) -> list[Rule]:
    rules = []
    for path in sorted(directory.glob("*.yml")):
        rules.append(Rule.from_dict(yaml.safe_load(path.read_text())))
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise RuleError("duplicate rule ids")
    return rules


def _alert_id(rule: Rule, first_event: Event) -> str:
    return "A-" + hashlib.sha256(f"{rule.id}|{first_event.id}".encode()).hexdigest()[:12]


class _AlertSink:
    """Collects alerts and folds repeats inside the suppression window."""

    def __init__(self) -> None:
        self.alerts: list[Alert] = []
        self._open: dict[tuple, Alert] = {}

    def emit(self, rule: Rule, group: tuple, events: list[Event]) -> None:
        last = events[-1]
        key = (rule.id, group)
        existing = self._open.get(key)
        if existing and last.timestamp - existing.timestamp <= rule.suppress:
            seen = set(existing.event_ids)
            existing.event_ids.extend(e.id for e in events if e.id not in seen)
            existing.timestamp = last.timestamp
            return
        entities: dict[str, str] = {}
        for name in rule.entities:
            # Prefer the latest event that carries the entity.
            for ev in reversed(events):
                value = ev.get(name)
                if value:
                    entities[name] = str(value)
                    break
        alert = Alert(
            id=_alert_id(rule, events[0]),
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            attack=rule.attack,
            timestamp=last.timestamp,
            entities=entities,
            event_ids=[e.id for e in events],
            description=rule.description,
        )
        self.alerts.append(alert)
        self._open[key] = alert


def run_rules(events: list[Event], rules: list[Rule]) -> list[Alert]:
    ordered = sorted(events, key=lambda e: (e.timestamp, e.id))
    sink = _AlertSink()
    for rule in rules:
        runner = {
            "single": _run_single,
            "threshold": _run_threshold,
            "sequence": _run_sequence,
            "new_value": _run_new_value,
        }[rule.type]
        runner(rule, ordered, sink)
    return sorted(sink.alerts, key=lambda a: (a.timestamp, a.id))


def _run_single(rule: Rule, events: list[Event], sink: _AlertSink) -> None:
    for ev in events:
        if _any(rule.match, ev):
            sink.emit(rule, rule.group_key(ev) or (), [ev])


def _run_threshold(rule: Rule, events: list[Event], sink: _AlertSink) -> None:
    windows: dict[tuple, deque[Event]] = defaultdict(deque)
    fired_at: dict[tuple, datetime] = {}
    for ev in events:
        if not _any(rule.match, ev):
            continue
        group = rule.group_key(ev) if rule.group_by else ()
        if group is None:
            continue
        # Once a group has fired, later matches inside the suppression window
        # extend that alert, so the evidence count stays accurate.
        if group in fired_at and ev.timestamp - fired_at[group] <= rule.suppress:
            sink.emit(rule, group, [ev])
            fired_at[group] = ev.timestamp
            continue
        win = windows[group]
        win.append(ev)
        while win and ev.timestamp - win[0].timestamp > rule.window:
            win.popleft()
        if len(win) >= rule.threshold:
            sink.emit(rule, group, list(win))
            fired_at[group] = ev.timestamp
            win.clear()


@dataclass
class _SeqState:
    step: int = 0
    count: int = 0
    start: datetime | None = None
    events: list[Event] = field(default_factory=list)


def _run_sequence(rule: Rule, events: list[Event], sink: _AlertSink) -> None:
    states: dict[tuple, _SeqState] = defaultdict(_SeqState)
    last = len(rule.steps) - 1
    for ev in events:
        group = rule.group_key(ev) if rule.group_by else ()
        if group is None:
            continue
        st = states[group]
        if st.start and ev.timestamp - st.start > rule.window:
            st = states[group] = _SeqState()
        cur = st.step
        can_advance = cur < last and st.count >= rule.steps[cur].min_count and _any(rule.steps[cur + 1].matchers, ev)
        if can_advance:
            st.step, st.count = cur + 1, 1
        elif _any(rule.steps[cur].matchers, ev):
            st.count += 1
        else:
            continue
        st.events.append(ev)
        st.start = st.start or ev.timestamp
        if st.step == last and st.count >= rule.steps[last].min_count:
            sink.emit(rule, group, st.events)
            states[group] = _SeqState()


def _run_new_value(rule: Rule, events: list[Event], sink: _AlertSink) -> None:
    seen: dict[tuple, set[str]] = {}
    assert rule.new_value_field
    for ev in events:
        if not _any(rule.match, ev):
            continue
        group = rule.group_key(ev)
        value = ev.get(rule.new_value_field)
        if group is None or value in (None, ""):
            continue
        known = seen.get(group)
        if known is None:
            seen[group] = {str(value)}  # first sighting becomes the baseline
            continue
        if str(value) not in known:
            known.add(str(value))
            sink.emit(rule, group + (str(value),), [ev])
