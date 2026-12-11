"""Group alerts into incidents.

Alerts are linked when they share an entity value (user, source IP or host)
and are no more than ``max_gap`` apart. Linking is transitive, so a chain like
brute force (IP) -> login (IP, user) -> sudo (user, host) -> cron (host)
becomes one incident.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import timedelta

from tracehound.models import Alert, Incident, Severity

# Values that appear in too many unrelated places to be a useful link.
IGNORED_VALUES = {"root", "system", "administrator", "localhost", "127.0.0.1", "::1", "-"}
TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def _keys(alert: Alert) -> set[str]:
    return {f"{k}:{v.lower()}" for k, v in alert.entities.items() if v and v.lower() not in IGNORED_VALUES}


def correlate(alerts: list[Alert], max_gap: timedelta = timedelta(hours=6)) -> list[Incident]:
    alerts = sorted(alerts, key=lambda a: (a.timestamp, a.id))
    uf = _UnionFind(len(alerts))
    last_seen: dict[str, int] = {}
    for i, alert in enumerate(alerts):
        for key in _keys(alert):
            j = last_seen.get(key)
            if j is not None and alert.timestamp - alerts[j].timestamp <= max_gap:
                uf.union(i, j)
            last_seen[key] = i

    groups: dict[int, list[Alert]] = defaultdict(list)
    for i, alert in enumerate(alerts):
        groups[uf.find(i)].append(alert)
    incidents = [_build(group) for group in groups.values()]
    return sorted(incidents, key=lambda inc: inc.first_seen)


def _build(alerts: list[Alert]) -> Incident:
    entities: dict[str, list[str]] = defaultdict(list)
    for a in alerts:
        for k, v in a.entities.items():
            if v not in entities[k]:
                entities[k].append(v)
    tactics = sorted(
        {a.attack.tactic for a in alerts}, key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else 99
    )
    techniques = sorted({a.attack.technique for a in alerts})
    severity = max((a.severity for a in alerts), key=lambda s: s.rank)
    # A multi-stage chain is worse than its worst single alert.
    if len(tactics) >= 3 and severity != Severity.CRITICAL:
        severity = list(Severity)[severity.rank + 1]

    titles: list[str] = []
    for a in alerts:
        if a.title not in titles:
            titles.append(a.title)
    title = " → ".join(titles[:3]) + (f" (+{len(titles) - 3} more)" if len(titles) > 3 else "")
    ids = sorted(a.id for a in alerts)
    return Incident(
        id="INC-" + hashlib.sha256("|".join(ids).encode()).hexdigest()[:10],
        title=title,
        severity=severity,
        first_seen=alerts[0].timestamp,
        last_seen=alerts[-1].timestamp,
        entities=dict(entities),
        alert_ids=[a.id for a in alerts],
        tactics=tactics,
        techniques=techniques,
    )
