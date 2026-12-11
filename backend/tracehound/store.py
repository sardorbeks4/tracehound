"""SQLite persistence. Events are stored once; alerts and incidents are derived."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from tracehound.models import Alert, Event, Incident, Triage

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, source TEXT NOT NULL, action TEXT NOT NULL,
    host TEXT, user TEXT, src_ip TEXT, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, ts TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, ts TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS triage (incident_id TEXT PRIMARY KEY, data TEXT NOT NULL);
"""


class Store:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._lock = threading.RLock()
        with self._lock:
            self._db.executescript(SCHEMA)

    # events --------------------------------------------------------------
    def add_events(self, events: list[Event]) -> int:
        with self._lock, self._db:
            before = self._db.total_changes
            self._db.executemany(
                "INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?)",
                [
                    (
                        e.id,
                        e.timestamp.isoformat(),
                        e.source.value,
                        e.action,
                        e.host,
                        e.user,
                        e.src_ip,
                        e.model_dump_json(),
                    )
                    for e in events
                ],
            )
            return self._db.total_changes - before

    def events(
        self, *, ids: list[str] | None = None, source: str | None = None, limit: int | None = None, offset: int = 0
    ) -> list[Event]:
        sql, args = "SELECT data FROM events", []
        clauses = []
        if ids is not None:
            if not ids:
                return []
            clauses.append(f"id IN ({','.join('?' * len(ids))})")
            args += ids
        if source:
            clauses.append("source = ?")
            args.append(source)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY ts, id"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            args += [limit, offset]
        with self._lock:
            return [Event.model_validate_json(r[0]) for r in self._db.execute(sql, args)]

    def count_events(self) -> dict[str, int]:
        with self._lock:
            return dict(self._db.execute("SELECT source, COUNT(*) FROM events GROUP BY source").fetchall())

    # derived -------------------------------------------------------------
    def replace_findings(self, alerts: list[Alert], incidents: list[Incident]) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM alerts")
            self._db.execute("DELETE FROM incidents")
            self._db.executemany(
                "INSERT INTO alerts VALUES (?,?,?)",
                [(a.id, a.timestamp.isoformat(), a.model_dump_json()) for a in alerts],
            )
            self._db.executemany(
                "INSERT INTO incidents VALUES (?,?,?)",
                [(i.id, i.first_seen.isoformat(), i.model_dump_json()) for i in incidents],
            )

    def alerts(self, ids: list[str] | None = None) -> list[Alert]:
        with self._lock:
            rows = self._db.execute("SELECT data FROM alerts ORDER BY ts, id").fetchall()
        alerts = [Alert.model_validate_json(r[0]) for r in rows]
        if ids is not None:
            wanted = set(ids)
            alerts = [a for a in alerts if a.id in wanted]
        return alerts

    def incidents(self) -> list[Incident]:
        with self._lock:
            rows = self._db.execute("SELECT data FROM incidents ORDER BY ts DESC").fetchall()
            triage = dict(self._db.execute("SELECT incident_id, data FROM triage").fetchall())
        out = []
        for (data,) in rows:
            inc = Incident.model_validate_json(data)
            if inc.id in triage:
                inc.triage = Triage.model_validate_json(triage[inc.id])
            out.append(inc)
        return out

    def incident(self, incident_id: str) -> Incident | None:
        return next((i for i in self.incidents() if i.id == incident_id), None)

    def save_triage(self, incident_id: str, triage: Triage) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO triage VALUES (?,?)", (incident_id, triage.model_dump_json()))

    def reset(self) -> None:
        with self._lock, self._db:
            for table in ("events", "alerts", "incidents", "triage"):
                self._db.execute(f"DELETE FROM {table}")  # noqa: S608 - fixed table names
