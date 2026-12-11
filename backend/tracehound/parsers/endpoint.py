"""Endpoint events as JSON lines, in a Sysmon / Windows Security style.

Supported ``event_id`` values:

* 1     Sysmon process creation (Windows or Sysmon for Linux)
* 4624  successful logon
* 4625  failed logon
* 4720  user account created
* 4732  member added to a security-enabled local group
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from tracehound.models import Event, Source

ACTIONS = {
    1: ("process_create", "success"),
    4624: ("logon", "success"),
    4625: ("logon", "failure"),
    4720: ("user_created", "success"),
    4732: ("group_member_added", "success"),
}


def parse_endpoint(text: str) -> list[Event]:
    from tracehound.parsers import event_id

    events: list[Event] = []
    for index, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict) or "event_id" not in rec:
            continue
        action, outcome = ACTIONS.get(int(rec["event_id"]), (f"event_{rec['event_id']}", None))
        ts = datetime.fromisoformat(str(rec["timestamp"]).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        fields = {k: v for k, v in rec.items() if k not in {"timestamp", "host", "user", "src_ip"}}
        events.append(
            Event(
                id=event_id(Source.ENDPOINT, line, index),
                timestamp=ts,
                source=Source.ENDPOINT,
                action=action,
                host=rec.get("host"),
                user=rec.get("user"),
                src_ip=rec.get("src_ip"),
                outcome=outcome,
                fields=fields,
                raw=line,
            )
        )
    return events
