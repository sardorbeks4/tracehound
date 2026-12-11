"""Linux auth.log parser (sshd, sudo, su, useradd, crontab).

Accepts both the classic syslog timestamp (``Dec 11 21:04:05``) and the
ISO 8601 timestamp that rsyslog writes by default on newer distributions.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from tracehound.models import Event, Source

ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
SYSLOG_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

SSH_FAILED = re.compile(
    r"Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
)
SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
)
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")
SUDO = re.compile(
    r"^\s*(?P<user>\S+) : (?:.*?; )?(?:TTY=(?P<tty>\S+) ; )?PWD=(?P<pwd>\S+) ; "
    r"USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$"
)
USERADD = re.compile(r"new user: name=(?P<user>[^,]+),\s*UID=(?P<uid>\d+)")
CRONTAB = re.compile(r"\((?P<user>[^)]+)\) (?P<op>REPLACE|EDIT|DELETE|LIST) \((?P<owner>[^)]+)\)")


def _parse_ts(value: str, year: int | None) -> datetime:
    if value[0].isdigit():
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return ts if ts.tzinfo else ts.replace(tzinfo=UTC)
    year = year or datetime.now(UTC).year
    return datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)


def parse_auth_log(text: str, *, year: int | None = None) -> list[Event]:
    from tracehound.parsers import event_id

    events: list[Event] = []
    for index, line in enumerate(text.splitlines()):
        line = line.rstrip()
        if not line:
            continue
        m = ISO_LINE.match(line) or SYSLOG_LINE.match(line)
        if not m:
            continue
        ts = _parse_ts(m["ts"], year)
        host, prog, msg = m["host"], m["prog"], m["msg"]
        base = {
            "id": event_id(Source.AUTH, line, index),
            "timestamp": ts,
            "source": Source.AUTH,
            "host": host,
            "raw": line,
        }
        fields: dict = {"program": prog}
        event: Event | None = None

        if prog == "sshd":
            if fm := SSH_FAILED.search(msg):
                fields |= {"method": fm["method"], "port": int(fm["port"]), "invalid_user": "invalid user" in msg}
                event = Event(
                    **base, action="ssh_login", outcome="failure", user=fm["user"], src_ip=fm["ip"], fields=fields
                )
            elif am := SSH_ACCEPTED.search(msg):
                fields |= {"method": am["method"], "port": int(am["port"])}
                event = Event(
                    **base, action="ssh_login", outcome="success", user=am["user"], src_ip=am["ip"], fields=fields
                )
            elif im := SSH_INVALID.search(msg):
                event = Event(
                    **base,
                    action="ssh_invalid_user",
                    outcome="failure",
                    user=im["user"] or None,
                    src_ip=im["ip"],
                    fields=fields,
                )
        elif prog == "sudo":
            if sm := SUDO.match(msg):
                fields |= {
                    "target_user": sm["target"],
                    "command": sm["command"].strip(),
                    "pwd": sm["pwd"],
                    "tty": sm["tty"],
                }
                event = Event(**base, action="sudo", outcome="success", user=sm["user"], fields=fields)
        elif prog == "useradd":
            if um := USERADD.search(msg):
                fields |= {"new_user": um["user"], "uid": int(um["uid"])}
                event = Event(**base, action="user_created", outcome="success", user="root", fields=fields)
        elif prog == "crontab" and (cm := CRONTAB.search(msg)):
            fields |= {"operation": cm["op"], "owner": cm["owner"]}
            action = "cron_modified" if cm["op"] in ("REPLACE", "EDIT", "DELETE") else "cron_list"
            event = Event(**base, action=action, outcome="success", user=cm["user"], fields=fields)

        if event is None:
            event = Event(**base, action=f"{prog}_message", fields=fields | {"message": msg})
        events.append(event)
    return events
