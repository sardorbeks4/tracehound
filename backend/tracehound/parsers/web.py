"""nginx / Apache "combined" access log parser."""

from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import unquote_plus, urlsplit

from tracehound.models import Event, Source

COMBINED = re.compile(
    r"^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<target>\S+) (?P<proto>HTTP/[\d.]+)" '
    r"(?P<status>\d{3}) (?P<size>\d+|-)"
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_web_log(text: str, *, host: str = "web") -> list[Event]:
    from tracehound.parsers import event_id

    events: list[Event] = []
    for index, line in enumerate(text.splitlines()):
        line = line.rstrip()
        m = COMBINED.match(line)
        if not m:
            continue
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
        target = m["target"]
        parts = urlsplit(target)
        status = int(m["status"])
        events.append(
            Event(
                id=event_id(Source.WEB, line, index),
                timestamp=ts,
                source=Source.WEB,
                action="http_request",
                host=host,
                user=None if m["user"] == "-" else m["user"],
                src_ip=m["ip"],
                outcome="success" if status < 400 else "failure",
                fields={
                    "method": m["method"],
                    "path": parts.path,
                    "query": parts.query,
                    # Decoded copy so rules see through %27 / + encoding.
                    "url_decoded": unquote_plus(unquote_plus(target)),
                    "status": status,
                    "bytes": 0 if m["size"] == "-" else int(m["size"]),
                    "referer": m["referer"] or "",
                    "user_agent": m["ua"] or "",
                },
                raw=line,
            )
        )
    return events
