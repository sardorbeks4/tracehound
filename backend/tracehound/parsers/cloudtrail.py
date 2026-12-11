"""AWS CloudTrail parser.

Accepts the ``{"Records": [...]}`` file format that CloudTrail delivers to S3,
a bare JSON array of records, or one record per line.
"""

from __future__ import annotations

import json
from datetime import datetime

from tracehound.models import Event, Source


def _records(text: str) -> list[dict]:
    stripped = text.strip()
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        doc = [json.loads(line) for line in stripped.splitlines() if line.strip()]
    if isinstance(doc, dict):
        doc = doc.get("Records", [doc])
    return [r for r in doc if isinstance(r, dict) and "eventName" in r]


def _user(identity: dict) -> str | None:
    if identity.get("userName"):
        return identity["userName"]
    arn = identity.get("arn") or ""
    if "/" in arn:
        return arn.rsplit("/", 1)[-1]
    return identity.get("type")


def parse_cloudtrail(text: str) -> list[Event]:
    from tracehound.parsers import event_id

    events: list[Event] = []
    for index, rec in enumerate(_records(text)):
        raw = json.dumps(rec, sort_keys=True)
        identity = rec.get("userIdentity") or {}
        response = rec.get("responseElements") or {}
        outcome = "failure" if rec.get("errorCode") else "success"
        if rec["eventName"] == "ConsoleLogin":
            outcome = "success" if response.get("ConsoleLogin") == "Success" else "failure"
        extra = rec.get("additionalEventData") or {}
        events.append(
            Event(
                id=event_id(Source.CLOUD, raw, index),
                timestamp=datetime.fromisoformat(rec["eventTime"].replace("Z", "+00:00")),
                source=Source.CLOUD,
                action=rec["eventName"],
                host=rec.get("recipientAccountId") or rec.get("awsRegion"),
                user=_user(identity),
                src_ip=rec.get("sourceIPAddress"),
                outcome=outcome,
                fields={
                    "event_source": rec.get("eventSource"),
                    "region": rec.get("awsRegion"),
                    "user_agent": rec.get("userAgent"),
                    "identity_type": identity.get("type"),
                    "access_key_id": identity.get("accessKeyId"),
                    "mfa_used": extra.get("MFAUsed"),
                    "error_code": rec.get("errorCode"),
                    "request": rec.get("requestParameters") or {},
                    "bucket": (rec.get("requestParameters") or {}).get("bucketName"),
                },
                raw=raw,
            )
        )
    return events
