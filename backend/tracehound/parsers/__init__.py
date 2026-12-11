"""Log parsers. Each turns raw text into normalized :class:`Event` objects."""

from __future__ import annotations

import hashlib
import json

from tracehound.models import Event, Source
from tracehound.parsers.auth_log import parse_auth_log
from tracehound.parsers.cloudtrail import parse_cloudtrail
from tracehound.parsers.endpoint import parse_endpoint
from tracehound.parsers.web import parse_web_log

PARSERS = {
    Source.AUTH: parse_auth_log,
    Source.WEB: parse_web_log,
    Source.ENDPOINT: parse_endpoint,
    Source.CLOUD: parse_cloudtrail,
}


class UnknownFormatError(ValueError):
    pass


def event_id(source: Source, raw: str, index: int) -> str:
    """Deterministic id, so re-ingesting the same file is idempotent."""
    digest = hashlib.sha256(f"{source.value}|{index}|{raw}".encode()).hexdigest()
    return digest[:20]


def detect_format(text: str) -> Source:
    stripped = text.lstrip()
    if not stripped:
        raise UnknownFormatError("empty input")
    if stripped.startswith("{"):
        first_line = stripped.splitlines()[0]
        try:
            first = json.loads(first_line)
        except json.JSONDecodeError:
            first = None
        if isinstance(first, dict) and "event_id" in first:
            return Source.ENDPOINT
        if '"Records"' in stripped[:2000] or (isinstance(first, dict) and "eventName" in first):
            return Source.CLOUD
    if stripped.startswith("["):
        return Source.CLOUD
    first_line = stripped.splitlines()[0]
    if '"' in first_line and ("HTTP/" in first_line) and " - " in first_line:
        return Source.WEB
    if any(tag in first_line for tag in ("sshd[", "sudo", "useradd", "CRON", "crontab", "su[")):
        return Source.AUTH
    raise UnknownFormatError("could not detect log format; pass format explicitly")


def parse(text: str, source: Source | None = None, *, year: int | None = None) -> list[Event]:
    source = source or detect_format(text)
    if source == Source.AUTH:
        return parse_auth_log(text, year=year)
    return PARSERS[source](text)


__all__ = ["parse", "detect_format", "event_id", "UnknownFormatError"]
