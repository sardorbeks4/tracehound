"""Core data models shared by parsers, the detection engine and the API."""

from __future__ import annotations

from datetime import datetime
from enum import Enum, StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Source(StrEnum):
    AUTH = "auth"  # Linux auth.log / secure (sshd, sudo, useradd, crontab)
    WEB = "web"  # nginx / Apache combined access log
    ENDPOINT = "endpoint"  # Sysmon / Windows Security style JSON events
    CLOUD = "cloud"  # AWS CloudTrail


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


class Event(BaseModel):
    """A normalized log event. Every parser produces this shape."""

    id: str
    timestamp: datetime
    source: Source
    action: str
    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    outcome: str | None = None  # success | failure | None
    fields: dict[str, Any] = Field(default_factory=dict)
    raw: str = ""

    def get(self, name: str) -> Any:
        """Look up a top-level attribute or a dotted ``fields.x`` path."""
        if name.startswith("fields."):
            return self.fields.get(name.removeprefix("fields."))
        value = getattr(self, name, None)
        if isinstance(value, Enum):
            return value.value
        return value


class Attack(BaseModel):
    technique: str  # e.g. T1110.001
    name: str
    tactic: str


class Alert(BaseModel):
    id: str
    rule_id: str
    title: str
    severity: Severity
    attack: Attack
    timestamp: datetime  # time of the last event that completed the match
    entities: dict[str, str] = Field(default_factory=dict)  # user / src_ip / host
    event_ids: list[str] = Field(default_factory=list)
    description: str = ""


class TriageStep(BaseModel):
    time: str
    tactic: str
    technique: str
    description: str


class Triage(BaseModel):
    """Analyst-facing triage written by the LLM (or the offline template)."""

    summary: str
    verdict: str  # likely_true_positive | needs_investigation | likely_benign
    severity: Severity
    attack_chain: list[TriageStep]
    affected_entities: list[str]
    recommended_actions: list[str]
    confidence: str  # low | medium | high
    generated_by: str  # model id, or "template"
    injection_warnings: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    id: str
    title: str
    severity: Severity
    first_seen: datetime
    last_seen: datetime
    entities: dict[str, list[str]] = Field(default_factory=dict)
    alert_ids: list[str] = Field(default_factory=list)
    tactics: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)
    triage: Triage | None = None
