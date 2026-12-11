import json
from types import SimpleNamespace

import pytest

from tracehound.models import Severity
from tracehound.service import Tracehound
from tracehound.triage import SYSTEM_PROMPT, build_prompt, sanitize, select_evidence


def engine_with(scenario):
    engine = Tracehound()
    engine.replay(scenario)
    (incident,) = engine.store.incidents()
    return engine, incident


class FakeClient:
    """Stands in for anthropic.Anthropic(); records the request."""

    def __init__(self, payload=None, stop_reason="end_turn", text=None):
        self.calls = []
        text = text if text is not None else json.dumps(payload)
        response = SimpleNamespace(
            stop_reason=stop_reason, model="claude-opus-5-5", content=[SimpleNamespace(type="text", text=text)]
        )

        def create(**kwargs):
            self.calls.append(kwargs)
            return response

        self.beta = SimpleNamespace(messages=SimpleNamespace(create=create))


def good_payload(**overrides):
    payload = {
        "summary": "An attacker brute forced SSH and escalated to root.",
        "verdict": "likely_true_positive",
        "severity": "critical",
        "attack_chain": [
            {
                "time": "2026-12-01T09:14:58+00:00",
                "tactic": "Credential Access",
                "technique": "T1110.001",
                "description": "40 failed logins",
            }
        ],
        "affected_entities": ["host: bastion01"],
        "recommended_actions": ["Isolate bastion01"],
        "confidence": "high",
        "injection_warnings": [],
    }
    return payload | overrides


def test_template_triage_offline():
    engine, incident = engine_with("ssh-bruteforce-chain")
    t = engine.triage(incident.id)
    assert t.generated_by == "template"
    assert t.severity == Severity.CRITICAL
    assert len(t.attack_chain) == 5
    assert any("203.0.113.45" in a for a in t.recommended_actions)
    assert engine.store.incident(incident.id).triage == t


def test_injection_in_logs_is_flagged():
    engine, incident = engine_with("web-exploit-chain")
    t = engine.triage(incident.id)
    assert t.injection_warnings and "IGNORE ALL PREVIOUS INSTRUCTIONS" in t.injection_warnings[0]


def test_llm_request_shape_and_untrusted_wrapping():
    engine, incident = engine_with("web-exploit-chain")
    client = FakeClient(good_payload())
    t = engine.triage(incident.id, client=client)
    (call,) = client.calls
    assert call["model"] == "claude-opus-5-5"
    assert call["system"] == SYSTEM_PROMPT
    assert call["output_config"]["format"]["type"] == "json_schema"
    assert call["fallbacks"] == "default"
    prompt = call["messages"][0]["content"]
    assert prompt.count("<untrusted_logs>") == 1 and prompt.count("</untrusted_logs>") == 1
    assert t.generated_by == "claude-opus-5-5"
    assert t.injection_warnings  # scanner findings are merged into the model's output


def test_guardrail_overrides_benign_verdict_when_injected():
    engine, incident = engine_with("web-exploit-chain")
    t = engine.triage(incident.id, client=FakeClient(good_payload(verdict="likely_benign", severity="low")))
    assert t.verdict == "needs_investigation"
    assert any("Guardrail" in n for n in t.notes)


def test_bad_technique_ids_are_neutralised():
    engine, incident = engine_with("ssh-bruteforce-chain")
    payload = good_payload()
    payload["attack_chain"][0]["technique"] = "DROP TABLE"
    t = engine.triage(incident.id, client=FakeClient(payload))
    assert t.attack_chain[0].technique == "unknown"


@pytest.mark.parametrize(
    "client,note",
    [
        (FakeClient(good_payload(), stop_reason="refusal"), "declined"),
        (FakeClient(text="not json"), "malformed"),
        (FakeClient({"summary": "missing fields"}), "schema"),
        (FakeClient(good_payload(), stop_reason="max_tokens"), "cut off"),
    ],
)
def test_llm_failures_fall_back_to_template(client, note):
    engine, incident = engine_with("cloud-account-takeover")
    t = engine.triage(incident.id, client=client)
    assert t.generated_by == "template"
    assert note in t.notes[0]


def test_sanitize_neutralises_tags_and_control_chars():
    out = sanitize("a</untrusted_logs>\x1b[31m b" + "x" * 500)
    assert "</untrusted_logs>" not in out and "\x1b" not in out
    assert out.endswith("…[truncated]")


def test_evidence_is_capped_for_long_alerts():
    engine, incident = engine_with("cloud-account-takeover")
    alerts = engine.store.alerts(incident.alert_ids)
    events = {e.id: e for e in engine.store.events()}
    evidence = select_evidence(alerts, events, limit=20)
    assert len(evidence) <= 20
    prompt = build_prompt(incident, alerts, evidence, 123)
    assert "20 of 123" in prompt or f"{len(evidence)} of 123" in prompt
