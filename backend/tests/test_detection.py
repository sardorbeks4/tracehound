from datetime import UTC, datetime, timedelta

import pytest

from tracehound.detection import Matcher, Rule, RuleError, load_rules, parse_duration, run_rules
from tracehound.models import Event, Source

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
ATTACK = {"technique": "T1110", "name": "Brute Force", "tactic": "Credential Access"}


def ev(i, seconds, **kw):
    base = {"id": f"e{i:04d}", "timestamp": T0 + timedelta(seconds=seconds), "source": Source.AUTH}
    return Event(**(base | kw))


def failure(i, seconds, ip="203.0.113.1"):
    return ev(i, seconds, action="ssh_login", outcome="failure", src_ip=ip, user="x", host="h1")


def success(i, seconds, ip="203.0.113.1"):
    return ev(i, seconds, action="ssh_login", outcome="success", src_ip=ip, user="deploy", host="h1")


def rule(**kw):
    base = {"id": "T-1", "title": "t", "severity": "medium", "attack": ATTACK, "type": "single"}
    return Rule.from_dict(base | kw)


def test_shipped_rules_load_and_are_unique():
    rules = load_rules()
    assert len(rules) >= 15
    assert len({r.id for r in rules}) == len(rules)


def test_threshold_boundary():
    r = rule(
        type="threshold",
        match={"action": "ssh_login", "outcome": "failure"},
        group_by=["src_ip"],
        threshold=10,
        window="5m",
    )
    assert run_rules([failure(i, i) for i in range(9)], [r]) == []
    (alert,) = run_rules([failure(i, i) for i in range(25)], [r])
    assert len(alert.event_ids) == 25  # later failures fold into the open alert


def test_threshold_respects_window_and_groups():
    r = rule(type="threshold", match={"outcome": "failure"}, group_by=["src_ip"], threshold=3, window="1m")
    spread = [failure(i, i * 40) for i in range(5)]  # never 3 inside one minute
    split = [failure(i, i, ip=f"203.0.113.{i % 2}") for i in range(4)]  # 2 per IP
    assert run_rules(spread, [r]) == []
    assert run_rules(split, [r]) == []


def test_sequence_needs_order_and_window():
    r = rule(
        type="sequence",
        group_by=["src_ip"],
        window="10m",
        steps=[
            {"match": {"outcome": "failure"}, "min_count": 3},
            {"match": {"outcome": "success"}},
        ],
    )
    good = [failure(0, 0), failure(1, 1), failure(2, 2), success(3, 3)]
    (alert,) = run_rules(good, [r])
    assert alert.entities["user"] == "deploy"
    assert run_rules([success(0, 0), failure(1, 1), failure(2, 2), failure(3, 3)], [r]) == []
    assert run_rules([failure(0, 0), failure(1, 1), success(2, 2)], [r]) == []  # too few failures
    late = [failure(0, 0), failure(1, 1), failure(2, 2), success(3, 3600)]
    assert run_rules(late, [r]) == []


def test_new_value_needs_baseline():
    r = rule(type="new_value", match={"action": "login"}, group_by=["user"], field="src_ip")
    events = [
        ev(0, 0, action="login", user="alice", src_ip="198.51.100.1"),
        ev(1, 10, action="login", user="alice", src_ip="198.51.100.1"),
        ev(2, 20, action="login", user="bob", src_ip="203.0.113.9"),  # bob's first login: baseline
        ev(3, 30, action="login", user="alice", src_ip="203.0.113.9"),
    ]
    (alert,) = run_rules(events, [r])
    assert alert.entities == {"user": "alice", "src_ip": "203.0.113.9"}


def test_single_rule_suppresses_repeats():
    r = rule(match={"action": "sudo"}, group_by=["user"], suppress="10m")
    events = [ev(i, i * 60, action="sudo", user="bob") for i in range(5)] + [ev(9, 3600, action="sudo", user="bob")]
    alerts = run_rules(events, [r])
    assert [len(a.event_ids) for a in alerts] == [5, 1]


@pytest.mark.parametrize(
    "spec,fields,expected",
    [
        ({"fields.cmd|contains": "nc "}, {"cmd": "/bin/NC -e sh"}, True),
        ({"fields.cmd|regex": r"^/bin/(ba)?sh$"}, {"cmd": "/bin/bash"}, True),
        ({"fields.cmd|startswith": ["/usr", "/opt"]}, {"cmd": "/bin/sh"}, False),
        ({"fields.n|gte": 50}, {"n": 51}, True),
        ({"fields.n|lte": 50}, {"n": "abc"}, False),
        ({"fields.x|exists": False}, {}, True),
        ({"fields.mode": ["a", "b"]}, {"mode": "B"}, True),
    ],
)
def test_matcher_operators(spec, fields, expected):
    assert Matcher.from_spec(spec).test(ev(0, 0, action="x", fields=fields)) is expected


@pytest.mark.parametrize(
    "bad",
    [
        {"type": "nope", "match": {}},
        {"type": "single"},
        {"type": "sequence", "steps": [{"match": {"a": 1}}]},
        {"type": "new_value", "match": {"a": 1}},
        {"match": {"x|bogus": 1}},
        {"match": {"x|regex": "("}},
        {"match": {"a": 1}, "attack": {"technique": "1110", "name": "x", "tactic": "y"}},
        {"match": {"a": 1}, "window": "5 minutes"},
    ],
)
def test_invalid_rules_rejected(bad):
    with pytest.raises((RuleError, Exception)):
        rule(**bad)


def test_parse_duration():
    assert parse_duration("90s") == timedelta(seconds=90)
    assert parse_duration("2h") == timedelta(hours=2)
