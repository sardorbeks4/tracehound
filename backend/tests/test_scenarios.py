import pytest

from tracehound.detection import load_rules
from tracehound.scenarios import SCENARIOS, benign_noise, get_scenario
from tracehound.service import Tracehound


@pytest.mark.parametrize("scenario_id", list(SCENARIOS))
def test_scenario_fires_expected_rules_as_one_incident(scenario_id):
    engine = Tracehound()
    result = engine.replay(scenario_id)
    assert result["missing_rules"] == []
    incidents = engine.store.incidents()
    assert len(incidents) == 1, [i.title for i in incidents]
    fired = {a.rule_id for a in engine.store.alerts()}
    assert fired == set(get_scenario(scenario_id).expected_rules)


def test_benign_noise_raises_no_alerts():
    engine = Tracehound()
    engine.ingest_files(benign_noise())
    assert sum(engine.store.count_events().values()) > 400
    assert engine.store.alerts() == []


def test_all_scenarios_together_stay_separate():
    engine = Tracehound()
    for sid in SCENARIOS:
        engine.replay(sid)
    assert len(engine.store.incidents()) == len(SCENARIOS)


def test_every_rule_is_exercised_by_a_scenario():
    covered = {r for sid in SCENARIOS for r in get_scenario(sid).expected_rules}
    assert {r.id for r in load_rules()} <= covered


def test_replay_is_idempotent():
    engine = Tracehound()
    engine.replay("ssh-bruteforce-chain")
    first = engine.store.count_events()
    engine.replay("ssh-bruteforce-chain")
    assert engine.store.count_events() == first
    assert len(engine.store.incidents()) == 1


def test_unknown_scenario():
    with pytest.raises(KeyError):
        get_scenario("nope")
