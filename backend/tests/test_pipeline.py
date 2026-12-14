"""Tests for correlation, auth tokens, scenario replay, and schemas."""

from datetime import datetime, timedelta, timezone

from app.agents.agents import correlate_events
from app.core.auth import create_token, decode_token, hash_password
from app.core.schemas import DetectionResult, SecurityEvent
from app.detection.log_generator import generate_scenario_events


def _evt(eid, actor, target, minutes_ago=0, event_type="login_failed"):
    return SecurityEvent(
        id=eid, timestamp=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago),
        source="t", event_type=event_type, actor=actor, target=target, raw={},
    )


def _det(eid):
    return DetectionResult(event_id=eid, suspicious=True, matched_rules=["brute_force_repeated_failures"])


def test_correlation_groups_shared_actor():
    events = [
        _evt("a", "evil-ip", "host1", 5),
        _evt("b", "evil-ip", "host2", 3),
        _evt("c", "other", "host3", 2),
    ]
    dets = {e.id: _det(e.id) for e in events}
    incs = correlate_events(events, dets, window_minutes=15)
    assert len(incs) == 2
    sizes = sorted(len(i.event_ids) for i in incs)
    assert sizes == [1, 2]


def test_correlation_ignnunsuspicious():
    events = [_evt("a", "x", "y")]
    dets = {"a": DetectionResult(event_id="a", suspicious=False)}
    assert correlate_events(events, dets) == []


def test_jwt_roundtrip():
    token = create_token("analyst", "analyst")
    payload = decode_token(token)
    assert payload["sub"] == "analyst"
    assert payload["role"] == "analyst"


def test_jwt_rejects_tampered():
    token = create_token("admin", "admin")
    bad = token[:-4] + "AAAA"
    assert decode_token(bad) is None


def test_password_hash():
    h1 = hash_password("pw", "salt1")
    assert h1 == hash_password("pw", "salt1")
    assert h1 != hash_password("pw", "salt2")


def test_scenario_replay_tags_events():
    evs = generate_scenario_events("brute_force_login")
    assert len(evs) >= 5
    assert all(e.raw["is_attack"] for e in evs)
    assert all(e.raw["scenario"] == "brute_force_login" for e in evs)
    assert all(e.raw["replay"] for e in evs)


def test_scenario_replay_benign():
    evs = generate_scenario_events("benign")
    assert len(evs) == 1
    assert not evs[0].raw["is_attack"]


def test_unknown_scenario_raises():
    import pytest
    with pytest.raises(ValueError):
        generate_scenario_events("nonexistent")
