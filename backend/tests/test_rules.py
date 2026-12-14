"""Tests for the deterministic detection rule engine."""

from datetime import datetime, timezone

from app.core.schemas import SecurityEvent
from app.detection.rules import RuleEngine


def _evt(event_type, actor=None, target=None, raw=None, sev="info"):
    return SecurityEvent(
        id=f"e-{event_type}-{actor}-{target}-{len(raw or {})}",
        timestamp=datetime.now(timezone.utc),
        source="test", event_type=event_type, severity_hint=sev,
        actor=actor, target=target, raw=raw or {},
    )


def test_benign_event_not_flagged():
    eng = RuleEngine()
    e = _evt("login_success", actor="alice", target="10.0.0.1", raw={"username": "alice"})
    r = eng.evaluate(e)
    assert not r.suspicious
    assert r.matched_rules == []


def test_brute_force_detected_after_threshold():
    eng = RuleEngine()
    results = []
    for i in range(7):
        e = _evt("login_failed", actor="attacker", target="203.0.113.5",
                 raw={"username": "admin", "src_ip": "203.0.113.5", "attempt": i + 1})
        results.append(eng.evaluate(e))
    assert results[-1].suspicious
    assert "brute_force_repeated_failures" in results[-1].matched_rules
    assert results[-1].risk_contribution > 0


def test_port_scan_detected_for_external_ip():
    eng = RuleEngine()
    last = None
    for p in [22, 23, 80, 443, 445, 3389, 8080]:
        e = _evt("connection_attempt", actor="45.1.2.3", target=f"srv-1:{p}",
                 raw={"src_ip": "45.1.2.3", "dst_host": "srv-1", "dst_port": p})
        last = eng.evaluate(e)
    assert last.suspicious
    assert "port_scan_external" in last.matched_rules


def test_internal_scan_not_flagged_as_external():
    eng = RuleEngine()
    last = None
    for p in [22, 80, 443, 445, 3389]:
        e = _evt("connection_attempt", actor="10.0.0.5", target=f"srv-1:{p}",
                 raw={"src_ip": "10.0.0.5", "dst_host": "srv-1", "dst_port": p})
        last = eng.evaluate(e)
    assert "port_scan_external" not in last.matched_rules


def test_bulk_exfiltration_flagged():
    eng = RuleEngine()
    e1 = _evt("large_file_access", actor="bob", target="//srv/data",
              raw={"bytes": 200 * 1024 * 1024}, sev="high")
    e2 = _evt("file_upload", actor="bob", target="evil.example",
              raw={"bytes": 200 * 1024 * 1024}, sev="critical")
    r1, r2 = eng.evaluate(e1), eng.evaluate(e2)
    assert "bulk_data_access" in r1.matched_rules
    assert "large_external_upload" in r2.matched_rules


def test_admin_share_write_flagged():
    eng = RuleEngine()
    e = _evt("admin_share_access", actor="carol", target="\\\\ws-1\\ADMIN$",
             raw={"action": "write", "src_host": "ws-2"}, sev="high")
    r = eng.evaluate(e)
    assert "admin_share_write" in r.matched_rules
