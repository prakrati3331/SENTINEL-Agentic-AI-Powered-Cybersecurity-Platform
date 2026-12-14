"""Tests for real-world log parsers."""

from app.detection.logparser import parse_apache, parse_json_log, parse_payload, parse_syslog


def test_syslog_failed_login():
    line = "<34>Dec 14 10:00:01 web01 sshd[123]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2"
    e = parse_syslog(line)
    assert e is not None
    assert e.event_type == "login_failed"
    assert e.actor == "203.0.113.9"
    assert e.source == "sshd"


def test_syslog_timestamp_parsed():
    line = "<34>Dec 14 10:30:05 host app[1]: Accepted password for deploy from 10.0.0.5 port 22 ssh2"
    e = parse_syslog(line)
    assert e.event_type == "login_success"
    assert e.timestamp is not None
    assert e.timestamp.month == 12


def test_apache_log():
    line = '192.168.1.50 - - [14/Dec/2026:10:05:00 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'
    e = parse_apache(line)
    assert e.event_type == "http_request"
    assert e.actor == "192.168.1.50"
    assert e.target == "/index.html"


def test_json_native_schema():
    e = parse_json_log({
        "event_type": "login_failed", "source": "auth", "severity_hint": "high",
        "actor": "u1", "target": "1.2.3.4", "custom": "x",
    })
    assert e.event_type == "login_failed"
    assert e.actor == "u1"
    assert e.raw["custom"] == "x"


def test_json_generic_classification():
    e = parse_json_log({"message": "Failed password for root from 9.9.9.9", "src_ip": "9.9.9.9"})
    assert e.event_type == "login_failed"


def test_parse_payload_mixed():
    payload = "\n".join([
        "<34>Dec 14 10:00:01 h sshd[1]: Failed password for admin from 1.1.1.1 port 1 ssh2",
        '1.2.3.4 - - [14/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 10 "-" "x"',
        '{"event_type": "dns_query", "source": "proxy", "query": "evil.example"}',
        "",
    ])
    evs = parse_payload("auto", payload)
    assert len(evs) == 3
    assert {e.event_type for e in evs} == {"login_failed", "http_request", "dns_query"}
