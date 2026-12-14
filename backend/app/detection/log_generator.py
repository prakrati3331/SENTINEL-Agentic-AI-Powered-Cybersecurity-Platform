"""Synthetic security log generator.

Produces realistic-looking authentication, network, and endpoint events,
including scripted attack scenarios that exercise the detection rules.
"""

import random
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional

from app.core.schemas import SecurityEvent

USERS = ["alice.chen", "bob.martinez", "carol.okafor", "david.kim", "emma.silva", "frank.tan"]
HOSTS = ["ws-101", "ws-102", "ws-103", "ws-104", "srv-db-01", "srv-app-01", "srv-mail-01"]
BENIGN_IPS = ["10.0.1.15", "10.0.1.22", "10.0.2.8", "192.168.1.40", "172.16.0.12"]

# Attacker infrastructure (used by attack scenarios)
ATTACKER_IPS = ["185.220.101.4", "45.155.204.11", "91.240.118.77", "193.142.146.9"]
C2_DOMAINS = ["cdn-metrics-sync.example-cdn.net", "update-check.evil-mirror.io"]
EXFIL_DOMAINS = ["dropbox-like-storage.evil.example", "mega-transfer.evil.example"]

SCENARIOS = [
    "brute_force_login",
    "port_scan",
    "data_exfiltration",
    "suspicious_download",
    "lateral_movement",
    "benign",
]


def _ts() -> datetime:
    return datetime.now(timezone.utc) + timedelta(seconds=random.uniform(-2, 0))


def _evt(source: str, event_type: str, severity_hint: str, actor=None, target=None, raw=None,
         scenario: str = "benign", is_attack: bool = False):
    raw = dict(raw or {})
    raw["scenario"] = scenario
    raw["is_attack"] = is_attack
    return SecurityEvent(
        id=uuid.uuid4().hex[:12],
        timestamp=_ts(),
        source=source,
        event_type=event_type,
        severity_hint=severity_hint,
        actor=actor,
        target=target,
        raw=raw,
    )


def _brute_force(user: str) -> list[SecurityEvent]:
    ip = random.choice(ATTACKER_IPS)
    events = []
    for i in range(random.randint(6, 12)):
        events.append(_evt(
            "auth-service", "login_failed", "medium",
            actor=user, target=ip,
            raw={"username": user, "src_ip": ip, "reason": "bad_password", "attempt": i + 1,
                 "user_agent": "python-requests/2.31"},
        ))
    events.append(_evt(
        "auth-service", "login_failed", "high",
        actor=user, target=ip,
        raw={"username": user, "src_ip": ip, "reason": "account_locked", "attempt": len(events) + 1},
    ))
    return events


def _port_scan() -> list[SecurityEvent]:
    src = random.choice(ATTACKER_IPS)
    host = random.choice(HOSTS)
    ports = random.sample([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3389, 5432, 8080, 8443], random.randint(8, 15))
    return [
        _evt("firewall", "connection_attempt", "low",
             actor=src, target=f"{host}:{p}",
             raw={"src_ip": src, "dst_host": host, "dst_port": p, "proto": "tcp", "result": "closed"})
        for p in ports
    ]


def _data_exfiltration(user: str) -> list[SecurityEvent]:
    ip = random.choice(ATTACKER_IPS)
    domain = random.choice(EXFIL_DOMAINS)
    size_mb = random.randint(50, 500)
    return [
        _evt("dlp-gateway", "large_file_access", "high",
             actor=user, target="//srv-db-01/finance/quarterly_reports",
             raw={"user": user, "path": "/finance/quarterly_reports", "files": random.randint(5, 40),
                  "bytes": size_mb * 1024 * 1024, "access_type": "bulk_read"}),
        _evt("proxy", "dns_query", "medium",
             actor=user, target=domain,
             raw={"user": user, "query": domain, "resolved_ip": ip, "qtype": "A"}),
        _evt("proxy", "file_upload", "critical",
             actor=user, target=domain,
             raw={"user": user, "dst_domain": domain, "bytes": size_mb * 1024 * 1024,
                  "duration_sec": random.randint(30, 300), "protocol": "https"}),
    ]


def _suspicious_download(user: str) -> list[SecurityEvent]:
    ip = random.choice(ATTACKER_IPS)
    host = random.choice(HOSTS)
    url = f"http://{random.choice(C2_DOMAINS)}/payload_{random.randint(100,999)}.exe"
    return [
        _evt("proxy", "http_request", "medium",
             actor=user, target=url,
             raw={"user": user, "src_ip": ip, "url": url, "method": "GET", "status": 200}),
        _evt("endpoint-edr", "process_created", "high",
             actor=user, target=host,
             raw={"host": host, "user": user, "process": "update_helper.exe",
                  "parent": "explorer.exe", "cmdline": "update_helper.exe --silent",
                  "signer": "unsigned", "sha256": uuid.uuid4().hex}),
        _evt("endpoint-edr", "network_connection", "high",
             actor=user, target=f"{ip}:443",
             raw={"host": host, "process": "update_helper.exe", "dst_ip": ip, "dst_port": 443,
                  "bytes_out": random.randint(10_000, 500_000)}),
    ]


def _lateral_movement(user: str) -> list[SecurityEvent]:
    ip = random.choice(ATTACKER_IPS)
    src_host, dst_host = random.sample(HOSTS, 2)
    return [
        _evt("auth-service", "login_success", "low",
             actor=user, target=ip,
             raw={"username": user, "src_ip": ip, "dst_host": dst_host,
                  "auth_method": "ntlm", "logon_type": 3, "is_new_geo": True}),
        _evt("smb-audit", "admin_share_access", "high",
             actor=user, target=f"\\\\{dst_host}\\ADMIN$",
             raw={"user": user, "src_host": src_host, "dst_host": dst_host,
                  "share": "ADMIN$", "action": "write"}),
        _evt("auth-service", "login_success", "medium",
             actor=user, target=ip,
             raw={"username": user, "src_ip": ip, "dst_host": random.choice(HOSTS),
                  "auth_method": "ntlm", "logon_type": 3, "new_source_host": True}),
    ]


def _benign() -> SecurityEvent:
    user = random.choice(USERS)
    kind = random.random()
    if kind < 0.5:
        return _evt("auth-service", "login_success", "info",
                    actor=user, target=random.choice(BENIGN_IPS),
                    raw={"username": user, "src_ip": random.choice(BENIGN_IPS), "auth_method": "sso"})
    elif kind < 0.8:
        return _evt("proxy", "http_request", "info",
                    actor=user, target=random.choice(["https://github.com", "https://docs.python.org", "https://stackoverflow.com"]),
                    raw={"user": user, "url": "https://example.com", "status": 200})
    else:
        return _evt("endpoint-edr", "process_created", "info",
                    actor=user, target=random.choice(HOSTS),
                    raw={"host": random.choice(HOSTS), "user": user, "process": "chrome.exe", "signer": "valid"})


SCENARIO_FNS = {
    "brute_force_login": lambda: _brute_force(random.choice(USERS)),
    "port_scan": _port_scan,
    "data_exfiltration": lambda: _data_exfiltration(random.choice(USERS)),
    "suspicious_download": lambda: _suspicious_download(random.choice(USERS)),
    "lateral_movement": lambda: _lateral_movement(random.choice(USERS)),
    "benign": lambda: [_benign()],
}


def generate_scenario_events(scenario: str) -> list[SecurityEvent]:
    """Replay a specific attack/benign scenario — used by the demo replay button."""
    fn = SCENARIO_FNS.get(scenario)
    if not fn:
        raise ValueError(f"unknown scenario '{scenario}'. valid: {sorted(SCENARIO_FNS)}")
    events = fn()
    is_attack = scenario != "benign"
    for e in events:
        e.raw["scenario"] = scenario
        e.raw["is_attack"] = is_attack
        e.raw["replay"] = True
    return events


def generate_events(count: int = 1, attack_rate: float = 0.15) -> list[SecurityEvent]:
    """Generate `count` events; attack_rate controls the probability an event
    belongs to a multi-event attack scenario."""
    events: list[SecurityEvent] = []
    while len(events) < count:
        roll = random.random()
        if roll < attack_rate:
            scenario = random.choice(SCENARIOS[:-1])
            user = random.choice(USERS)
            scenario_events = {
                "brute_force_login": lambda: _brute_force(user),
                "port_scan": _port_scan,
                "data_exfiltration": lambda: _data_exfiltration(user),
                "suspicious_download": lambda: _suspicious_download(user),
                "lateral_movement": lambda: _lateral_movement(user),
            }[scenario]()
            for sev_evt in scenario_events:
                sev_evt.raw["scenario"] = scenario
                sev_evt.raw["is_attack"] = True
            events.extend(scenario_events[: max(1, count - len(events))])
        else:
            events.append(_benign())
    return events[:count]
