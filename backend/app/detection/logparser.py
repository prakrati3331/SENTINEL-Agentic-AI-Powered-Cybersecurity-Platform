"""Parsers for real-world log formats -> SecurityEvent.

Supports:
- JSON lines (generic key/value logs, Windows Event Log JSON, webhook payloads)
- Syslog (RFC3164-ish: "<PRI>Mon DD HH:MM:SS host process[pid]: message")
- Apache/Nginx combined access logs
"""

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from app.core.schemas import SecurityEvent


def _evt(event_type: str, source: str, severity_hint: str, actor=None, target=None, raw=None, ts=None):
    return SecurityEvent(
        id=uuid.uuid4().hex[:12],
        timestamp=ts or datetime.now(timezone.utc),
        source=source, event_type=event_type, severity_hint=severity_hint,
        actor=actor, target=target, raw=raw or {},
    )


# ------------------------------------------------------------ keyword mapping
# Map free-text log messages onto SENTINEL's event types so the rule engine
# can evaluate real logs.
_KEYWORD_RULES = [
    (r"failed password|authentication failure|logon failed|invalid user", "login_failed", "medium"),
    (r"account locked|locked out", "login_failed", "high"),
    (r"accepted password|login succeeded|logon success|session opened", "login_success", "info"),
    (r"connection refused|port scan|nmap", "connection_attempt", "low"),
    (r"malware|trojan|virus detected|threat detected", "process_created", "critical"),
    (r"powershell.*-enc|encodedcommand|mimikatz|psexec", "process_created", "high"),
    (r"admin\$|admin share|c\\\$ access", "admin_share_access", "high"),
    (r"large (file )?download|exfiltrat|data upload", "file_upload", "critical"),
    (r"dns query|dns_lookup", "dns_query", "low"),
]


def _classify_text(text: str) -> tuple[str, str]:
    t = text.lower()
    for pattern, etype, sev in _KEYWORD_RULES:
        if re.search(pattern, t):
            return etype, sev
    return "generic_log", "info"


def _extract_ip(text: str) -> Optional[str]:
    m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text)
    return m.group(1) if m else None


def _extract_user(text: str) -> Optional[str]:
    m = re.search(r"(?:user|account|username)[=: ]+([\w.\-@]+)", text, re.I)
    return m.group(1) if m else None


# --------------------------------------------------------------- parsers

_SYSLOG_RE = re.compile(
    r"^<\d+>?\s*(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_APACHE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) (?P<size>\S+) "(?P<ref>[^\"]*)" "(?P<ua>[^"]*)"'
)


def parse_syslog(line: str) -> Optional[SecurityEvent]:
    m = _SYSLOG_RE.match(line.strip())
    if not m:
        return None
    msg = m.group("msg")
    etype, sev = _classify_text(msg)
    ts = None
    try:
        ts = datetime.strptime(m.group("ts"), "%b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    return _evt(
        etype, source=m.group("proc").strip() or m.group("host"), severity_hint=sev,
        actor=_extract_ip(msg) or _extract_user(msg), target=m.group("host"),
        raw={"syslog": line.strip(), "pid": m.group("pid"), "host": m.group("host")}, ts=ts,
    )


def parse_apache(line: str) -> Optional[SecurityEvent]:
    m = _APACHE_RE.match(line.strip())
    if not m:
        return None
    path = m.group("path")
    status = int(m.group("status"))
    etype, sev = _classify_text(path)
    if etype == "generic_log":
        etype = "http_request"
    if status >= 400 and ".php" in path or ".exe" in path or ".asp" in path:
        etype, sev = "http_request", "medium"
    return _evt(
        etype, source="apache", severity_hint=sev,
        actor=m.group("ip"), target=path,
        raw={"apache": line.strip(), "method": m.group("method"), "status": status,
             "size": m.group("size"), "user_agent": m.group("ua")},
    )


def parse_json_log(obj: dict) -> SecurityEvent:
    """Accept either our native schema or common SIEM-ish field names."""
    if "event_type" in obj and "source" in obj:
        ts = obj.get("timestamp")
        if isinstance(ts, str):
            try:
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                ts = None
        return _evt(
            str(obj.get("event_type", "generic_log")), str(obj.get("source", "json")),
            str(obj.get("severity_hint", "info")),
            actor=obj.get("actor"), target=obj.get("target"),
            raw={k: v for k, v in obj.items() if k not in
                 ("event_type", "source", "severity_hint", "actor", "target", "timestamp", "id")},
            ts=ts,
        )
    # generic JSON: flatten and classify on serialized content
    text = json.dumps(obj)
    etype, sev = _classify_text(text)
    ts = None
    for k in ("timestamp", "time", "@timestamp", "datetime"):
        if k in obj and isinstance(obj[k], str):
            try:
                ts = datetime.fromisoformat(str(obj[k]).replace("Z", "+00:00"))
                break
            except ValueError:
                continue
    actor = obj.get("src_ip") or obj.get("ip") or obj.get("user") or _extract_ip(text)
    target = obj.get("dst") or obj.get("host") or obj.get("url") or obj.get("path")
    source = str(obj.get("source") or obj.get("service") or obj.get("app") or "json")
    return _evt(etype, source=source, severity_hint=sev, actor=actor, target=target,
                raw={"json": obj}, ts=ts)


def parse_payload(format: str, payload: str) -> list[SecurityEvent]:
    """Parse a raw payload (newline-delimited) into SecurityEvents."""
    events: list[SecurityEvent] = []
    fmt = format.lower()
    for line in payload.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            if fmt in ("json", "auto") and line.startswith("{"):
                try:
                    events.append(parse_json_log(json.loads(line)))
                    continue
                except json.JSONDecodeError:
                    pass
            if fmt in ("syslog", "auto"):
                ev = parse_syslog(line)
                if ev:
                    events.append(ev)
                    continue
            if fmt in ("apache", "auto"):
                ev = parse_apache(line)
                if ev:
                    events.append(ev)
                    continue
            # last resort: treat as generic text log
            etype, sev = _classify_text(line)
            events.append(_evt(etype, "raw-text", sev, actor=_extract_ip(line),
                               target=None, raw={"line": line}))
        except Exception:  # noqa: BLE001
            continue
    return events
