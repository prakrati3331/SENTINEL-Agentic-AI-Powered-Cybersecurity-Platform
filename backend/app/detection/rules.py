"""Deterministic detection rules.

Detection is intentionally rule-based (not LLM-based) so that evidence is
reproducible and explainable. The LLM layer is used downstream for
investigation, explanation and recommendations only.
"""

import re
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Iterable, Optional

from app.core.schemas import SecurityEvent, DetectionResult

# Sliding window for aggregate rules
WINDOW = timedelta(minutes=10)


def _ts(e: SecurityEvent) -> datetime:
    ts = e.timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


class RuleEngine:
    """Stateful rule engine tracking recent events for correlation."""

    def __init__(self) -> None:
        self._recent: list[SecurityEvent] = []

    # ---------- helpers ----------

    @staticmethod
    def _is_external_ip(ip: Optional[str]) -> bool:
        if not ip:
            return False
        import re
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            return False  # not an IP literal (hostname, username, etc.)
        return not (ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.16."))

    def _prune(self, now: datetime) -> None:
        cutoff = now - WINDOW
        self._recent = [e for e in self._recent if _ts(e) > cutoff]

    def _count(self, pred, since: datetime) -> int:
        return sum(1 for e in self._recent if pred(e) and _ts(e) >= since)

    # ---------- individual event rules ----------

    def evaluate(self, event: SecurityEvent) -> DetectionResult:
        now = _ts(event)
        self._prune(now)
        self._recent.append(event)

        matched: list[str] = []
        contribution = 0.0
        notes: list[str] = []

        # R1: repeated failed logins from one source -> brute force
        if event.event_type == "login_failed":
            src = event.raw.get("src_ip") or event.target
            user = event.raw.get("username") or event.actor
            recent_failures = self._count(
                lambda e: e.event_type == "login_failed"
                and (e.raw.get("src_ip") or e.target) == src
                and (e.raw.get("username") or e.actor) == user,
                now - WINDOW,
            )
            if recent_failures >= 5:
                matched.append("brute_force_repeated_failures")
                contribution += 0.45
                notes.append(f"{recent_failures} failed logins for '{user}' from {src} in {int(WINDOW.total_seconds()//60)}m")
            if event.raw.get("reason") == "account_locked":
                matched.append("account_lockout")
                contribution += 0.15
                notes.append("Account lockout triggered")

        # R2: external IP performing port scan (many distinct ports to one host)
        if event.event_type == "connection_attempt":
            src = event.raw.get("src_ip") or event.actor
            dst_host = event.raw.get("dst_host") or event.target
            recent_scans = self._count(
                lambda e: e.event_type == "connection_attempt"
                and (e.raw.get("src_ip") or e.actor) == src
                and (e.raw.get("dst_host") or "").split(":")[0] == dst_host,
                now - WINDOW,
            )
            if recent_scans >= 6 and self._is_external_ip(src):
                matched.append("port_scan_external")
                contribution += 0.35
                notes.append(f"{recent_scans} connection attempts from external IP {src} to {dst_host}")

        # R3: unsigned/rare process spawning network connection
        if event.event_type == "process_created":
            if event.raw.get("signer") == "unsigned":
                matched.append("unsigned_process_execution")
                contribution += 0.25
                notes.append(f"Unsigned process '{event.raw.get('process')}' executed on {event.raw.get('host')}")
        if event.event_type == "network_connection":
            proc = event.raw.get("process", "")
            dst_ip = event.raw.get("dst_ip")
            if proc and self._is_external_ip(dst_ip):
                matched.append("suspicious_egress_connection")
                contribution += 0.2
                notes.append(f"Process '{proc}' connected to external IP {dst_ip}:{event.raw.get('dst_port')}")

        # R4: bulk data access followed by external upload
        if event.event_type == "large_file_access":
            mb = (event.raw.get("bytes") or 0) / (1024 * 1024)
            if mb >= 50:
                matched.append("bulk_data_access")
                contribution += 0.3
                notes.append(f"Bulk access to {mb:.0f} MB at {event.target}")
        if event.event_type == "file_upload" and self._is_external_ip(event.actor) is False:
            mb = (event.raw.get("bytes") or 0) / (1024 * 1024)
            if mb >= 50:
                matched.append("large_external_upload")
                contribution += 0.3
                notes.append(f"{mb:.0f} MB uploaded to external destination {event.target}")

        # R5: DNS query to known-suspicious TLD/pattern is handled by scenario, but flag DGA-like domains
        if event.event_type == "dns_query":
            q = event.raw.get("query", "")
            if re.search(r"(evil|mirror|sync)\.(example|io|net)$", q):
                matched.append("suspicious_dns_domain")
                contribution += 0.25
                notes.append(f"DNS query to suspicious domain {q}")

        # R6: admin share write access (lateral movement)
        if event.event_type == "admin_share_access" and event.raw.get("action") == "write":
            matched.append("admin_share_write")
            contribution += 0.3
            notes.append(f"Write access to admin share {event.target} from {event.raw.get('src_host')}")

        # R7: NTLM logon type 3 from new/unexpected source
        if event.event_type == "login_success" and event.raw.get("logon_type") == 3:
            if event.raw.get("is_new_geo") or event.raw.get("new_source_host"):
                matched.append("unexpected_ntlm_logon")
                contribution += 0.15
                notes.append("NTLM network logon from a new/unexpected source")

        # R8: HTTP request to raw IP or suspicious executable download
        if event.event_type == "http_request":
            url = event.target or ""
            if re.search(r"\.exe($|\?)", url) or re.search(r"://\d+\.\d+\.\d+\.\d+", url):
                matched.append("suspicious_download")
                contribution += 0.2
                notes.append(f"Download of executable/suspicious URL {url}")

        suspicious = bool(matched)
        return DetectionResult(
            event_id=event.id,
            suspicious=suspicious,
            matched_rules=matched,
            risk_contribution=min(contribution, 1.0),
            explanation="; ".join(notes) if notes else "No rule matched; event classified as benign.",
        )

    def evaluate_many(self, events: Iterable[SecurityEvent]) -> dict[str, DetectionResult]:
        return {e.id: self.evaluate(e) for e in events}
