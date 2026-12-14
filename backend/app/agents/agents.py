"""SENTINEL agent implementations.

Each agent is a focused function over the shared investigation state.
Deterministic logic handles evidence extraction; the LLM is used for
contextual reasoning, classification rationale, and report writing.
"""

import logging
import re
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Optional

from app.core.llm import LLMClient
from app.core.schemas import (
    CorrelatedIncident, DetectionResult, IncidentReport, ResponseAction,
    RiskAssessment, SecurityEvent, ThreatClassification,
)

log = logging.getLogger(__name__)

# MITRE ATT&CK technique map for the rules/scenarios we detect
RULE_TO_MITRE = {
    "brute_force_repeated_failures": ["T1110"],       # Brute Force
    "account_lockout": ["T1110"],
    "port_scan_external": ["T1046"],                  # Network Service Discovery
    "unsigned_process_execution": ["T1204.002"],      # User Execution: Malicious File
    "suspicious_egress_connection": ["T1071.001"],    # Application Layer Protocol: Web
    "bulk_data_access": ["T1530"],                    # Data from Cloud Storage / Local
    "large_external_upload": ["T1048"],               # Exfiltration Over Alternative Protocol
    "suspicious_dns_domain": ["T1071.004"],          # DNS
    "admin_share_write": ["T1021.002"],               # Remote Services: SMB
    "unexpected_ntlm_logon": ["T1021.002", "T1078"],  # Lateral Movement / Valid Accounts
    "suspicious_download": ["T1105"],                 # Ingress Tool Transfer
}

MITRE_NAMES = {
    "T1110": "Brute Force",
    "T1046": "Network Service Discovery",
    "T1204.002": "User Execution: Malicious File",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1530": "Data from Local System",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1078": "Valid Accounts",
    "T1105": "Ingress Tool Transfer",
}


def _ts(e: SecurityEvent) -> datetime:
    ts = e.timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


# ---------------------------------------------------------------- correlation

def correlate_events(
    events: list[SecurityEvent],
    detections: dict[str, DetectionResult],
    window_minutes: int = 15,
) -> list[CorrelatedIncident]:
    """Group suspicious events that share an actor or target within a time
    window into candidate incidents."""
    suspicious = [e for e in events if detections.get(e.id, DetectionResult(event_id=e.id, suspicious=False)).suspicious]
    if not suspicious:
        return []

    suspicious.sort(key=_ts)
    # union-find over shared actor/target
    parent = {e.id: e.id for e in suspicious}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    keys = defaultdict(list)
    for e in suspicious:
        for k in {f"actor:{e.actor}", f"target:{e.target}"} - {"actor:None", "target:None"}:
            keys[k].append(e)

    for group in keys.values():
        group.sort(key=_ts)
        for a, b in zip(group, group[1:]):
            if abs((_ts(b) - _ts(a)).total_seconds()) <= window_minutes * 60:
                union(a.id, b.id)

    clusters: dict[str, list[SecurityEvent]] = defaultdict(list)
    for e in suspicious:
        clusters[find(e.id)].append(e)

    incidents = []
    batch = uuid.uuid4().hex[:6]
    for i, (_, evts) in enumerate(clusters.items()):
        actors = sorted({e.actor for e in evts if e.actor})
        targets = sorted({e.target for e in evts if e.target})
        rules = sorted({r for e in evts for r in detections[e.id].matched_rules})
        mitre = sorted({m for r in rules for m in RULE_TO_MITRE.get(r, [])})
        incidents.append(CorrelatedIncident(
            id=f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{batch}-{i+1:03d}",
            title=_incident_title(evts, rules),
            event_ids=[e.id for e in evts],
            actors=actors,
            targets=targets,
            mitre_techniques=mitre,
            first_seen=min(_ts(e) for e in evts),
            last_seen=max(_ts(e) for e in evts),
        ))
    return incidents


def _incident_title(events: list[SecurityEvent], rules: list[str]) -> str:
    primary = rules[0] if rules else "suspicious_activity"
    mapping = {
        "brute_force_repeated_failures": "Brute-force authentication attack",
        "port_scan_external": "External reconnaissance / port scan",
        "bulk_data_access": "Potential data exfiltration",
        "unsigned_process_execution": "Suspicious process execution",
        "admin_share_write": "Lateral movement via admin share",
    }
    base = mapping.get(primary, "Suspicious security activity")
    actor = next((e.actor for e in events if e.actor), "unknown actor")
    return f"{base} involving {actor}"


# ------------------------------------------------------- threat classification

THREAT_KEYWORDS = {
    "brute_force": ["brute_force", "login_failed", "account_lockout", "T1110"],
    "lateral_movement": ["admin_share", "ntlm", "T1021", "login_success"],
    "data_exfiltration": ["large_file_access", "file_upload", "T1048", "T1530", "dns_query"],
    "malware_execution": ["process_created", "network_connection", "T1105", "unsigned"],
    "reconnaissance": ["connection_attempt", "port_scan", "T1046"],
}


def classify_threat(
    incident: CorrelatedIncident,
    events: list[SecurityEvent],
    detections: dict[str, DetectionResult],
    llm: LLMClient,
) -> ThreatClassification:
    rule_set = {r for e in events for r in detections.get(e.id, DetectionResult(event_id=e.id, suspicious=False)).matched_rules}
    scores = {t: 0 for t in THREAT_KEYWORDS}
    for t, kws in THREAT_KEYWORDS.items():
        scores[t] = sum(1 for k in kws if any(k in r or k in m for r in rule_set for m in incident.mitre_techniques))
    best = max(scores, key=scores.get)
    confidence = min(0.5 + scores[best] * 0.15, 0.95)
    rationale = f"Rule evidence: {sorted(rule_set)}"

    if llm.available and events:
        summary = _summarize_events(events[:20])
        kb_ctx = _kb_context(incident.mitre_techniques, incident.title)
        result = llm.chat_json(
            "You are a SOC threat analyst. Classify the incident into ONE threat_type "
            "(brute_force | lateral_movement | data_exfiltration | malware_execution | reconnaissance | other), "
            "estimate confidence 0-1, list relevant MITRE ATT&CK technique IDs, and give a one-sentence rationale. "
            "Use the retrieved security knowledge base context if provided.",
            f"Incident: {incident.title}\nActors: {incident.actors}\nEvents:\n{summary}\n"
            f"Deterministic rule hits: {sorted(rule_set)}\n\nKnowledge base context:\n{kb_ctx}",
        )
        if result and result.get("threat_type"):
            return ThreatClassification(
                threat_type=str(result["threat_type"]),
                confidence=float(result.get("confidence", confidence)),
                mitre_techniques=list(result.get("mitre_techniques", incident.mitre_techniques)),
                rationale=str(result.get("rationale", rationale)),
            )

    return ThreatClassification(
        threat_type=best if scores[best] else "suspicious_activity",
        confidence=confidence,
        mitre_techniques=incident.mitre_techniques,
        rationale=rationale,
    )


# ------------------------------------------------------------------- risk

def assess_risk(
    incident: CorrelatedIncident,
    events: list[SecurityEvent],
    detections: dict[str, DetectionResult],
    classification: ThreatClassification,
    llm: LLMClient,
) -> RiskAssessment:
    factors: list[dict[str, Any]] = []
    score = 0.0

    def add(weight: float, factor: str, detail: str):
        nonlocal score
        score += weight
        factors.append({"factor": factor, "weight": weight, "detail": detail})

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    max_sev = max((sev_rank.get(e.severity_hint, 0) for e in events), default=0)
    add(min(max_sev * 8, 32), "event_severity", f"Highest event severity hint: {max_sev}")

    n_rules = len({r for e in events for r in detections.get(e.id, DetectionResult(event_id=e.id, suspicious=False)).matched_rules})
    add(min(n_rules * 6, 30), "rule_coverage", f"{n_rules} distinct detection rules matched")

    n_events = len(events)
    add(min(n_events * 2, 20), "event_volume", f"{n_events} correlated events")

    if any(self_ext := [a for a in incident.actors if re.match(r"^\d+\.\d+\.\d+\.\d+$", a)]):
        external = [a for a in self_ext if not a.startswith(("10.", "192.168.", "172.16."))]
        if external:
            add(15, "external_actor", f"External actor(s): {external}")

    if classification.threat_type == "data_exfiltration":
        add(20, "threat_type", "Data exfiltration pattern detected")
    elif classification.threat_type == "malware_execution":
        add(15, "threat_type", "Malware execution indicators present")

    score = min(score, 100.0)
    level = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"

    explanation = f"Deterministic risk score {score:.0f}/100 ({level}) from {len(factors)} weighted factors."
    if llm.available:
        llm_exp = llm.chat(
            "You are a SOC risk analyst. In 2-3 sentences explain this risk assessment "
            "to a security engineer, referencing the factors.",
            f"Incident: {incident.title}\nThreat: {classification.threat_type} "
            f"(confidence {classification.confidence:.0%})\nScore: {score:.0f} ({level})\n"
            f"Factors: {factors}",
            max_tokens=200,
        )
        if llm_exp:
            explanation += " LLM analysis: " + llm_exp.strip()

    return RiskAssessment(score=score, level=level, factors=factors, explanation=explanation)


# ------------------------------------------------------------- intel / plan

def enrich_threat_intel(
    incident: CorrelatedIncident,
    classification: ThreatClassification,
    llm: LLMClient,
) -> dict[str, Any]:
    """Build a threat-intel context block: MITRE names + LLM-enriched notes."""
    techniques = [
        {"id": t, "name": MITRE_NAMES.get(t, "Unknown"), "tactic": _mitre_tactic(t)}
        for t in classification.mitre_techniques or incident.mitre_techniques
    ]
    intel: dict[str, Any] = {"techniques": techniques, "ioc_count": len(incident.actors) + len(incident.targets)}
    kb_ctx = _kb_context(classification.mitre_techniques or incident.mitre_techniques, incident.title)
    if kb_ctx:
        intel["knowledge"] = kb_ctx
    if llm.available:
        ctx = llm.chat(
            "You are a threat intelligence analyst. Given MITRE ATT&CK techniques, IOCs and retrieved "
            "knowledge base context, produce a short briefing: likely adversary objective, typical next "
            "steps, and priority intelligence to collect. Under 150 words.",
            f"Techniques: {techniques}\nActors: {incident.actors}\nTargets: {incident.targets}\n"
            f"Threat type: {classification.threat_type}\n\nKnowledge base context:\n{kb_ctx}",
            max_tokens=300,
        )
        if ctx:
            intel["briefing"] = ctx.strip()
    return intel


def _kb_context(technique_ids: list[str], title: str) -> str:
    try:
        from app.services.knowledge import KnowledgeBase
        return KnowledgeBase.get().context_for_techniques(technique_ids or [], k=4)
    except Exception:  # noqa: BLE001
        return ""


def _mitre_tactic(tech_id: str) -> str:
    base = tech_id.split(".")[0]
    return {
        "T1110": "Credential Access", "T1046": "Discovery",
        "T1204": "Execution", "T1071": "Command and Control",
        "T1530": "Collection", "T1048": "Exfiltration",
        "T1021": "Lateral Movement", "T1078": "Defense Evasion", "T1105": "Command and Control",
    }.get(base, "Unknown")


def plan_response(
    incident: CorrelatedIncident,
    events: list[SecurityEvent],
    classification: ThreatClassification,
    risk: RiskAssessment,
    llm: LLMClient,
) -> list[ResponseAction]:
    """Generate recommended response actions. Falls back to deterministic
    playbook when the LLM is unavailable."""
    actions: list[ResponseAction] = []
    actors = incident.actors
    ips = [a for a in actors if re.match(r"^\d+\.\d+\.\d+\.\d+$", a)]
    users = [a for a in actors if not re.match(r"^\d+\.\d+\.\d+\.\d+$", a) and "@" not in a]
    hosts = [t for t in incident.targets if re.match(r"^(ws|srv)-", str(t))]

    tt = classification.threat_type
    if tt in ("brute_force", "lateral_movement") or "T1110" in (classification.mitre_techniques or []):
        for u in users[:3]:
            actions.append(ResponseAction(action="disable_account", target=u,
                rationale=f"Account '{u}' targeted by {tt.replace('_', ' ')} activity."))
        for ip in ips[:5]:
            actions.append(ResponseAction(action="block_ip", target=ip,
                rationale=f"Source IP {ip} associated with malicious authentication attempts."))
    if tt in ("data_exfiltration", "malware_execution") or hosts:
        for h in hosts[:3]:
            actions.append(ResponseAction(action="isolate_host", target=h,
                rationale=f"Host {h} shows {tt.replace('_', ' ')} indicators; isolate pending investigation."))
        for ip in ips[:3]:
            actions.append(ResponseAction(action="sinkhole_domain" if "dns" in str(events[0].event_type if events else "") else "block_ip",
                target=ip, rationale="Cut off command-and-control / exfiltration channel."))
    if not actions:
        actions.append(ResponseAction(action="escalate_to_analyst", target="soc-team",
            rationale="No automated playbook matched; manual analyst review required."))

    # Playbook memory: retrieve past analyst decisions as few-shot precedent
    precedents_text = ""
    try:
        from app.services.pipeline import recent_decisions
        precedents = recent_decisions(classification.threat_type, limit=8)
        if precedents:
            lines = [f"- [{p['decision'].upper()}] {p['action']} -> {p['target']} "
                     f"(threat={p['threat_type']}, risk={p['risk_score']}, notes: {p['notes'] or 'none'})"
                     for p in precedents]
            precedents_text = "Past analyst decisions on similar incidents:\n" + "\n".join(lines)
    except Exception:  # noqa: BLE001
        precedents_text = ""

    # Let the LLM refine/extend the plan when available
    if llm.available:
        refined = llm.chat_json(
            "You are an incident responder. Given the incident context and draft actions, "
            "return JSON {\"actions\": [{\"action\": str, \"target\": str, \"rationale\": str, "
            "\"reversible\": bool}]}. Keep actions concrete and reversible where possible. "
            "Allowed actions: block_ip, disable_account, isolate_host, sinkhole_domain, revoke_token, escalate_to_analyst.",
            f"Incident: {incident.title}\nThreat: {classification.threat_type}\n"
            f"Risk: {risk.score:.0f} ({risk.level})\nDraft actions: "
            f"{[a.model_dump() for a in actions[:8]]}\n\n{precedents_text}",
            temperature=0.3,
        )
        if refined and isinstance(refined.get("actions"), list) and refined["actions"]:
            parsed = []
            for a in refined["actions"][:10]:
                try:
                    parsed.append(ResponseAction(
                        action=str(a.get("action", "escalate_to_analyst")),
                        target=str(a.get("target", "unknown")),
                        rationale=str(a.get("rationale", "")),
                        reversible=bool(a.get("reversible", True)),
                    ))
                except Exception:  # noqa: BLE001
                    continue
            if parsed:
                actions = parsed

    # de-dup
    seen, out = set(), []
    for a in actions:
        key = (a.action, a.target)
        if key not in seen:
            seen.add(key)
            out.append(a)
    return out


# ------------------------------------------------------------------ report

def write_report(
    incident: CorrelatedIncident,
    events: list[SecurityEvent],
    classification: ThreatClassification,
    risk: RiskAssessment,
    intel: dict[str, Any],
    actions: list[ResponseAction],
    llm: LLMClient,
) -> IncidentReport:
    timeline = [
        {"time": _ts(e).isoformat(), "type": e.event_type, "source": e.source,
         "actor": e.actor, "target": e.target}
        for e in sorted(events, key=_ts)
    ]

    md = _fallback_report_markdown(incident, timeline, classification, risk, intel, actions)
    if llm.available:
        summary = llm.chat(
            "You are a SOC lead writing an executive incident summary. Write 3-5 sentences: "
            "what happened, who/what was involved, why it matters, and what happens next. No markdown.",
            f"Incident: {incident.title}\nThreat: {classification.threat_type} "
            f"({classification.confidence:.0%})\nRisk: {risk.score:.0f} ({risk.level})\n"
            f"Actors: {incident.actors}\nTargets: {incident.targets}\n"
            f"MITRE: {classification.mitre_techniques}\nTimeline events: {len(timeline)}",
            max_tokens=300,
        )
        if summary:
            md = f"## Executive Summary\n\n{summary.strip()}\n\n" + md

    return IncidentReport(
        incident_id=incident.id,
        summary=(md.split("\n\n")[1] if "\n\n" in md else incident.title),
        timeline=timeline,
        classification=classification,
        risk=risk,
        recommended_actions=actions,
        intel=intel,
        generated_at=datetime.now(timezone.utc),
        markdown=md,
    )


def _fallback_report_markdown(incident, timeline, classification, risk, intel, actions) -> str:
    lines = [
        f"# Incident Report — {incident.id}",
        "",
        f"**Title:** {incident.title}",
        f"**Status:** awaiting analyst approval",
        f"**Threat type:** {classification.threat_type} (confidence {classification.confidence:.0%})",
        f"**Risk score:** {risk.score:.0f}/100 ({risk.level})",
        f"**MITRE ATT&CK:** {', '.join(classification.mitre_techniques) or 'none'}",
        "",
        "## Risk Factors",
    ]
    for f in risk.factors:
        lines.append(f"- **{f['factor']}** (+{f['weight']}): {f['detail']}")
    lines += ["", "## Timeline"]
    for t in timeline:
        lines.append(f"- `{t['time']}` **{t['type']}** — {t['source']} | actor={t['actor']} target={t['target']}")
    lines += ["", "## Recommended Response Actions (require approval)"]
    for a in actions:
        lines.append(f"- `{a.action}` → **{a.target}** — {a.rationale}")
    lines += ["", "## Threat Intelligence"]
    for tech in intel.get("techniques", []):
        lines.append(f"- {tech['id']} {tech['name']} ({tech['tactic']})")
    if intel.get("briefing"):
        lines += ["", intel["briefing"]]
    if intel.get("knowledge"):
        lines += ["", "## Retrieved Knowledge (RAG)"]
        for doc in intel["knowledge"].split("\n---\n")[:3]:
            lines.append(f"> {doc[:400]}")
    return "\n".join(lines)


# ------------------------------------------------------------------ critic

def critique_investigation(
    incident: CorrelatedIncident,
    events: list[SecurityEvent],
    detections: dict[str, DetectionResult],
    classification: ThreatClassification,
    risk: RiskAssessment,
    llm: LLMClient,
) -> dict[str, Any]:
    """Skeptic/critic agent: challenges the investigation's conclusions to
    surface false-positive risk before human review."""
    rule_set = sorted({r for e in events for r in detections.get(e.id, DetectionResult(event_id=e.id, suspicious=False)).matched_rules})
    n_events = len(events)

    # Deterministic heuristics for weak cases
    weak_signals = []
    if n_events <= 2:
        weak_signals.append("very few correlated events")
    if len(rule_set) <= 1:
        weak_signals.append("only one detection rule matched")
    if all(e.severity_hint in ("info", "low") for e in events):
        weak_signals.append("no medium+ severity events")
    if any("login_success" == e.event_type and not e.raw.get("logon_type") for e in events) and not rule_set:
        weak_signals.append("only benign-looking successful logins")

    verdict = "confirmed"
    confidence_note = ""
    if weak_signals and risk.score < 50:
        verdict = "questioned"
        confidence_note = f"Weak evidence: {'; '.join(weak_signals)}. Consider false positive (e.g., scheduled scan, admin activity)."

    if llm.available:
        result = llm.chat_json(
            "You are a skeptical SOC lead reviewing an investigation BEFORE analyst approval. "
            "Challenge the conclusions: look for benign explanations (admin work, scanners, backups, "
            "software updates), missing evidence, or over-confident classification. "
            "Return JSON: {\"verdict\": \"confirmed\"|\"questioned\"|\"likely_false_positive\", "
            "\"confidence_adjustment\": float (-0.3..0.3), \"notes\": str (2-3 sentences)}.",
            f"Incident: {incident.title}\nThreat: {classification.threat_type} "
            f"({classification.confidence:.0%})\nRisk: {risk.score:.0f} ({risk.level})\n"
            f"Events: {n_events}, rule hits: {rule_set}\n"
            f"Sample events: {_summarize_events(events[:10])}\n"
            f"Deterministic concerns: {weak_signals or 'none'}",
            temperature=0.3,
        )
        if result and result.get("verdict"):
            return {
                "verdict": str(result["verdict"]),
                "confidence_adjustment": float(result.get("confidence_adjustment", 0.0)),
                "notes": str(result.get("notes", "")),
                "deterministic_concerns": weak_signals,
                "agent": "llm-critic",
            }

    return {
        "verdict": verdict,
        "confidence_adjustment": -0.1 if verdict == "questioned" else 0.0,
        "notes": confidence_note or "No significant concerns raised by deterministic checks.",
        "deterministic_concerns": weak_signals,
        "agent": "heuristic-critic",
    }


# ------------------------------------------------------------------ helpers

def _summarize_events(events: list[SecurityEvent]) -> str:
    lines = []
    for e in events[:20]:
        lines.append(f"- {e.event_type} @ {e.source} actor={e.actor} target={e.target} sev={e.severity_hint}")
    return "\n".join(lines)
