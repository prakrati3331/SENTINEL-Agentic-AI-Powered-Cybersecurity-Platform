"""Multi-turn analyst chat grounded in incident data + RAG knowledge base."""

import json
import logging
from typing import Any, Optional

from app.core.llm import LLMClient
from app.core.db import get_session, EventRow, row_to_event
from app.services.knowledge import KnowledgeBase
from sqlalchemy import select

log = logging.getLogger(__name__)


def _incident_events(incident: dict) -> list[dict]:
    ids = incident.get("event_ids") or []
    if not ids:
        return []
    session = get_session()
    try:
        rows = session.execute(select(EventRow).where(EventRow.id.in_(ids))).scalars().all()
        by_id = {row_to_event(r)["id"]: row_to_event(r) for r in rows}
        return [by_id[i] for i in ids if i in by_id]
    finally:
        session.close()


def build_context(incident: dict, question: str) -> str:
    report = incident.get("report") or {}
    events = _incident_events(incident)
    parts = [
        f"Incident: {incident.get('title')}",
        f"ID: {incident.get('id')} | Status: {incident.get('status')}",
        f"Threat type: {incident.get('threat_type')} | Risk: {incident.get('risk_score')}/100 ({incident.get('risk_level')})",
        f"MITRE: {', '.join(incident.get('mitre_techniques') or [])}",
        f"Actors: {incident.get('actors')} | Targets: {incident.get('targets')}",
        f"Analyst decision: {incident.get('analyst_decision')} | Notes: {incident.get('analyst_notes')}",
        "",
        "Risk factors:",
    ]
    for f in (report.get("risk") or {}).get("factors", []):
        parts.append(f"- {f['factor']} (+{f['weight']}): {f['detail']}")
    parts += ["", "Timeline events:"]
    for e in events[:30]:
        parts.append(f"- {e['timestamp']} {e['event_type']} src={e['source']} actor={e['actor']} target={e['target']} sev={e['severity_hint']} rules={e.get('rule_hits')}")
    acts = report.get("recommended_actions") or []
    if acts:
        parts += ["", "Recommended actions:"]
        for a in acts:
            parts.append(f"- {a.get('action')} -> {a.get('target')}: {a.get('rationale')}")
    if incident.get("actions_executed"):
        parts += ["", "Executed actions:"]
        for a in incident["actions_executed"]:
            parts.append(f"- {a.get('action')} -> {a.get('target')} [{a.get('status')}]")
    if incident.get("verification"):
        parts += ["", f"Verification: {incident['verification'].get('summary')}"]

    # RAG: retrieve relevant knowledge + similar past incidents
    kb = KnowledgeBase.get()
    kb_docs = kb.search(question, k=3)
    past = kb.search_reports(question, k=2)
    if kb_docs or past:
        parts += ["", "Retrieved knowledge base context:"]
        for d in (kb_docs + past)[:5]:
            parts.append(f"> {d[:500]}")
    return "\n".join(parts)


def answer_question(incident: dict, question: str, history: Optional[list[dict]] = None) -> dict[str, Any]:
    context = build_context(incident, question)
    llm = LLMClient()

    if llm.available:
        messages = [
            {"role": "system", "content": (
                "You are SENTINEL, an AI SOC analyst assistant. Answer the analyst's question "
                "about the incident using ONLY the provided incident context and knowledge base. "
                "Be concise and technical. If the context doesn't contain the answer, say so. "
                "Cite MITRE technique IDs and event evidence where relevant."
            )},
        ]
        for h in (history or [])[-8:]:
            if h.get("role") in ("user", "assistant") and h.get("content"):
                messages.append({"role": h["role"], "content": str(h["content"])[:2000]})
        messages.append({"role": "user", "content": f"Incident context:\n{context}\n\nAnalyst question: {question}"})
        content = llm.chat_messages(messages, temperature=0.3, max_tokens=800)
        if content:
            return {"answer": content.strip(), "grounded": True, "model": llm.model_chain[0]}

    # Deterministic fallback: answer from structured fields
    report = incident.get("report") or {}
    risk = report.get("risk") or {}
    answer = (
        f"**{incident.get('title')}** — {incident.get('threat_type')} "
        f"(risk {incident.get('risk_score')}/100, {incident.get('risk_level')}).\n\n"
        f"Key risk factors: " + "; ".join(f"{f['factor']} (+{f['weight']})" for f in risk.get("factors", [])[:4]) + ".\n\n"
        f"Status: {incident.get('status')}. See the incident report for the full timeline and recommendations."
    )
    return {"answer": answer, "grounded": False, "model": None}
