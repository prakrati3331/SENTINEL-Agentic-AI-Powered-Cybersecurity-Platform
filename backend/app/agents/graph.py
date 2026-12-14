"""LangGraph-based investigation orchestration.

Pipeline: correlate -> classify -> risk -> intel -> response_plan -> report
The graph ends in an "awaiting_approval" state; a human approves via the API,
which triggers execution + verification.
"""

import logging
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from app.agents.agents import (
    assess_risk, classify_threat, correlate_events, critique_investigation,
    enrich_threat_intel, plan_response, write_report,
)
from app.core.llm import LLMClient
from app.core.schemas import CorrelatedIncident, SecurityEvent, DetectionResult
from app.detection.rules import RuleEngine

log = logging.getLogger(__name__)


class InvestigationState(TypedDict, total=False):
    events: list[SecurityEvent]
    detections: dict[str, DetectionResult]
    incidents: list[CorrelatedIncident]
    current_incident: CorrelatedIncident
    incident_events: list[SecurityEvent]
    classification: Any
    risk: Any
    intel: dict[str, Any]
    actions: list[Any]
    report: Any
    critique: dict[str, Any]


def build_graph(llm: LLMClient):
    def node_correlate(state: InvestigationState) -> InvestigationState:
        incidents = correlate_events(state["events"], state["detections"])
        state["incidents"] = incidents
        log.info("correlation produced %d incident candidate(s)", len(incidents))
        return state

    def node_classify(state: InvestigationState) -> InvestigationState:
        inc = state["current_incident"]
        evts = [e for e in state["events"] if e.id in set(inc.event_ids)]
        state["incident_events"] = evts
        state["classification"] = classify_threat(inc, evts, state["detections"], llm)
        return state

    def node_risk(state: InvestigationState) -> InvestigationState:
        state["risk"] = assess_risk(
            state["current_incident"], state["incident_events"],
            state["detections"], state["classification"], llm,
        )
        return state

    def node_intel(state: InvestigationState) -> InvestigationState:
        state["intel"] = enrich_threat_intel(state["current_incident"], state["classification"], llm)
        return state

    def node_plan(state: InvestigationState) -> InvestigationState:
        state["actions"] = plan_response(
            state["current_incident"], state["incident_events"],
            state["classification"], state["risk"], llm,
        )
        return state

    def node_report(state: InvestigationState) -> InvestigationState:
        state["report"] = write_report(
            state["current_incident"], state["incident_events"],
            state["classification"], state["risk"], state["intel"],
            state["actions"], llm,
        )
        return state

    def node_critic(state: InvestigationState) -> InvestigationState:
        state["critique"] = critique_investigation(
            state["current_incident"], state["incident_events"],
            state["detections"], state["classification"], state["risk"], llm,
        )
        log.info("critic verdict: %s", state["critique"].get("verdict"))
        return state

    g = StateGraph(InvestigationState)
    g.add_node("correlate", node_correlate)
    g.add_node("classify", node_classify)
    g.add_node("risk", node_risk)
    g.add_node("intel", node_intel)
    g.add_node("plan", node_plan)
    g.add_node("report", node_report)
    g.add_node("critic", node_critic)

    g.set_entry_point("correlate")
    g.add_edge("correlate", "classify")
    g.add_edge("classify", "risk")
    g.add_edge("risk", "intel")
    g.add_edge("intel", "plan")
    g.add_edge("plan", "report")
    g.add_edge("report", "critic")
    g.add_edge("critic", END)
    return g.compile()


class Orchestrator:
    """Runs the investigation graph and persists incident drafts."""

    def __init__(self, llm: LLMClient) -> None:
        self.llm = llm
        self.graph = build_graph(llm)
        self.rule_engine = RuleEngine()

    def ingest_and_detect(self, events: list[SecurityEvent]) -> dict[str, DetectionResult]:
        return self.rule_engine.evaluate_many(events)

    def investigate(self, events: list[SecurityEvent], detections: dict[str, DetectionResult]) -> list[dict[str, Any]]:
        """Run correlation + full agent pipeline for each incident candidate.
        Returns list of incident dicts ready for persistence."""
        incidents = correlate_events(events, detections)
        results = []
        for inc in incidents:
            state: InvestigationState = {
                "events": events,
                "detections": detections,
                "incidents": incidents,
                "current_incident": inc,
            }
            final = self.graph.invoke(state)
            results.append({
                "incident": final["current_incident"],
                "classification": final["classification"],
                "risk": final["risk"],
                "intel": final["intel"],
                "actions": final["actions"],
                "report": final["report"],
                "critique": final.get("critique", {}),
            })
        return results
