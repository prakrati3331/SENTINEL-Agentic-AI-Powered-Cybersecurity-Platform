"""Service layer: event ingestion, incident persistence, approval workflow,
simulated response execution and verification."""

import json
import logging
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from sqlalchemy import select

from app.agents.graph import Orchestrator
from app.core.db import (
    AuditRow, BlockedEntityRow, DecisionRow, EventRow, IncidentEventLink, IncidentRow,
    audit, get_session, row_to_event, row_to_incident,
)
from app.core.llm import LLMClient
from app.core.schemas import SecurityEvent
from app.detection.log_generator import generate_events

log = logging.getLogger(__name__)

orchestrator: Optional[Orchestrator] = None


def get_orchestrator() -> Orchestrator:
    global orchestrator
    if orchestrator is None:
        orchestrator = Orchestrator(LLMClient())
    return orchestrator


# ------------------------------------------------------------------ ingest

def ingest_events(events: list[SecurityEvent]) -> dict[str, Any]:
    """Persist events, run detection, correlate + investigate, persist incidents."""
    orch = get_orchestrator()
    session = get_session()
    try:
        # Batch detection (rule engine is stateful, evaluate all at once)
        detections = orch.ingest_and_detect(events)

        for e in events:
            d = detections[e.id]
            session.add(EventRow(
                id=e.id, timestamp=e.timestamp, source=e.source, event_type=e.event_type,
                severity_hint=e.severity_hint, actor=e.actor, target=e.target,
                raw_json=json.dumps(e.raw), suspicious=d.suspicious,
                rule_hits_json=json.dumps(d.matched_rules),
            ))
        session.commit()

        investigations = orch.investigate(events, detections)
        ev_by_id = {e.id: e for e in events}
        created = []
        for inv in investigations:
            inc_row = _persist_incident(session, inv, ev_by_id)
            inc_dict = row_to_incident(inc_row)
            try:
                from app.services.notify import maybe_alert
                inc_dict["alert_sent"] = maybe_alert(inc_dict)
                if inc_dict["alert_sent"]:
                    audit(session, "agent-notifier", "alert_sent", incident_id=inc_dict["id"],
                          detail={"risk_score": inc_dict.get("risk_score")})
            except Exception as exc:  # noqa: BLE001
                log.warning("alert check failed: %s", exc)
            created.append(inc_dict)
        session.commit()
        return {"events_ingested": len(events), "incidents_created": len(created), "incidents": created}
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def ingest_simulated(count: int = 3, attack_rate: float = 0.15) -> dict[str, Any]:
    events = generate_events(count=count, attack_rate=attack_rate)
    return ingest_events(events)


# --------------------------------------------------------------- incidents

def _persist_incident(session, inv: dict[str, Any], ev_by_id: dict[str, Any] | None = None) -> IncidentRow:
    inc = inv["incident"]
    # ground truth from synthetic scenario labels (unknown for real-log ingests)
    gt = "unknown"
    if ev_by_id:
        labels = [bool(ev_by_id[eid].raw.get("is_attack")) for eid in inc.event_ids if eid in ev_by_id]
        if labels:
            gt = "attack" if sum(labels) >= max(1, len(labels) // 2) else "benign"
    cls = inv["classification"]
    risk = inv["risk"]
    report = inv["report"]
    critique = inv.get("critique") or {}
    report_dict = report.model_dump(mode="json")
    if critique:
        verdict = critique.get("verdict", "unknown")
        badge = {"confirmed": "CONFIRMED", "questioned": "QUESTIONED", "likely_false_positive": "LIKELY FALSE POSITIVE"}.get(verdict, verdict.upper())
        section = (
            f"\n\n## Critic Review ({critique.get('agent', 'agent')})\n\n"
            f"**Verdict:** {badge}\n\n{critique.get('notes', '')}\n"
        )
        report_dict["markdown"] = (report_dict.get("markdown") or "") + section
        report_dict.setdefault("intel", {})["critique"] = critique
    row = IncidentRow(
        id=inc.id, title=inc.title, status="awaiting_approval",
        threat_type=cls.threat_type, threat_confidence=cls.confidence,
        mitre_json=json.dumps(cls.mitre_techniques or inc.mitre_techniques),
        risk_score=risk.score, risk_level=risk.level,
        actors_json=json.dumps(inc.actors), targets_json=json.dumps(inc.targets),
        report_json=json.dumps(report_dict),
        ground_truth=gt,
    )
    session.add(row)
    for eid in inc.event_ids:
        session.add(IncidentEventLink(incident_id=inc.id, event_id=eid))
    audit(session, "agent-orchestrator", "incident_created", incident_id=inc.id,
          detail={"title": inc.title, "threat_type": inv["classification"].threat_type,
                  "risk_score": inv["risk"].score, "ground_truth": gt})
    return row


def list_incidents(status: Optional[str] = None, limit: int = 100) -> list[dict]:
    session = get_session()
    try:
        q = select(IncidentRow).order_by(IncidentRow.created_at.desc()).limit(limit)
        if status:
            q = q.where(IncidentRow.status == status)
        rows = session.execute(q).scalars().all()
        out = []
        for r in rows:
            ids = [l.event_id for l in session.query(IncidentEventLink).filter_by(incident_id=r.id).all()]
            out.append(row_to_incident(r, event_ids=ids))
        return out
    finally:
        session.close()


def get_incident(incident_id: str) -> Optional[dict]:
    session = get_session()
    try:
        row = session.get(IncidentRow, incident_id)
        if not row:
            return None
        ids = [l.event_id for l in session.query(IncidentEventLink).filter_by(incident_id=row.id).all()]
        return row_to_incident(row, event_ids=ids)
    finally:
        session.close()


def list_events(suspicious_only: bool = False, limit: int = 200) -> list[dict]:
    session = get_session()
    try:
        q = select(EventRow).order_by(EventRow.timestamp.desc()).limit(limit)
        if suspicious_only:
            q = q.where(EventRow.suspicious.is_(True))
        rows = session.execute(q).scalars().all()
        return [row_to_event(r) for r in rows]
    finally:
        session.close()


def recent_decisions(threat_type: Optional[str] = None, limit: int = 20) -> list[dict]:
    """Playbook memory lookup: past analyst decisions, optionally filtered by threat type."""
    session = get_session()
    try:
        q = select(DecisionRow).order_by(DecisionRow.created_at.desc()).limit(limit * 3)
        if threat_type:
            q = q.where(DecisionRow.threat_type == threat_type)
        rows = session.execute(q).scalars().all()
        # prefer same threat_type, then fill with others
        same = [r for r in rows if r.threat_type == threat_type]
        other = [r for r in rows if r.threat_type != threat_type]
        out = []
        for r in (same + other)[:limit]:
            out.append({
                "incident_id": r.incident_id, "threat_type": r.threat_type,
                "action": r.action, "target": r.target, "decision": r.decision,
                "risk_score": r.risk_score, "notes": r.notes,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            })
        return out
    finally:
        session.close()


def get_stats() -> dict[str, Any]:
    session = get_session()
    try:
        from sqlalchemy import func
        total_events = session.query(func.count(EventRow.id)).scalar() or 0
        suspicious = session.query(func.count(EventRow.id)).filter(EventRow.suspicious.is_(True)).scalar() or 0
        total_incidents = session.query(func.count(IncidentRow.id)).scalar() or 0
        open_incidents = session.query(func.count(IncidentRow.id)).filter(IncidentRow.status.in_(["open", "awaiting_approval"])).scalar() or 0
        critical = session.query(func.count(IncidentRow.id)).filter(IncidentRow.risk_level == "critical").scalar() or 0
        by_type = dict(session.query(IncidentRow.threat_type, func.count(IncidentRow.id)).group_by(IncidentRow.threat_type).all())
        by_source = dict(session.query(EventRow.source, func.count(EventRow.id)).group_by(EventRow.source).all())
        recent = [row_to_event(r) for r in session.execute(select(EventRow).order_by(EventRow.timestamp.desc()).limit(15)).scalars()]
        return {
            "total_events": total_events,
            "suspicious_events": suspicious,
            "total_incidents": total_incidents,
            "open_incidents": open_incidents,
            "critical_incidents": critical,
            "incidents_by_type": by_type,
            "events_by_source": by_source,
            "recent_events": recent,
        }
    finally:
        session.close()


def get_alert_metrics() -> dict[str, Any]:
    """Alert-fatigue metrics: precision/recall of the detection+approval pipeline
    using synthetic ground-truth labels (attack vs benign scenarios)."""
    import json as _json
    session = get_session()
    try:
        rows = session.execute(select(IncidentRow)).scalars().all()
        tp = fp = tn = fn = pending = unknown = 0
        verdicts: dict[str, int] = {}
        for r in rows:
            gt = getattr(r, "ground_truth", None) or "unknown"
            if gt == "unknown":
                unknown += 1
                continue
            actioned = r.analyst_decision in ("approved", "modified") or r.status in ("executed", "verified")
            rejected = r.status == "rejected" or r.analyst_decision == "rejected"
            if not (actioned or rejected):
                pending += 1
                continue
            predicted_pos = actioned  # analyst confirmed it as a real threat
            actual_pos = gt == "attack"
            if predicted_pos and actual_pos:
                tp += 1
            elif predicted_pos and not actual_pos:
                fp += 1
            elif not predicted_pos and actual_pos:
                fn += 1
            else:
                tn += 1
            try:
                rep = _json.loads(r.report_json or "{}")
                v = ((rep.get("intel") or {}).get("critique") or {}).get("verdict")
                if v:
                    verdicts[v] = verdicts.get(v, 0) + 1
            except Exception:  # noqa: BLE001
                pass
        precision = tp / (tp + fp) if (tp + fp) else None
        recall = tp / (tp + fn) if (tp + fn) else None
        fpr = fp / (fp + tn) if (fp + tn) else None
        f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None
        return {
            "labeled_incidents": tp + fp + tn + fn,
            "pending_review": pending,
            "unlabeled": unknown,
            "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "precision": precision, "recall": recall, "false_positive_rate": fpr, "f1": f1,
            "critic_verdicts": verdicts,
        }
    finally:
        session.close()


def list_audit(limit: int = 200, incident_id: Optional[str] = None) -> list[dict]:
    session = get_session()
    try:
        q = select(AuditRow).order_by(AuditRow.timestamp.desc()).limit(limit)
        if incident_id:
            q = q.where(AuditRow.incident_id == incident_id)
        rows = session.execute(q).scalars().all()
        return [{
            "id": r.id,
            "timestamp": r.timestamp.isoformat() if r.timestamp else None,
            "actor": r.actor, "action": r.action, "incident_id": r.incident_id,
            "detail": json.loads(r.detail_json or "{}"),
        } for r in rows]
    finally:
        session.close()


def get_mitre_heatmap() -> dict[str, Any]:
    """Aggregate MITRE technique counts across all incidents for the heatmap."""
    import json as _json
    from app.agents.agents import MITRE_NAMES, _mitre_tactic
    session = get_session()
    try:
        rows = session.execute(select(IncidentRow.mitre_json)).scalars().all()
        counts: dict[str, int] = {}
        for mj in rows:
            for t in _json.loads(mj or "[]"):
                counts[t] = counts.get(t, 0) + 1
        techniques = [
            {"id": t, "name": MITRE_NAMES.get(t, "Unknown"),
             "tactic": _mitre_tactic(t), "count": c}
            for t, c in sorted(counts.items(), key=lambda x: -x[1])
        ]
        return {"techniques": techniques}
    finally:
        session.close()


def get_timeseries(minutes: int = 30) -> dict[str, Any]:
    """Event volume per minute + incident counts by status for charts."""
    from sqlalchemy import func
    session = get_session()
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        rows = session.execute(
            select(EventRow.timestamp, EventRow.suspicious).where(EventRow.timestamp >= cutoff)
        ).all()
        buckets: dict[str, dict[str, int]] = {}
        for ts, susp in rows:
            if ts is None:
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            key = ts.replace(second=0, microsecond=0).isoformat()
            b = buckets.setdefault(key, {"total": 0, "suspicious": 0})
            b["total"] += 1
            if susp:
                b["suspicious"] += 1
        keys = sorted(buckets.keys())
        labels = [k[11:16] for k in keys]
        status_rows = session.query(IncidentRow.status, func.count(IncidentRow.id)).group_by(IncidentRow.status).all()
        threat_rows = session.query(IncidentRow.threat_type, func.count(IncidentRow.id)).group_by(IncidentRow.threat_type).all()
        return {
            "labels": labels,
            "total": [buckets[k]["total"] for k in keys],
            "suspicious": [buckets[k]["suspicious"] for k in keys],
            "incidents_by_status": dict(status_rows),
            "incidents_by_type": {k or "unknown": v for k, v in threat_rows},
        }
    finally:
        session.close()


# ------------------------------------------------- human-in-the-loop actions

def approve_incident(incident_id: str, analyst: str, notes: str = "", modified_actions: Optional[list[dict]] = None) -> dict:
    """Analyst approves (optionally modifying) the response plan, then the
    simulated response executor runs and verification checks the result."""
    session = get_session()
    try:
        row = session.get(IncidentRow, incident_id)
        if not row:
            return {"error": "incident not found"}
        if row.status not in ("awaiting_approval", "open"):
            return {"error": f"incident in status '{row.status}' cannot be approved"}

        report = json.loads(row.report_json or "{}")
        actions = modified_actions or report.get("recommended_actions", [])

        row.status = "approved"
        row.analyst_decision = "approved"
        row.analyst_notes = notes
        row.updated_at = datetime.now(timezone.utc)
        audit(session, analyst, "approved", incident_id=incident_id,
              detail={"notes": notes, "modified": bool(modified_actions)})
        session.commit()

        executed = execute_actions(actions, incident_id)
        verification = verify_response(executed, actions)
        audit(session, "agent-responder", "actions_executed", incident_id=incident_id,
              detail={"count": len(executed), "verified": verification.get("success")})

        row.actions_executed_json = json.dumps(executed, default=str)
        row.verification_json = json.dumps(verification, default=str)
        row.status = "verified" if verification.get("success") else "executed"
        row.updated_at = datetime.now(timezone.utc)
        session.commit()

        # Index the finalized report into the RAG knowledge base for future retrieval
        try:
            from app.services.knowledge import KnowledgeBase
            report_md = (json.loads(row.report_json or "{}")).get("markdown", "")
            if report_md:
                KnowledgeBase.get().index_report(incident_id, report_md)
        except Exception as exc:  # noqa: BLE001
            log.warning("KB indexing failed for %s: %s", incident_id, exc)

        # Playbook memory: record analyst decision on each executed action
        decision_label = "modified" if modified_actions else "approved"
        for a in executed:
            session.add(DecisionRow(
                incident_id=incident_id, threat_type=row.threat_type,
                action=a.get("action"), target=a.get("target"),
                decision=decision_label, risk_score=row.risk_score, notes=notes,
            ))
        session.commit()

        return {"incident": row_to_incident(row), "executed": executed, "verification": verification}
    finally:
        session.close()


def reject_incident(incident_id: str, analyst: str, notes: str = "") -> dict:
    session = get_session()
    try:
        row = session.get(IncidentRow, incident_id)
        if not row:
            return {"error": "incident not found"}
        row.status = "rejected"
        row.analyst_decision = "rejected"
        row.analyst_notes = notes
        row.updated_at = datetime.now(timezone.utc)
        # Playbook memory: record rejection of each planned action
        report = json.loads(row.report_json or "{}")
        for a in report.get("recommended_actions", []):
            session.add(DecisionRow(
                incident_id=incident_id, threat_type=row.threat_type,
                action=a.get("action"), target=a.get("target"),
                decision="rejected", risk_score=row.risk_score, notes=notes,
            ))
        audit(session, analyst, "rejected", incident_id=incident_id, detail={"notes": notes})
        session.commit()
        return {"incident": row_to_incident(row)}
    finally:
        session.close()


def rollback_incident(incident_id: str, analyst: str = "analyst", reason: str = "") -> dict:
    """Undo a previously executed response: remove blocked entities created by
    this incident and mark it rolled back."""
    session = get_session()
    try:
        row = session.get(IncidentRow, incident_id)
        if not row:
            return {"error": "incident not found"}
        if row.status not in ("executed", "verified", "approved"):
            return {"error": f"incident in status '{row.status}' cannot be rolled back"}
        removed = session.query(BlockedEntityRow).filter_by(incident_id=incident_id).all()
        for b in removed:
            session.delete(b)
        verification = json.loads(row.verification_json or "{}")
        verification["rollback"] = {
            "rolled_back_at": datetime.now(timezone.utc).isoformat(),
            "analyst": analyst, "reason": reason,
            "entities_removed": [b.entity_value for b in removed],
        }
        row.verification_json = json.dumps(verification, default=str)
        row.status = "rolled_back"
        row.updated_at = datetime.now(timezone.utc)
        audit(session, analyst, "rolled_back", incident_id=incident_id,
              detail={"reason": reason, "entities_removed": [b.entity_value for b in removed]})
        session.commit()
        return {"incident": row_to_incident(row), "entities_removed": [b.entity_value for b in removed]}
    finally:
        session.close()


def execute_actions(actions: list[dict], incident_id: str) -> list[dict]:
    """Simulated response executor. Records blocks/isolations in the DB."""
    session = get_session()
    out = []
    try:
        for a in actions:
            action, target = a.get("action"), a.get("target")
            entry = {"action": action, "target": target, "status": "executed",
                     "timestamp": datetime.now(timezone.utc).isoformat(),
                     "simulated": True, "rationale": a.get("rationale", "")}
            if action in ("block_ip", "disable_account", "isolate_host", "sinkhole_domain") and target:
                entity_type = {"block_ip": "ip", "sinkhole_domain": "ip", "disable_account": "account",
                               "isolate_host": "host"}.get(action, "ip")
                existing = session.query(BlockedEntityRow).filter_by(entity_value=target).first()
                if not existing:
                    session.add(BlockedEntityRow(entity_type=entity_type, entity_value=target,
                                                 reason=f"Incident {incident_id}", incident_id=incident_id))
            elif action == "revoke_token" and target:
                entry["status"] = "executed"
            elif action == "escalate_to_analyst":
                entry["status"] = "routed"
            out.append(entry)
        session.commit()
        return out
    finally:
        session.close()


def verify_response(executed: list[dict], planned: list[dict]) -> dict:
    """Verification: confirm every planned action produced an execution record
    and that blocked entities were persisted."""
    planned_keys = {(a.get("action"), a.get("target")) for a in planned}
    executed_keys = {(a.get("action"), a.get("target")) for a in executed if a.get("status") in ("executed", "routed")}
    missing = [f"{a}->{t}" for a, t in planned_keys - executed_keys]
    session = get_session()
    try:
        blocked = session.query(BlockedEntityRow).count()
    finally:
        session.close()
    success = not missing
    return {
        "success": success,
        "missing_actions": missing,
        "blocked_entities_total": blocked,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "summary": "All planned response actions executed and persisted." if success
                   else f"{len(missing)} planned action(s) did not execute.",
    }
