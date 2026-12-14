from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.api.deps import require_role
from app.services import pipeline

router = APIRouter(tags=["incidents"])

analyst_dep = require_role("admin", "analyst")


class DecisionIn(BaseModel):
    analyst: str = "analyst"
    notes: str = ""
    modified_actions: Optional[list[dict]] = None


@router.get("/incidents")
def list_incidents(status: Optional[str] = None, limit: int = 100):
    return pipeline.list_incidents(status=status, limit=limit)


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str):
    inc = pipeline.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    return inc


@router.post("/incidents/{incident_id}/approve")
def approve(incident_id: str, body: DecisionIn, user: dict = Depends(analyst_dep)):
    result = pipeline.approve_incident(incident_id, user["sub"], body.notes, body.modified_actions)
    if "error" in result:
        raise HTTPException(400, result["error"])
    return result


class ChatIn(BaseModel):
    message: str
    history: list[dict] = []


@router.get("/incidents/{incident_id}/report")
def report_md(incident_id: str):
    from fastapi.responses import PlainTextResponse
    inc = pipeline.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    md = (inc.get("report") or {}).get("markdown") or "No report available."
    return PlainTextResponse(
        md, media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{incident_id}-report.md"'},
    )


@router.post("/incidents/{incident_id}/chat")
def chat(incident_id: str, body: ChatIn):  # read-only Q&A stays open
    inc = pipeline.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    from app.services.chat import answer_question
    return answer_question(inc, body.message, body.history)


class RollbackIn(BaseModel):
    analyst: str = "analyst"
    reason: str = ""


@router.post("/incidents/{incident_id}/rollback")
def rollback(incident_id: str, body: RollbackIn, user: dict = Depends(analyst_dep)):
    result = pipeline.rollback_incident(incident_id, user["sub"], body.reason)
    if "error" in result:
        raise HTTPException(400, result["error"])
    return result


@router.post("/incidents/{incident_id}/reject")
def reject(incident_id: str, body: DecisionIn, user: dict = Depends(analyst_dep)):
    result = pipeline.reject_incident(incident_id, user["sub"], body.notes)
    if "error" in result:
        raise HTTPException(400, result["error"])
    return result
