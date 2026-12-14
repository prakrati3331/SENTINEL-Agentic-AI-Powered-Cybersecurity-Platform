from fastapi import APIRouter, Query

from app.services import pipeline

router = APIRouter(tags=["events"])


@router.get("/events")
def list_events(suspicious_only: bool = Query(False), limit: int = Query(200, le=1000)):
    return pipeline.list_events(suspicious_only=suspicious_only, limit=limit)


@router.get("/stats")
def stats():
    return pipeline.get_stats()


@router.get("/stats/timeseries")
def timeseries(minutes: int = 30):
    return pipeline.get_timeseries(minutes=minutes)


@router.get("/metrics/alerts")
def alert_metrics():
    return pipeline.get_alert_metrics()


@router.get("/audit")
def audit_log(limit: int = 200, incident_id: str | None = None):
    return pipeline.list_audit(limit=limit, incident_id=incident_id)


@router.get("/mitre")
def mitre_heatmap():
    return pipeline.get_mitre_heatmap()
