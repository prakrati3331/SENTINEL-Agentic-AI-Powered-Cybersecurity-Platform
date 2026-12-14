import asyncio
import logging

from fastapi import APIRouter
from pydantic import BaseModel

from app.core.config import get_settings
from app.services import pipeline

log = logging.getLogger(__name__)
router = APIRouter(tags=["ops"])

_ingest_task: asyncio.Task | None = None
_ingest_running = False


class IngestIn(BaseModel):
    count: int = 5
    attack_rate: float = 0.15


class RawIngestIn(BaseModel):
    format: str = "auto"  # auto | json | syslog | apache
    payload: str


async def _ingest_loop() -> None:
    global _ingest_running
    _ingest_running = True
    settings = get_settings()
    while _ingest_running:
        try:
            await asyncio.to_thread(pipeline.ingest_simulated, count=3, attack_rate=settings.simulated_attack_rate)
        except Exception as exc:  # noqa: BLE001
            log.warning("ingest loop error: %s", exc)
        await asyncio.sleep(settings.ingest_interval_seconds)


@router.post("/ingest")
def ingest(body: IngestIn):
    return pipeline.ingest_simulated(count=body.count, attack_rate=body.attack_rate)


class ReplayIn(BaseModel):
    scenario: str


@router.post("/replay")
def replay(body: ReplayIn):
    """Replay a specific attack scenario for demos."""
    from app.detection.log_generator import generate_scenario_events
    try:
        events = generate_scenario_events(body.scenario)
    except ValueError as exc:
        from fastapi import HTTPException
        raise HTTPException(400, str(exc))
    return pipeline.ingest_events(events)


@router.post("/ingest/raw")
def ingest_raw(body: RawIngestIn):
    """Ingest real log data: syslog lines, Apache logs, JSON lines, or webhook payloads."""
    from app.detection.logparser import parse_payload
    events = parse_payload(body.format, body.payload)
    if not events:
        return {"events_ingested": 0, "incidents_created": 0, "incidents": [], "warning": "no parsable log lines"}
    return pipeline.ingest_events(events)


@router.post("/ingest/start")
async def start_ingest():
    global _ingest_task
    if _ingest_task and not _ingest_task.done():
        return {"status": "already running"}
    _ingest_task = asyncio.create_task(_ingest_loop())
    return {"status": "started"}


@router.post("/ingest/stop")
async def stop_ingest():
    global _ingest_running
    _ingest_running = False
    return {"status": "stopped"}


@router.get("/llm/status")
def llm_status():
    from app.core.llm import LLMClient
    llm = LLMClient()
    return {"configured": llm.available, "model": llm.model if llm.available else None}


@router.get("/knowledge/search")
def knowledge_search(q: str, k: int = 4):
    from app.services.knowledge import KnowledgeBase
    return {"query": q, "results": KnowledgeBase.get().search(q, k=k)}


@router.get("/knowledge/stats")
def knowledge_stats():
    from app.services.knowledge import KnowledgeBase
    return KnowledgeBase.get().stats()


@router.get("/decisions")
def decisions(threat_type: str | None = None, limit: int = 50):
    return pipeline.recent_decisions(threat_type=threat_type, limit=limit)
