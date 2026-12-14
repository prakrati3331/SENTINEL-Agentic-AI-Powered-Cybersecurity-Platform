import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Column, String, Float, Boolean, DateTime, Text, Integer, create_engine, text
)
from sqlalchemy.orm import declarative_base, sessionmaker

from app.core.config import get_settings

Base = declarative_base()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EventRow(Base):
    __tablename__ = "events"

    id = Column(String, primary_key=True, default=lambda: uuid.uuid4().hex[:12])
    timestamp = Column(DateTime, default=_utcnow, index=True)
    source = Column(String, index=True)
    event_type = Column(String, index=True)
    severity_hint = Column(String, default="info")
    actor = Column(String, nullable=True)
    target = Column(String, nullable=True)
    raw_json = Column(Text, default="{}")
    suspicious = Column(Boolean, default=False, index=True)
    rule_hits_json = Column(Text, default="[]")


class IncidentRow(Base):
    __tablename__ = "incidents"

    id = Column(String, primary_key=True, default=lambda: uuid.uuid4().hex[:12])
    title = Column(String)
    status = Column(String, default="open", index=True)
    threat_type = Column(String, nullable=True)
    threat_confidence = Column(Float, nullable=True)
    mitre_json = Column(Text, default="[]")
    risk_score = Column(Float, nullable=True)
    risk_level = Column(String, nullable=True)
    actors_json = Column(Text, default="[]")
    targets_json = Column(Text, default="[]")
    report_json = Column(Text, default="{}")
    analyst_decision = Column(String, nullable=True)  # approved | rejected | modified
    ground_truth = Column(String, default="unknown")  # attack | benign | unknown
    analyst_notes = Column(Text, default="")
    actions_executed_json = Column(Text, default="[]")
    verification_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class IncidentEventLink(Base):
    __tablename__ = "incident_events"

    incident_id = Column(String, primary_key=True)
    event_id = Column(String, primary_key=True)


class DecisionRow(Base):
    """Playbook memory: analyst decisions on response actions, used as
    few-shot precedent for future response planning."""
    __tablename__ = "decision_memory"

    id = Column(String, primary_key=True, default=lambda: uuid.uuid4().hex[:12])
    incident_id = Column(String, index=True)
    threat_type = Column(String, index=True)
    action = Column(String)
    target = Column(String)
    decision = Column(String)  # approved | rejected | modified
    risk_score = Column(Float, nullable=True)
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=_utcnow)


class UserRow(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=lambda: uuid.uuid4().hex[:12])
    username = Column(String, unique=True)
    password_hash = Column(String)
    salt = Column(String)
    role = Column(String, default="analyst")  # admin | analyst
    created_at = Column(DateTime, default=_utcnow)


class AuditRow(Base):
    """Immutable audit trail of analyst decisions and agent actions."""
    __tablename__ = "audit_log"

    id = Column(String, primary_key=True, default=lambda: uuid.uuid4().hex[:12])
    timestamp = Column(DateTime, default=_utcnow, index=True)
    actor = Column(String, default="system")  # analyst name or 'agent'
    action = Column(String, index=True)  # incident_created | approved | rejected | rolled_back | actions_executed | alert_sent
    incident_id = Column(String, nullable=True, index=True)
    detail_json = Column(Text, default="{}")


class BlockedEntityRow(Base):
    __tablename__ = "blocked_entities"

    id = Column(String, primary_key=True, default=lambda: uuid.uuid4().hex[:12])
    entity_type = Column(String)  # ip | account | host
    entity_value = Column(String, unique=True)
    reason = Column(String, default="")
    incident_id = Column(String, nullable=True)
    created_at = Column(DateTime, default=_utcnow)


_engine = None
_SessionLocal = None


def init_db() -> None:
    global _engine, _SessionLocal
    settings = get_settings()
    url = settings.database_url
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    _engine = create_engine(url, connect_args=connect_args, pool_pre_ping=True)
    _SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_engine)
    Base.metadata.create_all(bind=_engine)
    # lightweight migrations for columns added after initial schema
    with _engine.begin() as conn:
        for ddl in (
            "ALTER TABLE incidents ADD COLUMN ground_truth VARCHAR DEFAULT 'unknown'",
        ):
            try:
                conn.execute(text(ddl))
            except Exception:
                pass  # column already exists
    _seed_users(_engine)


def _seed_users(engine) -> None:
    """Seed default dev users if the users table is empty."""
    import secrets as _secrets
    from app.core.auth import hash_password
    session = sessionmaker(bind=engine)()
    try:
        if session.query(UserRow).count() > 0:
            return
        for username, password, role in (
            ("admin", "admin123", "admin"),
            ("analyst", "analyst123", "analyst"),
        ):
            salt = _secrets.token_hex(16)
            session.add(UserRow(username=username, salt=salt,
                                password_hash=hash_password(password, salt), role=role))
        session.commit()
    finally:
        session.close()


def get_session():
    if _SessionLocal is None:
        init_db()
    return _SessionLocal()


def audit(session, actor: str, action: str, incident_id: str | None = None, detail: dict | None = None) -> None:
    session.add(AuditRow(actor=actor, action=action, incident_id=incident_id,
                         detail_json=json.dumps(detail or {})))


def row_to_event(row: EventRow) -> dict:
    return {
        "id": row.id,
        "timestamp": row.timestamp.isoformat() if row.timestamp else None,
        "source": row.source,
        "event_type": row.event_type,
        "severity_hint": row.severity_hint,
        "actor": row.actor,
        "target": row.target,
        "raw": json.loads(row.raw_json or "{}"),
        "suspicious": row.suspicious,
        "rule_hits": json.loads(row.rule_hits_json or "[]"),
    }


def row_to_incident(row: IncidentRow, event_ids: list[str] | None = None) -> dict:
    return {
        "id": row.id,
        "title": row.title,
        "status": row.status,
        "threat_type": row.threat_type,
        "threat_confidence": row.threat_confidence,
        "mitre_techniques": json.loads(row.mitre_json or "[]"),
        "risk_score": row.risk_score,
        "risk_level": row.risk_level,
        "actors": json.loads(row.actors_json or "[]"),
        "targets": json.loads(row.targets_json or "[]"),
        "event_ids": event_ids or [],
        "report": json.loads(row.report_json or "{}"),
        "analyst_decision": row.analyst_decision,
        "ground_truth": getattr(row, "ground_truth", None) or "unknown",
        "analyst_notes": row.analyst_notes or "",
        "actions_executed": json.loads(row.actions_executed_json or "[]"),
        "verification": json.loads(row.verification_json or "{}"),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }
