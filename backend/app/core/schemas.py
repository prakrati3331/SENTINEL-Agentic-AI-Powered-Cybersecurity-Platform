from pydantic import BaseModel, Field
from typing import Any, Optional
from datetime import datetime


# ---------- Security events ----------

class SecurityEvent(BaseModel):
    id: str
    timestamp: datetime
    source: str  # e.g. "auth-service", "vpn-gateway"
    event_type: str  # e.g. "login_failed", "port_scan", "file_download"
    severity_hint: str = "info"  # info | low | medium | high | critical
    actor: Optional[str] = None  # user / ip / host
    target: Optional[str] = None
    raw: dict[str, Any] = Field(default_factory=dict)
    suspicious: bool = False
    rule_hits: list[str] = Field(default_factory=list)


# ---------- Detection ----------

class DetectionResult(BaseModel):
    event_id: str
    suspicious: bool
    matched_rules: list[str] = Field(default_factory=list)
    risk_contribution: float = 0.0
    explanation: str = ""


# ---------- Threat classification ----------

class ThreatClassification(BaseModel):
    threat_type: str  # e.g. "brute_force", "lateral_movement", "data_exfiltration"
    confidence: float
    mitre_techniques: list[str] = Field(default_factory=list)  # e.g. ["T1110"]
    rationale: str = ""


# ---------- Correlation ----------

class CorrelatedIncident(BaseModel):
    id: str
    title: str
    event_ids: list[str]
    actors: list[str] = Field(default_factory=list)
    targets: list[str] = Field(default_factory=list)
    threat_types: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    status: str = "open"  # open | awaiting_approval | approved | executed | verified | rejected


# ---------- Risk ----------

class RiskAssessment(BaseModel):
    score: float  # 0-100
    level: str  # low | medium | high | critical
    factors: list[dict[str, Any]] = Field(default_factory=list)  # explainable factors
    explanation: str = ""


# ---------- Response ----------

class ResponseAction(BaseModel):
    action: str  # e.g. "block_ip", "disable_account", "isolate_host"
    target: str
    rationale: str
    reversible: bool = True


class IncidentReport(BaseModel):
    incident_id: str
    summary: str
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    classification: Optional[ThreatClassification] = None
    risk: Optional[RiskAssessment] = None
    recommended_actions: list[ResponseAction] = Field(default_factory=list)
    intel: Optional[dict[str, Any]] = None
    analyst_notes: str = ""
    generated_at: Optional[datetime] = None
    markdown: str = ""
