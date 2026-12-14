"""Alerting: fire a webhook (Slack-compatible) when an incident exceeds the
configured risk threshold."""

import logging

import httpx

from app.core.config import get_settings

log = logging.getLogger(__name__)


def maybe_alert(incident: dict) -> bool:
    """Send a webhook alert if the incident risk meets the threshold.
    Returns True if an alert was dispatched."""
    settings = get_settings()
    score = incident.get("risk_score") or 0
    if score < settings.alert_min_risk:
        return False
    url = settings.alert_webhook_url
    if not url:
        log.info("Incident %s risk %.0f >= %.0f but no webhook configured",
                 incident.get("id"), score, settings.alert_min_risk)
        return False
    text = (
        f":rotating_light: *SENTINEL ALERT* — {incident.get('title')}\n"
        f"Risk: {score:.0f}/100 ({incident.get('risk_level')}) | "
        f"Threat: {incident.get('threat_type')} | Status: {incident.get('status')}\n"
        f"MITRE: {', '.join(incident.get('mitre_techniques') or [])}\n"
        f"Incident: {incident.get('id')}"
    )
    try:
        resp = httpx.post(url, json={"text": text}, timeout=10)
        resp.raise_for_status()
        log.info("Alert dispatched for %s -> %s", incident.get("id"), resp.status_code)
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("Alert webhook failed for %s: %s", incident.get("id"), exc)
        return False
