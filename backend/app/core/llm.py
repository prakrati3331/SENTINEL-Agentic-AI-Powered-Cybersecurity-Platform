"""OpenRouter LLM client with graceful offline fallback.

All agent reasoning goes through this client. If no API key is configured,
the system still runs end-to-end using deterministic heuristics.
"""

import json
import logging
from typing import Optional

import httpx

from app.core.config import get_settings

log = logging.getLogger(__name__)


class LLMClient:
    def __init__(self) -> None:
        s = get_settings()
        self.api_key = s.openrouter_api_key
        self.model = s.openrouter_model
        self.base_url = s.openrouter_base_url.rstrip("/")

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    @property
    def model_chain(self) -> list[str]:
        s = get_settings()
        models = [self.model]
        models += [m.strip() for m in s.openrouter_fallback_models.split(",") if m.strip()]
        # de-dup preserving order
        return list(dict.fromkeys(models))

    def chat(self, system: str, user: str, temperature: float = 0.2, max_tokens: int = 1200) -> str:
        if not self.available:
            return ""
        payload_messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        last_exc: Exception | None = None
        for model in self.model_chain:
            try:
                resp = httpx.post(
                    f"{self.base_url}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                        "HTTP-Referer": "https://github.com/sentinel-project",
                        "X-Title": "SENTINEL",
                    },
                    json={
                        "model": model,
                        "messages": payload_messages,
                        "temperature": temperature,
                        "max_tokens": max_tokens,
                    },
                    timeout=60,
                )
                if resp.status_code == 429:
                    # free-tier rate limit: try next model in chain
                    last_exc = RuntimeError(f"{model}: 429 rate limited")
                    continue
                resp.raise_for_status()
                return resp.json()["choices"][0]["message"]["content"] or ""
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                log.warning("LLM call failed on %s: %s", model, exc)
                continue
        log.warning("All LLM models failed; last error: %s", last_exc)
        return ""

    def chat_messages(self, messages: list[dict], temperature: float = 0.3, max_tokens: int = 800) -> str:
        """Multi-turn chat with model-chain fallback."""
        if not self.available:
            return ""
        last_exc: Exception | None = None
        for model in self.model_chain:
            try:
                resp = httpx.post(
                    f"{self.base_url}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                        "HTTP-Referer": "https://github.com/sentinel-project",
                        "X-Title": "SENTINEL",
                    },
                    json={"model": model, "messages": messages,
                          "temperature": temperature, "max_tokens": max_tokens},
                    timeout=60,
                )
                if resp.status_code == 429:
                    last_exc = RuntimeError(f"{model}: 429 rate limited")
                    continue
                resp.raise_for_status()
                return resp.json()["choices"][0]["message"]["content"] or ""
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                log.warning("LLM call failed on %s: %s", model, exc)
        log.warning("All LLM models failed; last error: %s", last_exc)
        return ""

    def chat_json(self, system: str, user: str, temperature: float = 0.1) -> Optional[dict]:
        """Chat and parse a JSON object from the response."""
        raw = self.chat(system, user + "\n\nRespond with ONLY a JSON object, no markdown fences.", temperature)
        if not raw:
            return None
        raw = raw.strip()
        if raw.startswith("```"):
            raw = raw.strip("`")
            if raw.lower().startswith("json"):
                raw = raw[4:]
        try:
            start, end = raw.find("{"), raw.rfind("}")
            return json.loads(raw[start:end + 1])
        except (json.JSONDecodeError, ValueError):
            log.warning("Failed to parse LLM JSON: %s", raw[:200])
            return None
