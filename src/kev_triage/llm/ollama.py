"""Local briefs via the Ollama HTTP API.

Default model is ``llama3.2:3b``, the instruction-tuned 3B model published in
the Ollama library (about 2 GB, 128K context). Swap it with
``KEV_TRIAGE_OLLAMA_MODEL`` or ``--ollama-model``. The host defaults to
``http://127.0.0.1:11434`` (``KEV_TRIAGE_OLLAMA_HOST``).

Nothing in tests or ``make demo`` calls this adapter. ``make demo`` forces
the mock model.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

from kev_triage.llm.base import ModelError

DEFAULT_MODEL = "llama3.2:3b"
DEFAULT_HOST = "http://127.0.0.1:11434"


class OllamaModel:
    def __init__(self, model: str | None = None, host: str | None = None, timeout: float = 120.0):
        self.model = model or os.environ.get("KEV_TRIAGE_OLLAMA_MODEL") or DEFAULT_MODEL
        self.host = (host or os.environ.get("KEV_TRIAGE_OLLAMA_HOST") or DEFAULT_HOST).rstrip("/")
        self.timeout = timeout
        self.name = f"ollama:{self.model}"

    def complete(self, *, system: str, user: str) -> str:
        url = f"{self.host}/api/chat"
        body: dict[str, Any] = {
            "model": self.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "options": {"temperature": 0},
        }
        try:
            response = httpx.post(url, json=body, timeout=self.timeout)
            response.raise_for_status()
            payload = response.json()
        except httpx.HTTPError as exc:
            raise ModelError(f"Ollama request to {url} failed: {exc}") from exc
        except ValueError as exc:
            raise ModelError("Ollama returned a body that was not JSON") from exc
        message = payload.get("message") if isinstance(payload, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise ModelError("Ollama response did not include message.content")
        return content.strip()
