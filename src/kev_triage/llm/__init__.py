"""Pluggable brief writers. The default kind is Ollama; demo and tests use mock."""

from __future__ import annotations

import os

from kev_triage.llm.base import LanguageModel, ModelError
from kev_triage.llm.bedrock import BedrockModel
from kev_triage.llm.mock import MockModel
from kev_triage.llm.ollama import OllamaModel

__all__ = [
    "BedrockModel",
    "LanguageModel",
    "MockModel",
    "ModelError",
    "OllamaModel",
    "load_model",
]


def load_model(kind: str | None = None) -> LanguageModel:
    """Return the brief writer named by ``kind`` or ``KEV_TRIAGE_MODEL``.

    The default is ``ollama`` with ``llama3.2:3b``. Pass ``mock`` for a
    deterministic template that does not open a socket. Pass ``bedrock`` for
    the Anthropic-on-Bedrock adapter.
    """
    selected = (kind or os.environ.get("KEV_TRIAGE_MODEL") or "ollama").strip().lower()
    if selected == "mock":
        return MockModel()
    if selected == "ollama":
        return OllamaModel()
    if selected == "bedrock":
        return BedrockModel()
    raise ModelError(f"unknown model {selected!r}; use mock, ollama, or bedrock")
