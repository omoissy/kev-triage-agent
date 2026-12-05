"""Model adapter shared by the mock, Ollama, and Bedrock brief writers."""

from __future__ import annotations

from typing import Protocol


class ModelError(RuntimeError):
    """The configured model could not produce a brief."""


class LanguageModel(Protocol):
    """A brief writer. Matching and scoring do not call this."""

    name: str

    def complete(self, *, system: str, user: str) -> str:
        """Return the model's text for one brief."""
