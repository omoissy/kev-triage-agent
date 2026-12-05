"""Briefs via Amazon Bedrock, using the Anthropic Messages request shape.

The default model id is Claude 3.5 Haiku (``anthropic.claude-3-5-haiku-20241022-v1:0``).
Bedrock model ids change and must be enabled on the account, so override it
with ``KEV_TRIAGE_BEDROCK_MODEL``. Region defaults to ``us-east-1``
(``KEV_TRIAGE_BEDROCK_REGION`` or ``AWS_REGION``).

This adapter speaks the Anthropic Messages schema on Bedrock. Another
provider needs its own adapter. ``boto3`` is imported only when a call is
made; install it with ``pip install 'kev-triage-agent[aws]'``.
"""

from __future__ import annotations

import json
import os
from typing import Any

from kev_triage.llm.base import ModelError

DEFAULT_MODEL_ID = "anthropic.claude-3-5-haiku-20241022-v1:0"
DEFAULT_REGION = "us-east-1"


class BedrockModel:
    def __init__(
        self,
        model_id: str | None = None,
        region: str | None = None,
        client: Any | None = None,
    ) -> None:
        self.model_id = model_id or os.environ.get("KEV_TRIAGE_BEDROCK_MODEL") or DEFAULT_MODEL_ID
        self.region = (
            region
            or os.environ.get("KEV_TRIAGE_BEDROCK_REGION")
            or os.environ.get("AWS_REGION")
            or DEFAULT_REGION
        )
        self.name = f"bedrock:{self.model_id}"
        self._client = client

    def _runtime(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import boto3
        except ImportError as exc:
            raise ModelError("boto3 is not installed. pip install 'kev-triage-agent[aws]'") from exc
        self._client = boto3.client("bedrock-runtime", region_name=self.region)
        return self._client

    def request_body(self, *, system: str, user: str) -> dict[str, Any]:
        return {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": 800,
            "temperature": 0,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }

    def complete(self, *, system: str, user: str) -> str:
        body = self.request_body(system=system, user=user)
        try:
            response = self._runtime().invoke_model(
                modelId=self.model_id,
                body=json.dumps(body),
                contentType="application/json",
                accept="application/json",
            )
            raw = response["body"].read()
            payload = json.loads(raw)
        except ModelError:
            raise
        except Exception as exc:
            raise ModelError(f"Bedrock invoke failed: {exc}") from exc
        return _anthropic_text(payload)


def _anthropic_text(payload: object) -> str:
    if not isinstance(payload, dict):
        raise ModelError("Bedrock response was not a JSON object")
    content = payload.get("content")
    if not isinstance(content, list) or not content:
        raise ModelError("Bedrock response did not include content")
    first = content[0]
    if not isinstance(first, dict):
        raise ModelError("Bedrock content block was not an object")
    text = first.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ModelError("Bedrock content block did not include text")
    return text.strip()
