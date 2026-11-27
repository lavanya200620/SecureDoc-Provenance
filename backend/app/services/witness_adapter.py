from abc import ABC, abstractmethod
import json
from pathlib import Path
from typing import Any

import httpx

from app.core.config import settings


class ExternalWitnessAdapter(ABC):
    """Interface for an independent append-only external witness service.

    Production deployments should configure EXTERNAL_WITNESS_URL and
    EXTERNAL_WITNESS_TOKEN to anchor signed ledger checkpoints to an
    independently operated append-only witness or transparency log.
    """

    @abstractmethod
    def publish_checkpoint(self, checkpoint: dict[str, Any]) -> None:
        """Publish a verified checkpoint to the external witness."""


class HttpExternalWitnessAdapter(ExternalWitnessAdapter):
    """HTTP-based remote append-only witness adapter (requires TLS + Bearer auth)."""

    def __init__(self, endpoint_url: str, bearer_token: str | None = None) -> None:
        self._url = endpoint_url
        self._token = bearer_token

    def publish_checkpoint(self, checkpoint: dict[str, Any]) -> None:
        headers = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        with httpx.Client(timeout=5.0) as client:
            resp = client.post(self._url, json=checkpoint, headers=headers)
            resp.raise_for_status()


class LocalDevWitnessAdapter(ExternalWitnessAdapter):
    """Local development append-only JSONL witness adapter.

    IMPORTANT: This adapter writes to a local file on the same host and is ONLY
    intended for local development and testing. It is NOT an independent external
    witness and does not protect against an attacker with full host disk access.
    """

    def __init__(self, log_path: str | None = None) -> None:
        self._log_path = log_path

    def publish_checkpoint(self, checkpoint: dict[str, Any]) -> None:
        path = Path(self._log_path or settings.local_witness_log_path).resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "adapter": "LocalDevWitnessAdapter",
            "independent_external_witness": False,
            "checkpoint": checkpoint,
        }
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")


def get_witness_adapter() -> ExternalWitnessAdapter:
    """Return remote HttpExternalWitnessAdapter if configured, else LocalDevWitnessAdapter."""
    if settings.external_witness_url:
        return HttpExternalWitnessAdapter(
            endpoint_url=settings.external_witness_url,
            bearer_token=settings.external_witness_token,
        )
    return LocalDevWitnessAdapter()
