from __future__ import annotations

import os
import socket
import uuid
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Config:
    database_url: str          # login role that is a member of medsecure_worker_role
    backend_url: str           # e.g. http://backend:8080 (internal network only)
    service_token: str
    artifact_root: Path        # mounted read-only
    contracts_dir: Path
    job_types: tuple[str, ...]
    worker_id: str
    busy_poll_seconds: float = 2.0
    idle_poll_seconds: float = 10.0

    @staticmethod
    def from_env() -> "Config":
        token = os.environ["MEDSECURE_SERVICE_TOKEN"]
        if len(token) < 32:
            raise ValueError("MEDSECURE_SERVICE_TOKEN must be at least 32 characters")
        return Config(
            database_url=os.environ["MEDSECURE_WORKER_DB_URL"],
            backend_url=os.environ.get("MEDSECURE_BACKEND_URL", "http://backend:8080").rstrip("/"),
            service_token=token,
            artifact_root=Path(os.environ.get("MEDSECURE_ARTIFACT_ROOT", "/data/artifacts")),
            contracts_dir=Path(os.environ.get("MEDSECURE_CONTRACTS_DIR", "/app/contracts")),
            job_types=tuple(t.strip() for t in os.environ.get("MEDSECURE_JOB_TYPES", "NOOP").split(",") if t.strip()),
            worker_id=os.environ.get("MEDSECURE_WORKER_ID", f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"),
        )
