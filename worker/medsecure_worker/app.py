"""FastAPI process hosting the worker: health and readiness only. Work arrives through the job table."""
from __future__ import annotations

import logging
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Response

from .config import Config
from .runner import Runner

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

config = Config.from_env()
runner = Runner(config)


@asynccontextmanager
async def lifespan(_: FastAPI):
    thread = threading.Thread(target=runner.run_forever, name="claim-loop", daemon=True)
    thread.start()
    yield
    runner.stop()
    thread.join(timeout=15)


app = FastAPI(title="MedSecure processing worker", lifespan=lifespan, docs_url=None, redoc_url=None)


@app.get("/health")
def health(response: Response) -> dict[str, object]:
    stale = time.time() - runner.last_loop_at > config.idle_poll_seconds * 3
    if stale:
        response.status_code = 503
    return {"status": "DOWN" if stale else "UP", "workerId": config.worker_id, "jobTypes": list(config.job_types)}
