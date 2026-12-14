"""Claim loop, heartbeats, sandboxed execution and idempotent result submission (ADR-021, LLD section 3)."""
from __future__ import annotations

import json
import logging
import random
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg.rows import dict_row

from . import document
from .config import Config
from .handlers import PROCESSOR_VERSION

log = logging.getLogger("medsecure.worker")


@dataclass
class ClaimedJob:
    id: str
    organization_id: str
    job_type: str
    contract_version: int
    payload: dict[str, Any]
    attempt: int
    lease_seconds: int
    timeout_seconds: int
    lease_token: str


class Heartbeat(threading.Thread):
    """Extends the lease every third of its length. Sets ``lost`` if the lease is no longer ours."""

    def __init__(self, config: Config, job: ClaimedJob):
        super().__init__(daemon=True, name=f"heartbeat-{job.id}")
        self.config = config
        self.job = job
        self.lost = threading.Event()
        self.stopped = threading.Event()

    def run(self) -> None:
        interval = max(self.job.lease_seconds / 3, 1)
        with psycopg.connect(self.config.database_url, autocommit=True) as conn:
            while not self.stopped.wait(interval):
                try:
                    ok = conn.execute("SELECT extend_lease(%s, %s)", (self.job.id, self.job.lease_token)).fetchone()[0]
                except psycopg.Error:
                    log.exception("heartbeat failed for job %s", self.job.id)
                    ok = False
                if not ok:
                    log.warning("lease lost for job %s", self.job.id)
                    self.lost.set()
                    return

    def stop(self) -> None:
        self.stopped.set()


class Runner:
    def __init__(self, config: Config):
        self.config = config
        self.last_loop_at = 0.0
        self._stop = threading.Event()
        self._validators: dict[tuple[str, int], Any] = {}

    def stop(self) -> None:
        self._stop.set()

    def run_forever(self) -> None:
        log.info("worker %s claiming %s", self.config.worker_id, ",".join(self.config.job_types))
        delay = self.config.busy_poll_seconds
        while not self._stop.is_set():
            self.last_loop_at = time.time()
            try:
                job = self.claim()
            except psycopg.Error:
                log.exception("claim failed; retrying")
                job = None
            if job is None:
                delay = min(delay * 1.5, self.config.idle_poll_seconds)
                self._stop.wait(delay)
                continue
            delay = self.config.busy_poll_seconds
            self.process(job)

    def claim(self) -> ClaimedJob | None:
        token = str(uuid.uuid4())
        with psycopg.connect(self.config.database_url, autocommit=True, row_factory=dict_row) as conn:
            row = conn.execute(
                "SELECT * FROM claim_job(%s, %s, %s)",
                (self.config.worker_id, list(self.config.job_types), token),
            ).fetchone()
        if row is None:
            return None
        return ClaimedJob(
            id=str(row["id"]), organization_id=str(row["organization_id"]), job_type=row["job_type"],
            contract_version=row["contract_version"], payload=row["payload"], attempt=row["attempts"],
            lease_seconds=row["lease_seconds"], timeout_seconds=row["timeout_seconds"], lease_token=token,
        )

    def process(self, job: ClaimedJob) -> None:
        log.info("job %s (%s) attempt %s", job.id, job.job_type, job.attempt)
        heartbeat = Heartbeat(self.config, job)
        heartbeat.start()
        try:
            output = self.execute(job, heartbeat)
            if output is None:  # lease lost: abandon without submitting
                return
            body = self.build_submission(job, output)
            self.submit(job, body, heartbeat)
        finally:
            heartbeat.stop()

    def execute(self, job: ClaimedJob, heartbeat: Heartbeat) -> dict[str, Any] | None:
        """Runs the handler in a child process with a hard timeout. Returns None if the lease was lost."""
        child_input = json.dumps({
            "jobType": job.job_type, "contractVersion": job.contract_version,
            "payload": job.payload, "artifactRoot": str(self.config.artifact_root),
        })
        proc = subprocess.Popen(
            [sys.executable, "-m", "medsecure_worker.execute"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + job.timeout_seconds
        pending_input: str | None = child_input
        try:
            # communicate() reads stdout while waiting, so large results cannot fill the pipe and stall the child.
            while True:
                try:
                    stdout, _ = proc.communicate(input=pending_input, timeout=0.5)
                    break
                except subprocess.TimeoutExpired:
                    pending_input = None
                if heartbeat.lost.is_set():
                    proc.kill()
                    return None
                if time.monotonic() > deadline:
                    proc.kill()
                    err = document.timeout_error(job.attempt, job.timeout_seconds)
                    return {"outcome": "FAILED", "error": {"code": err.code, "message": err.message, "retryable": err.retryable}}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        if heartbeat.lost.is_set():
            return None
        try:
            return json.loads(stdout)
        except json.JSONDecodeError:
            return {"outcome": "FAILED", "error": {"code": "HANDLER_CRASHED",
                                                  "message": f"exit code {proc.returncode}", "retryable": False}}

    def build_submission(self, job: ClaimedJob, output: dict[str, Any]) -> dict[str, Any]:
        outcome = output["outcome"]
        error = None
        if outcome == "FAILED":
            e = output.get("error") or {}
            cls = document.RetryableError if e.get("retryable") else document.NonRetryableError
            error = cls(e.get("code", "WORKER_FAILED"), e.get("message", ""))
            text = document.serialize_document(None, [], [])
        else:
            text = document.serialize_document(output["result"], output.get("recordErrors", []), output.get("warnings", []))
            problems = self.validate(job, text)
            if problems:
                # Never submit a result that violates the contract; report it as a non-retryable failure.
                outcome = "FAILED"
                error = document.NonRetryableError("RESULT_INVALID", "; ".join(problems)[:2000])
                text = document.serialize_document(None, [], [])
        return document.submission(
            job_id=job.id, attempt=job.attempt, lease_token=job.lease_token, contract_version=job.contract_version,
            outcome=outcome, processor_name=f"medsecure-worker/{job.job_type.lower()}",
            processor_version=PROCESSOR_VERSION, document_text=text, error=error,
        )

    def validate(self, job: ClaimedJob, text: str) -> list[str]:
        """Validates against contracts/jobs/<type>/<version>/result.schema.json, the schema Java also uses."""
        import jsonschema

        key = (job.job_type, job.contract_version)
        if key not in self._validators:
            path = self.config.contracts_dir / "jobs" / job.job_type / str(job.contract_version) / "result.schema.json"
            schema = json.loads(path.read_text(encoding="utf-8"))
            self._validators[key] = jsonschema.Draft202012Validator(schema)
        return [e.message for e in self._validators[key].iter_errors(json.loads(text))][:20]

    def submit(self, job: ClaimedJob, body: dict[str, Any], heartbeat: Heartbeat) -> None:
        """Retries transient failures while the lease is held. Submission is idempotent, so retries are safe."""
        url = f"{self.config.backend_url}/internal/v1/jobs/{job.id}/result"
        data = json.dumps(body).encode("utf-8")
        delay = 1.0
        while not heartbeat.lost.is_set():
            request = urllib.request.Request(url, data=data, method="POST", headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.config.service_token}",
            })
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    log.info("job %s accepted: %s", job.id, response.read().decode("utf-8", "replace"))
                    return
            except urllib.error.HTTPError as e:
                if e.code < 500:
                    # 409 stale lease or conflict, 400 invalid, 401 token: retrying cannot help.
                    log.warning("job %s submission rejected (%s): %s", job.id, e.code, e.read().decode("utf-8", "replace"))
                    return
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                log.warning("backend unavailable; retrying submission for job %s", job.id)
            time.sleep(delay + random.uniform(0, delay / 2))
            delay = min(delay * 2, 30)
        log.warning("lease lost before job %s result was accepted; the sweeper will recover it", job.id)
