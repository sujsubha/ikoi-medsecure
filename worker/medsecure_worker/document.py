"""Result documents and error classes shared by the runner and handlers.

Standard library only, so it can be unit-tested without the worker's dependencies.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


class JobError(Exception):
    """A handler failure with a stable code. ``retryable`` decides requeue versus final failure (LLD 3.4)."""

    retryable = False

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class RetryableError(JobError):
    retryable = True


class NonRetryableError(JobError):
    retryable = False


@dataclass
class HandlerOutput:
    """What a handler returns. ``record_errors`` makes the outcome PARTIAL."""

    result: dict[str, Any]
    record_errors: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def outcome(self) -> str:
        return "PARTIAL" if self.record_errors else "SUCCEEDED"


def serialize_document(result: dict[str, Any] | None, record_errors: list[dict[str, str]],
                       warnings: list[str]) -> str:
    """The exact text sent as ``resultDocument``. The digest is computed over these bytes."""
    document = {"result": result, "recordErrors": record_errors, "warnings": warnings}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(document_text: str) -> str:
    return hashlib.sha256(document_text.encode("utf-8")).hexdigest()


def submission(*, job_id: str, attempt: int, lease_token: str, contract_version: int, outcome: str,
               processor_name: str, processor_version: str, document_text: str,
               error: JobError | None = None) -> dict[str, Any]:
    """Body for POST /internal/v1/jobs/{id}/result (LLD 3.3)."""
    body: dict[str, Any] = {
        "jobId": job_id,
        "attempt": attempt,
        "leaseToken": lease_token,
        "contractVersion": contract_version,
        "outcome": outcome,
        "processor": {"name": processor_name, "version": processor_version},
        "resultDocument": document_text,
        "resultDigest": digest(document_text),
    }
    if error is not None:
        body["error"] = {"code": error.code, "message": error.message[:2000], "retryable": error.retryable}
    return body


def timeout_error(attempt: int, timeout_seconds: int) -> JobError:
    """First timeout may be transient; a second timeout on the same input is treated as the input's fault."""
    message = f"Processing exceeded {timeout_seconds} s"
    return RetryableError("TIMEOUT", message) if attempt < 2 else NonRetryableError("TIMEOUT", message)
