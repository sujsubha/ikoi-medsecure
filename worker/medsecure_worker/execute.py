"""Child-process entry point: runs one handler under resource limits.

The runner starts ``python -m medsecure_worker.execute`` per job, writes the job on stdin and reads one
JSON object from stdout. Parsing untrusted input in a separate, limited process keeps a parser crash or
memory blow-up away from the claim loop (THREAT_MODEL: malicious upload).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from .document import JobError
from .handlers import HANDLERS


def _limit_resources() -> None:
    try:
        import resource

        memory = int(os.environ.get("MEDSECURE_HANDLER_MEMORY_BYTES", str(1024 * 1024 * 1024)))
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass  # Not available on this platform; the runner's timeout still applies.


def main() -> int:
    _limit_resources()
    job = json.loads(sys.stdin.read())
    handler = HANDLERS.get((job["jobType"], int(job["contractVersion"])))
    if handler is None:
        out = {"outcome": "FAILED", "error": {"code": "UNSUPPORTED_JOB_TYPE", "message": job["jobType"], "retryable": False}}
    else:
        try:
            result = handler(job["payload"], Path(job["artifactRoot"]))
            out = {"outcome": result.outcome, "result": result.result,
                   "recordErrors": result.record_errors, "warnings": result.warnings}
        except JobError as e:
            out = {"outcome": "FAILED", "error": {"code": e.code, "message": e.message, "retryable": e.retryable}}
        except MemoryError:
            out = {"outcome": "FAILED", "error": {"code": "RESOURCE_LIMIT", "message": "memory limit reached", "retryable": False}}
        except Exception as e:  # noqa: BLE001 - an unexpected handler bug must still produce a result
            out = {"outcome": "FAILED", "error": {"code": "HANDLER_ERROR", "message": type(e).__name__, "retryable": False}}
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
