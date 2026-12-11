"""NOOP (M0): re-read the uploaded artifact from read-only storage and report its SHA-256 and size.

Proves the job pipeline end to end and doubles as an integrity check.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from ..document import HandlerOutput, NonRetryableError, RetryableError

_KEY = re.compile(r"^sha256/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{64}$")


def handle(payload: dict[str, Any], artifact_root: Path) -> HandlerOutput:
    key = payload.get("storageKey", "")
    if not _KEY.match(key):
        raise NonRetryableError("INVALID_PAYLOAD", "storageKey is not a valid content-addressed key")

    root = artifact_root.resolve()
    path = (root / key).resolve()
    if root not in path.parents:
        raise NonRetryableError("INVALID_PAYLOAD", "storageKey escapes the artifact root")
    if not path.is_file():
        # Storage may be briefly unavailable (for example a volume remount); retry.
        raise RetryableError("ARTIFACT_UNAVAILABLE", "artifact file not found")

    sha = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha.update(chunk)
            size += len(chunk)
    observed = sha.hexdigest()

    if observed != payload.get("sha256"):
        raise NonRetryableError("INTEGRITY_MISMATCH", "stored bytes do not match the recorded SHA-256")

    return HandlerOutput(result={"observedSha256": observed, "sizeBytes": size})
