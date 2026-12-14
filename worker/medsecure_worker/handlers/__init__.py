"""Job handlers, keyed by (job type, contract version). Handlers run inside the sandboxed child process."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..document import HandlerOutput
from . import noop

Handler = Callable[[dict[str, Any], Path], HandlerOutput]

HANDLERS: dict[tuple[str, int], Handler] = {
    ("NOOP", 1): noop.handle,
}

PROCESSOR_VERSION = "0.1.0"
