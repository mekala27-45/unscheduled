"""Server timing for one request, as the standard Server-Timing header.

The names are fixed in code and never come from a request, so the header carries durations only:
no path, no query, no client value and no request body. A part a route records, such as the
budget charge or the scoring on the prediction route, sits beside the whole time in the app, so a
slow call can be read as waiting on one part or on everything else.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable

NAME = re.compile(r"^[a-z][a-z0-9_-]*$")


def elapsed_ms(started: float, finished: float) -> float:
    """Milliseconds between two perf_counter readings, never below zero."""
    return max((finished - started) * 1000.0, 0.0)


def header(parts: Iterable[tuple[str, float]]) -> str:
    """The header value for named parts. A name outside the fixed shape, or a duration that is
    not a finite number, is left out rather than written into a response header."""
    entries: list[str] = []
    for name, duration in parts:
        if NAME.match(name) and math.isfinite(duration):
            entries.append(f"{name};dur={max(duration, 0.0):.1f}")
    return ", ".join(entries)
