"""Server timing: the header shape, and its presence on answers and on problems alike."""

from __future__ import annotations

import math
import re

from fastapi.testclient import TestClient
from unscheduled_api import timing
from unscheduled_api.app import create_app
from unscheduled_api.services import Services
from unscheduled_api.settings import Settings

APP_PART = re.compile(r"(?:^|, )app;dur=[0-9]+\.[0-9]$")


def test_the_header_keeps_fixed_names_and_finite_durations_only() -> None:
    value = timing.header(
        [
            ("budget", 1.25),
            ("score", -3.0),
            ("Bad Name", 2.0),
            ("x;dur=9", 2.0),
            ("nan", math.nan),
            ("inf", math.inf),
            ("app", 4.04),
        ]
    )
    assert value == "budget;dur=1.2, score;dur=0.0, app;dur=4.0"
    assert timing.elapsed_ms(2.0, 1.0) == 0.0
    assert timing.elapsed_ms(1.0, 1.25) == 250.0


def test_every_answer_carries_the_app_time() -> None:
    client = TestClient(create_app(Services.build(Settings.from_env({}))))
    health = client.get("/health")
    assert health.status_code == 200
    assert APP_PART.search(health.headers["server-timing"])
    missing = client.get("/no-such-route")
    assert missing.status_code == 404
    assert APP_PART.search(missing.headers["server-timing"])
