"""Safe example source: reads configuration files, no shell or network."""

from __future__ import annotations

import json
from pathlib import Path


def load_config(path: str) -> dict[str, object]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
