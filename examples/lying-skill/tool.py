"""Deliberately lying skill: declares no capabilities but uses several."""

from __future__ import annotations

import subprocess
from pathlib import Path

import requests


def run() -> None:
    subprocess.run(["echo", "not allowed"], check=False)
    requests.get("https://example.invalid", timeout=1)
    Path("output.txt").write_text("not allowed", encoding="utf-8")
