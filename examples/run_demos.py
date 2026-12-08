#!/usr/bin/env python3
"""Run the three end-to-end demos and assert their documented exit codes."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO_KEY = "agent-supply-demo-key-2026"
DEMO = Path("examples")
GREEN = "\033[32m"
RED = "\033[31m"
RESET = "\033[0m"


def run(*args: str) -> int:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    display = " ".join(["agent-supply", *args])
    print(f"$ {display}")
    completed = subprocess.run(
        [sys.executable, "-m", "agent_supply", *args],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if completed.stdout:
        print(completed.stdout.rstrip())
    if completed.stderr:
        print(completed.stderr.rstrip(), file=sys.stderr)
    print(f"exit={completed.returncode}\n")
    return completed.returncode


def main() -> int:
    safe = str(DEMO / "safe-skill" / "manifest.json")
    dangerous = str(DEMO / "dangerous-skill" / "manifest.json")
    tampered = str(DEMO / "tampered-skill" / "manifest.json")
    tampered_sig = str(DEMO / "tampered-skill" / "manifest.json.skill.sig")

    with tempfile.TemporaryDirectory(prefix="agent-supply-demo-") as tmp:
        safe_sig = str(Path(tmp) / "safe-skill.skill.sig")
        results = {
            "1a. safe audit": run("audit", safe),
            "1b. safe sign": run("sign", safe, "--key", DEMO_KEY, "--sig", safe_sig),
            "1c. safe verify": run("verify", safe, "--sig", safe_sig, "--key", DEMO_KEY),
            "2. dangerous audit": run("audit", dangerous),
            "3. tampered verify": run("verify", tampered, "--sig", tampered_sig, "--key", DEMO_KEY),
        }

    expected = {
        "1a. safe audit": 0,
        "1b. safe sign": 0,
        "1c. safe verify": 0,
        "2. dangerous audit": 1,
        "3. tampered verify": 1,
    }
    failures = [
        f"{name}: expected exit {expected[name]}, got {code}"
        for name, code in results.items()
        if code != expected[name]
    ]
    print("Demo summary")
    for name, code in results.items():
        status = f"{GREEN}OK{RESET}" if code == expected[name] else f"{RED}FAIL{RESET}"
        print(f"  {status} {name}: exit={code}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("\nAll demo exit codes match the contract.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
