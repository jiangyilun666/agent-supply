#!/usr/bin/env python3
"""Run the V3 end-to-end demos and assert their documented exit codes."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = Path("examples")


def run(*args: str) -> int:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    print("$ agent-supply " + " ".join(args))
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
    safe = str(EXAMPLES / "safe-skill" / "manifest.json")
    dangerous = str(EXAMPLES / "dangerous-skill" / "manifest.json")
    tampered_source = str(EXAMPLES / "tampered-skill" / "manifest.json")
    safe_mcp = str(EXAMPLES / "safe-mcp" / "server.json")
    dangerous_mcp = str(EXAMPLES / "dangerous-mcp" / "server.json")
    requirements = str(EXAMPLES / "requirements" / "insecure-requirements.txt")

    results: dict[str, int] = {}
    with tempfile.TemporaryDirectory(prefix="agent-supply-v3-demo-") as tmp_name:
        tmp = Path(tmp_name)
        private_key = str(tmp / "demo.key")
        public_key = str(tmp / "demo.pub")
        log = str(tmp / "transparency.log")
        safe_sig = str(tmp / "safe-manifest.sig")

        results["1a. keygen"] = run(
            "keygen", "--private-key", private_key, "--public-key", public_key
        )
        results["1b. safe audit"] = run("audit", safe)
        results["1c. safe sign"] = run(
            "sign",
            safe,
            "--private-key",
            private_key,
            "--sig",
            safe_sig,
            "--log",
            log,
        )
        results["1d. safe verify"] = run(
            "verify", safe, "--sig", safe_sig, "--public-key", public_key
        )
        results["1e. safe verify-log"] = run(
            "verify-log",
            "--log",
            log,
            "--manifest",
            safe,
            "--sig",
            safe_sig,
            "--public-key",
            public_key,
        )
        results["2. dangerous manifest audit"] = run("audit", dangerous)
        results["3. safe MCP audit"] = run("audit", safe_mcp)
        results["4. dangerous MCP audit"] = run("audit", dangerous_mcp)
        results["5. dependency audit"] = run("audit-deps", requirements)
        results["6. SBOM"] = run("sbom", requirements, "--output", str(tmp / "sbom.json"))

        tampered_copy = tmp / "tampered.json"
        tampered_copy.write_bytes(Path(tampered_source).read_bytes())
        tampered_sig = str(tmp / "tampered.sig")
        results["7a. tampered sign"] = run(
            "sign",
            str(tampered_copy),
            "--private-key",
            private_key,
            "--sig",
            tampered_sig,
            "--log",
            log,
        )
        # One extra byte is enough: signatures cover exact bytes, not parsed
        # semantics. Appending whitespace keeps the manifest valid JSON while
        # invalidating the Ed25519 signature.
        tampered_copy.write_bytes(tampered_copy.read_bytes() + b"\n")
        results["7b. tampered verify"] = run(
            "verify",
            str(tampered_copy),
            "--sig",
            tampered_sig,
            "--public-key",
            public_key,
        )

    expected = {
        "1a. keygen": 0,
        "1b. safe audit": 0,
        "1c. safe sign": 0,
        "1d. safe verify": 0,
        "1e. safe verify-log": 0,
        "2. dangerous manifest audit": 1,
        "3. safe MCP audit": 0,
        "4. dangerous MCP audit": 1,
        "5. dependency audit": 1,
        "6. SBOM": 0,
        "7a. tampered sign": 0,
        "7b. tampered verify": 1,
    }
    failures = [
        f"{name}: expected exit {expected[name]}, got {code}"
        for name, code in results.items()
        if code != expected[name]
    ]
    print("Demo summary")
    for name, code in results.items():
        status = "OK" if code == expected[name] else "FAIL"
        print(f"  {status} {name}: exit={code}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("\nAll demo exit codes match the V3 contract.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
