#!/usr/bin/env python3
"""Run the V4 end-to-end demos and assert their documented exit codes."""

from __future__ import annotations

import json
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
    safe_manifest = str(EXAMPLES / "safe-skill" / "manifest.json")
    dangerous_skill = str(EXAMPLES / "dangerous-skill")
    lying_dir = str(EXAMPLES / "lying-skill")
    tampered_source = str(EXAMPLES / "tampered-skill" / "manifest.json")
    safe_mcp = str(EXAMPLES / "safe-mcp" / "server.json")
    dangerous_mcp = str(EXAMPLES / "dangerous-mcp" / "server.json")
    requirements = str(EXAMPLES / "requirements" / "insecure-requirements.txt")

    results: dict[str, int] = {}
    with tempfile.TemporaryDirectory(prefix="agent-supply-v4-demo-") as tmp_name:
        tmp = Path(tmp_name)
        private_key = str(tmp / "demo.key")
        public_key = str(tmp / "demo.pub")
        signature = str(tmp / "safe.sig")
        receipt = str(tmp / "safe.receipt.json")
        trust_policy = tmp / "trust-policy.json"
        trust_policy.write_text(
            json.dumps(
                {
                    "version": 1,
                    "allowed_dids": [
                        "did:web:example.com:safe-config-reader",
                        "did:web:example.com:tampered",
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        results["1a. keygen"] = run(
            "keygen", "--private-key", private_key, "--public-key", public_key
        )
        results["1b. safe AST dir audit"] = run("audit", str(EXAMPLES / "safe-skill"))
        results["1c. lying skill AST mismatch"] = run("audit", lying_dir)
        results["1d. safe sign"] = run(
            "sign",
            safe_manifest,
            "--private-key",
            private_key,
            "--sig",
            signature,
            "--receipt",
            receipt,
        )
        results["1e. safe verify with DID policy"] = run(
            "verify",
            safe_manifest,
            "--sig",
            signature,
            "--public-key",
            public_key,
            "--trust-policy",
            str(trust_policy),
        )
        results["1f. safe verify-receipt"] = run(
            "verify-receipt",
            "--receipt",
            receipt,
            "--payload",
            safe_manifest,
            "--public-key",
            public_key,
            "--trust-policy",
            str(trust_policy),
        )
        results["2. dangerous skill audit"] = run("audit", dangerous_skill)
        results["3. safe MCP audit"] = run("audit", safe_mcp)
        results["4. dangerous MCP audit"] = run("audit", dangerous_mcp)
        results["5. typosquatting audit"] = run("audit-deps", requirements)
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
            "--receipt",
            str(tmp / "tampered.receipt.json"),
        )
        # One extra byte invalidates the Ed25519 signature while remaining valid JSON.
        tampered_copy.write_bytes(tampered_copy.read_bytes() + b"\n")
        results["7b. one-byte tampered verify"] = run(
            "verify",
            str(tampered_copy),
            "--sig",
            tampered_sig,
            "--public-key",
            public_key,
            "--trust-policy",
            str(trust_policy),
        )

    expected = {
        "1a. keygen": 0,
        "1b. safe AST dir audit": 0,
        "1c. lying skill AST mismatch": 1,
        "1d. safe sign": 0,
        "1e. safe verify with DID policy": 0,
        "1f. safe verify-receipt": 0,
        "2. dangerous skill audit": 1,
        "3. safe MCP audit": 0,
        "4. dangerous MCP audit": 1,
        "5. typosquatting audit": 1,
        "6. SBOM": 0,
        "7a. tampered sign": 0,
        "7b. one-byte tampered verify": 1,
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
    print("\nAll demo exit codes match the V4.1 contract.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
