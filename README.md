# agent-supply V4.2.0

**MCP/Skill supply-chain AST policy engine, typosquatting detector, and sandbox policy hint generator.**

> **WARNING — reference cryptography only.** The Ed25519 implementation in this
> repository is for tests, offline verification, and protocol reference. For
> production, sign with **cosign** or the **cryptography** library and defend
> the key with an HSM/KMS.
>
> **Transparency logs are external.** This project no longer implements a
> custom Merkle log. Integrate **Sigstore Rekor** for public transparency. The
> tool only generates and locally verifies a standard **Receipt**.

## Non-goals

- **Does not execute skill code.** The AST audit parses source; it never imports
  or runs the skill.
- **Does not replace a runtime sandbox.** It produces findings and a
  `sandbox_policy_hint`; enforcement must happen in `agent-sandbox` or the host.
- **Not a real-time vulnerability or package database.** The baseline is a
  curated snapshot, not a live PyPI/MCP advisory feed.

## Limitations

- **Static AST is incomplete.** Dynamic imports, `importlib`, `eval`/`exec`,
  generated code, reflection, native extensions, and obfuscated shell payloads
  are not fully analyzable. Unknown `open` modes are treated conservatively as
  read+write, but this is still static analysis.
- **The package baseline drifts.** `popular_packages.py` currently contains 568
  curated AI/MCP/PyPI names. A package absent from it produces an
  `unknown-package-baseline` warning unless `--ignore-unknown` is passed; the
  baseline must be reviewed and updated as the ecosystem changes.
- **Cryptography and transparency are reference/local.** Ed25519 is pure Python
  and not constant-time; Receipts are verified locally, and public transparency
  requires submitting the Receipt to Sigstore Rekor or a SCITT service.
- **MCP coverage is declaration-level.** `server.json` is checked as a tool/
  permission declaration; the audit does not map an MCP implementation's code
  unless the skill is provided as a directory with `manifest.json` and `.py`
  sources.

V3 audited declarations: it read a manifest and believed it. That threat model
was wrong. A poisoned skill can declare `shell_execution: false` and still
`import subprocess`; a malicious package can claim to be `requests` while
shipping as `reqeusts`. V4 moves the enforcement boundary:

```text
                 ┌──────────────────────────────────────────┐
 skill directory │ manifest.json + all .py source files      │
                 └──────────────────┬───────────────────────┘
                                    │
                     ┌──────────────▼───────────────┐
                     │ Python AST policy analysis   │
                     │ imports / calls / open modes │
                     └──────────────┬───────────────┘
                                    │ mismatch?
                     ┌──────────────▼───────────────┐
                     │ PermissionMismatchError      │  exit 1
                     └──────────────────────────────┘

 requirements.txt ──▶ Levenshtein typosquat detector ──▶ TyposquattingError
 JSON payload ──────▶ Ed25519 signature + publisher DID ──▶ trust policy
                    └▶ local Receipt (Rekor integration external)
```

## V4.2 additions

- `audit-deps --fail-on-unknown` makes unknown packages a CI error (exit `1`),
  while `--ignore-unknown` remains the explicit opt-out.
- `sandbox_policy_hint` is now consumed by `agent-sandbox.load_policy_from_hint()`
  and documented as a cross-component schema in `agent-deal/SPEC.md`.
- Added `SECURITY.md`, `CHANGELOG.md`, and `KNOWN_ISSUES.md`.

## V4.1 additions

- AI/MCP ecosystem baseline expanded to 568 packages, including `crewai`,
  `langchain-core`, `llama-index`, and known `mcp-server-*` packages.
- Affix-squat detection catches `langchain-core-mcp`, `mcp-*`, `*-ai`,
  `*-sdk`, `*-server`, and similar imitation patterns.
- Unknown packages now produce an explicit `unknown-package-baseline` warning
  unless `--ignore-unknown` is passed.
- `AuditReport.sandbox_policy_hint` emits a least-privilege `agent-sandbox`
  policy hint from manifest declarations and AST findings.
- Trust policies support `expires_at`; expired allowlists reject verification.
- Receipts include `transparency_log_hint` for Rekor/SCITT submission.

## What changed in V4

| V3 | V4 |
| --- | --- |
| Manifest-only permission audit | **AST reads every `.py` file in a skill directory** |
| `shell_execution: false` trusted | Imports/calls in source are compared with declarations |
| 5-package malicious blacklist | **Levenshtein + affix-squat detection over a 500+ package AI/MCP baseline** |
| Custom Merkle transparency log | **Removed; Receipt + Sigstore Rekor integration point** |
| Self-asserted signer identity | **Mandatory `publisher_did` + `--trust-policy` allowlist** |
| YAML subset parser | **JSON only**, eliminating parser differentials |
| `verify` with any public key | DID and key must both pass the trust policy |

## Install

```bash
python -m pip install -e ".[dev]"
agent-supply --version
```

Python 3.10+. Runtime dependencies: **none**.

## Quick start

```bash
# 1. Reference key pair (not for production).
agent-supply keygen --private-key demo.key --public-key demo.pub

# 2. Code-level AST audit of a skill directory.
agent-supply audit examples/safe-skill
agent-supply audit examples/lying-skill        # exit 1: false declarations

# 3. Sign the JSON manifest and write a local Receipt.
agent-supply sign examples/safe-skill/manifest.json \
  --private-key demo.key \
  --sig /tmp/safe.sig \
  --receipt /tmp/safe.receipt.json

# 4. Verify signature + publisher DID + trust policy.
agent-supply verify examples/safe-skill/manifest.json \
  --sig /tmp/safe.sig \
  --public-key demo.pub \
  --trust-policy examples/trust-policy.json

# 5. Verify the local Receipt.
agent-supply verify-receipt \
  --receipt /tmp/safe.receipt.json \
  --payload examples/safe-skill/manifest.json \
  --public-key demo.pub \
  --trust-policy examples/trust-policy.json

# 6. Typosquatting and dependency-confusion audit.
agent-supply audit-deps examples/requirements/insecure-requirements.txt
agent-supply sbom examples/requirements/insecure-requirements.txt --output sbom.json

# 7. MCP descriptor policy audit.
agent-supply audit examples/dangerous-mcp/server.json
```

Run the full demo suite:

```bash
python examples/run_demos.py
```

## CLI and exit codes

```text
agent-supply keygen [--private-key PATH] [--public-key PATH] [--force] [--json]
agent-supply sign <payload.json> --private-key KEY [--sig PATH] [--receipt PATH] [--force] [--type TYPE] [--json]
agent-supply verify <payload.json> --sig SIG --public-key KEY --trust-policy POLICY [--type TYPE] [--json]
agent-supply verify-receipt --receipt RECEIPT --payload PAYLOAD --public-key KEY --trust-policy POLICY [--json]
agent-supply audit <skill-directory|server.json> [--type TYPE] [--json]
agent-supply sbom <requirements.txt> [--output PATH] [--json]
agent-supply audit-deps <requirements.txt> [--ignore-unknown | --fail-on-unknown] [--json]
```

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `audit` directory | AST matches declarations | mismatch / declaration errors | unreadable / parse / schema error |
| `audit` MCP file | declaration audit passes | declaration errors | unreadable / parse / schema error; skill manifest files are rejected |
| `sign` | signed + Receipt written | — | key, payload, write, or overwrite failure |
| `verify` | signature, DID, policy, digest valid | tampered / wrong key / denied DID | malformed signature/key/payload/policy |
| `verify-receipt` | Receipt binding + signature + DID valid | receipt tampered / denied DID | malformed receipt/payload/key/policy |
| `audit-deps` | no errors (warnings allowed) | typosquatting/confusion/pinning errors | parse error |
| `sbom` | SBOM emitted | — | parse error |
| `keygen` | keys written | — | existing file/permission failure |

`sign` refuses to overwrite existing `.sig`/Receipt files unless `--force` is
given.

## 1. AST policy enforcement: `audit_skill_dir`

`audit_skill_dir(path)` requires a directory containing `manifest.json` and
scans every `.py` file (excluding `.git`, virtualenvs, caches, `build`, etc.).
`audit` refuses a bare skill `manifest.json` file: passing a file would make it
too easy to fall back to declaration-only "self-report" auditing.
Files are parsed with `ast`; source is never executed.

Detected capabilities:

- **shell**: `import subprocess`, `pty`, `os.system`/`popen`/`exec*`/`spawn*`,
  `asyncio.create_subprocess_*`, `eval`, `exec`.
- **network**: imports of `socket`, `requests`, `urllib*`, `http`, `httpx`,
  `aiohttp`, `ftplib`, `smtplib`, `paramiko`, `boto3`, common AI SDKs, etc.
- **file write**: `open(..., "w"/"a"/"x"/"+")`, `Path.write_*`, `touch`,
  `unlink`, `rename`, `mkdir`, `os.remove`, `shutil.copy/move/rmtree`,
  `tempfile.*`, and related operations.
- **file read**: `open` default/read modes, `Path.read_*`, `os.listdir/walk/
  scandir`, `shutil.copy` source reads, etc.

Import aliases are resolved:

```python
import subprocess as sp
from os import system

sp.run(...)  # shell mismatch
system(...)  # shell mismatch
```

If source uses a capability the manifest denies, the audit raises
`PermissionMismatchError` with structured findings and exits `1`:

```text
[ERROR] ast-shell-execution: source uses shell execution but manifest
        declares shell_execution=false: import subprocess in tool.py:5
```

If `shell_execution` is declared `true`, the source is consistent but the
permission itself remains an error under the declaration audit. An audit only
passes when the code is consistent **and** the declared policy is not
inherently dangerous.

### Sandbox policy hint

`audit_skill_dir` adds a `sandbox_policy_hint` to its `AuditReport` (and to the
report attached to `PermissionMismatchError`). It is a machine-readable starting
point for `agent-sandbox`:

```json
{
  "version": 1,
  "source": "manifest+ast",
  "filesystem": {
    "read_only": ["config/*.json"],
    "write": []
  },
  "network": {"enabled": false},
  "shell": {"enabled": false},
  "denied_capabilities": []
}
```

`denied_capabilities` contains AST-detected capabilities that the manifest did
not declare. A downstream sandbox should deny those and enforce the declared
read/write paths. This is a hint, not a universal policy format.

AST auditing is a static heuristic. It cannot see `__import__`, dynamically
generated code, native extensions, or shell execution hidden in a subprocess
payload. Unknown `open` modes are treated conservatively as read+write.

## 2. Typosquatting detection: `typosquat.py`

There is no hardcoded five-package blacklist. `POPULAR_PACKAGES` contains a
curated **500+ package baseline** of common PyPI projects plus AI/MCP ecosystem
packages (`langchain`, `langchain-core`, `openai`, `anthropic`, `mcp`,
`llama-index`, `crewai`, `fastmcp`, `mcp-server-filesystem`, `mcp-server-git`,
etc.). For each dependency not in the baseline, a hand-written dynamic-
programming Levenshtein distance is computed:

- distance `1` for names shorter than 6 characters;
- distance `1–2` for longer names (so `reqeusts` → `requests` is caught);
- an affix-squat heuristic catches `langchain-core-mcp` → `langchain-core`,
  `mcp-*` prefixed imitations, and `*-ai`/`*-sdk`/`*-server` suffixes;
- exact baseline names are never flagged.

On a match, `DependencyAuditor` raises `TyposquattingError` and exits `1`.
`--json` includes the full audit report.

### Unknown baseline is never silent

If a dependency is not in the baseline and is **not** an obvious typosquat,
`audit-deps` emits:

```text
[WARNING] unknown-package-baseline: package 'xxx' is not in the baseline, typosquatting check skipped
```

This is shown in text and JSON, so an unknown package cannot quietly get a green
light. Pass `--ignore-unknown` only when you intentionally accept an external
package namespace. For a strict CI gate, pass `--fail-on-unknown`: the same
finding becomes an error and `audit-deps` exits `1`.

Dependency-confusion checks remain source-aware: private-looking names
(`internal-*`, `corp-*`, `private-*`, `company-*`, `enterprise-*`, `acme-*`)
must resolve from a non-public index; public/default indexes trigger an error.

## 3. Publisher DID binding and trust policy

Every signed payload must contain a top-level `publisher_did`:

```json
"publisher_did": "did:web:example.com:safe-config-reader"
```

`sign` includes that DID inside the signed JSON bytes and in the signature
envelope. `verify` requires a trust policy:

```json
{
  "version": 1,
  "allowed_dids": [
    "did:web:example.com:safe-config-reader"
  ],
  "expires_at": "2030-01-01T00:00:00Z"
}
```

`expires_at` is optional; when present, an expired allowlist causes verification
to fail (exit `1`) even if the signature is cryptographically valid. The field
must be an ISO 8601 timestamp with an explicit timezone. Verification fails
(exit `1`) if the cryptographic signature is valid but the publisher DID is not
in the policy. This prevents an account/key takeover from silently replacing a
trusted publisher with a different identity.

## 4. Signing, Receipts, and Sigstore

The `.sig` file is a strict Ed25519 envelope:

```json
{
  "version": 1,
  "algorithm": "ed25519",
  "key_id": "sha256:...",
  "public_key": "base64url",
  "digest": "sha256:...",
  "signature": "base64url",
  "payload_type": "manifest",
  "publisher_did": "did:web:..."
}
```

The Receipt is a local, self-contained JSON object:

```json
{
  "version": 1,
  "kind": "agent-supply-receipt",
  "created_at": "2026-12-10T10:12:03Z",
  "payload": {
    "type": "manifest",
    "digest": "sha256:...",
    "publisher_did": "did:web:..."
  },
  "signature": { "...": "the Ed25519 envelope" },
  "transparency": {
    "provider": "sigstore-rekor",
    "integrated": false,
    "note": "Publish this receipt and its signature to Sigstore Rekor for external transparency.",
    "transparency_log_hint": "Submit this to Sigstore Rekor or a SCITT transparency service"
  }
}
```

`verify-receipt` checks:

1. Receipt fields and payload type;
2. embedded signature and payload digest;
3. publisher DID against trust policy;
4. exact payload bytes against Ed25519.

**There is no custom Merkle tree.** Rekor integration is deliberately left to
the deployment/CI layer. `verify_sigstore()` is an explicit stub that tells
callers to use `cosign verify-blob` or sigstore-python. This avoids inventing a
transparency log with a local-only trust root.

## 5. MCP tool policy

MCP `server.json` files are detected by `tools`, `packages`, `remotes`,
`serverInfo`, `capabilities`, or an `$schema` containing `mcp`. Ambiguous
documents require `--type manifest|mcp`. MCP descriptors also require
`publisher_did`.

Policy rules:

- `shell_execution: true` requires `additionalProperties: false` and a
  constrained `command`/`cmd`/`script` (`enum`, `const`, or anchored
  `pattern`; catch-all `^.*$` rejected) or constrained `args` array.
- Missing filter → `mcp-shell-without-filter` **ERROR**.
- `env_read` / env `dangerous_functions` require
  `x-mcp-annotations.readsEnvironment=true` and a `justification`.
- Secret reads require `readsSecrets` annotation and justification.
- Duplicate tool names, dangerous writes, network access, missing
  descriptions/schemas are reported.

## 6. JSON-only manifests

YAML support and the YAML subset parser were removed. `.yaml`/`.yml` paths are
rejected with a clear error. This removes parser-differential attack surface:
one schema, one parser, one canonical interpretation.

## 7. SBOM

`sbom` parses requirements.txt and emits deterministic CycloneDX 1.5-style
JSON with PURLs, hashes, source/marker properties, and a direct-dependency
graph. It parses direct requirements only and does not contact PyPI.

## Security limitations

- Pure-Python Ed25519 is **not constant-time** and is a reference/test
  implementation. Use cosign/cryptography in production.
- AST analysis is incomplete by nature: dynamic imports, generated code,
  native code, and obfuscated shell payloads may evade it.
- Static typosquatting detection can produce false positives/negatives. The
  500+ package baseline is a curated popularity snapshot, not a live feed.
- **Static AST cannot intercept dynamically generated or reflective calls
  (such as `importlib`); production environments must rely on agent-sandbox
  runtime interception.**
- 静态 AST 无法拦截动态生成或反射调用（如 importlib），生产环境必须依赖 agent-sandbox 的运行时拦截。
- Receipt generation is local. Without Rekor (or an equivalent external
  witness), the Receipt cannot prove global transparency or non-equivocation.
- A trust policy is only as strong as its distribution and review process.

## Development

```bash
pytest                  # tests + coverage (fails below 95%)
ruff check .
ruff format --check .
mypy
```

CI is in `.github/workflows/ci.yml` and runs Python 3.10–3.12 with pytest,
coverage, ruff, and mypy.

## Project layout

```text
agent-supply/
├── .github/workflows/ci.yml
├── .gitattributes
├── LICENSE
├── README.md
├── pyproject.toml
├── examples/
│   ├── run_demos.py
│   ├── trust-policy.json
│   ├── safe-skill/{manifest.json,config_reader.py}
│   ├── lying-skill/{manifest.json,tool.py}
│   ├── dangerous-skill/manifest.json
│   ├── tampered-skill/manifest.json
│   ├── safe-mcp/server.json
│   ├── dangerous-mcp/server.json
│   └── requirements/insecure-requirements.txt
├── src/agent_supply/
│   ├── __init__.py
│   ├── __main__.py
│   ├── ast_audit.py
│   ├── audit.py
│   ├── cli.py
│   ├── dependencies.py
│   ├── ed25519.py
│   ├── envelope.py
│   ├── identity.py
│   ├── keys.py
│   ├── mcp.py
│   ├── models.py
│   ├── parse.py
│   ├── popular_packages.py
│   ├── py.typed
│   ├── receipt.py
│   ├── signing.py
│   ├── trust.py
│   ├── typosquat.py
│   ├── util.py
│   └── version.py
└── tests/
    ├── conftest.py
    ├── test_ast_audit.py
    ├── test_audit.py
    ├── test_cli.py
    ├── test_dependencies.py
    ├── test_ed25519.py
    ├── test_envelope.py
    ├── test_examples.py
    ├── test_identity_trust.py
    ├── test_keys.py
    ├── test_mcp.py
    ├── test_models.py
    ├── test_parse.py
    ├── test_signing_v4.py
    ├── test_typosquat.py
    └── test_util.py
```

## License

MIT. See [LICENSE](LICENSE).
