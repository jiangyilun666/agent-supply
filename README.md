# agent-supply V3

**An Agent Supply-Chain Security Standard: Ed25519 signatures, SBOMs,
dependency-risk analysis, and a Merkle transparency log — with zero external
runtime dependencies.**

`agent-supply` is a static security toolchain for AI-agent skills and MCP
servers. It is deliberately **not** a runtime sandbox: it validates metadata,
signs exact bytes, audits declared capabilities, emits CycloneDX SBOMs, and
records signatures in an append-only transparency log.

```text
                       ┌──────────────────────────────┐
manifest.json /        │  parse + strict validation   │
server.json  ─────────▶│  manifest | MCP descriptor   │
                       └──────────────┬───────────────┘
                                      │ exact bytes
                    ┌─────────────────┼──────────────────┐
                    ▼                 ▼                  ▼
             Ed25519 sign        permission audit    transparency log
             (private key)       (static policy)     (Merkle inclusion)
                    │                 │                  │
                    ▼                 ▼                  ▼
                 .sig file         PASS / FAIL        root + proof
```

## What changed from V1

| V1 | V3 |
| --- | --- |
| Symmetric HMAC | **Ed25519 asymmetric signatures** |
| One manifest schema | Skill manifests **and MCP `server.json` descriptors** |
| String dependency checks | **requirements parser, SBOM, dependency-confusion audit** |
| No history | **append-only RFC 6962 Merkle transparency log + checkpoints** |
| Basic permission checks | **MCP shell-filter and dangerous-function policy** |
| `crypto.py` | Split into `ed25519.py`, `keys.py`, `signing.py`, `merkle.py`, `transparency.py` |

## Install

```bash
python -m pip install -e .
agent-supply --version
```

Requires Python 3.10+. Runtime dependencies: **none**. Development extras add
pytest, coverage, ruff, and mypy only.

## Quick start

```bash
# 1. Generate a key pair.
agent-supply keygen --private-key demo.key --public-key demo.pub

# 2. Audit a skill manifest.
agent-supply audit examples/safe-skill/manifest.json

# 3. Sign exact bytes and append to a local transparency log.
agent-supply sign examples/safe-skill/manifest.json \
  --private-key demo.key \
  --sig /tmp/safe.sig \
  --log /tmp/transparency.log   # default: .agent-supply/transparency.log

# 4. Verify with the public key only.
agent-supply verify examples/safe-skill/manifest.json \
  --sig /tmp/safe.sig \
  --public-key demo.pub

# 5. Prove the signature is in the log and the Merkle root is consistent.
agent-supply verify-log \
  --log /tmp/transparency.log \
  --manifest examples/safe-skill/manifest.json \
  --sig /tmp/safe.sig \
  --public-key demo.pub

# 6. Audit an MCP server descriptor.
agent-supply audit examples/dangerous-mcp/server.json

# 7. Audit requirements and generate a CycloneDX-style SBOM.
agent-supply audit-deps examples/requirements/insecure-requirements.txt
agent-supply sbom examples/requirements/insecure-requirements.txt --output sbom.json
```

Run every demo end-to-end and check the exit-code contract:

```bash
python examples/run_demos.py
```

## CLI and exit codes

```text
agent-supply keygen [--private-key PATH] [--public-key PATH] [--force] [--json]
agent-supply sign <payload> --private-key KEY [--sig PATH] [--log PATH] [--force] [--type TYPE] [--json]
agent-supply verify <payload> --sig SIG --public-key KEY [--type TYPE] [--json]
agent-supply audit <payload> [--type TYPE] [--json]
agent-supply sbom <requirements.txt> [--output PATH] [--json]
agent-supply audit-deps <requirements.txt> [--json]
agent-supply verify-log --log LOG --manifest PAYLOAD --sig SIG [--public-key KEY] [--root ROOT] [--index N] [--json]
```

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `audit` | no error findings | at least one error | read/parse/schema error |
| `sign` | signed + logged | — | key, payload, log, or write failure |
| `verify` | valid signature | tampered / wrong key | malformed signature/key/payload |
| `keygen` | keys written | — | existing file/permission failure |
| `sbom` | SBOM emitted | — | requirements parse error |
| `audit-deps` | no error findings | error findings | requirements parse error |
| `verify-log` | proof + optional signature valid | not found, tampered, or root mismatch | malformed files/log format |

`sign` refuses to overwrite an existing `.sig` unless `--force` is supplied.
Every successful `sign` **must** append to the transparency log; if the log
cannot be updated, the newly written signature is removed (or the previous
signature is restored for a forced overwrite).

## Manifest schema

```json
{
  "name": "safe-config-reader",
  "version": "1.0.0",
  "author": "Example Security Team",
  "description": "Reads local JSON configuration files.",
  "permissions": {
    "file_read": ["config/*.json"],
    "file_write": [],
    "network_access": false,
    "shell_execution": false
  },
  "dependencies": ["requests==2.32.3"],
  "digest": "e4f6aed9e6d2ff4905126f9332cbe64802246c315799377f7a0fa27b2c01a1df"
}
```

Rules are strict and fail closed: duplicate JSON/YAML keys, unknown fields,
missing permission keys, type confusion, control characters, and malformed
digests are rejected. `digest` is optional; it is a self-declared SHA-256 of
the canonical model, while Ed25519 protects the exact file bytes.

YAML is supported through a small zero-dependency subset parser: block
mappings/sequences, flow sequences, quoted strings, booleans/null, comments, and
`---`/`...` markers. Flow mappings, anchors, tags, and block scalars are
rejected rather than guessed.

## Ed25519 design (zero dependencies)

`ed25519.py` is a direct RFC 8032 implementation:

- private key = 32-byte seed from the OS CSPRNG;
- `SHA-512(seed)` gives the clamped scalar and deterministic nonce prefix;
- public key = `[a]B` in extended twisted-Edwards coordinates;
- signature = `R || S` where `R = [r]B`, `k = SHA-512(R || A || M) mod L`,
  `S = (r + k·a) mod L`;
- verification checks `S < L`, canonical point decoding, rejects small-order
  points, and checks `[S]B = R + [k]A`.

It matches RFC 8032 test vectors 1–3 and is tested for **one-byte tampering**
across the message, public key, and every signature byte. Key files are JSON
with base64url fields; private files are written with mode `0600` on platforms
that enforce it.

> **Side-channel warning:** pure Python big integers are not constant-time.
> This implementation is appropriate for portable verification, CI, and the
> reference toolchain. Production signing keys should live in an HSM or a
> constant-time native library.

The `.sig` envelope embeds the public key for discoverability, but `verify`
always requires an **explicit** `--public-key`; the embedded key is never
trusted as the root of trust.

```json
{
  "version": 1,
  "algorithm": "ed25519",
  "key_id": "sha256:...",
  "public_key": "base64url",
  "digest": "sha256:...",
  "signature": "base64url",
  "payload_type": "manifest"
}
```

## MCP tool policy

`agent-supply` detects MCP server descriptors (`server.json`) by `tools`,
`packages`, `remotes`, `serverInfo`, `capabilities`, or an `$schema` containing
`mcp`. Ambiguous documents require an explicit `--type manifest|mcp`.

MCP tools declare permissions under `permissions`:

```json
{
  "name": "run_command",
  "description": "Run one allowlisted command.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "command": {"type": "string", "enum": ["status", "version"]}
    },
    "additionalProperties": false
  },
  "permissions": {"shell_execution": true}
}
```

Policy:

- `shell_execution: true` with no restrictive `inputSchema` → **ERROR**
  (`mcp-shell-without-filter`).
- A shell filter requires `additionalProperties: false` plus a `command` /
  `cmd` / `script` property constrained by `enum`, `const`, or an anchored
  `pattern` (catch-all patterns such as `^.*$` are rejected), or an `args`
  array with `maxItems` and constrained items.
- A constrained shell tool still produces a **warning** (`mcp-shell-filtered`)
  for human review.
- Reading environment variables (`permissions.env_read` or
  `dangerous_functions` containing `env_read`/`read_env`/`getenv`) requires an
  explicit `x-mcp-annotations` declaration:
  `{"readsEnvironment": true, "justification": "..."}`. Secret reads require
  `readsSecrets`.
- Missing description or `inputSchema`, duplicate tool names, undeclared
  permissions, dangerous writes, and network access are reported as findings.

MCP auditing is static: it validates declarations and schemas, not the
implementation behind the tool.

## SBOM and dependency analysis

`DependencyParser` reads `requirements.txt` without `packaging` or network
access. It supports:

- comments, line continuations, extras, environment markers, and comparisons;
- `-r` includes (with cycle detection) and `-c` constraints;
- `--index-url`, `--extra-index-url`, `--no-index`, and `--require-hashes`;
- `--hash=sha256:...` (also sha384/sha512), direct URLs, `name @ URL`, local
  paths, and editable installs with `#egg=`;
- a closed allowlist of common pip options; unknown options fail closed.

`DependencyAuditor` reports:

- **dependency confusion**: a private-looking package (`internal-*`,
  `corp-*`, `private-*`, `company-*`, `enterprise-*`, `acme-*` by default)
  resolvable from the default/public PyPI or a public extra index;
- **known malicious package** matches from a small built-in mock advisory DB
  (`reqeusts`, `colourama`, `python-sqlite`, `django-requests`,
  `agent-utils-pro`);
- unpinned direct dependencies, external/direct URLs, editable installs,
  missing hashes when `--require-hashes` is set, and duplicates.

`sbom` emits deterministic CycloneDX 1.5-style JSON with `pkg:pypi/...` PURLs,
hashes, source/marker properties, a root component, and a direct-dependency
graph. It is an inventory of the parsed requirements, not a transitive resolver
and not a vulnerability database client.

## Transparency log design (zero-dependency Merkle tree)

Every signature append stores:

```json
{
  "version": 1,
  "type": "agent-supply-signature",
  "seq": 0,
  "timestamp": "2026-01-02T03:04:05Z",
  "manifest_digest": "sha256:...",
  "signature_digest": "sha256:...",
  "key_id": "sha256:...",
  "previous_leaf_hash": "000...",
  "leaf_hash": "..."
}
```

The log is JSONL, one entry per line. Entries are hash-chained via
`previous_leaf_hash`. The Merkle tree follows RFC 6962:

```text
leaf(data)     = SHA-256(0x00 || data)
node(left,right)= SHA-256(0x01 || left || right)
MTH([])        = SHA-256("")
MTH(D[n])      = node(MTH(D[0:k]), MTH(D[k:n]))
k = largest power of two < n
```

Inclusion proofs carry an explicit `left`/`right` side per step. This matters
for promoted leaves at odd tree sizes; a naive index-parity verifier would be
wrong. The CLI generates a proof after each append and `verify-log` rebuilds
it from the current tree.

Tamper detection has three layers:

1. each stored leaf hash is recomputed from its canonical payload;
2. sequence numbers and `previous_leaf_hash` links detect edits/reordering;
3. a checkpoint file records `tree_size` + root, and every load compares
   against it.

For rug-pull resistance, publish/record the checkpoint root elsewhere and pass
it back as an external anchor:

```bash
agent-supply verify-log --log log.jsonl --manifest manifest.json --sig manifest.json.sig \
  --root <previously-published-root>
```

Without an external anchor, a local attacker who can rewrite both the log and
the checkpoint is out of scope. This is the same trust distinction as local
Certificate Transparency logs before an external witness/auditor.

## Security model and limitations

- Ed25519 keys are files; there is no passphrase, KMS, or hardware key support.
- Python arithmetic is not constant-time; do not use the pure-Python signer for
  high-value online keys without a native backend.
- Static metadata audit cannot prove a skill implementation safe. Pair it with
  a runtime sandbox, OS permissions, and network egress controls.
- The SBOM covers parsed direct requirements only; it does not resolve wheels,
  query PyPI, or detect transitive packages.
- The transparency log is local and single-writer in this MVP. Externally
  anchored roots are required for strong split-view/rug-pull resistance.
- The malicious-package database is a deterministic mock for tests and demos,
  not a live advisory feed.

## Development

```bash
pytest                  # tests + coverage (fails below 95%)
ruff check .            # lint
ruff format --check .   # formatting
mypy                    # static typing, src/agent_supply only
```

The suite covers RFC 8032 vectors, one-byte signature tampering, 100-entry
Merkle proofs, deliberate log/checkpoint tampering, dependency-confusion
fixtures, MCP shell/env policy, SBOM determinism, and every CLI exit code.

## Project layout

```text
agent-supply/
├── pyproject.toml
├── README.md
├── src/agent_supply/
│   ├── __init__.py
│   ├── __main__.py
│   ├── audit.py              # skill manifest permission policy
│   ├── cli.py                # V3 command surface
│   ├── dependencies.py       # requirements parser, SBOM, dependency audit
│   ├── ed25519.py            # RFC 8032 implementation
│   ├── keys.py               # key files and key generation
│   ├── mcp.py                # MCP schema + policy
│   ├── merkle.py             # RFC 6962 tree/proofs
│   ├── models.py             # dataclasses and audit report
│   ├── parse.py              # manifest/MCP loading + detection
│   ├── signing.py            # signature envelope, sign/verify orchestration
│   ├── transparency.py       # JSONL log, checkpoints, inclusion proofs
│   ├── util.py               # base64url, canonical JSON, atomic writes
│   ├── version.py
│   └── yamlmini.py           # zero-dependency YAML subset
├── tests/
└── examples/
    ├── run_demos.py
    ├── safe-skill/manifest.json
    ├── dangerous-skill/manifest.json
    ├── tampered-skill/manifest.json
    ├── safe-mcp/server.json
    ├── dangerous-mcp/server.json
    └── requirements/insecure-requirements.txt
```

## License

MIT
