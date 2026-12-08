# agent-supply

**Static supply-chain audit and HMAC signature verification for AI-agent skills.**

Agent skills increasingly bundle prompts, manifests, scripts, and permission
requests. A poisoned skill can ask for `shell_execution`, write into system
directories, read credentials, or quietly add network access. `agent-supply`
turns those declarations into reviewable security findings and protects the
manifest bytes with a signature.

```text
skill manifest ──> parse/validate ──> permission audit ──> exit 0 / 1 / 2
                          │
                          └──> HMAC-SHA256 signature ──> verify tampering
```

## Scope and hard boundaries

- **Zero runtime dependencies.** Only the Python standard library is used
  (`argparse`, `json`, `hashlib`, `hmac`, `dataclasses`, `pathlib`, ...).
- **Static only.** No runtime interception, no network requests, no malware or
  antivirus scanning, no attempt to execute a skill.
- **Explicit, strict schemas.** Unknown manifest or permission fields are
  rejected instead of silently ignored.
- **MVP cryptography.** HMAC-SHA256 with a shared secret is deliberately
  simple and auditable. It is **not** a replacement for Sigstore, minisign, or
  Ed25519; see [Security model and limitations](#security-model-and-limitations).

## Install

From this directory:

```bash
python -m pip install -e .
agent-supply --version
```

For development:

```bash
python -m pip install -e ".[dev]"
```

Requires Python 3.10+.

## Manifest format

JSON is the recommended format. A manifest must declare every field below.
`digest` is optional but recommended; when present it must be the SHA-256 of
the canonical manifest (the digest field itself excluded).

```json
{
  "name": "safe-config-reader",
  "version": "1.0.0",
  "author": "Example Security Team",
  "description": "Reads local JSON configuration files without network or shell access.",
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

YAML manifests are supported through a deliberately small YAML-subset parser:

```yaml
name: safe-config-reader
version: "1.0.0"
author: Example Security Team
description: Reads local JSON configuration files.
permissions:
  file_read:
    - "config/*.json"
  file_write: []
  network_access: false
  shell_execution: false
dependencies:
  - "requests==2.32.3"
digest: e4f6aed9e6d2ff4905126f9332cbe64802246c315799377f7a0fa27b2c01a1df
```

The YAML subset supports block mappings/sequences, flow sequences, quoted
strings, `true`/`false`/`null`/`~`, comments, and `---`/`...` markers. It does
**not** support flow mappings, anchors/aliases, tags, block scalars, or
multi-document streams; those constructs fail closed with a parse error. Plain
numeric-looking scalars stay strings (so `version: 1.0` is `"1.0"`).

### Schema limits

| Field | Requirement |
| --- | --- |
| `name` | 1–128 chars, `[A-Za-z0-9][A-Za-z0-9._-]*` |
| `version` | 1–64 chars, `[A-Za-z0-9][A-Za-z0-9.+_-]*` |
| `author` | non-empty string, ≤ 256 chars |
| `description` | non-empty string, ≤ 4096 chars |
| `permissions` | mapping with exactly the four fields above |
| `file_read` / `file_write` | list of 0–256 non-empty strings, each ≤ 1024 chars |
| `network_access` / `shell_execution` | real JSON/YAML booleans |
| `dependencies` | list of 0–256 non-empty strings, each ≤ 512 chars |
| `digest` | `null`/absent, or 64 hex characters |

Duplicate JSON/YAML keys, unknown fields, missing permission fields, and
control characters are rejected.

## CLI

```text
agent-supply audit  <manifest> [--json]
agent-supply sign   <manifest> --key <secret> [--sig <path>] [--json]
agent-supply verify <manifest> --sig <sig_file> --key <secret> [--json]
```

### audit

Checks declared capabilities without touching the skill. It reports `error`,
`warning`, and `info` findings, and exits:

- `0` when there are no `error` findings (warnings/info still print);
- `1` when at least one `error` is found;
- `2` when the manifest cannot be read or parsed.

Examples of error-level findings:

- `shell_execution: true`;
- writing to `/etc/`, `/usr/`, `/boot/`, `/root/`, `C:\Windows\`, etc.;
- writing to credential locations such as `/etc/shadow` or `~/.ssh/id_rsa`;
- broad write scopes such as `/`, `*`, `**`, or `C:\`.

Warning-level findings include network access, network + file writes
(exfiltration path), a read-only-looking skill that asks for network, reads of
system paths, path traversal (`..`), unpinned or external dependencies, and a
declared digest that does not match the canonical manifest.

### sign

```bash
agent-supply sign examples/safe-skill/manifest.json \
  --key 'agent-supply-demo-key-2026'
```

Validates the manifest first (and refuses a bad self-declared digest), then
writes `<manifest>.skill.sig` by default. The signature covers the **exact
bytes on disk**, including whitespace; reformatting a signed manifest
invalidates the signature. Use `--sig <path>` to choose another output path.

Signature file format:

```json
{
  "algorithm": "hmac-sha256",
  "digest": "<sha256 of the exact manifest bytes>",
  "signature": "<hmac-sha256 hex>",
  "version": 1
}
```

### verify

```bash
agent-supply verify examples/safe-skill/manifest.json \
  --sig examples/safe-skill/manifest.json.skill.sig \
  --key 'agent-supply-demo-key-2026'
```

Exit codes:

- `0` signature and declared digest match;
- `1` manifest bytes, HMAC, or declared digest do not match (tampering);
- `2` the manifest/signature cannot be read, parsed, or is unsupported.

### `--json`

Every command accepts `--json` and emits one JSON object. Error results still
return the documented non-zero exit code:

```json
{
  "command": "audit",
  "exit_code": 1,
  "findings": [
    {
      "code": "shell-execution",
      "field": "permissions.shell_execution",
      "message": "requests shell execution, which enables arbitrary command execution",
      "severity": "error"
    }
  ],
  "manifest": {"name": "privilege-escalator", "version": "0.1.0"},
  "ok": false,
  "summary": {"errors": 1, "info": 0, "warnings": 0}
}
```

Secrets are never included in output or signature files.

## Audit rules

| Code | Severity | Meaning |
| --- | --- | --- |
| `shell-execution` | error | arbitrary command execution requested |
| `credential-read` / `credential-write` | error | credential/secret path accessed |
| `dangerous-write` | error | write into an OS-owned location |
| `broad-write` | error | unrestricted write scope |
| `network-access` | warning | network capability requested |
| `data-exfiltration-risk` | warning | network + file write |
| `network-overreach` | warning | read-only-looking skill requests network |
| `system-read` | warning | reads OS-owned paths |
| `broad-read` | warning | very broad read scope |
| `path-traversal` | warning | path contains `..` |
| `external-dependency` | warning | URL/local/git dependency source |
| `unpinned-dependency` | warning | dependency is not exactly pinned |
| `duplicate-permission` / `duplicate-dependency` | warning | ambiguous repeated entries |
| `digest-mismatch` | warning | self-declared digest is stale/wrong |
| `digest-absent` | info | no self-declared digest |
| `minimal-permissions` | info | no issues at all |

The checks are heuristics, not a proof of safety. A skill with no findings can
still be malicious through code it downloads at runtime; this tool audits
declared metadata only.

## Security model and limitations

- **Shared-secret HMAC.** Publisher and verifier must already share a strong
  secret. Anyone with the key can forge signatures. Do not put real production
  keys in shell history, README files, or CI logs.
- **Exact-byte signatures.** Sign after formatting/editing is complete. A
  changed newline is a changed manifest.
- **Self-declared digest is not a signature.** `digest` detects accidental
  drift and is checked during sign/verify, but only the HMAC authenticates the
  manifest to someone who knows the key.
- **No key management.** For production, use asymmetric signatures
  (Ed25519/Sigstore), key rotation, and a transparency log. This MVP
  intentionally keeps the dependency surface at zero.
- **No runtime enforcement.** Static audit cannot stop a skill from doing
  something undeclared. Pair it with a real sandbox and OS-level controls.

## Demos

Three examples live in `examples/`:

1. `safe-skill/manifest.json` — read-only, no network/shell; audit exits `0`,
   then sign and verify exit `0`.
2. `dangerous-skill/manifest.json` — shell + network + system writes +
   credential reads; audit exits `1` with multiple errors.
3. `tampered-skill/manifest.json` — signed original was edited after signing;
   the bundled `.skill.sig` verification exits `1`.

Run them all:

```bash
python examples/run_demos.py
```

The demo key is `agent-supply-demo-key-2026` and is for examples only.

## Development

```bash
pytest                 # tests + coverage, fails below 95%
ruff check .           # lint
ruff format --check .  # formatting (optional)
```

The test suite covers manifest validation, YAML subset edge cases, dangerous
permission recognition (`/etc/passwd`, `C:\Windows\...`), signature tampering,
and every CLI exit code.

## Project layout

```text
agent-supply/
├── pyproject.toml
├── README.md
├── src/agent_supply/
│   ├── __init__.py
│   ├── __main__.py
│   ├── audit.py
│   ├── cli.py
│   ├── crypto.py
│   ├── models.py
│   ├── parse.py
│   └── yamlmini.py
├── examples/
│   ├── run_demos.py
│   ├── safe-skill/manifest.json
│   ├── dangerous-skill/manifest.json
│   └── tampered-skill/
│       ├── manifest.json
│       └── manifest.json.skill.sig
└── tests/
```

## License

MIT
