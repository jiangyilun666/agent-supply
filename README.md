# agent-supply V5.1.0

**MCP/Skill supply-chain AST policy engine with static taint/dataflow analysis, typosquatting detection, offline advisory matching, Ed25519-signable supply attestations, and sandbox policy hints.**

> **WARNING — reference cryptography only.** The Ed25519 implementation in this
> repository is for tests, offline verification, and protocol reference. For
> production, sign with **cosign** or the **cryptography** library and defend
> the key with an HSM/KMS.
>
> **Transparency logs are external.** This project no longer implements a
> custom Merkle log. Integrate **Sigstore Rekor** for public transparency. The
> tool only generates and locally verifies a standard **Receipt**.

## Non-goals

- **Does not execute skill code.** The AST audit and the dataflow analysis parse
  source with `ast`; they never import or run the skill.
- **Does not replace a runtime sandbox.** It produces findings and a
  `sandbox_policy_hint`; enforcement must happen in `agent-sandbox` or the host.
- **Not a real-time vulnerability or package database.** The package baseline is
  a curated snapshot, and advisory matching reads a **user-supplied offline
  snapshot**; the project never fetches a live PyPI/MCP advisory feed.
- **Not a proof of safety — and not a sandbox.** The dataflow analysis is static
  and bounded. It raises the cost of the obvious dynamic-code/shell/network
  bypasses; it does not prove absence of flows, and native extensions,
  generated/encoded payloads, and reflection that cannot be resolved statically
  still escape (see section 8).
- **Attestation signatures prove key possession, not audit honesty.** A Supply
  Attestation is a deterministic audit record. It can optionally carry a
  reference-grade Ed25519 signature (`signature` member) over its digest; a
  valid signature only shows that the holder of the pinned private key signed
  that digest. It does not prove that the audit result is honest or complete,
  and key custody/pinning is the verifier's responsibility. Unsigned
  attestations remain accepted by the builder and are reported as
  unsigned/invalid by `verify-attestation`.

## Limitations

- **Static AST and dataflow are incomplete.** Capability detection sees literal
  imports/calls; the dataflow pass adds bounded interprocedural taint tracking
  and detects resolved `__import__`/`importlib.import_module`/`getattr` sinking
  into eval/exec/shell/network/file writes/unsafe deserialization, plus
  `dynamic-code-execution` warnings for runtime-constructed sink targets
  (for example `__import__("sub"+"process")` or `getattr(os, "sys"+"tem")`).
  What still escapes is listed honestly in section 8: native extensions,
  encoded/decoded or otherwise transformed payloads, reflection beyond
  statically resolvable `getattr`, instance attributes and closure free
  variables, data through external libraries, and flows beyond the analysis
  bounds (file count/size, taint-set/chain/sink caps, fixpoint passes). Unknown
  `open` modes are treated conservatively as read+write.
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

## V5.1 additions

- **Signed Supply Attestation** (`attestation.py`): optional top-level
  `signature: {"alg": "Ed25519", "keyId": "...", "value": "<unpadded base64url>"}`
  over the domain-separated message
  `"agent-supply-v1:attestation:" + attestationDigest`. `attestationDigest` is
  computed over the body excluding **both** `attestationDigest` and `signature`,
  so signing never changes the digest, supply digest or evidence id.
  Library: `sign_supply_attestation(attestation, private_key_path)` (returns a
  signed copy, does not mutate the input) and
  `verify_supply_attestation(attestation, public_key_path)` (checks digest +
  signature; reports unsigned attestations clearly).
- **CLI**: `agent-supply attest <path> ... --signing-key FILE` signs with an
  existing `keygen` private key file; new
  `agent-supply verify-attestation <attestation.json> --public-key FILE [--json]`
  exits `0` valid, `1` invalid/unsigned (says which), `2` malformed
  file/key. Unsigned `attest` still works.
- **Vector B** (fixed test-only key, shared with the omni-receipt WebCrypto
  tests) is pinned in `tests/test_attestation_signing.py`; tamper, wrong-key,
  unsigned, key-file-error, non-ASCII stdout and CLI round-trip tests added.
- Version 5.1.0; README link to the end-to-end demo repository
  [omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo).

## V5.0 additions

- **Static taint/dataflow analysis** (`dataflow.py`, `agent-supply dataflow <dir>`):
  resolves imports and aliases, builds per-function summaries and a local
  cross-file call graph, and reports untrusted data reaching dynamic code,
  shell, outbound network, file writes/deletes or unsafe deserialization. It
  also warns about dynamically constructed sink targets even when untainted
  (`__import__`, `importlib.import_module`, `getattr`). Taint errors now fail
  `audit` on a skill directory.
- **Cross-file call graph** (`agent-supply callgraph <dir>`): deterministic
  function/method/module nodes and resolved local call edges.
- **Offline advisory feed** (`advisories.py`, `audit-deps --advisories FILE`):
  validates a user-supplied OSV-format or compact JSON snapshot, matches pinned
  requirement versions against introduced/fixed/last_affected/limit events, and
  emits `advisory:<id>` errors with feed provenance (source, retrieved_at,
  SHA-256 digest). No network access; not live threat intelligence.
- **Unsigned Supply Attestation v1** (`attestation.py`, `agent-supply attest <path>`):
  deterministic canonical-JSON audit record with file digests, findings,
  verdict and `attestationDigest`; the digest is what guard events and receipt
  chains commit to.
- Version 5.0.0; new finding codes and limits documented below and in
  `KNOWN_ISSUES.md`.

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
| 5-package malicious blacklist | **Levenshtein + affix-squat detection over a 568-package AI/MCP baseline** |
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

# 8. Static taint/dataflow analysis and local call graph.
agent-supply dataflow examples/safe-skill
agent-supply dataflow examples/safe-skill --call-graph --json
agent-supply callgraph examples/safe-skill --json

# 9. Offline advisory matching (user-supplied snapshot; no network).
agent-supply audit-deps examples/requirements/insecure-requirements.txt \
  --advisories advisories.snapshot.json

# 10. Supply Attestation (deterministic for a fixed --issued-at; optionally signed).
agent-supply attest examples/safe-skill \
  --issued-at 2026-12-17T00:00:00Z --out attestation.json
agent-supply attest examples/safe-skill --issued-at 2026-12-17T00:00:00Z --json

# 11. Signed Supply Attestation + verification against a pinned public key.
agent-supply attest examples/safe-skill \
  --issued-at 2026-12-17T00:00:00Z --signing-key demo.key --out signed.json
agent-supply verify-attestation signed.json --public-key demo.pub
agent-supply verify-attestation signed.json --public-key demo.pub --json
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
agent-supply dataflow <directory> [--call-graph] [--json]
agent-supply callgraph <directory> [--json]
agent-supply attest <skill-directory> [--issued-at ISO] [--out FILE] [--signing-key FILE] [--json]
agent-supply verify-attestation <attestation.json> --public-key FILE [--json]
agent-supply sbom <requirements.txt> [--output PATH] [--json]
agent-supply audit-deps <requirements.txt> [--ignore-unknown | --fail-on-unknown] [--advisories FILE] [--json]
```

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `audit` directory | AST matches declarations and dataflow has no errors | mismatch / declaration errors / dataflow errors | unreadable / parse / schema error |
| `audit` MCP file | declaration audit passes | declaration errors | unreadable / parse / schema error; skill manifest files are rejected |
| `dataflow` | no dataflow errors (warnings allowed) | taint/cross-file errors | unreadable / parse / size / count error |
| `callgraph` | graph built | — | unreadable / parse / size / count error |
| `attest` | verdict `pass` | verdict `fail` (attestation still written/printed) | audit error, bad `--issued-at`, bad/missing signing key, write failure |
| `verify-attestation` | digest and Ed25519 signature verified | invalid digest/signature, wrong key, or unsigned attestation | malformed attestation/public-key file, unreadable file |
| `sign` | signed + Receipt written | — | key, payload, write, or overwrite failure |
| `verify` | signature, DID, policy, digest valid | tampered / wrong key / denied DID | malformed signature/key/payload/policy |
| `verify-receipt` | Receipt binding + signature + DID valid | receipt tampered / denied DID | malformed receipt/payload/key/policy |
| `audit-deps` | no errors (warnings allowed) | typosquatting/confusion/pinning/advisory errors | parse error, or malformed/unreadable advisory feed |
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

The capability pass alone is a static heuristic: it does not follow dataflow
and by itself does not see `__import__`, `importlib`, or dynamically generated
code. The dataflow pass (section 8) adds bounded taint tracking that reports
`__import__`/`importlib`/`getattr`-resolved sinks reached by untrusted input and
warns about runtime-constructed sink targets. Native extensions, encoded
payloads, and reflection that cannot be resolved statically still escape both
passes. Unknown `open` modes are treated conservatively as read+write.

## 2. Typosquatting detection: `typosquat.py`

There is no hardcoded five-package blacklist. `POPULAR_PACKAGES` contains a
curated **568-package baseline** of common PyPI projects plus AI/MCP ecosystem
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

## 8. Dataflow / taint analysis: `dataflow.py`

`agent-supply dataflow <dir>` (library: `analyze_dataflow(path)`) parses every
`.py` file below the directory with `ast` — it never imports or executes skill
code — and tracks taint from sources to sinks. `build_call_graph(path)` /
`agent-supply callgraph <dir>` exposes the resolved local call graph.

Scope and bounds:

- same file discovery/skip rules and bounds as `audit_skill_dir`: at most 500
  files and 2 MiB per file; unreadable, non-UTF-8 or syntactically invalid
  sources raise `DataflowError` (wrapped as `SkillAuditError` inside `audit`);
- every function parameter is treated as a potential external entry point
  (including private helpers); for methods the `self`/`cls` handle is not
  counted as a parameter;
- taint sets are capped at 24 flows, call chains at 8 frames, sink hits at 128
  per function and reported findings at 200; summaries are iterated for at most
  8 fixpoint passes. All caps are deterministic;
- the call graph covers local modules and relative imports (`import x`,
  `from .x import y`, packages with `__init__.py`, class methods, nested
  functions and lambdas, named like `tool.py:handler.<lambda>@L3:8`); calls into
  third-party packages are not resolved.

Sources:

- function parameters (see above)
- `input()`
- `sys.stdin` (attribute, `.read()`, `.readline()`, iteration)
- `os.environ` / `os.environ.get(...)` / `os.getenv(...)`
- network client results: `requests.*`, `httpx.*`, `aiohttp` client sessions,
  `urllib.request.urlopen` / `urlretrieve`
- `open(...).read()`, `Path.read_text()`, `Path.read_bytes()`, file-handle
  iteration
- `json.load(...)` / `json.loads(...)`

Sinks (the finding code depends on the kind):

| Kind | Examples | Finding code | Severity |
| --- | --- | --- | --- |
| dynamic code | `eval`, `exec`, `compile`, `__import__`, `importlib.import_module`, getattr-resolved builtins | `taint-flow-to-dynamic-code` | error |
| unsafe deserialization | `pickle.load(s)`, `marshal.load(s)`, `yaml.load`/`load_all`/`unsafe_load`/`full_load` (safe loaders are skipped) | `taint-flow-to-dynamic-code` (message says "unsafe deserialization sink") | error |
| shell | `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `os.startfile`, `subprocess.*` command arguments, `asyncio.create_subprocess_*`, `pty.spawn` | `taint-flow-to-shell` | error |
| outbound network | `requests.*` / `httpx.*` and requests/httpx/aiohttp session send methods, `urllib.request.urlopen`/`urlretrieve`, `socket.send*`, `smtplib` send methods | `taint-flow-to-network` | error |
| file write/delete | `open(path, mode)` with a write-capable or non-constant mode, `Path.write_text`/`write_bytes`/`touch`/`unlink`/`mkdir`/`rmdir`/`rename`/`replace`, `os.remove`/`unlink`/`rmdir`/`makedirs`/`rename`/`replace`/`chmod`/`chown`/`utime`/`truncate`, `shutil.*` destination paths | `taint-flow-to-file-write` | warning |

Additional finding codes:

- `cross-file-taint-flow` (error) is emitted **in addition to** the kind-specific
  finding whenever the source, call chain and sink span more than one file. Its
  message contains the call chain, for example
  `main.py:handler -> helpers.py:run`.
- `dynamic-code-execution` (warning) is emitted for runtime-constructed sink
  targets even when no taint is involved: `__import__(...)` and
  `importlib.import_module(...)` with literal, constant-folded or non-constant
  names, and `getattr(...)` that resolves to a sink or uses a non-constant
  attribute on a sensitive module (`builtins`, `os`, `subprocess`, `importlib`,
  `shutil`, `pickle`, `marshal`, `yaml`, `requests`, `httpx`, `aiohttp`,
  `urllib`, `socket`, `smtplib`). This covers the hardcoded-blacklist bypasses
  `__import__("sub"+"process")` and `getattr(os, "sys"+"tem")`: the former is a
  warning naming the resolved module, the latter a warning naming `os.system`,
  and tainted arguments also produce the matching taint error. Constant folding
  covers string `+`/`%` and f-strings of constants only.

Propagation: assignments (chained, annotated, augmented), element-wise and
conservative unpacking, f-strings/`str.format`/`%`/`+`, calls (taint propagates
through unknown/external calls and returned values), containers, attribute and
subscript access, `for`/`while` loops, comprehensions, `with ... as`,
`if`/`try`/`match` branch merging, `await`, and interprocedural parameter/return
flows through per-function summaries across local modules.

Callable resolution: local function/method/class references, imported aliases,
and **lambda expressions**. Lambdas are analyzed as nested functions: their
parameters are entry sources, defaults are evaluated in the enclosing scope, and
the body is summarized like a nested `def` (`f = lambda c: os.system(c); f(x)`,
`(lambda c: os.system(c))(x)`, `lambda c=input(): os.system(c)`, and lambdas
stored in containers are all resolved). Constant-key dict lookups and
constant-index list/tuple lookups also resolve callable values:
`fns = {"e": eval}; fns["e"](x)`, `seq = [os.system]; seq[0](x)`,
`pair = (os.system,); pair[-1](x)`, and nested lookups work; constant keys and
indices are propagated through variables (`key = "e"; fns[key](x)`).

Generators: `yield x` and `yield from x` merge the yielded taint into the
function's return summary (a conservative approximation with no separate
generator-object state). A generator call result is therefore treated as
tainted when any of its yields or returns is. This catches
`for y in gen(x): os.system(y)`, `async for`, and `yield from` chains across
functions, at the cost of over-approximating when a generator is never iterated.

What still escapes (honest limits):

- native extensions and code that is not present as Python source;
- encoded or obfuscated payloads: taint follows values, not semantics. A
  tainted blob passed through a decoding/transform call stays tainted (calls
  propagate taint), but the analyzer never decodes data or interprets generated
  code and does not follow data that re-enters through external state;
- reflection beyond statically resolvable `getattr`: dynamic attribute chains,
  `vars()`/`globals()`/`__dict__` lookups, `operator.attrgetter`, `functools`
  partials, and `getattr` on objects whose type is not tracked;
- callables obtained through container operations other than constant-key dict /
  constant-index list-or-tuple subscript: `dict.get`, `pop`, iteration or
  unpacking (`key, fn = next(iter(fns.items()))`, `for fn in [os.system]:`),
  non-constant keys/indices, callables passed as arguments to or returned from
  functions (summaries propagate taint, not callable identity — e.g.
  `apply(os.system, x)` or `get_runner()(x)`), and callables stored on objects
  or as class attributes (`class C: run = lambda self, c: ...` — class bodies
  are not executed, so those lambdas are not summarized);
- flows through instance attributes (`self.x = ...` in one method, read in
  another), closure free variables that read enclosing locals (this includes
  lambda bodies that read a variable from an enclosing function), class/module
  mutable state reached through aliases, and aliasing through external
  libraries;
- data flowing through third-party libraries whose semantics are not modelled;
- anything beyond the caps listed above, and all the usual static-analysis
  soundness gaps. The analysis is deliberately conservative in some places
  (every parameter is a source, generator results are over-approximated) and
  under-approximate in others. Use it to catch common flows; it is not a
  guarantee.

`audit_skill_dir` appends these findings to its report (sorted with the other
findings). Taint errors make `agent-supply audit <dir>` exit `1` even when the
manifest/code capabilities match, while `dynamic-code-execution` and
`taint-flow-to-file-write` alone stay warnings. `examples/safe-skill` produces
no dataflow findings.

## 9. Offline advisory matching: `advisories.py`

`audit-deps <requirements.txt> --advisories FILE` matches **exactly pinned**
requirements against a local JSON snapshot the user supplies. No network request
is made and no advisory data is bundled. The snapshot is not live threat
intelligence: its freshness, coverage and correctness are the responsibility of
whoever produced it.

Accepted feed shapes:

- a JSON array of advisory entries, a single advisory entry, or an object with
  an `advisories` array plus optional `source` / `retrieved_at` metadata;
- entries are either OSV-style (`id`, `summary`/`details`, `affected[]` with
  `package`, `ranges[].events[]` of `introduced`/`fixed`/`last_affected`/`limit`,
  optional `versions[]`, `aliases[]`) or compact
  (`{"id": "...", "package": "requests", "introduced": "0", "fixed": "2.32.4",
  "summary": "..."}`).

Matching rules:

- only `PyPI` ecosystem entries are matched (package names are PEP 503
  normalized); other ecosystems and non-`ECOSYSTEM` ranges are accepted but not
  matched;
- affectedness is evaluated per range from the event sequence; `introduced: "0"`
  means "from the beginning"; `fixed`/`limit` are exclusive upper bounds and
  `last_affected` is inclusive;
- versions are compared with a documented PEP 440 subset: epoch, release
  segments, `a`/`b`/`rc` pre-releases, post releases and dev releases; local
  segments are ignored and at most 16 release segments are compared. A
  requirement whose version does not parse is reported as
  `advisory-unverifiable` rather than guessed;
- unpinned or direct-URL dependencies whose package appears in the snapshot
  produce a warning (`advisory-unverifiable`) because affectedness cannot be
  determined;
- a matching advisory produces an **error** finding with code `advisory:<id>`
  (message includes the summary and the first fixed version after the pinned
  version when one exists). Findings are attached to the requirements report and
  exit `1`.

Provenance: the feed's `source` (the feed-declared source, or the file path),
`retrieved_at` (feed metadata, may be null) and `digest` (`sha256:<hex>` of the
raw file bytes) are recorded in `--json` output under `advisory_feed` and
printed in text mode, together with `offline_snapshot: true` and the advisory
count. A malformed or unreadable feed is an input error (exit `2`), never a
silent skip. Feed size (8 MiB) and entry count (5000) are bounded.

## 10. Supply Attestation (optionally signed): `attestation.py`

`agent-supply attest <skill-directory> [--issued-at ISO] [--out FILE] [--signing-key FILE] [--json]`
and `build_supply_attestation(path, issued_at=None)` emit an `attestationVersion 1`
document. `build_supply_attestation` returns it unsigned; `--signing-key` (or
`sign_supply_attestation`) adds an optional top-level `signature` member:

```json
{
  "attestationVersion": 1,
  "kind": "agent-supply.skill-audit",
  "issuedAt": "2026-12-17T00:00:00.000Z",
  "skill": {
    "name": "safe-config-reader",
    "version": "1.0.0",
    "files": [
      {"path": "config_reader.py", "sha256": "<64 hex>"},
      {"path": "manifest.json", "sha256": "<64 hex>"}
    ]
  },
  "verdict": "pass",
  "summary": {"errors": 0, "warnings": 0, "info": 1},
  "findings": [{"severity": "info", "code": "ast-audit-clean", "message": "...", "field": ""}],
  "attestationDigest": "<64 hex>",
  "signature": {"alg": "Ed25519", "keyId": "sha256:<64 hex>", "value": "<unpadded base64url of 64 bytes>"}
}
```

- `attestationDigest = sha256_hex(canonicalJson(body))` where `body` is every
  field except `attestationDigest` **and** `signature`, and
  `canonicalJson = json.dumps(value, ensure_ascii=False, sort_keys=True,
  separators=(",", ":"))`. `attestation_digest(attestation)` computes it and
  ignores any supplied `attestationDigest`/`signature` members. Signing
  therefore never changes the digest, supply digest or evidence id.
- The builder NFC-normalizes strings and replaces control characters (`< 0x20`)
  with a space before hashing; the digest is computed over the stored body
  without further normalization, so re-inserting control characters or NFD text
  is detected as tampering.
- `skill.files` lists the files the audit actually read: `manifest.json` plus the
  audited `.py` sources, sorted by relative POSIX path, with SHA-256 over the
  raw bytes.
- `findings` are the audit report findings in report order (including dataflow
  and taint findings); `verdict` is `pass` iff there are no error-severity
  findings. A capability mismatch is recorded as `fail` with the mismatch
  findings rather than being raised; missing/malformed manifests and unparsable
  sources still raise.
- `issuedAt` is normalized to UTC `YYYY-MM-DDTHH:MM:SS.mmmZ`; output is
  deterministic for a fixed `--issued-at`. `--json` prints the attestation
  object itself (not a wrapper); `--out` writes the same JSON pretty-printed
  with sorted keys (it still hashes to the same canonical digest). Machine JSON
  on stdout is ASCII-only (`\uXXXX` escapes) so it is safe to redirect on
  legacy Windows code pages; `--out` files are UTF-8.
- **Signing**: `sign_supply_attestation(attestation, private_key_path)` returns a
  signed copy (the input mapping is not mutated; a missing `attestationDigest` is
  filled in on the copy and a mismatching one raises `AttestationError`). It
  uses the existing `keygen` JSON private key file (`key_id`, Ed25519 seed):
  `signature.keyId` is that `key_id`, and `signature.value` is the unpadded
  base64url encoding of the 64-byte Ed25519 signature over the UTF-8 bytes of
  `"agent-supply-v1:attestation:" + attestationDigest` (64 lowercase hex).
  Ed25519 is deterministic, so a fixed `--issued-at` + key + input yields
  identical output.
- **Verification**: `verify_supply_attestation(attestation, public_key_path)`
  (CLI: `verify-attestation <attestation.json> --public-key FILE [--json]`)
  recomputes the digest, requires it to equal the stored `attestationDigest`,
  requires `signature` to contain exactly `alg`, `keyId` and `value` with
  `alg == "Ed25519"`, `keyId` equal to the supplied public key file's `key_id`
  and `value` decoding to 64 bytes, then verifies the signature with the pinned
  public key file. It returns `AttestationVerificationResult` (`valid`, `signed`,
  `reason`, `digest`, `key_id`). An unsigned attestation returns `valid=False`,
  `signed=False` and a reason that says it is unsigned; a well-formed but
  forged/wrong-key signature returns `signed=True`, `valid=False`. Malformed
  attestation/key files raise `AttestationError` / `KeyFileError`.
- CLI exit codes: `attest` exits `0` for `pass`, `1` for `fail` (the document is
  still produced), `2` for audit/bad `--issued-at`/key/write errors;
  `verify-attestation` exits `0` when valid, `1` for a tampered/wrong-key/unsigned
  attestation (the message says which), `2` for unreadable or malformed
  attestation/key files.
- **Honest limits.** Ed25519 here is the repository's **reference
  implementation** — not constant-time and not production-grade; use cosign,
  `cryptography`, or an HSM-backed key for real signing, and treat keys as
  test/reference-grade. **Key custody and pinning are the verifier's job:**
  `verify-attestation` trusts exactly the public key file you pass; it does not
  fetch keys, resolve DIDs, consult a trust policy, check revocation, or prove
  freshness. The signature proves possession of the private key and integrity
  of the digest/body since signing — it does **not** prove that the audit result
  is honest or complete, that the signer actually ran this tool, or that the
  skill is safe (the signer can sign any body). There is no timestamp or
  transparency here; combine with receipts, Rekor/SCITT, or independent
  witnesses for that. Unsigned attestations remain accepted by the builder and
  by existing consumers.
- **Cross-repo vectors.** The round-1 digest vector is pinned in
  `tests/test_attestation.py`
  (`attestationDigest = e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95`).
  The signing vector B — fixed **test-only** seed
  `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8`, public key
  `A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg`, message
  `agent-supply-v1:attestation:e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95`,
  signature
  `BJjebqZOjKWUAKCIFIhgtS9ze3z_9IJSA-ronjwe1OwenLLGIlpmeyZkAmfLHtRfoBzBfx_PBdsNeWQv26PKBg`
  — is pinned in `tests/test_attestation_signing.py` and cross-checked against
  the Node WebCrypto implementation in omni-receipt. The same public key maps to
  JWK `{"kty": "OKP", "crv": "Ed25519", "x": "<public_key>"}`.

## Security limitations

- Pure-Python Ed25519 is **not constant-time** and is a reference/test
  implementation. Use cosign/cryptography in production.
- The AST capability pass and the dataflow pass are both static and bounded.
  Dataflow now detects resolved dynamic imports, `getattr`-resolved sinks,
  `eval`/`exec` reached by untrusted input, and runtime-constructed sink
  targets; native extensions, encoded payloads, and reflection beyond
  statically resolvable `getattr` still evade them (section 8 lists the
  escapes). Production environments must still rely on agent-sandbox runtime
  interception.
- Static typosquatting detection can produce false positives/negatives. The
  568-package baseline is a curated popularity snapshot, not a live feed.
- Advisory matching is only as good as the user-supplied snapshot and its
  version metadata; it does not fetch, verify signatures on, or track updates
  of the feed.
- Supply Attestation signatures are optional and reference-grade. A valid
  signature proves possession of the pinned private key and integrity of the
  signed digest/body; it does not prove the audit was honest or complete, and
  key custody/pinning is the verifier's job (section 10). Unsigned attestations
  remain possible and are reported as unsigned/invalid by `verify-attestation`.
- Receipt generation is local. Without Rekor (or an equivalent external
  witness), the Receipt cannot prove global transparency or non-equivocation.
- A trust policy is only as strong as its distribution and review process.

## Development

```bash
pytest                  # 544 tests; coverage fails below 95% (measured 97.77% on Python 3.11.2)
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
│   ├── advisories.py
│   ├── ast_audit.py
│   ├── attestation.py
│   ├── audit.py
│   ├── cli.py
│   ├── dataflow.py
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
    ├── test_advisories.py
    ├── test_ast_audit.py
    ├── test_attestation.py
    ├── test_attestation_signing.py
    ├── test_audit.py
    ├── test_cli.py
    ├── test_dataflow.py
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

## Related projects

These are separate projects with their own codebases and release cycles.
`agent-supply` has no runtime dependency on them and does not import them; the
link is at the format level through the Supply Attestation and the evidence
pack, which are coordinated across repositories rather than bundled here.

- [omni-guard](https://github.com/jiangyilun666/omni-guard) — policy guard and
  audit-event producer; its evidence id formula commits to an agent-supply
  `attestationDigest` (as `supplyDigest`).
- [omni-receipt](https://github.com/jiangyilun666/omni-receipt) — receipt chain
  and evidence-pack verifier; an evidence pack carries the (optionally signed)
  Supply Attestation and checks its digest and Ed25519 signature against the
  receipt and guard audit trail with pinned keys.
- [omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo) —
  end-to-end demonstration that runs agent-supply, omni-guard and omni-receipt
  together as one story, including a signed Supply Attestation and an evidence
  pack. Separate project; no runtime dependency — the demo invokes this
  repository's CLI/source by path.
- [omni](https://github.com/jiangyilun666/omni) — umbrella project for this
  family of tools.
- [agent-contract](https://github.com/jiangyilun666/agent-contract) — separate
  contract/formal-verification project; not a dependency of agent-supply.

## License

MIT. See [LICENSE](LICENSE).
