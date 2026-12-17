# Security Policy

## Supported versions

Security fixes are applied to the current `5.x` line and released as patch/minor
versions. There is no long-term-support branch.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainers rather than
opening a public issue with exploit details. Include the version, a minimal
reproduction, and whether the issue affects the AST/dataflow audit, signature/
Receipt path, dependency/advisory audit, MCP descriptor audit, or attestation
builder.

## What this project is

`agent-supply` is a static supply-chain policy tool for AI Agent skills and MCP
descriptors. It:

- parses a skill directory's `manifest.json` and Python source with `ast`, without
  importing or executing the skill;
- compares detected capabilities (shell/network/file read/write) with declared
  permissions and runs a bounded static taint/dataflow pass over the same
  sources, reporting untrusted input reaching dynamic code, shell, outbound
  network, file writes/deletes, unsafe deserialization, and runtime-constructed
  sink targets (`__import__`, `importlib.import_module`, `getattr`), including
  cross-file flows with a call chain;
- builds a deterministic local call graph for local modules and relative imports;
- detects likely typosquatting against a curated package-name baseline;
- matches exactly pinned requirements against a **user-supplied offline** advisory
  snapshot (OSV-format or compact) and records the feed's source, `retrieved_at`
  and SHA-256 digest; it never fetches advisories;
- produces CycloneDX-style SBOMs for requirements files;
- builds an **unsigned** Supply Attestation (`attestationVersion 1`) whose
  canonical-JSON digest is meant to be committed to by a signed guard event or
  receipt chain;
- signs JSON payloads with a pure-Python Ed25519 reference implementation and
  writes local Receipts bound to a publisher DID.

## Security boundaries

- **No code execution.** The AST audit and dataflow pass do not import or run
  audited code. A clean audit does not make the skill safe to execute.
- **Static analysis only, in two bounded passes.** Capability detection sees
  literal imports/calls; dataflow adds bounded interprocedural taint tracking.
  It detects resolved `__import__`/`importlib`/`getattr` sinks reached by
  untrusted input, warns about dynamically constructed sink targets, analyzes
  lambda bodies as nested functions, resolves constant-key dict /
  constant-index list-or-tuple callable lookups, and merges `yield`/`yield
  from` values into the callee's return summary (a conservative generator
  approximation). Native extensions, encoded/obfuscated payloads, reflection
  beyond statically resolvable `getattr`, instance attributes, closure free
  variables (including lambda bodies reading enclosing locals), class bodies /
  class-attribute lambdas, callables obtained through other container
  operations (`dict.get`, `pop`, iteration/unpacking, non-constant keys),
  callables passed as arguments to or returned from functions, flows through
  unmodelled libraries, and flows beyond the documented caps
  (file count/size, taint-set/chain/sink caps, fixpoint passes) still escape.
  Unknown `open` modes are treated conservatively as read+write. See README
  section 8 and `KNOWN_ISSUES.md`.
- **No runtime enforcement.** Findings, taint reports and `sandbox_policy_hint`
  are advisory; enforcement depends on `agent-sandbox` or the host runtime.
- **Offline advisory snapshots are not live threat intelligence.** Advisory
  matching only reflects the user-supplied file; the tool does not verify feed
  signatures, fetch updates, or query registries. Only exactly pinned `PyPI`
  requirements are matched; unpinned/parsable-version limits are reported as
  `advisory-unverifiable`. Malformed feeds are rejected with exit `2`.
- **Supply Attestations are unsigned.** The digest is an integrity commitment
  over the audit body and the hashed manifest/source files; authenticity must
  come from the surrounding signed evidence. `skill.files` covers only
  `manifest.json` and audited `.py` files, not the whole directory.
- **Reference cryptography.** The pure-Python Ed25519 implementation is
  correct-by-vector but not constant-time and not production-hardened. Use
  cosign, Sigstore, or the `cryptography` package with an HSM/KMS for production.
- **Local Receipts.** Receipts are generated and verified locally. Public
  transparency requires submitting them to Sigstore Rekor or a SCITT service;
  this project does not implement a custom transparency log.
- **DID allowlist, not account recovery.** Trust policy checks a DID string; it
  does not fetch DID documents or protect against compromise of the publisher's
  key. Bind a policy to a reviewed DID and protect the key.
- **MCP declaration audit.** `server.json` is checked as a declaration of tools
  and permissions. The audit does not map an MCP implementation's code unless the
  skill is supplied as a directory with `manifest.json` and `.py` sources.

## Supply-chain posture

- Runtime dependencies: none (Python standard library only).
- Development dependencies are limited to pytest, coverage, ruff, and mypy.
- Releases are built from the tagged commit; CI runs tests, lint, and type
  checks.
- No network calls are made by the library; CLI commands read/write local files
  and never fetch advisories, package metadata, or trust data.
