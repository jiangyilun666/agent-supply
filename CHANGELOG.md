# Changelog

All notable changes are recorded here. The project follows semantic versioning.

## [5.1.0] - 2026-12-17

### Added

- **Signed Supply Attestation** (`attestationVersion 1`): optional top-level
  `signature: {"alg": "Ed25519", "keyId": "...", "value": "<unpadded base64url>"}`
  over the domain-separated message
  `"agent-supply-v1:attestation:" + attestationDigest`, where `value` is the
  unpadded base64url encoding of the 64-byte Ed25519 signature.
  `attestationDigest` is computed over the body excluding **both**
  `attestationDigest` and `signature`, so signing does not change the digest,
  supply digest or evidence id. Keys are the existing `keygen` JSON key files
  (`keyId` is the key file's `key_id`).
  - Library: `sign_supply_attestation(attestation, private_key_path)` (returns a
    signed copy; does not mutate the input; fills a missing `attestationDigest`
    and rejects a mismatching one), `verify_supply_attestation(attestation,
    public_key_path)` returning `AttestationVerificationResult` (`valid`,
    `signed`, `reason`, `digest`, `key_id`), plus `attestation_signing_message`
    and `load_attestation`.
  - CLI: `agent-supply attest <path> [--issued-at ISO] [--signing-key FILE]
    [--json] [--out FILE]`; new `agent-supply verify-attestation
    <attestation.json> --public-key FILE [--json]` exits `0` valid, `1`
    invalid/unsigned (reports clearly when unsigned), `2` malformed file/key.
    Unsigned `attest` still works.
  - Tests: new `tests/test_attestation_signing.py` pins vector B (fixed
    **test-only** seed shared with the omni-receipt WebCrypto tests) and covers
    digest-unchanged-by-signing, no input mutation, determinism, tamper cases
    (body, digest, signature value, keyId, alg, malformed structure), wrong key,
    unsigned attestations, key-file errors, non-ASCII/gbk stdout and the CLI
    sign → verify round trip.
- README "Related projects" now links
  [omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo) (the
  end-to-end demo; separate project, no runtime dependency).
- Version 5.1.0.

### Changed

- `attestation_digest` now excludes `signature` as well as `attestationDigest`;
  existing unsigned attestations keep identical digests.
- README, `KNOWN_ISSUES.md` and `SECURITY.md` state the honest limits: Ed25519
  is the repository's reference implementation (not constant-time/production);
  key custody and pinning are the verifier's job; a signature proves key
  possession and integrity of the signed body since signing, not audit honesty
  or skill safety; there is no timestamp/transparency layer.
- Test suite: 544 tests, 97.77% line coverage on Python 3.11.2.

## [5.0.0] - 2026-12-17

### Added

- **Static taint/dataflow analysis** (`dataflow.py`): real Python-AST analysis
  over skill directories that never imports or executes skill code. Import
  aliases (`import os as o`, `from subprocess import Popen as P`, local and
  relative imports), per-function taint summaries, interprocedural flows across
  files, and a deterministic local call graph (`build_call_graph`,
  `CallGraph`).
  - Sources: function parameters (every parameter is treated as a potential
    external entry point), `input()`, `sys.stdin`, `os.environ`/`os.getenv`,
    network client results (`requests`, `httpx`, `aiohttp` sessions,
    `urllib.request.urlopen`/`urlretrieve`), file reads
    (`open().read()`, `Path.read_text()`/`read_bytes()`), `json.load(s)`.
  - Sinks: dynamic code (`eval`/`exec`/`compile`/`__import__`/
    `importlib.import_module`/getattr-resolved builtins), unsafe deserialization
    (`pickle.load(s)`, `marshal.load(s)`, unsafe `yaml.load`), shell
    (`os.system`/`popen`/`exec*`/`spawn*`, `subprocess.*`, `asyncio`
    subprocess, `pty.spawn`), outbound network sends, and file write/delete
    with a tainted path.
  - Finding codes: `taint-flow-to-dynamic-code` (error),
    `taint-flow-to-shell` (error), `taint-flow-to-network` (error),
    `taint-flow-to-file-write` (warning), `cross-file-taint-flow` (error, with
    call chain), and `dynamic-code-execution` (warning) for runtime-constructed
    sink targets even when untainted (`__import__("sub"+"process")`,
    `getattr(os, "sys"+"tem")`).
  - Callables and generators: lambda bodies are analyzed as nested functions
    (assigned, inline, defaulted, and container-stored lambdas are resolved);
    constant-key dict and constant-index list/tuple lookups resolve callable
    values (`fns = {"e": eval}; fns["e"](x)`, `[os.system][0](x)`); `yield` and
    `yield from` values are merged into the callee's return summary so taint
    reaches generator consumers (`for y in gen(x): ...`, `async for`,
    cross-function `yield from` chains) as a conservative approximation.
  - `audit_skill_dir` now appends dataflow findings to its report; taint errors
    fail `agent-supply audit <dir>` (exit `1`) even without a capability
    mismatch. `examples/safe-skill` stays clean.
  - New CLI: `agent-supply dataflow <dir> [--call-graph] [--json]` and
    `agent-supply callgraph <dir> [--json]`.
- **Offline advisory matching** (`advisories.py`): validates a user-supplied
  local OSV-format or compact JSON snapshot and matches exactly pinned
  requirements against `introduced`/`fixed`/`last_affected`/`limit` events
  using a documented PEP 440 subset. Findings are `advisory:<id>` errors;
  `advisory-unverifiable` warnings cover unpinned/unparsable versions. New CLI
  `audit-deps --advisories FILE`; provenance (`source`, `retrieved_at`,
  `sha256:<hex>` of raw feed bytes, `offline_snapshot: true`) is printed and
  included in `--json` output. No network access; the feed is an offline
  snapshot, not live threat intelligence.
- **Unsigned Supply Attestation v1** (`attestation.py`):
  `build_supply_attestation(skill_path, issued_at=None)` and
  `attestation_digest(attestation)`; canonical JSON body with NFC-normalized
  strings and control characters replaced by space in the builder; `skill.files`
  lists `manifest.json` + audited `.py` files sorted by path with SHA-256 of raw
  bytes; verdict `pass` iff no error findings (including dataflow); deterministic
  for a fixed `issuedAt`; the document is unsigned and its digest is what guard
  events / receipt chains commit to. New CLI:
  `agent-supply attest <path> [--issued-at ISO] [--out FILE] [--json]`.
  The cross-repo canonical test vector is pinned in `tests/test_attestation.py`.
- New test modules: `tests/test_dataflow.py`, `tests/test_advisories.py`,
  `tests/test_attestation.py`; suite now has 529 tests (97.70% line coverage on
  Python 3.11.2).
- README "Related projects" section links the sibling projects (omni-guard,
  omni-receipt, omni, agent-contract) and states the relationship honestly:
  separate projects, no runtime dependency, format-level link through the
  Supply Attestation / evidence pack.

### Changed

- Version metadata advanced to `5.0.0` in `pyproject.toml`, `version.py`, and the
  README; README documents the new finding codes, CLI commands, attestation
  format, offline-advisory provenance, and the honest static-analysis limits
  (the stale "dynamic imports are not analyzable" wording now states what is
  detected and what still escapes).
- Machine JSON written to stdout (`--json` output and `sbom` on stdout) is now
  ASCII-only JSON (`ensure_ascii=True`). Parsed objects and digests are
  unchanged, and redirecting stdout on consoles with legacy code pages (for
  example cp936/gbk on Windows) can no longer corrupt the document or raise
  `UnicodeEncodeError`. `attest --out` and `sbom --output` files remain UTF-8.
- `KNOWN_ISSUES.md` and `SECURITY.md` updated for dataflow bounds and escapes,
  offline advisory snapshots, and unsigned attestations.

### Notes

- Dataflow analysis is a bounded static approximation: native extensions,
  encoded payloads, reflection beyond statically resolvable `getattr`, instance
  attributes, closure free variables (including lambda bodies reading enclosing
  locals), class bodies / class-attribute lambdas, callables obtained through
  container operations other than constant-key/constant-index subscript, flows
  through unmodelled libraries, and anything beyond the documented caps still
  escape. Generator handling is conservative (yields merged into returns).
- All new modules use the Python standard library only; runtime dependencies
  remain zero.

## [4.2.0] - 2026-12-10

### Added

- `audit-deps --fail-on-unknown`: packages outside the curated baseline become
  errors and the command exits `1`; `--ignore-unknown` remains the explicit
  opt-out and is mutually exclusive with the strict flag.
- Cross-component `sandbox_policy_hint` schema is now consumed by
  `agent-sandbox.load_policy_from_hint()`; the hint contract is documented in
  `agent-deal/SPEC.md`.
- `SECURITY.md`, `CHANGELOG.md`, and `KNOWN_ISSUES.md` added for the 4.x line.

### Changed

- Version metadata advanced to `4.2.0` in `pyproject.toml`, `version.py`, and the
  README.
- README now states the supply-chain Non-goals and current limitations before the
  implementation details.

## [4.1.0] - 2026-12-10

### Added

- AI/MCP ecosystem baseline expanded to 568 packages, including `crewai`,
  `langchain-core`, `llama-index`, and known `mcp-server-*` packages.
- Affix-squat detection for `langchain-core-mcp`-style imitations and
  `mcp-*`/`*-ai`/`*-sdk`/`*-server` suffixes.
- Explicit `unknown-package-baseline` warnings and `--ignore-unknown`.
- `AuditReport.sandbox_policy_hint` for downstream sandbox policy integration.
- DID trust-policy `expires_at`; expired policies reject verification.
- Receipt `transparency_log_hint` pointing to Rekor/SCITT.

### Changed

- README explicitly bounds static AST analysis and the reference cryptography.

## [4.0.0] - 2026-12-10

### Changed

- Replaced manifest-only auditing with directory-level Python AST analysis.
- Removed the custom YAML parser and custom Merkle transparency log; payloads are
  JSON-only and Receipts are verified locally.
- Removed the five-package malicious blacklist in favor of Levenshtein plus
  affix-squat detection over a curated baseline.
- Added mandatory `publisher_did` to signatures and DID allowlist trust policies.
- Ed25519 is documented as a reference implementation, not production crypto.
