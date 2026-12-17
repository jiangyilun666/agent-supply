# Changelog

All notable changes are recorded here. The project follows semantic versioning.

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
  `tests/test_attestation.py`; suite now has 512 tests (97.76% line coverage on
  Python 3.11.2).

### Changed

- Version metadata advanced to `5.0.0` in `pyproject.toml`, `version.py`, and the
  README; README documents the new finding codes, CLI commands, attestation
  format, offline-advisory provenance, and the honest static-analysis limits
  (the stale "dynamic imports are not analyzable" wording now states what is
  detected and what still escapes).
- `KNOWN_ISSUES.md` and `SECURITY.md` updated for dataflow bounds, offline
  advisory snapshots, and unsigned attestations.

### Notes

- Dataflow analysis is a bounded static approximation: native extensions,
  encoded payloads, reflection beyond statically resolvable `getattr`, instance
  attributes, closure free variables, flows through unmodelled libraries, and
  anything beyond the documented caps still escape.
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
