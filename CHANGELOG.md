# Changelog

All notable changes are recorded here. The project follows semantic versioning.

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
