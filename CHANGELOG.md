# Changelog

All notable changes are recorded here. The project follows semantic versioning.
Version 1.0.0 is the unified V1 baseline for the ATS component family; earlier
iteration history has been consolidated into this single entry.

## [1.0.0] - 2026-12-19

### Included in V1

- **AST policy audit** (`ast_audit.py`, `audit_skill_dir`, `agent-supply audit`):
  parses `manifest.json` and every `.py` file with `ast` (never imports or
  executes skill code), compares shell/network/file-read/file-write capabilities
  with declared permissions, raises `PermissionMismatchError` on mismatches, and
  emits a `sandbox_policy_hint`.
- **Bounded static taint/dataflow analysis** (`dataflow.py`,
  `agent-supply dataflow`): import-alias resolution, per-function summaries,
  interprocedural flows across local modules and relative imports, lambda and
  generator handling, constant-key/output lookups, and a deterministic local
  call graph (`build_call_graph`, `agent-supply callgraph`). Finding codes:
  `taint-flow-to-dynamic-code`, `taint-flow-to-shell`, `taint-flow-to-network`
  (errors), `taint-flow-to-file-write` (warning), `cross-file-taint-flow`
  (error, with call chain), and `dynamic-code-execution` (warning for
  runtime-constructed sink targets such as `__import__("sub"+"process")` or
  `getattr(os, "sys"+"tem")`). The analysis is static and bounded; dataflow
  errors fail `audit` on a skill directory.
- **Offline advisory matching** (`advisories.py`, `audit-deps --advisories FILE`):
  validates a user-supplied OSV-format or compact JSON snapshot, matches
  exactly pinned requirements against introduced/fixed/last_affected/limit
  events with a documented PEP 440 subset, emits `advisory:<id>` errors (and
  `advisory-unverifiable` warnings for unpinned/unparsable versions), and
  records provenance (`source`, `retrieved_at`, `sha256` digest of raw feed
  bytes). No network access; the feed is an offline snapshot, not live threat
  intelligence.
- **Supply Attestation** (`attestation.py`, `agent-supply attest`): deterministic
  `attestationVersion 1` document with canonical-JSON `attestationDigest`,
  `skill.files` (manifest + audited `.py` files with SHA-256), verdict, summary
  and findings. Optional top-level
  `signature: {"alg": "Ed25519", "keyId", "value"}` over
  `"agent-supply-v1:attestation:" + attestationDigest`; the digest excludes both
  `attestationDigest` and `signature`, so signing does not change the digest,
  supply digest or evidence id. Library: `build_supply_attestation`,
  `attestation_digest`, `sign_supply_attestation`, `verify_supply_attestation`,
  `attestation_signing_message`, `load_attestation`. CLI:
  `attest <path> [--issued-at ISO] [--signing-key FILE] [--out FILE] [--json]`
  and `verify-attestation <attestation.json> --public-key FILE [--json]`
  (exit `0` valid, `1` invalid/unsigned, `2` malformed file/key).
- **Typosquatting and dependency-confusion audit** (`dependencies.py`,
  `typosquat.py`, `audit-deps`): Levenshtein plus affix-squat detection over a
  curated 568-package AI/MCP baseline, explicit `unknown-package-baseline`
  warnings (`--ignore-unknown` opt-out, `--fail-on-unknown` strict CI gate),
  and index/pinning policy.
- **Publisher DID trust, reference Ed25519 signing, local Receipts, SBOMs and
  MCP descriptor policy** (`sign`, `verify`, `verify-receipt`, `sbom`,
  `audit <server.json>`): mandatory `publisher_did` plus `--trust-policy`
  allowlist, JSON-only manifests, CycloneDX-style SBOM output, and MCP
  tool/permission policy checks.
- **Documentation**: English README and Chinese `README.zh-CN.md` (terminology
  notes, runnable CLI examples, honest limits); `KNOWN_ISSUES.md`,
  `SECURITY.md`.
- **Tests**: 544 tests, 97.77% line coverage on Python 3.11.2; pinned cross-repo
  vectors for the attestation digest and Ed25519 signature.

### Notes and honest limits

- All analysis is static and bounded: native extensions, encoded payloads,
  reflection beyond statically resolvable `getattr`, instance attributes,
  closure free variables, class bodies, callables obtained through unmodelled
  container/parameter/return paths, flows through unmodelled libraries, and
  anything beyond the documented caps still escape. See `KNOWN_ISSUES.md`.
- Ed25519 is the repository's reference implementation (not constant-time, not
  production-grade); keys are test/reference-grade. Attestation signatures prove
  key possession and body integrity since signing, not audit honesty or skill
  safety; key custody and pinning are the verifier's job.
- Advisory matching reflects only the user-supplied snapshot and does not
  verify feed signatures or track upstream updates.
- No network operations in the library or CLI; runtime dependencies: none.
