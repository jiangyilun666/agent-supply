# Security Policy

## Supported versions

Security fixes are applied to the current `4.x` line and released as patch/minor
versions. There is no long-term-support branch.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainers rather than
opening a public issue with exploit details. Include the version, a minimal
reproduction, and whether the issue affects the AST audit, signature/Receipt
path, dependency audit, or MCP descriptor audit.

## What this project is

`agent-supply` is a static supply-chain policy tool for AI Agent skills and MCP
descriptors. It:

- parses a skill directory's `manifest.json` and Python source with `ast`, without
  importing or executing the skill;
- compares detected capabilities (shell/network/file read/write) with declared
  permissions;
- detects likely typosquatting against a curated package-name baseline;
- produces CycloneDX-style SBOMs for requirements files;
- signs JSON payloads with a pure-Python Ed25519 reference implementation and
  writes local Receipts bound to a publisher DID.

## Security boundaries

- **No code execution.** The AST audit does not import or run audited code. A
  clean audit does not make the skill safe to execute.
- **Static analysis only.** Dynamic imports, `importlib`, `eval`/`exec`, generated
  code, reflection, native extensions, and obfuscated payloads are not fully
  analyzable. Unknown `open` modes are treated conservatively as read+write.
- **No runtime enforcement.** Findings and `sandbox_policy_hint` are advisory;
  enforcement depends on `agent-sandbox` or the host runtime.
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
- No network calls are made by the library; CLI commands read/write local files.
