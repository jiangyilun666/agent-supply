# Known Issues

**Current line: 4.2.x.** This is a list of known limits, not a roadmap promise.
Items are re-checked against the current source.

## Static analysis

1. **AST audit is not a sandbox.** It parses `.py` files with `ast` but never
   imports or executes them. Dynamic imports, `importlib`, `eval`/`exec`,
   generated code, reflection, and native extensions can hide capabilities.
2. **Unknown `open` modes are conservative.** A non-literal mode is treated as
   both read and write. This can produce false positives; it is intentional.
3. **Skill code must be in a directory with `manifest.json`.** A raw manifest or
   `server.json` file is audited as a declaration only, not as code. MCP server
   implementations are not mapped to a `server.json` automatically.

## Package baseline

4. **The baseline is curated, not live.** `popular_packages.py` contains 568
   names. New legitimate packages produce `unknown-package-baseline` warnings
   until the baseline is reviewed; `--ignore-unknown` is an explicit opt-out and
   `--fail-on-unknown` makes the warning a CI error.
5. **Typosquatting heuristics can be wrong.** Levenshtein and affix rules may
   produce false positives or miss deliberately obfuscated names. The detector is
   advisory and does not query a live package registry.

## Cryptography and identity

6. **Ed25519 is a reference implementation.** It is not constant-time and is not
   hardened against side channels. Production signing should use cosign/Sigstore
   or the `cryptography` package behind an HSM/KMS.
7. **Receipts are local.** A Receipt proves local signature/digest consistency.
   Public transparency requires submitting it to Sigstore Rekor or a SCITT
   service; no custom Merkle log is implemented.
8. **DID policy is string-based.** The verifier checks a DID against an allowlist;
   it does not resolve DID documents or provide key recovery. A compromised
   publisher key with an allowlisted DID remains trusted until the policy is
   changed.

## Tooling

9. **Python 3.10+ only.** The AST and typing surface are not tested on older
   Python versions.
10. **No network operations in the library.** The CLI reads local files and writes
    local signatures/Receipts/SBOMs; it does not publish anything.
