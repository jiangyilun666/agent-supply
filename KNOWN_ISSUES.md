# Known Issues

**Current version: 1.0.0 (V1).** This is a list of known limits, not a roadmap promise.
Items are re-checked against the current source.

## Static analysis and dataflow

1. **Neither the AST audit nor the dataflow pass is a sandbox.** Both parse
   `.py` files with `ast` and never import or execute them. The dataflow pass
   (`dataflow.py`) now reports untrusted input reaching `eval`/`exec`/`compile`/
   `__import__`/`importlib.import_module`/getattr-resolved builtins, shell,
   outbound network, file write/delete, and unsafe deserialization, and warns
   about runtime-constructed sink targets such as `__import__("sub"+"process")`
   or `getattr(os, "sys"+"tem")`. It is still a bounded static approximation.
2. **Dataflow escapes and approximations.** Native extensions and non-Python
   code; encoded or obfuscated payloads (the analyzer follows values, never
   decodes or interprets them); reflection beyond statically resolvable
   `getattr` (`vars()`, `globals()`, `__dict__`, `operator.attrgetter`,
   `functools.partial`, dynamic attribute chains); callables obtained through
   container operations other than constant-key dict / constant-index
   list-or-tuple subscript (`dict.get`, `pop`, iteration or unpacking,
   non-constant keys/indices); callables passed as arguments to or returned
   from functions (summaries propagate taint, not callable identity); callables
   stored on objects or as class attributes (`class C: run = lambda self, c:
   ...` — class bodies are not executed, so those lambdas are not summarized);
   flows through instance
   attributes, closure free variables reading enclosing locals (including
   lambda bodies that read an enclosing function's variable), class/module
   mutable state reached through aliases, and unmodelled third-party library
   semantics; and anything beyond the caps (500 files, 2 MiB per file, 24 taint
   flows, 8-frame chains, 128 sink hits per function, 200 reported findings, 8
   fixpoint passes).
3. **Generators are approximated conservatively.** Lambda bodies are analyzed
   as nested functions and constant-key/constant-index container lookups resolve
   callables, but `yield` / `yield from` values are merged into the callee's
   return summary instead of being tracked as a separate generator object. A
   generator call result is therefore treated as tainted when any yield or
   return is tainted; this catches `for`/`async for` consumers and `yield from`
   chains, but over-approximates when a generator is never iterated.
4. **Every function parameter is treated as an external entry point.** This is
   deliberately conservative and can flag helpers that are only ever called with
   constants; a private helper is still an entry point. Conversely, flows that
   do not pass through a parameter, a known source, or a modelled transform are
   missed.
5. **Unknown `open` modes are conservative.** A non-literal mode is treated as
   both read and write. This can produce false positives; it is intentional.
6. **Skill code must be in a directory with `manifest.json`.** A raw manifest or
   `server.json` file is audited as a declaration only, not as code. MCP server
   implementations are not mapped to a `server.json` automatically.

## Package baseline and advisories

7. **The baseline is curated, not live.** `popular_packages.py` contains 568
   names. New legitimate packages produce `unknown-package-baseline` warnings
   until the baseline is reviewed; `--ignore-unknown` is an explicit opt-out and
   `--fail-on-unknown` makes the warning a CI error.
8. **Typosquatting heuristics can be wrong.** Levenshtein and affix rules may
   produce false positives or miss deliberately obfuscated names. The detector is
   advisory and does not query a live package registry.
9. **Advisory matching uses a user-supplied offline snapshot.** `advisories.py`
   never contacts a network service and ships no advisory data. Coverage and
   freshness are the feed author's responsibility; the tool neither verifies
   feed signatures nor tracks upstream updates. Only exactly pinned `PyPI`
   requirements are matched: unpinned or direct-URL dependencies that appear in
   the feed produce `advisory-unverifiable` warnings instead of a guess. Version
   comparison is a PEP 440 subset (epoch, release segments, a/b/rc, post, dev;
   local segments ignored; at most 16 release segments); versions outside that
   subset are reported as unverifiable. Non-`ECOSYSTEM` ranges and other
   ecosystems are accepted but not matched.

## Attestations

10. **Supply Attestation signatures are optional, reference-grade, and prove
    key possession only.** `attestationVersion 1` can carry an Ed25519
    `signature` member (over `"agent-supply-v1:attestation:" +
    attestationDigest`); the builder still emits unsigned attestations and
    `verify-attestation` reports them as unsigned/invalid (exit `1`). The
    Ed25519 implementation is pure Python and not constant-time; keys are
    test/reference-grade. `verify-attestation` trusts exactly the public key
    file passed with `--public-key`: it does not fetch keys, resolve DIDs,
    consult a trust policy, check revocation, or prove freshness — key custody
    and pinning are the verifier's job. A valid signature proves possession of
    the private key and integrity of the digest/body since signing; it does
    **not** prove that the audit was honest or complete, that the signer ran
    this tool, or that the skill is safe. There is no timestamp or transparency
    layer; combine with receipts, Rekor/SCITT, or independent witnesses.
11. **`skill.files` covers what the audit read.** It lists `manifest.json` and
    the audited `.py` sources only; other files in the directory (data files,
    templates, extension modules, native binaries) are not hashed. The directory
    can change after the audit; the attestation does not snapshot the tree.

## Cryptography and identity

12. **Ed25519 is a reference implementation.** It is not constant-time and is not
    hardened against side channels. Production signing should use cosign/Sigstore
    or the `cryptography` package behind an HSM/KMS.
13. **Receipts are local.** A Receipt proves local signature/digest consistency.
    Public transparency requires submitting it to Sigstore Rekor or a SCITT
    service; no custom Merkle log is implemented.
14. **DID policy is string-based.** The verifier checks a DID against an allowlist;
    it does not resolve DID documents or provide key recovery. A compromised
    publisher key with an allowlisted DID remains trusted until the policy is
    changed.

## Tooling

15. **Python 3.10+ only.** The AST and typing surface are not tested on older
    Python versions.
16. **No network operations in the library.** The CLI reads local files and writes
    local signatures/Receipts/SBOMs/attestations; it does not publish, fetch
    advisories, or query package registries.
