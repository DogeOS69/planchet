# Security policy

## Status

planchet is pre-1.0 software and **has not had an independent security
audit**. It includes private-key signing (`planchet-signer`), PSBT signing and
finalization (`planchet-psbt`) and credential-carrying RPC transport
(`planchet-transport`). Review the code and add your own safeguards before you
use it with funds you cannot afford to lose.

## Supported versions

No release has been tagged yet. Security fixes land on `main`. Once releases
exist, fixes will target the latest `0.x` release line; this section will be
updated then.

## Reporting a vulnerability

**Do not report vulnerabilities in public issues, pull requests or
discussions.**

Report privately through GitHub's private vulnerability reporting:
<https://github.com/DogeOS69/planchet/security/advisories/new>

Please include:

- the affected crate(s), feature flags and commit
- what the issue is and its impact (for example key exposure, signature or
  sighash errors, fee-budget bypass, unbounded allocation, credential leakage)
- steps or a test that reproduces it

We will acknowledge your report, work with you on a fix and an advisory, and
agree a disclosure date before details are published.

## Scope and caller responsibilities

- All crates use `#![forbid(unsafe_code)]`. `scripts/check-dependency-policy.py`
  screens the locked dependency graph for native and C dependencies; it is
  static screening, not proof that no build script can invoke native tools.
- planchet is not a full consensus validator, Script interpreter or wallet.
  Callers must authenticate previous outputs, chain membership and finality
  before signing or acting on data.
- `LocalSigner` copies keys into k256's zeroizing storage. Callers remain
  responsible for zeroizing their own input buffers and for protecting host
  memory.
- `HttpTransport` redacts credentials, endpoints and bodies from `Debug` output
  and errors, and rejects HTTPS endpoints unless the application enables a reqwest TLS
  backend and passes its client builder to `HttpTransport::with_client_builder`. `BasicAuth` keeps the password in an ordinary
  `String` that is not zeroized on drop. Plain HTTP should only be used over
  localhost or a trusted network.
