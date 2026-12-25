# Changelog

All notable changes to `@opena2a/atx-verify` are documented here.

## [0.5.0] - Unreleased

A minor bump, not a patch: under each of the four changes in behaviour below,
some credentials that used to verify now reject. Those rejections are the fix.

Published `0.4.0` predates three commits already on `main` that touch this
package. One (#292) changes the published package; the other two (#325, #329)
change only the repository's tests and CI. Upgrading from the published package
therefore picks up four changes in behaviour together: ML-DSA-65 verification,
the two `issuerChain` rules and the `behavioralProfile` rule below.

**Conformance: 23 of 23, where `0.3.0` and `0.4.0` produce 21 of 23.** Those
versions accept two atx-conformance fixtures that are pinned REJECT
`SIGNATURE_INVALID` (opena2a-standards/atx-spec#46):
`v1_1-hybrid-mldsa-tampered`, a hybrid credential whose ML-DSA-65 signature
was altered after signing beside an intact Ed25519 one, and
`v1_1-untrusted-chain-authority`, a credential signed only by an authority that
its own signed `issuerChain` names and that the verifier does not trust. This
version rejects both as `SIGNATURE_INVALID`. Consumers on `0.3.0` or `0.4.0`
should upgrade to `0.5.0`.

### Changed

- **ML-DSA-65 signature entries are now verified, as Ed25519 entries already
  were.** ML-DSA-65 (FIPS 204) is verified via `@noble/post-quantum`, alongside
  Ed25519 via `node:crypto`. The verifier previously recorded that an ML-DSA-65
  entry was present without checking it, so a credential whose post-quantum
  signature was forged verified on the strength of its intact Ed25519
  signature. Every Ed25519 and ML-DSA-65 entry a credential declares must now
  verify, per atx-spec §13 and AAP §9.4; such an entry that does not verify, or
  for which no eligible anchor is configured, is now `SIGNATURE_INVALID`.
  ML-DSA-65 anchors are subject to the same key-to-issuer binding as Ed25519
  anchors.

  **Who this breaks, and it is deliberate.** A deployment that configures only
  Ed25519 trust anchors and verifies hybrid credentials will see those
  credentials move from ACCEPT to REJECT, with the reason
  `no ML-DSA-65 trust anchors configured`. The fix is to configure the
  post-quantum anchor; the previous acceptance was not safe.

  `mldsaPresent` keeps its meaning: an ML-DSA-65 entry was declared. On a
  `valid: true` result it now also implies that entry verified.

  **Not changed: an entry for any other algorithm is still skipped.** An entry
  whose `algorithm` is anything else (the match is exact), or is missing,
  neither rejects the credential nor counts toward accepting it. atx-spec §13
  requires a verifier to reject a credential that declares a suite it does not
  implement; this version does not do that yet.

- **An `issuerChain` entry extends key eligibility only if it is itself
  trusted** (`9ab7e747`, #292). On `main` but never published: `0.4.0` predates
  it. A credential could otherwise name an untrusted authority in its signed
  `issuerChain` and have that authority's key accepted.

- **An `issuerChain` that is present but is not an array of strings now
  rejects as `MALFORMED`**, on v1.0 and on v1.1 (`9ab7e747`, #292); a `null`
  chain counts as absent. `0.4.0` accepted such a v1.0 credential. On v1.1 it
  accepted a string chain or a chain with a non-string entry, and threw a
  `TypeError` for an object, number or boolean chain.

- **A v1.1 `behavioralProfile` that is present but not well formed now rejects
  as `SIGNATURE_INVALID`** (#540, atx-spec core.md §1.3a.2 rule 1). It must be an
  object of exactly `checksum` (a string), `generatedAt` (an RFC 3339 date-time
  with upper-case `T` and `Z`) and `observationDays` (an integer of magnitude at
  most 9007199254740991). `0.4.0` read a member outside its type as `""` or `0`
  and ignored any other member, so a credential signed over `observationDays: 0`
  verified with `"observationDays": "many"`, and an added member rode any
  credential unsigned. A `generatedAt` that is not a date was `MALFORMED` and is
  now `SIGNATURE_INVALID` too. An absent or `null` profile is unchanged, as are the
  signed bytes of a well-formed one, and v1.0, whose signature does not cover the
  profile.

  `verifyCredential` also rejects an `observationDays` written with a fraction or
  exponent part, such as `14.0`. `verify` takes a parsed object, where `14.0` is
  already `14`, so it cannot. `canonicalPayloadV11` throws on a profile that is not
  well formed instead of returning bytes for another one.

- **The vendored conformance suite is pinned by CI at an explicit ref and
  byte-compared in both directions** (`3c6ea102`, #325). The vendored set
  includes the MUST-REJECT fixture for a chain whose authority is not a trusted
  anchor. Repository only: nothing in the published package changes.

- **The conformance test freezes the expected verdict of each of the 21
  vendored fixtures** (`caea9c4c`, #329), so a fixture that is added, removed,
  renamed or re-verdicted fails the test until the table changes with it.
  Repository only: nothing in the published package changes.

- **The conformance test replays all 23 fixtures and asserts 23 of 23.** The
  two fixtures the suite added at atx-conformance `eb06f2c`
  (`v1_1-hybrid-mldsa-tampered`, `v1_1-no-transparency-log-index`) are vendored
  verbatim under `src/__fixtures_eb06f2c__/`, apart from the 21 CI
  byte-compares at its pinned ref. Unit tests add a hybrid credential whose
  ML-DSA-65 entry verifies and whose Ed25519 entry was altered, which rejects.
  Repository only: nothing in the published package changes.

### Added

- `@noble/post-quantum` as a direct dependency, pinned exactly to `0.2.1`
  (no caret), the version this workspace's lockfile already resolves.
