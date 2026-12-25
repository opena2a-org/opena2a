# @opena2a/atx-verify

Spec-compliant **offline** verifier for ATX (Agent Trust eXtension) credentials —
the signed, portable credential that states what an agent *is*.

This is the single shared TypeScript verifier for the OpenA2A ecosystem. It is
**byte-for-byte interoperable** with the Go and Python reference verifiers
(`verifiers/go` and `verifiers/python` in
[`atx-conformance`](https://github.com/opena2a-standards/atx-conformance));
canonicalization agreement
across Go == Python == TS is pinned by `atx-conformance/jcs-vectors`.

## What it does

`LocalAtxVerifier.verifyCredential(json)` takes the raw credential (string or
`Uint8Array`) and runs the full local check with no network call:

1. **strict parse** — a duplicate object member at any depth, exact-name or
   fold-colliding case variant, rejects as `MALFORMED` before any field is
   interpreted (RFC 8259 §4 leaves duplicate handling parser-divergent; the
   ATX credential is a signed body, so there is no layer with sanctioned
   last-wins semantics)
2. schema version (`atcVersion` `1.0` or `1.1`)
3. expiry
4. revocation (the credential's `revoked` field + a cached/federated CRL)
5. issuer trust (issuer DID against injected trust anchors)
6. Ed25519 signature over the canonical payload

`verify(atx)` runs steps 2-6 on an already-parsed object. Prefer
`verifyCredential` whenever you hold the wire form: `JSON.parse` is last-wins
on duplicate members, so a parsed object cannot carry the evidence step 1
rejects on. The same holds for a v1.1 `behavioralProfile.observationDays` written
as `14.0`, which is `14` once parsed: only `verifyCredential` rejects it.

Trust anchors (trusted issuers, public keys, CRL, clock) are **injected** — the
library does no I/O. A consumer wires the live anchors, including the ML-DSA-65
public keys, via the `AtxVerifier` seam.

## Signature coverage depends on `atcVersion`

- **v1.0** (`canonicalPayload`) signs an 11-field pipe-delimited string covering
  identity, issuer, trustLevel, trustScore, contentHash, buildAttestation, and
  the validity window. It does **not** cover `capabilities`, `scanSummary`,
  `issuerChain`, or `publisher` — a holder can edit those without breaking the
  signature, so they MUST NOT be trusted for authorization.
- **v1.1** (`canonicalPayloadV11`) signs `JCS(TBS)` (RFC 8785), which **does**
  cover `capabilities`, `scanSummary`, `issuerChain`, `publisher`,
  `behavioralProfile`, and — when present — `declaredPurpose` (atx-spec §1.5;
  absent, `null`, and empty-object purposes are omitted from the TBS per
  §1.3a.2 rule 5, so an appended purpose value carrying any data breaks the
  signature instead of riding it — only the data-free `null`/`{}` forms
  canonicalize away as absent). A present `behavioralProfile` must be an object of
  exactly `checksum`, `generatedAt` and `observationDays` in the forms of §1.3a.2
  rule 1; any other is `SIGNATURE_INVALID`, and `canonicalPayloadV11` throws on it.

The verified context exposes `signedCapabilities` (true iff v1.1) so callers can
gate capability-based authorization on whether those fields are signed.

## Scope

Two signature suites are verified: **Ed25519** via Node's `crypto`, and
**ML-DSA-65** (FIPS 204) via [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum).
Every Ed25519 and ML-DSA-65 entry a credential declares must verify, per
atx-spec §13 and AAP §9.4; such an entry that does not verify, or for which no
eligible trust anchor is configured, is `SIGNATURE_INVALID`.

An entry whose `algorithm` is anything else (the match is exact), or is missing,
is skipped: it neither rejects the credential nor counts toward accepting it.
atx-spec §13 requires a verifier to reject a credential that declares a suite it
does not implement, as `SIGNATURE_INVALID`; this version does not do that yet.

`mldsaPresent` becomes `true` once the verifier reaches an ML-DSA-65 entry, and
only these results carry it: `valid: true`; the rejection
`no Ed25519 signature verified`; and a rejection because an ML-DSA-65 entry has
no usable trust anchor or did not verify. On a `valid: true` result, `true` means
that entry also verified, and `false` means the credential declares none. Every
other rejection leaves it `undefined`, which does not mean that no ML-DSA-65
entry was declared: a rejection returned before the signature entries are read,
one for an Ed25519 entry (even if an ML-DSA-65 entry came before it), and one for
an ML-DSA-65 entry whose `value` cannot be read at all, such as a missing one.

> **Upgrading from 0.4.0 or earlier.** A deployment that configures only Ed25519
> trust anchors will see hybrid credentials move from accept to reject, with the
> reason `no ML-DSA-65 trust anchors configured`. Configure the post-quantum
> anchor; the previous acceptance was not safe.

## Runtime and packaging

- **ESM-only** (`"type": "module"`). On Node >= 22, CommonJS consumers can
  `require()` it natively; on Node 18/20 use `await import('@opena2a/atx-verify')`
  (the pattern the secretless broker uses). The package exposes only the root
  entry via its `exports` map.
- **Node types**: the canonical-payload helpers return Node `Buffer`s, so a
  TypeScript consumer compiling with `skipLibCheck: false` needs `@types/node`
  (any recent version) in its own devDependencies.

## Usage

```ts
import { LocalAtxVerifier, type AtxTrustAnchors } from "@opena2a/atx-verify";

const anchors: AtxTrustAnchors = {
  trustedIssuers: ["did:opena2a:authority:opena2a.org"],
  publicKeys: [
    {
      algorithm: "Ed25519",
      publicKeyHex: "<32-byte hex>",
      // Recommended: a DID-URL keyId narrows the key to credentials its
      // controller issued (plus, on v1.1, chain authorities in trustedIssuers).
      // Give every key one once the anchor set holds more than one issuer
      // (see "Key-to-issuer binding").
      keyId: "did:opena2a:authority:opena2a.org#key-1",
    },
  ],
  crl: { entries: [] },
};

// Raw wire form (string | Uint8Array): strict-parses, then verifies.
const result = new LocalAtxVerifier(anchors).verifyCredential(credentialJson);
if (result.valid) {
  // result.context — backend-free; only authorize on capabilities when
  // result.context.signedCapabilities is true (v1.1).
} else {
  // result.rejectCategory: UNSUPPORTED_VERSION | EXPIRED | REVOKED
  //   | UNTRUSTED_ISSUER | SIGNATURE_INVALID | MALFORMED
}
```

## Building a test credential

There is no signing API here (issuance lives in the Registry), but the exported
canonical-payload helpers plus `node:crypto` are enough to build a valid signed
credential for tests:

```ts
import crypto from "node:crypto";
import {
  LocalAtxVerifier,
  canonicalPayloadV11,
  type Atx,
  type AtxTrustAnchors,
} from "@opena2a/atx-verify";

// 1. Issuer keypair (in production this is the issuing authority's key).
const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const jwk = publicKey.export({ format: "jwk" }) as { x: string };
const publicKeyHex = Buffer.from(jwk.x, "base64url").toString("hex");

// 2. The credential body. "1.1" signs JCS(TBS) — capabilities are covered.
const atx: Atx = {
  atcVersion: "1.1",
  agentId: "example-agent",
  agentDid: "did:opena2a:agent:example-agent",
  version: "1.0.0",
  contentHash:
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  issuerDid: "did:opena2a:authority:example.org",
  trustLevel: 2,
  trustScore: 80,
  issuedAt: new Date().toISOString(),
  expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
  capabilities: ["registry:read"],
  signatures: [],
};

// 3. Sign the canonical payload (v1.0 credentials use canonicalPayload) and attach.
atx.signatures = [
  {
    algorithm: "Ed25519",
    value: crypto.sign(null, canonicalPayloadV11(atx), privateKey).toString("base64"),
    keyId: "did:opena2a:authority:example.org#key-1",
  },
];

// 4. Verify the wire form.
const anchors: AtxTrustAnchors = {
  trustedIssuers: ["did:opena2a:authority:example.org"],
  publicKeys: [
    {
      algorithm: "Ed25519",
      publicKeyHex,
      keyId: "did:opena2a:authority:example.org#key-1",
    },
  ],
  crl: { entries: [] },
};
const result = new LocalAtxVerifier(anchors).verifyCredential(JSON.stringify(atx));
// result.valid === true
```

## Key-to-issuer binding

Before checking a signature, the verifier narrows the anchored Ed25519 keys to
the ones eligible for this credential. A key is eligible if its `keyId` carries
no `#` fragment (**unbound**: eligible for every credential, whatever the
issuer), or its `keyId`'s controller DID equals `issuerDid`, or the credential
is v1.1 and that controller DID appears in `issuerChain` **and** is also listed
in `trustedIssuers`.

`valid: true` therefore establishes that some key in that eligible set signed
these bytes. It does not establish which one, and it does not establish that
the authority named in `issuerDid` signed anything: `context.issuerDid` is a
signed claim about the issuer, not an authenticated identification of the
signer. To attribute a signature to one key, verify against an anchor set that
holds only that key.

Eligibility is a property of the anchor set, so that is where it is tuned. One
`#`-less `keyId` in `publicKeys` leaves its holder eligible for every credential
the verifier accepts, on v1.0 and v1.1 alike. Audit with
`anchors.publicKeys.filter((k) => !k.keyId?.includes("#"))`, and give every key
a DID-URL `keyId` once the set holds more than one issuer's keys.

The `trustedIssuers` qualifier on the chain is load-bearing, not belt-and-braces.
`issuerChain` is signed — but by the very signature the eligibility set is being
built to check, so an unqualified chain authorizes its own signer: a key for a
DID you do not trust becomes eligible by naming that DID in a chain it wrote
itself. Requiring the chain entry to be independently trusted keeps federation
working, because a genuine intermediate authority is one you already trust, and
an attacker whose DID is already trusted could have issued directly. The
consequence to configure for is that every DID in `trustedIssuers` can, on v1.1,
sign for another trusted issuer that names it in `issuerChain`: keep the list to
the authorities you would accept in that role.

## Additional exports

Beyond the verifier itself, the package exports the primitives its strict parse
and canonicalization are built from, for consumers that need to scope or
reproduce them: `canonicalPayload` / `canonicalPayloadV11` (canonical signing
bytes for v1.0 / v1.1), `firstDuplicateMember` (fold-aware duplicate scan over
a raw JSON body), `topLevelMemberSpan` + `ValueSpan` (byte-offset extraction of
one top-level member, for strict-parsing a credential embedded in a larger
envelope), `foldKey`, `normalizeRfc3339`, `StrictParseError`, `MAX_SCAN_DEPTH`,
and `SUPPORTED_ATX_VERSION` / `SUPPORTED_ATX_VERSION_V11`. Each carries doc
comments in the published `.d.ts`.

Four more exported types name the parts of a verifier's input and result:

- `AtxSignature` is one entry of a credential's `signatures`: the `algorithm`, the
  base64 `value`, and an optional `keyId`, which the verifier uses only to name
  the entry in a rejection's `reason`.
- `AtxPublicKey` is one entry of `AtxTrustAnchors.publicKeys`, a key you trust: the
  `algorithm`, the raw public key as `publicKeyHex`, and an optional `keyId` that
  can bind the key to an issuer (see "Key-to-issuer binding").
- `AtxVerificationResult` is what `verify` and `verifyCredential` return: `valid`,
  with the `context` when it is true, or the `rejectCategory` and `reason` when it
  is false, and `mldsaPresent` on the results listed under "Scope".
- `ResolutionContext` is the `context` of a `valid: true` result, the fields of the
  accepted credential to resolve authorization against, with `signedCapabilities`
  to say whether its capabilities were covered by the signature.

## Conformance

The package's test suite — in [the repository](https://github.com/opena2a-org/opena2a/tree/main/packages/atx-verify),
not the published tarball — replays the FULL OpenA2A ATX conformance suite
(pinned signatures, vendored verbatim from
[`atx-conformance`](https://github.com/opena2a-standards/atx-conformance) at the
ref CI pins) through the raw `verifyCredential` entry point; CI byte-compares the
vendored copies against the pinned suite so they cannot drift, and pins the
v1.1 JCS baseline canonical bytes from
[`atx-conformance/jcs-vectors`](https://github.com/opena2a-standards/atx-conformance/tree/main/jcs-vectors).
Where the reference verifiers report `PARSE_ERROR`, this SDK reports
`MALFORMED` (the shared SDK `RejectCategory` union has no `PARSE_ERROR`).

## License

Apache-2.0
