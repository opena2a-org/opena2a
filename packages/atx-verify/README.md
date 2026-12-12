# @opena2a/atx-verify

An offline verifier for ATX (Agent Trust eXtension) credentials: the signed,
portable credential that states what an agent *is*. It checks a credential
against trust anchors you pass in (trusted issuers, public keys, a revocation
list, a clock) and returns a verdict. It makes no network call and reads no
file.

## Install

```sh
npm install @opena2a/atx-verify
```

Requires Node.js `>=18.0.0`. The package is ESM only (`"type": "module"`) and
its `exports` map exposes only the root entry. A CommonJS caller loads it with
`await import("@opena2a/atx-verify")`. The canonical-payload helpers return Node
`Buffer`s, so a TypeScript consumer compiling with `skipLibCheck: false` needs
`@types/node` in its own devDependencies.

## What it verifies

`new LocalAtxVerifier(anchors)` holds the anchors. It has two methods:

- `verifyCredential(credentialJson)` takes the credential as it arrived on the
  wire, a `string` or a `Uint8Array` of UTF-8 bytes. It strict-parses the text,
  then runs `verify` on the parsed object.
- `verify(atx)` takes an object that has already been parsed. `JSON.parse` keeps
  the last of two members with the same name, so a parsed object can no longer
  show a duplicate. Use `verifyCredential` whenever you hold the wire form.

The checks run in this order, and the first one that fails decides the result:

1. **Input** (`verifyCredential` only): the argument is a string or a
   `Uint8Array`, bytes are valid UTF-8 (a leading byte-order mark is kept and
   then rejected by the parse), and the text is a single JSON object.
2. **Strict parse** (`verifyCredential` only): no object, at any depth, holds two
   members whose names are equal after the escapes are decoded and the names are
   folded by `foldKey`. So `{"trustLevel":4,"TRUSTLEVEL":9}` is rejected.
   Nesting deeper than `MAX_SCAN_DEPTH` open containers is rejected.
3. **Version**: `atcVersion` is `"1.0"` (`SUPPORTED_ATX_VERSION`) or `"1.1"`
   (`SUPPORTED_ATX_VERSION_V11`). The version decides which bytes are signed.
4. **issuerChain shape**: when present and not `null`, `issuerChain` is an array
   of strings, on both versions.
5. **Expiry**: `expiresAt` parses as a date, and the clock (`anchors.now`, or the
   wall clock when absent) is not past it.
6. **Revocation**: the credential's own `revoked` field is not truthy, and its
   `agentId` matches no `agentId` of `anchors.crl.entries`.
7. **Issuer trust**: `issuerDid` is one of `anchors.trustedIssuers`, by exact
   string match.
8. **Signatures**: every entry of `signatures` whose `algorithm` is exactly
   `"Ed25519"` or `"ML-DSA-65"` must verify over the canonical payload against an
   eligible anchored key of that algorithm (see
   [Key-to-issuer binding](#key-to-issuer-binding)), and at least one Ed25519
   entry must be present and verify. Ed25519 is checked with `node:crypto`,
   ML-DSA-65 (FIPS 204) with `@noble/post-quantum`.

### What is signed

- **v1.0** signs `canonicalPayload(atx)`: the 11 fields `agentId`, `agentDid`,
  `version`, `contentHash`, `buildAttestation`, `issuerDid`, `trustLevel`
  (truncated to an integer), `trustScore` (six decimal places), `issuedAt`,
  `expiresAt` (both to whole seconds in UTC) and the literal `1.0`, joined with
  `|`. It does **not** cover `capabilities`, `scanSummary`, `issuerChain`,
  `publisher`, `publisherDid`, `declaredPurpose`, `behavioralProfile`,
  `jurisdiction` or `revoked`: a holder can change those without breaking the
  signature.
- **v1.1** signs `canonicalPayloadV11(atx)`: the RFC 8785 (JCS) form of a
  projection that adds `atcVersion`, `publisher`, `publisherDid`,
  `capabilities`, `behavioralProfile` (`checksum`, `generatedAt`,
  `observationDays`), `declaredPurpose` when it holds data, the `scanSummary`
  members `hma`, `criticalFindings`, `highFindings`, `secretless`,
  `cryptoServe` and `oasbLevel`, and `issuerChain`. A `declaredPurpose` that is
  missing, `null` or `{}` is left out, so a credential without one keeps the
  bytes it had before the field existed. Other `scanSummary` members,
  `jurisdiction` and `revoked` are not covered.

## Results

Both methods return an `AtxVerificationResult`:

- `valid: true` with `context`, a `ResolutionContext` holding `agentId`,
  `agentDid`, `issuerDid`, `issuerChain`, `trustLevel`, `trustScore`,
  `capabilities`, `oasbLevel`, `jurisdiction` and `signedCapabilities`.
  `signedCapabilities` is `true` for a v1.1 credential and `false` for v1.0;
  authorize on `capabilities` only when it is `true`. When the credential has
  no `issuerChain`, `context.issuerChain` is `[issuerDid]`, which was not
  signed. `context.jurisdiction` is passed through and is signed by neither
  version.
- `valid: false` with `rejectCategory`, one of the `RejectCategory` values, and
  `reason`, the text below.
- `mldsaPresent` is `true` when the credential declared an `"ML-DSA-65"` entry;
  on a `valid: true` result that entry also verified. It is set on an accept,
  on a rejection by an ML-DSA-65 entry, and on `no Ed25519 signature verified`;
  it is absent from every other rejection.

| Category | Reason | When |
|---|---|---|
| `MALFORMED` | `credential is null or undefined` | `verifyCredential` got `null` or `undefined`. |
| `MALFORMED` | `credential must be a string or Uint8Array` | `verifyCredential` got any other type. |
| `MALFORMED` | `credential is not valid UTF-8` | The bytes do not decode as UTF-8. |
| `MALFORMED` | `credential is not valid ATX JSON: <message>` | The strict parse or `JSON.parse` failed; `<message>` is that parser's. |
| `MALFORMED` | `credential contains duplicate member "<name>" (strict parse: the ATX credential is a signed body; RFC 8259 §4 duplicate names are parser-divergent)` | An object holds two members that collide under `foldKey`; `<name>` is the second. |
| `MALFORMED` | `credential is not a JSON object` | The text is JSON `null`, a scalar or an array. |
| `MALFORMED` | `credential is not an object` | `verify` got `null` or a non-object. |
| `UNSUPPORTED_VERSION` | `atcVersion is missing (supported: "1.0", "1.1")` | `atcVersion` is absent or `null`. |
| `UNSUPPORTED_VERSION` | `unsupported atcVersion <atcVersion>` | `atcVersion` is any other value. |
| `MALFORMED` | `issuerChain must be an array of strings, got <type>` | `issuerChain` is not an array. |
| `MALFORMED` | `issuerChain[<index>] must be a string, got <type>` | The first member of `issuerChain` that is not a string. |
| `MALFORMED` | `expiresAt is not a valid timestamp` | `expiresAt` does not parse as a date. |
| `EXPIRED` | `expired at <expiresAt>` | The clock is past `expiresAt`. |
| `REVOKED` | `credential revoked field is true` | The credential's `revoked` field is truthy. |
| `REVOKED` | `agent appears on CRL: <reason>` | A CRL entry has the credential's `agentId`. |
| `UNTRUSTED_ISSUER` | `issuer DID <issuerDid> is not trusted` | `issuerDid` is not in `trustedIssuers`. |
| `MALFORMED` | `v1.1 canonicalization failed: <message>` | The v1.1 payload could not be built, e.g. `issuedAt` does not parse. |
| `SIGNATURE_INVALID` | `no Ed25519 trust anchors configured` | An Ed25519 entry is present and no Ed25519 key is anchored. |
| `SIGNATURE_INVALID` | `key-to-issuer binding: none of the <count> configured Ed25519 key(s) is controlled by an authority of this credential (issuer <issuerDid>)` | Ed25519 keys are anchored, but none is eligible for this credential. |
| `SIGNATURE_INVALID` | `configured Ed25519 key(s) for this issuer failed to parse (expected 32-byte raw public key hex)` | Every eligible Ed25519 key is not 32 bytes of hex. |
| `SIGNATURE_INVALID` | `<signature> has invalid base64` | An entry's `value` cannot be read as base64; `<signature>` is `signature <keyId>`, or `signature` when the entry has no `keyId`. |
| `SIGNATURE_INVALID` | `Ed25519 <signature> did not verify` | No eligible Ed25519 key verifies the entry. |
| `SIGNATURE_INVALID` | `no ML-DSA-65 trust anchors configured` | An ML-DSA-65 entry is present and no ML-DSA-65 key is anchored. |
| `SIGNATURE_INVALID` | `key-to-issuer binding: none of the <count> configured ML-DSA-65 key(s) is controlled by an authority of this credential (issuer <issuerDid>)` | ML-DSA-65 keys are anchored, but none is eligible for this credential. |
| `SIGNATURE_INVALID` | `configured ML-DSA-65 key(s) for this issuer failed to parse (expected 1952-byte raw public key hex)` | Every eligible ML-DSA-65 key is not 1952 bytes of hex. |
| `SIGNATURE_INVALID` | `ML-DSA-65 <signature> did not verify` | No eligible ML-DSA-65 key verifies the entry. |
| `SIGNATURE_INVALID` | `no Ed25519 signature verified` | The credential carries no Ed25519 entry, including one signed only with ML-DSA-65. |

Where the conformance suite's reference verifiers report `PARSE_ERROR`, this
package reports `MALFORMED`: `RejectCategory` has no `PARSE_ERROR`.

A deployment that anchors only Ed25519 keys rejects a credential that also
carries an ML-DSA-65 entry, with `no ML-DSA-65 trust anchors configured`.
Before 0.5.0 such a credential was accepted.

### Where it throws

`verify` and `verifyCredential` return a rejection for the inputs above, but
these inputs reach a property read or a helper that throws instead, so wrap a
call in `try`/`catch` if the credential is untrusted:

- `signatures` that is not iterable (a number, an object), or that holds `null`,
  throws a `TypeError` once the issuer is trusted.
- On a v1.0 credential, an `issuedAt` that does not parse throws
  `invalid RFC 3339 timestamp: <value>` from `normalizeRfc3339` once the issuer
  is trusted. On v1.1 the same input is the `v1.1 canonicalization failed`
  rejection.

The exported helpers throw:

- `normalizeRfc3339` throws `invalid RFC 3339 timestamp: <value>` on a string
  that does not parse as a date, and so do `canonicalPayload` and
  `canonicalPayloadV11` on such an `issuedAt` or `expiresAt`.
- `canonicalPayloadV11` throws `canonicalize returned non-string` if the JCS
  step returns no string.
- `firstDuplicateMember` and `topLevelMemberSpan` throw a `StrictParseError` on
  text that is not one well-formed JSON value or nests deeper than
  `MAX_SCAN_DEPTH`; its message names the fault and the offset.

## Key-to-issuer binding

Before checking a signature, the verifier narrows the anchored keys of each
algorithm to the ones eligible for this credential. A key is eligible when:

- its `keyId` has no `#` fragment, or there is no `keyId` (an **unbound** key,
  eligible for every credential whatever the issuer, on v1.0 and v1.1 alike), or
- the DID before the `#` of its `keyId` equals the credential's `issuerDid`, or
- the credential is v1.1 and that DID is in `issuerChain` **and** in
  `trustedIssuers`.

A signature entry's own `keyId` does not pick the key: every eligible key of the
algorithm is tried, and the `keyId` appears only in the reason.

`valid: true` therefore says that some key in the eligible set signed these
bytes. It does not say which one, and `context.issuerDid` is a signed claim
about the issuer, not proof that that authority signed. To attribute a
signature to one key, verify against anchors that hold only that key. One
unbound key in `publicKeys` is eligible for every credential, so give every key
a DID-URL `keyId` once the anchors hold more than one issuer's keys.

The chain entry must also be in `trustedIssuers` because `issuerChain` is signed
by the very key being chosen: without that rule a key for an untrusted DID could
make itself eligible by naming its own DID in the chain. With it, every DID in
`trustedIssuers` can, on v1.1, sign for another trusted issuer that names it in
`issuerChain`; keep that list to the authorities you would accept in that role.

## What it does not verify

- **Other suites.** A signature entry whose `algorithm` is neither `"Ed25519"`
  nor `"ML-DSA-65"` (the match is exact), or has none, is skipped: it neither
  rejects the credential nor counts toward accepting it. The ATX spec asks a
  verifier to reject a suite it does not implement; this version does not.
- **Not-yet-valid credentials.** `issuedAt` is signed but never compared with
  the clock or with `expiresAt`.
- **Field shapes.** Apart from `atcVersion`, `issuerChain` and `expiresAt`, field
  types and ranges are not checked: `trustLevel` and `trustScore` are passed to
  the context as they are. The signature covers `trustLevel` truncated to an
  integer and `trustScore` to six decimal places, so a change below that
  precision keeps the signature valid and reaches the context.
- **Unsigned fields.** `jurisdiction` and `revoked` are in neither signed form;
  on v1.0 neither are `capabilities`, `scanSummary` and `issuerChain`. Do not
  authorize on them.
- **Revocation sources.** Only the credential's `revoked` field and the CRL
  entries you pass are consulted, by exact `agentId`.
- **Anchors.** Trust anchors are taken as given; nothing here fetches, refreshes
  or checks them. There is no signing API: issuance happens elsewhere.

## Usage

```ts
import { LocalAtxVerifier, type AtxTrustAnchors } from "@opena2a/atx-verify";

declare const credentialJson: string;

const anchors: AtxTrustAnchors = {
  trustedIssuers: ["did:opena2a:authority:opena2a.org"],
  publicKeys: [
    {
      algorithm: "Ed25519",
      publicKeyHex: "<32-byte hex>",
      // A DID-URL keyId binds the key to the DID before the "#".
      keyId: "did:opena2a:authority:opena2a.org#key-1",
    },
  ],
  crl: { entries: [] },
};

// Wire form (string | Uint8Array): strict-parses, then verifies.
const result = new LocalAtxVerifier(anchors).verifyCredential(credentialJson);
if (result.valid && result.context?.signedCapabilities) {
  console.log(result.context.capabilities);
} else if (!result.valid) {
  console.log(result.rejectCategory, result.reason);
}
```

### Building a test credential

There is no signing API, but the canonical-payload helpers and `node:crypto` are
enough to sign a credential for a test:

```ts
import crypto from "node:crypto";
import {
  LocalAtxVerifier,
  canonicalPayloadV11,
  type Atx,
  type AtxTrustAnchors,
} from "@opena2a/atx-verify";

const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const jwk = publicKey.export({ format: "jwk" }) as { x: string };
const publicKeyHex = Buffer.from(jwk.x, "base64url").toString("hex");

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

// A v1.0 credential signs canonicalPayload(atx) instead.
atx.signatures = [
  {
    algorithm: "Ed25519",
    value: crypto.sign(null, canonicalPayloadV11(atx), privateKey).toString("base64"),
    keyId: "did:opena2a:authority:example.org#key-1",
  },
];

const anchors: AtxTrustAnchors = {
  trustedIssuers: ["did:opena2a:authority:example.org"],
  publicKeys: [
    { algorithm: "Ed25519", publicKeyHex, keyId: "did:opena2a:authority:example.org#key-1" },
  ],
  crl: { entries: [] },
};
const result = new LocalAtxVerifier(anchors).verifyCredential(JSON.stringify(atx));
// result.valid === true, result.context?.signedCapabilities === true
```

## Reference

- `LocalAtxVerifier` — the verifier: `new LocalAtxVerifier(anchors)`, then `verifyCredential(credentialJson)` for the wire form or `verify(atx)` for a parsed object; both return an `AtxVerificationResult`.
- `AtxVerifier` — the interface `LocalAtxVerifier` implements, `verify(atx: Atx): AtxVerificationResult`, so a caller can swap in another verifier.
- `Atx` — the type of a credential: the fields the verifier reads, signs and puts into the context.
- `AtxSignature` — one entry of `Atx.signatures`: `algorithm`, the base64 `value` and an optional `keyId`.
- `AtxPublicKey` — one anchored key: `algorithm`, the raw key as `publicKeyHex` and an optional `keyId` that binds it to a DID.
- `AtxTrustAnchors` — what the verifier checks against: `trustedIssuers`, `publicKeys`, an optional `crl` and an optional `now` clock.
- `AtxVerificationResult` — the verdict: `valid`, and `context` on an accept or `rejectCategory` and `reason` on a rejection, plus `mldsaPresent`.
- `ResolutionContext` — the fields of an accepted credential to authorize against, with `signedCapabilities` saying whether `capabilities` were signed.
- `RejectCategory` — `"UNSUPPORTED_VERSION" | "EXPIRED" | "REVOKED" | "UNTRUSTED_ISSUER" | "SIGNATURE_INVALID" | "MALFORMED"`, the reason class of a rejection.
- `canonicalPayload(atx)` — the bytes a v1.0 credential signs: the 11 pipe-joined fields, as a `Buffer`.
- `canonicalPayloadV11(atx)` — the bytes a v1.1 credential signs: JCS of the v1.1 projection, as a `Buffer`.
- `normalizeRfc3339(s)` — turns a timestamp into the whole-second UTC form `YYYY-MM-DDTHH:MM:SSZ` that both payloads use.
- `SUPPORTED_ATX_VERSION` — the string `"1.0"`, the `atcVersion` of the pipe-joined form.
- `SUPPORTED_ATX_VERSION_V11` — the string `"1.1"`, the `atcVersion` of the JCS form.
- `firstDuplicateMember(credentialJson)` — scans raw JSON text and returns the first member name that collides with an earlier one under `foldKey`, at any depth, or `null`; it does not check that scalars are well formed.
- `foldKey(name)` — folds a member name the way a case-insensitive JSON parser does, so case variants compare equal.
- `topLevelMemberSpan(text, member)` — the start and end offsets of one top-level member's value in raw JSON text, duplicates tolerated, or `null` when absent.
- `ValueSpan` — the `{ start, end }` that `topLevelMemberSpan` returns: `text.slice(start, end)` is the value.
- `StrictParseError` — the error the strict-parse scan throws on malformed or over-deep text; `verifyCredential` turns it into a `MALFORMED` rejection.
- `MAX_SCAN_DEPTH` — `10000`, the most containers the strict parse allows open at once.

## Tests

The tests live in this repository under [`src`](src), not in the published
tarball. [`src/conformance.test.ts`](src/conformance.test.ts) replays the 23
fixtures vendored from the
[ATX conformance suite](https://github.com/opena2a-standards/atx-conformance)
under [`src/__fixtures__`](src/__fixtures__) and
[`src/__fixtures_eb06f2c__`](src/__fixtures_eb06f2c__) through
`verifyCredential` and expects the verdict and category each fixture pins.
[`src/atx.test.ts`](src/atx.test.ts) pins the v1.1 canonical bytes of the
suite's baseline JCS vector.

## License

Apache-2.0
