/**
 * ATX (Agent Trust eXtension) verification — the signed, portable credential
 * defined by ATP/ATX that states what an agent *is*.
 *
 * This verifier reproduces the canonicalization of the OpenA2A reference
 * verifiers (`atx-conformance/verifiers/go/verify.go canonicalPayload()` and
 * the Python port at `atx-conformance/verifiers/python/verify.py`). Byte
 * agreement across Go == Python == TS is pinned by
 * `atx-conformance/jcs-vectors`; whole-verifier equivalence is asserted by the
 * conformance fixtures, not by this comment.
 *
 * (ATX is the current name for the credential formerly called ATC; fixtures use
 * the `atcVersion` field. This verifier dual-supports both signing forms.)
 *
 * Two suites are verified: Ed25519 via `node:crypto`, ML-DSA-65 (FIPS 204) via
 * `@noble/post-quantum`. Every Ed25519 and ML-DSA-65 entry the credential
 * declares must verify, per atx-spec §13 and AAP §9.4; such an entry that does
 * not verify, or for which no eligible anchor is configured, is
 * `SIGNATURE_INVALID`. An entry whose `algorithm` is anything else (the match
 * is exact), or is missing, is skipped: it neither rejects the credential nor
 * counts toward accepting it. atx-spec §13 requires a verifier to reject a
 * credential that declares a suite it does not implement; this one does not do
 * that yet. The live trusted-issuer/CRL anchors are still wired through the
 * {@link AtxVerifier} seam.
 *
 * SECURITY — signature coverage depends on atcVersion:
 *  - v1.0 (canonicalPayload): the pipe-delimited string covers identity, issuer,
 *    trustLevel, trustScore, contentHash, buildAttestation, and the validity
 *    window. It does NOT cover `capabilities`, `scanSummary.oasbLevel`,
 *    `issuerChain`, or `jurisdiction`. A holder of any validly-signed v1.0 ATX
 *    can edit those without invalidating the signature, so they MUST NOT be
 *    trusted for authorization.
 *  - v1.1 (canonicalPayloadV11): the signature covers JCS(TBS), which includes
 *    `capabilities`, `scanSummary`, `issuerChain`, `publisher`, and (when
 *    present) `declaredPurpose`. Those fields are integrity-protected and safe
 *    to authorize on.
 *
 * SECURITY — parse before trust: `verify(atx)` takes an already-parsed object,
 * and `JSON.parse` is last-wins on duplicate members, so a duplicate-member
 * smuggle is collapsed before that overload can see it. Wire consumers holding
 * credential text/bytes should call {@link LocalAtxVerifier.verifyCredential},
 * which strict-parses first (fold-aware duplicate rejection at any depth, see
 * `strict-parse.ts`) and then delegates.
 *
 * The verified context exposes `signedCapabilities` (true iff v1.1) so callers
 * can tell the two apart and gate capability-based authorization accordingly.
 */

import * as crypto from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { createRequire } from 'node:module';
import { firstDuplicateMember, topLevelMemberSpan } from './strict-parse.js';

// `canonicalize` (RFC 8785) is a CommonJS module whose .d.ts declares an ESM
// default export; under Node16 ESM resolution that default is not callable at
// the type layer. createRequire pulls the real callable CJS export — the
// documented workspace idiom for ESM packages consuming a CJS dependency. The
// canonicalization output is identical to the Go/Python verifiers (byte
// agreement pinned by atx-conformance/jcs-vectors).
const require = createRequire(import.meta.url);
const canonicalize = require('canonicalize') as (input: unknown) => string | undefined;

/** Legacy schema version: signs the 11-field pipe string (Go quirk, replicated). */
export const SUPPORTED_ATX_VERSION = '1.0';

/**
 * ATX v1.1: signs JCS(TBS) (RFC 8785) per atx-spec core.md §1.3a.2, bringing
 * capabilities, scanSummary, issuerChain, publisher, and behavioralProfile under
 * the signature. Verified here using the same canonicalizer (erdtman/canonicalize)
 * and the same TBS projection the registry and conformance verifiers use; byte
 * agreement is proven by atx-conformance/jcs-vectors.
 */
export const SUPPORTED_ATX_VERSION_V11 = '1.1';

/** A signature reference on an ATX. */
export interface AtxSignature {
  keyId?: string;
  algorithm: 'Ed25519' | 'ML-DSA-65' | string;
  /** base64-encoded signature value. */
  value: string;
}

/** The ATX credential (subset used for verification + context derivation). */
export interface Atx {
  /**
   * Schema version, "1.0" or "1.1". Required: there is no default — a
   * credential without it always rejects UNSUPPORTED_VERSION, so the optional
   * typing this field used to carry only misled constructors. (ATX is the
   * current name for the credential formerly called ATC; the wire field keeps
   * the historical spelling.)
   */
  atcVersion: string;
  agentId: string;
  agentDid: string;
  /** Publisher identity. Unsigned under v1.0; covered by the v1.1 signature. */
  publisher?: string;
  publisherDid?: string;
  version: string;
  contentHash: string;
  buildAttestation?: string;
  issuerDid: string;
  issuerChain?: string[];
  trustLevel: number;
  trustScore: number;
  issuedAt: string;
  expiresAt: string;
  capabilities?: string[];
  /**
   * Declared purpose (atx-spec §1.5); absent/null when not declared. Kept
   * untyped: the v1.1 TBS passes a present, non-empty value through verbatim
   * for JCS to re-canonicalize (§1.3a.2 rule 5).
   */
  declaredPurpose?: unknown;
  /**
   * Observed-behavior summary. Covered by the v1.1 signature. When present on a
   * v1.1 credential it must hold exactly these three members in the forms of
   * atx-spec §1.3a.2 rule 1; anything else is `SIGNATURE_INVALID`.
   */
  behavioralProfile?: { checksum?: string; generatedAt?: string; observationDays?: number } | null;
  scanSummary?: { oasbLevel?: string; [k: string]: unknown };
  /** Optional, optional-to-ignore jurisdiction claim (AAP §9). */
  jurisdiction?: string[];
  revoked?: boolean;
  signatures: AtxSignature[];
}

/** A public key the verifier trusts, keyed by algorithm. */
export interface AtxPublicKey {
  algorithm: 'Ed25519' | 'ML-DSA-65' | string;
  /** hex-encoded raw public key (32 bytes for Ed25519). */
  publicKeyHex: string;
  /**
   * Optional DID-URL identifying the key and its controller, e.g.
   * `did:opena2a:authority:opena2a.org#key-1`. When present (contains `#`), the
   * key is BOUND to its controller DID: it is eligible only for credentials
   * whose `issuerDid` is that controller, or, on v1.1, for credentials whose
   * `issuerChain` names that controller when `trustedIssuers` also lists it.
   * A key with no `#` fragment (or no `keyId` at all) is unbound and stays
   * eligible for every credential regardless of issuer, on v1.0 and v1.1 alike,
   * so one such entry widens the eligible set for the whole anchor set.
   * Eligibility decides which keys may verify a signature. A `valid` result
   * does not report which key did, and is not an authentication of the
   * authority named in `issuerDid`.
   */
  keyId?: string;
}

/** Trust anchors the verifier evaluates against (in production: fetched from AIM/Registry). */
export interface AtxTrustAnchors {
  trustedIssuers: string[];
  publicKeys: AtxPublicKey[];
  /** Cached, federated CRL. Revocation rides entirely on the ATX + CRL (AAP §6). */
  crl?: { entries: Array<{ agentId: string; reason?: string }> };
  /** Clock source (injectable for tests). Defaults to wall clock. */
  now?: () => Date;
}

export type RejectCategory =
  | 'UNSUPPORTED_VERSION'
  | 'EXPIRED'
  | 'REVOKED'
  | 'UNTRUSTED_ISSUER'
  | 'SIGNATURE_INVALID'
  | 'MALFORMED';

/** Context derived from a *verified* ATX. Contains no backend information. */
export interface ResolutionContext {
  agentId: string;
  agentDid: string;
  issuerDid: string;
  issuerChain: string[];
  trustLevel: number;
  trustScore: number;
  capabilities: string[];
  oasbLevel?: string;
  jurisdiction?: string[];
  /**
   * True when the credential is v1.1+, i.e. capabilities/scanSummary/issuerChain
   * are covered by the signature and may be trusted for authorization. False for
   * v1.0, where those fields are forgeable by the holder. Callers gating
   * capability-based authorization should require this.
   */
  signedCapabilities: boolean;
}

export interface AtxVerificationResult {
  valid: boolean;
  /** Present when valid: the context to resolve authorization against. */
  context?: ResolutionContext;
  /** Present when invalid. */
  rejectCategory?: RejectCategory;
  reason?: string;
  /**
   * Whether the credential declared an ML-DSA-65 signature entry. On a
   * `valid: true` result that entry also verified: a declared ML-DSA-65 entry
   * that does not verify is `SIGNATURE_INVALID`, never an accept.
   */
  mldsaPresent?: boolean;
}

/** The verification interface. Lets a consumer swap a local verifier for an AIM-backed one. */
export interface AtxVerifier {
  verify(atx: Atx): AtxVerificationResult;
}

/**
 * Local ATX verifier. Cryptographically real (Ed25519) and interoperable with the
 * conformance fixtures; trust anchors are injected. A production counterpart
 * fetches `trustedIssuers`, `publicKeys`, and the `crl` from AIM's verification
 * endpoint and adds ML-DSA-65 via the {@link AtxVerifier} seam.
 */
export class LocalAtxVerifier implements AtxVerifier {
  constructor(private readonly anchors: AtxTrustAnchors) {}

  /**
   * Verifies a credential from its raw JSON text or bytes, applying the strict
   * parse (reject a duplicate object member at any depth, folded — see
   * `strict-parse.ts`) before interpreting any field, then delegating to
   * {@link verify}. This is the entry point wire consumers should use: the
   * object-taking {@link verify} cannot see duplicate members `JSON.parse`'s
   * last-wins semantics have already collapsed. A duplicate or otherwise
   * unparseable credential rejects as MALFORMED (the SDK's structural-parse
   * category; the reference verifiers call it PARSE_ERROR), with a reason
   * naming the duplicate member. Degenerate inputs (JSON `null`, scalars, a
   * top-level array, empty/invalid text, non-UTF-8 bytes) reject MALFORMED —
   * this method never throws on bad input.
   */
  verifyCredential(credentialJson: string | Uint8Array): AtxVerificationResult {
    if (credentialJson === null || credentialJson === undefined) {
      return reject('MALFORMED', 'credential is null or undefined');
    }
    // Out-of-contract argument types stay MALFORMED rejections, never escaping
    // throws — including a Proxy whose getPrototypeOf trap throws inside the
    // instanceof check.
    let isBytes = false;
    try {
      isBytes = credentialJson instanceof Uint8Array;
    } catch {
      return reject('MALFORMED', 'credential must be a string or Uint8Array');
    }
    let text: string;
    if (typeof credentialJson === 'string') {
      text = credentialJson;
    } else if (isBytes) {
      try {
        // ignoreBOM keeps a leading U+FEFF in the decoded text so the strict
        // parse rejects it — same verdict as the string entry form and the
        // Go/Python reference verifiers. The default would silently strip it,
        // giving identical wire bytes two different verdicts by entry form.
        text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(credentialJson);
      } catch {
        return reject('MALFORMED', 'credential is not valid UTF-8');
      }
    } else {
      return reject('MALFORMED', 'credential must be a string or Uint8Array');
    }

    let dup: string | null;
    try {
      dup = firstDuplicateMember(text);
    } catch (err) {
      return reject('MALFORMED', `credential is not valid ATX JSON: ${(err as Error).message}`);
    }
    if (dup !== null) {
      return reject(
        'MALFORMED',
        `credential contains duplicate member "${dup}" (strict parse: the ATX credential is a ` +
          'signed body; RFC 8259 §4 duplicate names are parser-divergent)',
      );
    }

    // The scan above already vouches for well-formedness and bounds nesting,
    // but stay defensive: catch everything (including a hypothetical engine
    // RangeError on deep input) rather than let a throw escape.
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      return reject('MALFORMED', `credential is not valid ATX JSON: ${(err as Error).message}`);
    }
    // A bare JSON `null`, scalar, or array is not a credential — reject rather
    // than misread it as an Atx (the Java SDK's adversarial round caught an
    // NPE-on-JSON-null here; this is the equivalent guard).
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return reject('MALFORMED', 'credential is not a JSON object');
    }
    const result = this.verify(parsed as Atx);
    // The integer form of observationDays is a property of the credential's text
    // (atx-spec §1.3a.2 rule 1): JSON.parse returns 14 for `14.0` and `1.4e1`
    // too, so verify() cannot tell them apart. signedCapabilities is true iff v1.1.
    if (result.valid && result.context?.signedCapabilities) {
      const days = observationDaysText(text);
      if (days !== null && !/^-?[0-9]+$/.test(days)) {
        return reject(
          'SIGNATURE_INVALID',
          'behavioralProfile.observationDays must be written with no fraction or exponent part',
        );
      }
    }
    return result;
  }

  verify(atx: Atx): AtxVerificationResult {
    // The type forbids it, but a plain-JS caller doing verify(JSON.parse(body))
    // reaches here with null (or a scalar) when the wire body is degenerate —
    // reject structurally rather than throw on the first property read.
    if (atx === null || typeof atx !== 'object') {
      return reject('MALFORMED', 'credential is not an object');
    }
    const now = (this.anchors.now ?? (() => new Date()))();

    // Step 1: schema version. Dispatch on atcVersion: "1.0" verifies the legacy
    // pipe form, "1.1" verifies JCS(TBS) (atx-spec §1.3a). The reason names
    // atcVersion — the schema field a consumer greps their credential for.
    if (atx.atcVersion !== SUPPORTED_ATX_VERSION && atx.atcVersion !== SUPPORTED_ATX_VERSION_V11) {
      return reject(
        'UNSUPPORTED_VERSION',
        atx.atcVersion === undefined || atx.atcVersion === null
          ? 'atcVersion is missing (supported: "1.0", "1.1")'
          : `unsupported atcVersion ${String(atx.atcVersion)}`,
      );
    }
    const isV11 = atx.atcVersion === SUPPORTED_ATX_VERSION_V11;

    // Step 1a: issuerChain is structurally an array of strings, on BOTH versions.
    // `Atx.issuerChain` and `ResolutionContext.issuerChain` both declare `string[]`,
    // but the wire value used to reach the caller unchecked, and a TypeScript type is
    // not a wire validation. Two measured consequences, which is why this rejects
    // rather than coerces:
    //   - A STRING chain changes what a consumer's membership predicate MEANS.
    //     `["did:opena2a:authority:a.example"].includes("a.example")` is false —
    //     element equality. `"did:opena2a:authority:a.example".includes("a.example")`
    //     is true — substring matching. A federation predicate written against the
    //     declared type flips its verdict because the holder sent a string, and
    //     secretless-ai mints `ctx.issuerChain` into a SIGNED broker assertion, so the
    //     confusion would cross a trust boundary inside a signed artifact.
    //   - `{}`, `5` and `true` made the v1.1 eligibility loop throw a TypeError, which
    //     contradicts verifyCredential's own contract ("this method never throws on bad
    //     input"). v1.0 never iterates the chain, so it was the version that accepted
    //     every shape SILENTLY and handed a number or boolean to the caller — which is
    //     why this guard is not scoped to v1.1.
    // Coercing to [] was rejected: it silently accepts a schema-invalid credential and
    // hides a malformed issuer. MALFORMED is the fail-closed direction and matches how
    // every other structural violation is treated here.
    // Read the property ONCE. `verify(obj)` accepts a caller-supplied object, and an
    // accessor that returns a different value on each read would otherwise let the
    // validated value and the delivered value differ — the guard would check an array
    // and the caller would receive whatever the next read produced. Everything below
    // uses this snapshot, including what goes into the resolution context.
    const issuerChain: unknown = atx.issuerChain;
    if (issuerChain !== undefined && issuerChain !== null) {
      if (!Array.isArray(issuerChain)) {
        return reject(
          'MALFORMED',
          `issuerChain must be an array of strings, got ${typeof issuerChain}`,
        );
      }
      const badIndex = (issuerChain as unknown[]).findIndex((did) => typeof did !== 'string');
      if (badIndex !== -1) {
        return reject(
          'MALFORMED',
          `issuerChain[${badIndex}] must be a string, got ` +
            `${typeof (issuerChain as unknown[])[badIndex]}`,
        );
      }
    }
    const checkedChain = (issuerChain ?? undefined) as string[] | undefined;

    // Step 2: expiry.
    const expires = new Date(atx.expiresAt);
    if (Number.isNaN(expires.getTime())) {
      return reject('MALFORMED', 'expiresAt is not a valid timestamp');
    }
    if (now.getTime() > expires.getTime()) {
      return reject('EXPIRED', `expired at ${normalizeRfc3339(atx.expiresAt)}`);
    }

    // Step 3: revocation (ATX field + federated CRL).
    if (atx.revoked) {
      return reject('REVOKED', 'credential revoked field is true');
    }
    for (const entry of this.anchors.crl?.entries ?? []) {
      if (entry.agentId === atx.agentId) {
        return reject('REVOKED', `agent appears on CRL: ${entry.reason ?? ''}`);
      }
    }

    // Step 4: issuer trust.
    if (!this.anchors.trustedIssuers.includes(atx.issuerDid)) {
      return reject('UNTRUSTED_ISSUER', `issuer DID ${atx.issuerDid} is not trusted`);
    }

    // Step 5: signature verification (Ed25519 and ML-DSA-65 entries; an entry for
    // any other algorithm is skipped, see the module comment).
    // A v1.1 TBS that fails to canonicalize is a malformed credential, not a
    // verifier error: reject closed rather than throwing. A behavioralProfile the
    // TBS cannot represent is a signature failure instead, because no signature
    // covers it (atx-spec §1.3a.2 rule 1).
    let payload: Buffer;
    if (isV11) {
      try {
        payload = canonicalPayloadV11(atx);
      } catch (err) {
        if (err instanceof BehavioralProfileFormError) {
          return reject('SIGNATURE_INVALID', err.message);
        }
        return reject('MALFORMED', `v1.1 canonicalization failed: ${(err as Error).message}`);
      }
    } else {
      payload = canonicalPayload(atx);
    }
    // Key↔issuer binding: a key may verify a signature for this credential only
    // if it is controlled by one of the credential's authorities. A key whose keyId
    // is not a DID-URL (no '#') is unbound and stays eligible (back-compat).
    //
    // `issuerDid` is safe to seed from because it was checked against
    // `trustedIssuers` above. `issuerChain` is NOT, and used to be added verbatim
    // on v1.1 on the reasoning that the chain is signed — but it is signed by the
    // very signature this block is selecting a key to verify, so the chain was
    // authorizing its own signer. Measured: with two anchored keys and one trusted
    // issuer, a key belonging to an untrusted DID minted a credential under the
    // trusted issuer simply by naming its own DID in the chain — `issuerChain: []`
    // was correctly SIGNATURE_INVALID, `issuerChain: [own-did]` verified, yielding
    // attacker-chosen trustLevel, capabilities and scanSummary with
    // `signedCapabilities: true`.
    //
    // A chain entry therefore extends eligibility only when it is ITSELF a trusted
    // anchor. That keeps federation working — a genuine intermediate authority is
    // in `trustedIssuers` and stays eligible — while a DID the operator does not
    // trust gains nothing by appearing in a chain it wrote itself. An attacker whose
    // DID is already trusted could have issued directly, so this adds no path.
    const authoritySet = new Set<string>([atx.issuerDid]);
    if (isV11) {
      for (const did of checkedChain ?? []) {
        if (this.anchors.trustedIssuers.includes(did)) authoritySet.add(did);
      }
    }
    // Staged so an empty final key set can be diagnosed precisely: nothing
    // configured vs binding-excluded vs unparseable key material. All three
    // used to collapse into "signature did not verify", which reads as bad
    // signature bytes when the actual fault is anchor configuration.
    const configuredEd = this.anchors.publicKeys.filter((k) => k.algorithm === 'Ed25519');
    const eligibleEd = configuredEd.filter((k) => keyEligible(k.keyId, authoritySet));
    const edKeys = eligibleEd
      .map((k) => ed25519FromRawHex(k.publicKeyHex))
      .filter((k): k is crypto.KeyObject => k !== null);
    // Same three-stage shape for the post-quantum anchors: a PQ key is not
    // exempt from key-to-issuer binding, and an anchor-config fault must not
    // read as bad signature bytes here either.
    const configuredPq = this.anchors.publicKeys.filter((k) => k.algorithm === 'ML-DSA-65');
    const eligiblePq = configuredPq.filter((k) => keyEligible(k.keyId, authoritySet));
    const pqKeys = eligiblePq
      .map((k) => mldsa65FromRawHex(k.publicKeyHex))
      .filter((k): k is Uint8Array => k !== null);

    let edVerified = false;
    let mldsaPresent = false;

    for (const sig of atx.signatures ?? []) {
      if (sig.algorithm === 'Ed25519') {
        // An empty eligible-key set can never verify — name the configuration
        // fault instead of letting it read as bad signature bytes.
        if (edKeys.length === 0) {
          if (configuredEd.length === 0) {
            return reject('SIGNATURE_INVALID', 'no Ed25519 trust anchors configured');
          }
          if (eligibleEd.length === 0) {
            return reject(
              'SIGNATURE_INVALID',
              `key-to-issuer binding: none of the ${configuredEd.length} configured Ed25519 key(s) ` +
                `is controlled by an authority of this credential (issuer ${atx.issuerDid})`,
            );
          }
          return reject(
            'SIGNATURE_INVALID',
            'configured Ed25519 key(s) for this issuer failed to parse (expected 32-byte raw public key hex)',
          );
        }
        let sigBytes: Buffer;
        try {
          sigBytes = Buffer.from(sig.value, 'base64');
        } catch {
          return reject('SIGNATURE_INVALID', `${sigLabel(sig.keyId)} has invalid base64`);
        }
        const ok = edKeys.some((key) => {
          try {
            return crypto.verify(null, payload, key, sigBytes);
          } catch {
            return false;
          }
        });
        if (!ok) {
          return reject('SIGNATURE_INVALID', `Ed25519 ${sigLabel(sig.keyId)} did not verify`);
        }
        edVerified = true;
      } else if (sig.algorithm === 'ML-DSA-65') {
        mldsaPresent = true;
        if (pqKeys.length === 0) {
          if (configuredPq.length === 0) {
            return {
              ...reject('SIGNATURE_INVALID', 'no ML-DSA-65 trust anchors configured'),
              mldsaPresent,
            };
          }
          if (eligiblePq.length === 0) {
            return {
              ...reject(
                'SIGNATURE_INVALID',
                `key-to-issuer binding: none of the ${configuredPq.length} configured ML-DSA-65 key(s) ` +
                  `is controlled by an authority of this credential (issuer ${atx.issuerDid})`,
              ),
              mldsaPresent,
            };
          }
          return {
            ...reject(
              'SIGNATURE_INVALID',
              'configured ML-DSA-65 key(s) for this issuer failed to parse (expected 1952-byte raw public key hex)',
            ),
            mldsaPresent,
          };
        }
        let pqSigBytes: Buffer;
        try {
          pqSigBytes = Buffer.from(sig.value, 'base64');
        } catch {
          return reject('SIGNATURE_INVALID', `${sigLabel(sig.keyId)} has invalid base64`);
        }
        const pqOk = pqKeys.some((key) => {
          try {
            // Empty context, no pre-hash variant (AAP §8.2).
            return ml_dsa65.verify(key, payload, new Uint8Array(pqSigBytes));
          } catch {
            return false;
          }
        });
        if (!pqOk) {
          return {
            ...reject('SIGNATURE_INVALID', `ML-DSA-65 ${sigLabel(sig.keyId)} did not verify`),
            mldsaPresent,
          };
        }
      }
    }

    if (!edVerified) {
      // A credential declaring an ML-DSA-65 entry must also carry a verifying
      // Ed25519 entry (AAP §9.4), so an ML-DSA-only credential rejects here even
      // though its post-quantum entry verified. mldsaPresent is carried so a
      // caller can tell that case from "carried no usable signature at all".
      return { ...reject('SIGNATURE_INVALID', 'no Ed25519 signature verified'), mldsaPresent };
    }

    return {
      valid: true,
      mldsaPresent,
      context: {
        agentId: atx.agentId,
        agentDid: atx.agentDid,
        issuerDid: atx.issuerDid,
        issuerChain: checkedChain ?? [atx.issuerDid],
        trustLevel: atx.trustLevel,
        trustScore: atx.trustScore,
        capabilities: atx.capabilities ?? [],
        oasbLevel: atx.scanSummary?.oasbLevel,
        jurisdiction: atx.jurisdiction,
        signedCapabilities: isV11,
      },
    };
  }
}

function reject(rejectCategory: RejectCategory, reason: string): AtxVerificationResult {
  return { valid: false, rejectCategory, reason };
}

/** "signature <keyId>" or plain "signature" — no dangling space when keyId is absent. */
function sigLabel(keyId: string | undefined): string {
  return keyId ? `signature ${keyId}` : 'signature';
}

/**
 * Whether a key may verify a signature for an issuer in `authoritySet`. Binding
 * applies only to keys whose keyId is a DID-URL (contains '#', naming a
 * controller DID): such a key is eligible only if its controller is in the set.
 * A key without a '#' fragment (or no keyId) expresses no controller and is
 * treated as unbound (legacy single-issuer configs), so it stays eligible.
 */
function keyEligible(keyId: string | undefined, authoritySet: Set<string>): boolean {
  if (!keyId || !keyId.includes('#')) {
    return true;
  }
  return authoritySet.has(controllerDid(keyId));
}

/** The DID portion of a keyId DID-URL (everything before the first '#'). */
function controllerDid(keyId: string): string {
  const i = keyId.indexOf('#');
  return i >= 0 ? keyId.slice(0, i) : keyId;
}

/**
 * Mirror of `atx-conformance/verifiers/go/verify.go canonicalPayload()`:
 *   fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%.6f|%s|%s|%s", ...)
 * with atxVersion hardcoded to "1.0".
 */
export function canonicalPayload(atx: Atx): Buffer {
  const fields = [
    atx.agentId,
    atx.agentDid,
    atx.version,
    atx.contentHash,
    atx.buildAttestation ?? '',
    atx.issuerDid,
    String(Math.trunc(atx.trustLevel)),
    Number(atx.trustScore).toFixed(6),
    normalizeRfc3339(atx.issuedAt),
    normalizeRfc3339(atx.expiresAt),
    SUPPORTED_ATX_VERSION,
  ];
  return Buffer.from(fields.join('|'), 'utf-8');
}

/**
 * Project an ATX into the v1.1 TBS and return JCS(TBS) (RFC 8785). Unlike
 * canonicalPayload, this covers capabilities, scanSummary, issuerChain,
 * publisher, declaredPurpose, and behavioralProfile. The projection (canonical empties,
 * always-full scanSummary, %.6f string trustScore, root-first issuerChain) and
 * the canonicalizer match the Go and Python conformance verifiers exactly;
 * byte agreement is pinned by atx-conformance/jcs-vectors.
 *
 * @throws if `behavioralProfile` is present and not well formed (§1.3a.2 rule 1),
 *     or if a timestamp is invalid.
 */
export function canonicalPayloadV11(atx: Atx): Buffer {
  const scan = (atx.scanSummary ?? {}) as Record<string, unknown>;
  const tbs: Record<string, unknown> = {
    atcVersion: atx.atcVersion,
    agentId: atx.agentId,
    agentDid: atx.agentDid,
    publisher: atx.publisher ?? '',
    publisherDid: atx.publisherDid ?? '',
    version: atx.version,
    contentHash: atx.contentHash,
    buildAttestation: atx.buildAttestation ?? '',
    capabilities: atx.capabilities ?? [],
    behavioralProfile: projectBehavioralProfile(atx.behavioralProfile),
    ...declaredPurposeTbsMember(atx.declaredPurpose),
    scanSummary: {
      hma: asString(scan.hma),
      criticalFindings: asInt(scan.criticalFindings),
      highFindings: asInt(scan.highFindings),
      secretless: asString(scan.secretless),
      cryptoServe: asString(scan.cryptoServe),
      oasbLevel: asString(scan.oasbLevel),
    },
    // trustScore is the %.6f string form so trustLevel is the only JSON number.
    trustScore: Number(atx.trustScore).toFixed(6),
    trustLevel: Math.trunc(atx.trustLevel),
    issuedAt: normalizeRfc3339(atx.issuedAt),
    expiresAt: normalizeRfc3339(atx.expiresAt),
    issuerDid: atx.issuerDid,
    issuerChain: atx.issuerChain ?? [],
  };
  const canonical = canonicalize(tbs);
  if (typeof canonical !== 'string') {
    throw new Error('canonicalize returned non-string');
  }
  return Buffer.from(canonical, 'utf-8');
}

/**
 * Presence-based rule for the optional declaredPurpose member (atx-spec
 * §1.3a.2 rule 5): an absent purpose — missing, JSON null, or an empty object
 * (emptiness is a parse-level property, so `{ }` counts) — is OMITTED from the
 * TBS, keeping a no-purpose credential byte-identical to one issued before the
 * field existed. Any other present value (a populated object, or a non-object
 * an attacker appends) passes through verbatim for JCS to re-canonicalize, so
 * unsigned purpose content breaks the signature instead of riding it. Matches
 * the Go/Python reference verifiers and the Java SDK's projectDeclaredPurpose.
 */
function declaredPurposeTbsMember(dp: unknown): { declaredPurpose?: unknown } {
  if (dp === null || dp === undefined) {
    return {};
  }
  if (typeof dp === 'object' && !Array.isArray(dp) && Object.keys(dp).length === 0) {
    return {};
  }
  return { declaredPurpose: dp };
}

/** A present behavioralProfile that the v1.1 TBS cannot represent. */
class BehavioralProfileFormError extends Error {}

const BEHAVIORAL_PROFILE_MEMBERS = ['checksum', 'generatedAt', 'observationDays'];

/**
 * behavioralProfile -> null when absent, else the canonical three-field object.
 *
 * A present profile that is not well formed (atx-spec §1.3a.2 rule 1) throws.
 * Writing an unreadable member as a zero value, or dropping a member outside the
 * three, would rebuild bytes the issuer may have signed for another profile, so
 * the presented one would ride that signature. Value constraints that bind only
 * the issuer (the `sha256:` prefix, a non-negative observationDays) are not tested.
 */
function projectBehavioralProfile(
  bp: unknown,
): null | { checksum: string; generatedAt: string; observationDays: number } {
  if (bp === null || bp === undefined) {
    return null;
  }
  if (typeof bp !== 'object' || Array.isArray(bp)) {
    throw new BehavioralProfileFormError('behavioralProfile must be an object');
  }
  const names = Object.keys(bp);
  if (
    names.length !== BEHAVIORAL_PROFILE_MEMBERS.length ||
    !BEHAVIORAL_PROFILE_MEMBERS.every((name) => names.includes(name))
  ) {
    throw new BehavioralProfileFormError(
      `behavioralProfile must have exactly the members ${BEHAVIORAL_PROFILE_MEMBERS.join(', ')}`,
    );
  }
  const { checksum, generatedAt, observationDays } = bp as Record<string, unknown>;
  if (typeof checksum !== 'string') {
    throw new BehavioralProfileFormError('behavioralProfile.checksum must be a string');
  }
  const generatedAtUtc = typeof generatedAt === 'string' ? dateTimeToUtcSeconds(generatedAt) : null;
  if (generatedAtUtc === null) {
    throw new BehavioralProfileFormError(
      'behavioralProfile.generatedAt must be an RFC 3339 date-time string',
    );
  }
  if (typeof observationDays !== 'number' || !Number.isSafeInteger(observationDays)) {
    throw new BehavioralProfileFormError(
      'behavioralProfile.observationDays must be an integer of magnitude at most 9007199254740991',
    );
  }
  return { checksum, generatedAt: generatedAtUtc, observationDays };
}

/** The date-time form of atx-spec §1.3a.2 rule 1; the day is checked against the calendar after. */
const DATE_TIME_FORM =
  /^([0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9])(?:\.[0-9]+)?(?:Z|([+-])([01][0-9]|2[0-3]):([0-5][0-9]))$/;

/**
 * The instant `s` names as "YYYY-MM-DDTHH:MM:SSZ", fractional seconds dropped, or
 * null when `s` is not in the date-time form or its instant is outside the years
 * 0000 to 9999 in UTC. Unlike {@link normalizeRfc3339} it does not accept the
 * other strings `Date` can read.
 */
function dateTimeToUtcSeconds(s: string): string | null {
  const m = DATE_TIME_FORM.exec(s);
  if (m === null) return null;
  const [, local, sign, offsetHours, offsetMinutes] = m;
  const localMs = Date.parse(`${local}Z`);
  // Date rolls a day the month does not have over into the next month.
  if (Number.isNaN(localMs) || new Date(localMs).toISOString().slice(0, 19) !== local) return null;
  const offsetMs =
    sign === undefined
      ? 0
      : (sign === '-' ? -1 : 1) * (Number(offsetHours) * 60 + Number(offsetMinutes)) * 60_000;
  const utc = new Date(localMs - offsetMs).toISOString();
  // toISOString writes a year outside 0000-9999 with a sign and six digits.
  return /^[0-9]{4}-/.test(utc) ? `${utc.slice(0, 19)}Z` : null;
}

/**
 * behavioralProfile.observationDays as the credential's JSON text writes it, or
 * null when the credential has none. The text must have passed the strict parse.
 */
function observationDaysText(credentialJson: string): string | null {
  const profile = topLevelMemberSpan(credentialJson, 'behavioralProfile');
  if (profile === null) return null;
  const profileJson = credentialJson.slice(profile.start, profile.end);
  const days = topLevelMemberSpan(profileJson, 'observationDays');
  return days === null ? null : profileJson.slice(days.start, days.end);
}

function asString(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

function asInt(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : 0;
}

/** Normalize an RFC 3339 timestamp to UTC "YYYY-MM-DDTHH:MM:SSZ" (Go time.RFC3339 for UTC). */
export function normalizeRfc3339(s: string): string {
  const dt = new Date(s);
  if (Number.isNaN(dt.getTime())) {
    throw new Error(`invalid RFC 3339 timestamp: ${s}`);
  }
  return dt.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/**
 * Raw 1952-byte FIPS 204 ML-DSA-65 public key from hex, or null when the hex is
 * malformed or the wrong length. Null means "unparseable anchor", which the
 * caller reports separately from "no anchor configured".
 */
function mldsa65FromRawHex(hex: string): Uint8Array | null {
  if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== 3904) return null;
  try {
    return new Uint8Array(Buffer.from(hex, 'hex'));
  } catch {
    return null;
  }
}

/** Build a Node KeyObject from a raw 32-byte Ed25519 public key (hex). */
function ed25519FromRawHex(hex: string): crypto.KeyObject | null {
  const raw = Buffer.from(hex, 'hex');
  if (raw.length !== 32) return null;
  try {
    return crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
      format: 'der',
      type: 'spki',
    });
  } catch {
    return null;
  }
}
