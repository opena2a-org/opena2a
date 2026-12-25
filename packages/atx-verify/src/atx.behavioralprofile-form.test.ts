/**
 * atx-spec core.md §1.3a.2 rule 1: a present `behavioralProfile` is an object of
 * exactly `checksum`, `generatedAt` and `observationDays` in the stated forms, or
 * the credential fails as SIGNATURE_INVALID.
 *
 * The projection used to write a member outside its type as a zero value and to
 * drop a member outside the three. An issuer's signature over
 * `observationDays: 0` therefore verified a credential that presented
 * `observationDays: "many"`, and an added member rode any credential unsigned.
 *
 * Every rejection below presents a credential whose signature is genuine for the
 * bytes the old projection produced, so only the form rule can reject it.
 */
import { describe, it, expect } from 'vitest';
import * as crypto from 'node:crypto';
import {
  LocalAtxVerifier,
  canonicalPayload,
  canonicalPayloadV11,
  type Atx,
  type AtxVerificationResult,
} from './atx.js';

const ISSUER = 'did:opena2a:authority:a.example';
const GENERATED_AT = '2026-05-19T00:00:00Z';

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const publicKeyHex = Buffer.from(
  (publicKey.export({ format: 'jwk' }) as { x: string }).x,
  'base64url',
).toString('hex');

const verifier = new LocalAtxVerifier({
  trustedIssuers: [ISSUER],
  publicKeys: [{ algorithm: 'Ed25519', publicKeyHex, keyId: `${ISSUER}#key-1` }],
  crl: { entries: [] },
  now: () => new Date('2026-06-01T00:00:00Z'),
});

type Profile = { checksum: string; generatedAt: string; observationDays: number };

/** The profile whose string and integer members are already the zero values. */
const ZERO: Profile = { checksum: '', generatedAt: GENERATED_AT, observationDays: 0 };

/** A credential signed over `signedProfile`. */
function signed(signedProfile: Profile | null, atcVersion: '1.0' | '1.1' = '1.1'): Atx {
  const atx: Atx = {
    atcVersion,
    agentId: 'agent-1',
    agentDid: 'did:opena2a:agent:a/agent-1',
    version: '1.0.0',
    contentHash: 'sha256:abc',
    issuerDid: ISSUER,
    issuerChain: [ISSUER],
    trustLevel: 2,
    trustScore: 0.9,
    issuedAt: '2026-01-01T00:00:00Z',
    expiresAt: '2027-01-01T00:00:00Z',
    capabilities: ['orders:read'],
    behavioralProfile: signedProfile,
    signatures: [],
  };
  const payload = atcVersion === '1.1' ? canonicalPayloadV11(atx) : canonicalPayload(atx);
  atx.signatures = [
    {
      keyId: `${ISSUER}#key-1`,
      algorithm: 'Ed25519',
      value: crypto.sign(null, payload, privateKey).toString('base64'),
    },
  ];
  return atx;
}

/** Sign over `signedProfile`, then present `presented` in its place, by both entry points. */
function present(signedProfile: Profile | null, presented: unknown): AtxVerificationResult[] {
  const atx = { ...signed(signedProfile), behavioralProfile: presented } as Atx;
  return [verifier.verify(atx), verifier.verifyCredential(JSON.stringify(atx))];
}

/** Sign over `signedProfile`, then present the profile written as `profileJson`. */
function presentText(signedProfile: Profile, profileJson: string): AtxVerificationResult {
  const { behavioralProfile: _signed, ...rest } = signed(signedProfile);
  const body = JSON.stringify(rest);
  return verifier.verifyCredential(`${body.slice(0, -1)},"behavioralProfile":${profileJson}}`);
}

function expectFormRejection(r: AtxVerificationResult, reason: string): void {
  expect(r.valid).toBe(false);
  expect(r.rejectCategory).toBe('SIGNATURE_INVALID');
  expect(r.reason).toContain('behavioralProfile');
  expect(r.reason).toContain(reason);
}

describe('behavioralProfile in the stated form', () => {
  it('verifies an unchanged profile, and an absent or null one', () => {
    for (const r of present(ZERO, ZERO)) expect(r.valid, r.reason).toBe(true);
    for (const r of present(null, null)) expect(r.valid, r.reason).toBe(true);
    for (const r of present(null, undefined)) expect(r.valid, r.reason).toBe(true);
  });

  it('still fails the signature when a well-formed value was changed after signing', () => {
    for (const changed of [
      { ...ZERO, observationDays: 1 },
      { ...ZERO, checksum: 'sha256:other' },
      { ...ZERO, generatedAt: '2026-05-19T00:00:01Z' },
      null,
    ]) {
      for (const r of present(ZERO, changed)) {
        expect(r.valid).toBe(false);
        expect(r.rejectCategory).toBe('SIGNATURE_INVALID');
        expect(r.reason).toContain('did not verify');
      }
    }
  });

  it('does not reject on the value constraints that bind only the issuer', () => {
    const profile = { checksum: 'no-prefix', generatedAt: GENERATED_AT, observationDays: -3 };
    for (const r of present(profile, profile)) expect(r.valid, r.reason).toBe(true);
  });

  it('verifies generatedAt rewritten within the same UTC second', () => {
    for (const generatedAt of [
      '2026-05-19T02:00:00.9+02:00',
      '2026-05-18T23:30:00-00:30',
      '2026-05-19T00:00:00.9999999999Z',
      '2026-05-19T00:00:00-00:00',
    ]) {
      for (const r of present(ZERO, { ...ZERO, generatedAt })) {
        expect(r.valid, `${generatedAt}: ${r.reason}`).toBe(true);
      }
    }
  });
});

describe('behavioralProfile that is not well formed', () => {
  it.each([['many'], ['0'], [null], [true], [[]], [{}], [0.5]])(
    'rejects observationDays %j on a signature over 0',
    (observationDays) => {
      for (const r of present(ZERO, { ...ZERO, observationDays })) {
        expectFormRejection(r, 'observationDays');
      }
    },
  );

  it.each([[5], [null], [false], [[]], [{}]])(
    'rejects checksum %j on a signature over the empty string',
    (checksum) => {
      for (const r of present(ZERO, { ...ZERO, checksum })) expectFormRejection(r, 'checksum');
    },
  );

  it('rejects a member outside the three, whatever its name or value', () => {
    for (const extra of [{ extra: 'x' }, { extra: null }, { '': 0 }, { constructor: 1 }]) {
      for (const r of present(ZERO, { ...ZERO, ...extra })) {
        expectFormRejection(r, 'must have exactly the members');
      }
    }
    expectFormRejection(
      presentText(
        ZERO,
        `{"checksum":"","generatedAt":"${GENERATED_AT}","observationDays":0,"__proto__":{}}`,
      ),
      'must have exactly the members',
    );
  });

  it('rejects a missing member, and one whose name differs in case', () => {
    const { checksum: _c, ...noChecksum } = ZERO;
    const { observationDays: _o, ...noDays } = ZERO;
    for (const profile of [
      noChecksum,
      noDays,
      { ...noChecksum, Checksum: '' },
      { ...noDays, observationdays: 0 },
      {},
    ]) {
      for (const r of present(ZERO, profile)) {
        expectFormRejection(r, 'must have exactly the members');
      }
    }
  });

  it.each([['x'], [''], [5], [0], [true], [false], [[]], [[ZERO]]])(
    'rejects the profile %j, which is not an object',
    (profile) => {
      for (const r of present(ZERO, profile)) expectFormRejection(r, 'must be an object');
    },
  );

  // `new Date` reads each of the strings in the first group as the signed instant.
  it.each([
    ['2026-05-19t00:00:00z'],
    ['2026-05-19 00:00:00Z'],
    ['2026-05-19'],
    ['2026-05-19T00:00Z'],
    ['2026-05-18T24:00:00Z'],
    ['Tue, 19 May 2026 00:00:00 GMT'],
    [Date.parse(GENERATED_AT)],

    [''],
    [null],
    ['not a date'],
    ['2026-05-19T00:00:60Z'],
    ['2026-05-19T00:00:00'],
    ['2026-05-19T00:00:00.Z'],
    ['2026-05-19T00:00:00+24:00'],
    [`${GENERATED_AT}\n`],
  ])('rejects generatedAt %j', (generatedAt) => {
    for (const r of present(ZERO, { ...ZERO, generatedAt })) expectFormRejection(r, 'generatedAt');
  });

  it('rejects a generatedAt that is not a day of the calendar', () => {
    const march2 = { ...ZERO, generatedAt: '2026-03-02T00:00:00Z' };
    for (const r of present(march2, { ...ZERO, generatedAt: '2026-02-30T00:00:00Z' })) {
      expectFormRejection(r, 'generatedAt');
    }
    const leapDay = { ...ZERO, generatedAt: '2024-02-29T00:00:00Z' };
    for (const r of present(leapDay, leapDay)) expect(r.valid, r.reason).toBe(true);
  });

  it('rejects a generatedAt whose UTC instant is outside the years 0000 to 9999', () => {
    for (const generatedAt of ['9999-12-31T23:59:59-01:00', '0000-01-01T00:00:00+01:00']) {
      for (const r of present(ZERO, { ...ZERO, generatedAt })) {
        expectFormRejection(r, 'generatedAt');
      }
    }
    const first = { ...ZERO, generatedAt: '0000-01-01T00:00:00Z' };
    for (const r of present(first, first)) expect(r.valid, r.reason).toBe(true);
  });

  it('decides the integer form of observationDays from the credential text', () => {
    const fourteen = { ...ZERO, observationDays: 14 };
    const text = (days: string): string =>
      `{"checksum":"","generatedAt":"${GENERATED_AT}","observationDays": ${days} }`;
    expect(presentText(fourteen, text('14')).valid).toBe(true);
    for (const days of ['14.0', '1.4e1', '14E0', '14.0000000000000000001']) {
      expectFormRejection(presentText(fourteen, text(days)), 'observationDays');
    }
    // The member is found by its decoded name, as JSON.parse reads it.
    expectFormRejection(
      presentText(fourteen, text('14.0').replace('observationDays', '\\u006fbservationDays')),
      'observationDays',
    );
  });

  it('rejects an observationDays beyond 9007199254740991', () => {
    const max = { ...ZERO, observationDays: Number.MAX_SAFE_INTEGER };
    for (const r of present(max, max)) expect(r.valid, r.reason).toBe(true);
    const text = (days: string): string =>
      `{"checksum":"","generatedAt":"${GENERATED_AT}","observationDays":${days}}`;
    // 1e999 reads as Infinity, which was projected as 0.
    for (const days of ['9007199254740992', '-9007199254740993', '1e999']) {
      expectFormRejection(presentText(ZERO, text(days)), 'observationDays');
    }
  });

  it('keeps the category of an earlier check', () => {
    const atx = { ...signed(ZERO), behavioralProfile: { ...ZERO, extra: 'x' } } as Atx;
    expect(verifier.verify({ ...atx, revoked: true }).rejectCategory).toBe('REVOKED');
    expect(verifier.verify({ ...atx, issuerDid: 'did:x:other' }).rejectCategory).toBe(
      'UNTRUSTED_ISSUER',
    );
  });

  it('makes canonicalPayloadV11 throw, so no such credential can be signed with it', () => {
    const atx = { ...signed(ZERO), behavioralProfile: { ...ZERO, extra: 'x' } } as Atx;
    expect(() => canonicalPayloadV11(atx)).toThrow('must have exactly the members');
  });

  it('leaves v1.0 as it is, whose signature never covers the profile', () => {
    const atx = { ...signed(ZERO, '1.0'), behavioralProfile: { extra: 'x' } } as unknown as Atx;
    expect(verifier.verify(atx).valid).toBe(true);
    const days = JSON.stringify({ ...atx, behavioralProfile: ZERO }).replace(
      '"observationDays":0',
      '"observationDays":0.0',
    );
    expect(days).toContain('0.0');
    expect(verifier.verifyCredential(days).valid).toBe(true);
  });
});
