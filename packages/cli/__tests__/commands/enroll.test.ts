/**
 * enroll, enroll status, unenroll and the policy precedence rule, against a
 * local stand-in for an organization's AIM server.
 *
 * The stand-in follows the contract in docs/enrollment.md: it registers the
 * public key sent at enrolment, checks the Ed25519 signature on every later
 * request against that key, and serves the policy as
 * `{ version, sha256, body }`. The enrolment token is a fixture.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { POLICY_EXIT_CODE, announcePolicy, enroll, unenroll } from '../../src/commands/enroll.js';
import { describePolicy, enrollmentDir, enrollmentPath, loadEnrollment, readEnrollment, resolvePolicy } from '../../src/policy/enrollment.js';
import { _resetKeychainForTests } from '../../src/util/keychain.js';

const FIXTURE_TOKEN = 'fixture-enrolment-token-not-a-secret';
const MACHINE_ID = 'machine-0001';

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf-8').digest('hex');

const SERVER_POLICY = JSON.stringify({ version: 1, scan: { exclude: ['vendor', 'third_party'] } });
const NEWER_POLICY = JSON.stringify({ version: 1, scan: { exclude: ['vendor'] } });

type Mode = 'ok' | 'no-policy' | 'suspended' | 'removed' | 'down' | 'error';

/** What the stand-in serves next, and what it was sent. */
const standIn = {
  mode: 'ok' as Mode,
  policyVersion: '7',
  policyBody: SERVER_POLICY,
  /** The hash the server states; null states the true hash of the body. */
  statedSha256: null as string | null,
  publicKey: null as string | null,
  enrollRequests: [] as Array<{ authorization: string | undefined; body: Record<string, unknown> }>,
  policyReads: 0,
  deletes: 0,
  badSignatures: 0,
};

function signatureHolds(req: IncomingMessage, path: string): boolean {
  if (!standIn.publicKey) return false;
  const timestamp = String(req.headers['x-opena2a-timestamp'] ?? '');
  const signature = String(req.headers['x-opena2a-signature'] ?? '');
  if (req.headers['x-opena2a-machine-id'] !== MACHINE_ID || !timestamp || !signature) return false;
  const key = createPublicKey({ key: Buffer.from(standIn.publicKey, 'base64'), format: 'der', type: 'spki' });
  return verify(null, Buffer.from(`${req.method}\n${path}\n${timestamp}`, 'utf-8'), key, Buffer.from(signature, 'base64'));
}

function answer(res: ServerResponse, status: number, body?: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(body === undefined ? undefined : JSON.stringify(body));
}

function handle(req: IncomingMessage, res: ServerResponse): void {
  const path = req.url ?? '';
  let raw = '';
  req.on('data', (chunk) => { raw += chunk; });
  req.on('end', () => {
    if (standIn.mode === 'down') {
      req.socket.destroy();
      return;
    }
    if (req.method === 'POST' && path === '/api/v1/machines/enroll') {
      const body = JSON.parse(raw) as Record<string, unknown>;
      standIn.enrollRequests.push({ authorization: req.headers.authorization, body });
      if (req.headers.authorization !== `Bearer ${FIXTURE_TOKEN}`) {
        answer(res, 401, { error: 'invalid_token', reason: 'the enrolment token is not valid' });
        return;
      }
      standIn.publicKey = String(body.publicKey);
      answer(res, 201, { machineId: MACHINE_ID, organizationId: 'org-42', organizationName: 'Example Org' });
      return;
    }
    if (path === `/api/v1/machines/${MACHINE_ID}/policy` || path === `/api/v1/machines/${MACHINE_ID}`) {
      if (!signatureHolds(req, path)) {
        standIn.badSignatures += 1;
        answer(res, 401, { error: 'bad_signature' });
        return;
      }
      if (req.method === 'DELETE') {
        standIn.deletes += 1;
        answer(res, 204);
        return;
      }
      standIn.policyReads += 1;
      if (standIn.mode === 'suspended') return answer(res, 403, { error: 'machine_suspended', reason: 'laptop reported lost' });
      if (standIn.mode === 'removed') return answer(res, 410, { error: 'machine_removed', reason: 'left the organization' });
      if (standIn.mode === 'no-policy') return answer(res, 204);
      if (standIn.mode === 'error') return answer(res, 500, { error: 'internal' });
      answer(res, 200, {
        version: standIn.policyVersion,
        sha256: standIn.statedSha256 ?? sha256(standIn.policyBody),
        body: standIn.policyBody,
      });
      return;
    }
    answer(res, 404, { error: 'not_found' });
  });
}

let server: Server;
let serverUrl: string;
let home: string;
let project: string;
let logs: string[];
let errors: string[];
const savedEnv = { ...process.env };

beforeAll(async () => {
  server = createServer(handle);
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  serverUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((closed) => server.close(() => closed()));
});

beforeEach(() => {
  const base = mkdtempSync(join(tmpdir(), 'opena2a-enroll-'));
  home = join(base, 'home');
  project = join(base, 'project');
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });
  process.env.OPENA2A_HOME = home;
  // No OS keychain is touched: the key goes to the 0600 file.
  process.env.OPENA2A_AUTH_FORCE_FILE = '1';
  process.env.OPENA2A_ENROLL_TOKEN = FIXTURE_TOKEN;
  _resetKeychainForTests();
  Object.assign(standIn, {
    mode: 'ok', policyVersion: '7', policyBody: SERVER_POLICY, statedSha256: null, publicKey: null,
    enrollRequests: [], policyReads: 0, deletes: 0, badSignatures: 0,
  });
  logs = [];
  errors = [];
  vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => { logs.push(args.join(' ')); });
  vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => { errors.push(args.join(' ')); });
});

afterEach(() => {
  vi.restoreAllMocks();
  for (const key of ['OPENA2A_HOME', 'OPENA2A_AUTH_FORCE_FILE', 'OPENA2A_ENROLL_TOKEN', 'OPENA2A_TELEMETRY']) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
  _resetKeychainForTests();
  rmSync(join(home, '..'), { recursive: true, force: true });
});

/** Everything written under the user home, as one string. */
function everythingStored(): string {
  const read = (dir: string): string =>
    readdirSync(dir, { withFileTypes: true })
      .map((entry) => (entry.isDirectory() ? read(join(dir, entry.name)) : readFileSync(join(dir, entry.name), 'utf-8')))
      .join('\n');
  return read(home);
}

async function enrolled(): Promise<void> {
  expect(await enroll({ server: serverUrl, ci: true })).toBe(0);
  logs.length = 0;
  errors.length = 0;
}

describe('opena2a enroll', () => {
  it('registers a new public key with the token from the environment and stores the enrolment', async () => {
    expect(await enroll({ server: serverUrl, ci: true, name: 'build-agent-3' })).toBe(0);

    expect(standIn.enrollRequests).toHaveLength(1);
    const sent = standIn.enrollRequests[0];
    expect(sent.authorization).toBe(`Bearer ${FIXTURE_TOKEN}`);
    // The fields docs/enrollment.md lists, and no others.
    expect(Object.keys(sent.body).sort()).toEqual(['arch', 'cliVersion', 'keyAlgorithm', 'name', 'platform', 'publicKey']);
    expect(sent.body).toMatchObject({ keyAlgorithm: 'ed25519', name: 'build-agent-3', platform: process.platform, arch: process.arch });
    expect(JSON.stringify(sent.body)).not.toContain(FIXTURE_TOKEN);

    const stored = loadEnrollment();
    expect(stored).toMatchObject({ serverUrl, organizationId: 'org-42', organizationName: 'Example Org', machineId: MACHINE_ID });
    expect(stored?.keyRef).toBe(`file:${join(enrollmentDir(), 'machine-key')}`);
    expect(logs.join('\n')).toContain(`Enrolled with ${serverUrl}.`);
    expect(logs.join('\n')).toContain(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
  });

  it('keeps the private key in a 0600 file under the user home, prints it nowhere and stores no token', async () => {
    expect(await enroll({ server: serverUrl, ci: true })).toBe(0);
    const keyFile = join(enrollmentDir(), 'machine-key');
    const privateKey = readFileSync(keyFile, 'utf-8').trim();
    expect(privateKey.length).toBeGreaterThan(40);
    if (process.platform !== 'win32') {
      expect(statSync(keyFile).mode & 0o777).toBe(0o600);
      expect(statSync(join(enrollmentDir(), 'enrollment.json')).mode & 0o777).toBe(0o600);
    }
    expect(readFileSync(join(enrollmentDir(), 'enrollment.json'), 'utf-8')).not.toContain(privateKey);
    expect([...logs, ...errors].join('\n')).not.toContain(privateKey);
    expect(everythingStored()).not.toContain(FIXTURE_TOKEN);
    expect(readdirSync(project)).toEqual([]);

    logs.length = 0;
    expect(await enroll({ action: 'status' })).toBe(0);
    expect(logs.join('\n')).not.toContain(privateKey);
  });

  it('exits 1 without a token when it cannot ask, and sends nothing', async () => {
    delete process.env.OPENA2A_ENROLL_TOKEN;
    expect(await enroll({ server: serverUrl, ci: true })).toBe(1);
    expect(errors.join('\n')).toContain('OPENA2A_ENROLL_TOKEN');
    expect(standIn.enrollRequests).toHaveLength(0);
    expect(loadEnrollment()).toBeNull();
  });

  it('exits 1 with the reason when the server refuses the token, and stores nothing', async () => {
    process.env.OPENA2A_ENROLL_TOKEN = 'another-fixture-token';
    expect(await enroll({ server: serverUrl, ci: true })).toBe(1);
    expect(errors.join('\n')).toContain('refused the enrolment: the enrolment token is not valid');
    expect(existsSync(enrollmentDir())).toBe(false);
  });

  it('refuses plain http to a host that is not this machine', async () => {
    expect(await enroll({ server: 'http://aim.example.com', ci: true })).toBe(1);
    expect(errors.join('\n')).toContain('use an https:// URL');
    expect(standIn.enrollRequests).toHaveLength(0);
  });

  it('is a no-op on a machine already enrolled with that server, and refuses another server', async () => {
    await enrolled();
    expect(await enroll({ server: serverUrl, ci: true })).toBe(0);
    expect(logs.join('\n')).toContain(`Already enrolled with ${serverUrl} as machine ${MACHINE_ID}.`);
    expect(standIn.enrollRequests).toHaveLength(1);

    expect(await enroll({ server: 'https://other.example.com', ci: true })).toBe(1);
    expect(errors.join('\n')).toContain('Run "opena2a unenroll" before enrolling with https://other.example.com');
  });
});

describe('opena2a enroll status', () => {
  it('prints server, organization, machine id, policy version and hash, and the last read', async () => {
    await enrolled();
    expect(await enroll({ action: 'status' })).toBe(0);
    const out = logs.join('\n');
    expect(out).toContain(`Server:         ${serverUrl}`);
    expect(out).toContain('Organization:   Example Org (org-42)');
    expect(out).toContain(`Machine id:     ${MACHINE_ID}`);
    expect(out).toContain('Policy version: 7');
    expect(out).toContain(`Policy hash:    sha256:${sha256(SERVER_POLICY)}`);
    expect(out).toMatch(/Last read:      \d{4}-\d{2}-\d{2}T/);
  });

  it('still shows the enrolment with telemetry off', async () => {
    await enrolled();
    process.env.OPENA2A_TELEMETRY = 'off';
    mkdirSync(join(home, '.config', 'opena2a'), { recursive: true });
    writeFileSync(join(home, '.config', 'opena2a', 'telemetry.json'), '{"enabled": false}\n');
    expect(await enroll({ action: 'status', json: true })).toBe(0);
    expect(JSON.parse(logs[0])).toMatchObject({
      enrolled: true,
      serverUrl,
      organizationId: 'org-42',
      machineId: MACHINE_ID,
      policy: { version: '7', sha256: sha256(SERVER_POLICY) },
    });
  });

  it('says so on a machine that is not enrolled', async () => {
    expect(await enroll({ action: 'status' })).toBe(0);
    expect(logs.join('\n')).toContain('Not enrolled.');
  });
});

describe('the policy precedence rule', () => {
  beforeEach(() => {
    writeFileSync(join(project, '.opena2a.yaml'), 'version: 1\nscan:\n  exclude: [from-repository]\n');
  });

  it('not enrolled: the repository file governs, and no request is made', async () => {
    const policy = await resolvePolicy({ directory: project });
    expect(policy).toMatchObject({ source: 'repository', enrolled: false });
    expect(policy.policy?.scan?.exclude).toEqual(['from-repository']);
    expect(describePolicy(policy)[0]).toMatch(/^Policy: repository file, sha256:[0-9a-f]{64}$/);
    expect(standIn.policyReads).toBe(0);
    // And a policy-reading command prints nothing about it.
    expect(await announcePolicy({ directory: project, ci: true })).toBe(0);
    expect([...logs, ...errors]).toEqual([]);
  });

  it('enrolled: the server policy governs in place of the repository file, by a signed read', async () => {
    await enrolled();
    const policy = await resolvePolicy({ directory: project });
    expect(policy).toMatchObject({ source: 'server', version: '7', sha256: sha256(SERVER_POLICY) });
    expect(policy.policy?.scan?.exclude).toEqual(['vendor', 'third_party']);
    expect(standIn.badSignatures).toBe(0);

    expect(await announcePolicy({ directory: project })).toBe(0);
    expect(logs[0]).toBe(`Policy: server ${serverUrl}, version 7, sha256:${sha256(SERVER_POLICY)}`);
  });

  it('with --json the source line goes to stderr', async () => {
    await enrolled();
    expect(await announcePolicy({ directory: project, json: true })).toBe(0);
    expect(logs).toEqual([]);
    expect(errors[0]).toContain(`Policy: server ${serverUrl}`);
  });

  it('server unreachable: the last policy fetched governs, and its age is shown', async () => {
    await enrolled();
    standIn.mode = 'down';
    const twoHours = 2 * 60 * 60 * 1000 + 5_000;
    const policy = await resolvePolicy({ directory: project, now: () => Date.now() + twoHours });
    expect(policy).toMatchObject({ source: 'server-cache', version: '7', sha256: sha256(SERVER_POLICY) });
    expect(policy.policy?.scan?.exclude).toEqual(['vendor', 'third_party']);
    expect(policy.problem).toBeUndefined();
    const lines = describePolicy(policy);
    expect(lines[0]).toContain(`Policy: last policy fetched from ${serverUrl}, read 2 hours ago (`);
    expect(lines[0]).toContain(`version 7, sha256:${sha256(SERVER_POLICY)}`);
    expect(lines[1]).toContain(`cannot reach ${serverUrl}`);

    // The cached policy is a server policy: --ci does not stop the command.
    expect(await announcePolicy({ directory: project, ci: true })).toBe(0);
    expect(logs[0]).toMatch(/^Policy: last policy fetched from .* read (less than a second|\d+ seconds?) ago/);
  });

  it('server unreachable and nothing fetched before: says so, and --ci stops the command', async () => {
    await enrolled();
    rmSync(join(enrollmentDir(), 'policy.json'));
    standIn.mode = 'down';
    const policy = await resolvePolicy({ directory: project });
    expect(policy.source).toBe('repository');
    expect(policy.problem).toContain(`No policy from ${serverUrl} is available, and none was fetched earlier`);
    expect(describePolicy(policy).join('\n')).toContain("This run is not governed by the organization's policy.");

    expect(await announcePolicy({ directory: project, ci: true })).toBe(POLICY_EXIT_CODE);
    expect(errors.join('\n')).toContain('Stopping, because --ci was given.');
    expect(await announcePolicy({ directory: project })).toBe(0);
  });

  it('a server error keeps the last policy fetched', async () => {
    await enrolled();
    standIn.mode = 'error';
    const policy = await resolvePolicy({ directory: project });
    expect(policy).toMatchObject({ source: 'server-cache', sha256: sha256(SERVER_POLICY) });
    expect(policy.serverNote).toContain('answered HTTP 500');
  });

  it('the organization has set no policy: the repository file governs, and is named', async () => {
    await enrolled();
    standIn.mode = 'no-policy';
    const policy = await resolvePolicy({ directory: project });
    expect(policy).toMatchObject({ source: 'repository', enrolled: true });
    expect(policy.problem).toBeUndefined();
    expect(describePolicy(policy).join('\n')).toMatch(/Policy: repository file, sha256:[0-9a-f]{64}\n {2}Server answer: the organization has set no policy\./);
  });

  it('planted fault: a policy whose hash does not match its body is refused, and the last good one is kept', async () => {
    await enrolled();
    // The server now serves a newer body under the hash of another document.
    standIn.policyBody = NEWER_POLICY;
    standIn.policyVersion = '8';
    standIn.statedSha256 = sha256('{"version":1}');

    const policy = await resolvePolicy({ directory: project });
    expect(policy).toMatchObject({ source: 'server-cache', version: '7', sha256: sha256(SERVER_POLICY) });
    expect(policy.policy?.scan?.exclude).toEqual(['vendor', 'third_party']);
    const lines = describePolicy(policy);
    expect(lines[0]).toContain(`Policy: last policy fetched from ${serverUrl}`);
    expect(lines[1]).toContain(
      `the policy the server sent was refused: its body hashes to sha256:${sha256(NEWER_POLICY)} but the server stated sha256:${standIn.statedSha256}`,
    );

    // The stored copy is still the good one.
    const cache = JSON.parse(readFileSync(join(enrollmentDir(), 'policy.json'), 'utf-8'));
    expect(cache).toMatchObject({ version: '7', sha256: sha256(SERVER_POLICY), body: SERVER_POLICY });
    expect(await enroll({ action: 'status' })).toBe(0);
    expect(logs.join('\n')).toContain(`Policy hash:    sha256:${sha256(SERVER_POLICY)}`);

    // Once the server states the true hash, the newer policy is taken.
    standIn.statedSha256 = null;
    expect(await resolvePolicy({ directory: project })).toMatchObject({ source: 'server', version: '8', sha256: sha256(NEWER_POLICY) });
  });

  it('a policy that matches its hash but is not a policy document is refused', async () => {
    await enrolled();
    standIn.policyBody = JSON.stringify({ version: 99 });
    const policy = await resolvePolicy({ directory: project });
    expect(policy).toMatchObject({ source: 'server-cache', sha256: sha256(SERVER_POLICY) });
    expect(policy.serverNote).toContain('not a valid policy document');
  });

  it('a cached policy edited on disk is not used', async () => {
    await enrolled();
    const cachePath = join(enrollmentDir(), 'policy.json');
    const cache = JSON.parse(readFileSync(cachePath, 'utf-8'));
    writeFileSync(cachePath, JSON.stringify({ ...cache, body: JSON.stringify({ version: 1 }) }));
    standIn.mode = 'down';
    const policy = await resolvePolicy({ directory: project });
    expect(policy.source).toBe('repository');
    expect(policy.problem).toBeDefined();
  });

  for (const [mode, state, reason] of [
    ['suspended', 'suspended', 'laptop reported lost'],
    ['removed', 'removed', 'left the organization'],
  ] as const) {
    it(`a ${state} machine is told so with the server's reason, and --ci exits non-zero`, async () => {
      await enrolled();
      standIn.mode = mode;

      expect(await announcePolicy({ directory: project, ci: true })).toBe(POLICY_EXIT_CODE);
      expect(logs.join('\n')).toContain(`Server answer: the server says this machine is ${state}: ${reason}.`);
      expect(errors.join('\n')).toContain(`This machine is ${state} at ${serverUrl}: ${reason}. Stopping, because --ci was given.`);

      logs.length = 0;
      errors.length = 0;
      // Without --ci the command goes on, under the last policy fetched.
      expect(await announcePolicy({ directory: project })).toBe(0);
      expect(logs[0]).toContain(`Policy: last policy fetched from ${serverUrl}`);
      expect(logs.join('\n')).toContain(`this machine is ${state}: ${reason}`);
    });
  }
});

/**
 * An enrolment file that is there and cannot be used. It used to read as "not
 * enrolled": the policy step printed nothing and returned 0, also with --ci,
 * and the machine ran without its organization's policy.
 */
describe('an enrolment file that cannot be read', () => {
  const FAULTS: Array<[string, () => void, RegExp]> = [
    ['cut short', () => writeFileSync(enrollmentPath(), '{"version":1,"serverUrl":"http'), /it is not a JSON object/],
    ['empty', () => writeFileSync(enrollmentPath(), ''), /it is not a JSON object/],
    ['without its machine id', () => {
      const stored = JSON.parse(readFileSync(enrollmentPath(), 'utf-8')) as Record<string, unknown>;
      delete stored.machineId;
      writeFileSync(enrollmentPath(), JSON.stringify(stored));
    }, /it lacks the server, the machine id or the key reference/],
    ['not a file that can be opened', () => {
      rmSync(enrollmentPath());
      mkdirSync(enrollmentPath());
    }, /EISDIR/],
  ];

  beforeEach(() => {
    writeFileSync(join(project, '.opena2a.yaml'), 'version: 1\nscan:\n  exclude: [from-repository]\n');
  });

  it.each(FAULTS)('%s: the policy run says so, names the repository file as the source, and --ci stops with exit 7', async (_name, plant, reason) => {
    await enrolled();
    plant();
    const reads = standIn.policyReads;

    expect(readEnrollment()).toMatchObject({ state: 'unreadable', path: enrollmentPath() });
    const policy = await resolvePolicy({ directory: project });
    expect(policy).toMatchObject({ source: 'repository', enrolled: true });
    expect(policy.problem).toMatch(/^This machine's enrolment cannot be read: .*enrollment\.json \(.*\)\. Run "opena2a unenroll", then enrol again\.$/);
    expect(policy.problem).toMatch(reason);
    const lines = describePolicy(policy);
    expect(lines[0]).toMatch(/^Policy: repository file, sha256:[0-9a-f]{64}$/);
    expect(lines[1]).toMatch(/^ {2}Enrolment: .*enrollment\.json cannot be read \(.*\)\.$/);
    expect(lines[2]).toBe("  This run is not governed by the organization's policy.");

    // Without --ci the command goes on, having said all of that first.
    expect(await announcePolicy({ directory: project })).toBe(0);
    expect(logs.slice(0, 3)).toEqual(lines);

    logs.length = 0;
    expect(await announcePolicy({ directory: project, ci: true })).toBe(POLICY_EXIT_CODE);
    expect(logs).toEqual(lines);
    expect(errors.join('\n')).toMatch(/This machine's enrolment cannot be read: .* Stopping, because --ci was given\./);
    // The server was not asked: there is no machine id to ask with.
    expect(standIn.policyReads).toBe(reads);
  });

  it('no enrolment file at all is still "not enrolled": nothing is printed and --ci does not stop', async () => {
    expect(readEnrollment()).toEqual({ state: 'none' });
    expect(await announcePolicy({ directory: project, ci: true })).toBe(0);
    expect([...logs, ...errors]).toEqual([]);
  });

  it('enroll status exits 1 with the reason and does not print "Not enrolled"', async () => {
    await enrolled();
    writeFileSync(enrollmentPath(), '{ not json');
    expect(await enroll({ action: 'status' })).toBe(1);
    expect(errors.join('\n')).toMatch(/This machine's enrolment cannot be read: .*enrollment\.json \(it is not a JSON object\)/);
    expect([...logs, ...errors].join('\n')).not.toContain('Not enrolled');

    errors.length = 0;
    expect(await enroll({ action: 'status', json: true })).toBe(1);
    expect(JSON.parse(logs[0])).toMatchObject({ error: 'enrollment_unreadable' });
  });

  it('enroll refuses to enrol over it, and sends nothing', async () => {
    await enrolled();
    writeFileSync(enrollmentPath(), '{ not json');
    expect(await enroll({ server: serverUrl, ci: true })).toBe(1);
    expect(errors.join('\n')).toContain('Run "opena2a unenroll", then enrol again.');
    expect(standIn.enrollRequests).toHaveLength(1);
  });

  it('unenroll removes it, says the server was not told, and the machine can enrol again', async () => {
    await enrolled();
    writeFileSync(enrollmentPath(), '{ not json');
    expect(await unenroll({})).toBe(0);
    expect(logs.join('\n')).toMatch(/The enrolment file could not be read \(it is not a JSON object\)\. It was removed/);
    expect(logs.join('\n')).toContain('The server could not be told and still lists this machine');
    expect(existsSync(enrollmentDir())).toBe(false);
    expect(standIn.deletes).toBe(0);

    expect(await enroll({ server: serverUrl, ci: true })).toBe(0);
    expect(loadEnrollment()?.machineId).toBe(MACHINE_ID);
  });
});

describe('opena2a unenroll', () => {
  it('tells the server with a signed request and removes the enrolment, the cached policy and the key', async () => {
    await enrolled();
    expect(await unenroll({})).toBe(0);
    expect(standIn.deletes).toBe(1);
    expect(standIn.badSignatures).toBe(0);
    expect(existsSync(enrollmentDir())).toBe(false);
    expect(logs.join('\n')).toContain(`The server was told: machine ${MACHINE_ID} is no longer registered.`);

    writeFileSync(join(project, '.opena2a.yaml'), 'version: 1\n');
    expect(await resolvePolicy({ directory: project })).toMatchObject({ source: 'repository', enrolled: false });
  });

  it('removes the local enrolment when the server cannot be told, and says the server still lists the machine', async () => {
    await enrolled();
    standIn.mode = 'down';
    expect(await unenroll({ json: true })).toBe(0);
    expect(JSON.parse(logs[0])).toMatchObject({ status: 'unenrolled', machineId: MACHINE_ID, serverNotified: false });
    expect(existsSync(enrollmentDir())).toBe(false);
  });

  it('exits 0 on a machine that is not enrolled', async () => {
    expect(await unenroll({})).toBe(0);
    expect(logs.join('\n')).toContain('Not enrolled.');
  });
});
