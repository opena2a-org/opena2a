/**
 * Where an OS keychain is available, `opena2a enroll` keeps the machine's
 * private key there, through the same backend the login tokens use, and
 * writes it to no file. The keychain here is an in-memory stand-in: no test
 * touches the real one.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createPublicKey, verify } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const secrets = new Map<string, string>();

vi.mock('../../src/util/keychain.js', () => ({
  getKeychain: () => ({
    name: 'in-memory keychain',
    isAvailable: () => true,
    setSecret: (serverUrl: string, kind: string, value: string) => { secrets.set(`${serverUrl}:${kind}`, value); },
    getSecret: (serverUrl: string, kind: string) => secrets.get(`${serverUrl}:${kind}`) ?? null,
    deleteSecret: (serverUrl: string, kind: string) => secrets.delete(`${serverUrl}:${kind}`),
    listAccounts: () => [...secrets.keys()],
  }),
}));

import { enroll, unenroll } from '../../src/commands/enroll.js';
import { enrollmentDir, loadEnrollment, resolvePolicy } from '../../src/policy/enrollment.js';

let server: Server;
let serverUrl: string;
let home: string;
let publicKey = '';
let signedReads = 0;
let output: string[];
const savedHome = process.env.OPENA2A_HOME;
const savedToken = process.env.OPENA2A_ENROLL_TOKEN;

beforeAll(async () => {
  server = createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      res.setHeader('Content-Type', 'application/json');
      if (req.method === 'POST') {
        publicKey = JSON.parse(raw).publicKey;
        res.writeHead(201).end(JSON.stringify({ machineId: 'm-1', organizationId: 'org-1' }));
        return;
      }
      const key = createPublicKey({ key: Buffer.from(publicKey, 'base64'), format: 'der', type: 'spki' });
      const message = `${req.method}\n${req.url}\n${req.headers['x-opena2a-timestamp']}`;
      const holds = verify(null, Buffer.from(message, 'utf-8'), key, Buffer.from(String(req.headers['x-opena2a-signature']), 'base64'));
      if (!holds) {
        res.writeHead(401).end('{"error":"bad_signature"}');
        return;
      }
      signedReads += 1;
      // No policy set: the read still proves the signature made with the keychain's key.
      res.writeHead(204).end();
    });
  });
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  serverUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((closed) => server.close(() => closed()));
});

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'opena2a-enroll-kc-'));
  process.env.OPENA2A_HOME = home;
  process.env.OPENA2A_ENROLL_TOKEN = 'fixture-enrolment-token-not-a-secret';
  secrets.clear();
  signedReads = 0;
  output = [];
  vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => { output.push(args.join(' ')); });
  vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => { output.push(args.join(' ')); });
});

afterEach(() => {
  vi.restoreAllMocks();
  if (savedHome === undefined) delete process.env.OPENA2A_HOME;
  else process.env.OPENA2A_HOME = savedHome;
  if (savedToken === undefined) delete process.env.OPENA2A_ENROLL_TOKEN;
  else process.env.OPENA2A_ENROLL_TOKEN = savedToken;
  rmSync(home, { recursive: true, force: true });
});

describe('opena2a enroll with an OS keychain', () => {
  it('keeps the private key in the keychain, in no file and in no output, and signs with it', async () => {
    expect(await enroll({ server: serverUrl, ci: true })).toBe(0);

    const privateKey = secrets.get(`${serverUrl}:machine-key`);
    expect(privateKey).toBeDefined();
    expect(loadEnrollment()?.keyRef).toBe(`keychain:opena2a-cli/${serverUrl}:machine-key`);
    expect(readdirSync(enrollmentDir())).toEqual(['enrollment.json']);
    expect(readFileSync(join(enrollmentDir(), 'enrollment.json'), 'utf-8')).not.toContain(privateKey!);
    expect(output.join('\n')).toContain('Machine key:   OS keychain');
    expect(output.join('\n')).not.toContain(privateKey!);

    expect(signedReads).toBe(1);
    expect(await resolvePolicy({ directory: home })).toMatchObject({ enrolled: true, source: 'none' });
    expect(signedReads).toBe(2);
  });

  it('unenroll removes the key from the keychain', async () => {
    expect(await enroll({ server: serverUrl, ci: true })).toBe(0);
    expect(await unenroll({})).toBe(0);
    expect(secrets.size).toBe(0);
    expect(existsSync(enrollmentDir())).toBe(false);
  });
});
