/**
 * `opena2a login --json` without --ci (issue #418): stdout must parse as one
 * JSON value. The device-code flow used to print an `awaiting_approval`
 * object and then the outcome, two documents that no JSON parser reads as
 * one. The code to approve now goes to stderr and stdout carries only the
 * outcome.
 *
 * The AIM server is a loopback stand-in that grants the token on the second
 * poll, with a short interval so the test does not wait. HOME is a tmp dir and
 * OPENA2A_AUTH_FORCE_FILE keeps tokens off the real keychain. PATH points at an
 * empty dir so the best-effort browser opener finds no `open`/`xdg-open`.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';

let server: http.Server;
let serverUrl: string;
let polls = 0;
let TMP_HOME: string;

function send(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

beforeAll(async () => {
  server = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      if (req.url === '/health') return send(res, 200, { status: 'ok' });
      if (req.url === '/api/v1/oauth/device/code') {
        return send(res, 200, {
          deviceCode: 'dev-code',
          userCode: 'ABCD-EFGH',
          verificationUri: `${serverUrl}/device`,
          verificationUriComplete: `${serverUrl}/device?code=ABCD-EFGH`,
          expiresIn: 30,
          interval: 0.01,
        });
      }
      if (req.url === '/api/v1/oauth/device/token') {
        polls += 1;
        if (polls < 2) return send(res, 400, { error: 'authorization_pending' });
        return send(res, 200, {
          accessToken: 'access-token',
          refreshToken: 'refresh-token',
          tokenType: 'Bearer',
          expiresIn: 3600,
        });
      }
      return send(res, 404, { error: 'not_found' });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  serverUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise((r) => server.close(r));
});

beforeEach(() => {
  polls = 0;
  TMP_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-login-json-'));
  const emptyBin = path.join(TMP_HOME, 'bin');
  fs.mkdirSync(emptyBin);
  vi.stubEnv('HOME', TMP_HOME);
  vi.stubEnv('PATH', emptyBin);
  vi.stubEnv('OPENA2A_AUTH_FORCE_FILE', '1');
  for (const name of ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy']) {
    vi.stubEnv(name, '');
  }
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  fs.rmSync(TMP_HOME, { recursive: true, force: true });
});

async function freshLogin() {
  vi.resetModules();
  const { resetEnvProxy } = await import('../../src/util/env-proxy.js');
  resetEnvProxy();
  return (await import('../../src/commands/login.js')).login;
}

describe('login --json (device flow)', () => {
  it('prints exactly one JSON value on stdout', async () => {
    const login = await freshLogin();
    const out: string[] = [];
    const err: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...a) => { out.push(a.join(' ')); });
    vi.spyOn(console, 'error').mockImplementation((...a) => { err.push(a.join(' ')); });

    const code = await login({ server: serverUrl, json: true });

    expect(code).toBe(0);
    const stdout = out.join('\n');
    const parsed = JSON.parse(stdout);
    expect(parsed).toMatchObject({ status: 'authenticated', serverUrl, tokenStorage: 'file' });
    expect(stdout).not.toContain('awaiting_approval');
  });

  it('still shows the code to approve, on stderr', async () => {
    const login = await freshLogin();
    const err: string[] = [];
    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation((...a) => { err.push(a.join(' ')); });

    await login({ server: serverUrl, json: true });

    const progress = err.map((line) => { try { return JSON.parse(line); } catch { return null; } })
      .find((v) => v && v.status === 'awaiting_approval');
    expect(progress).toMatchObject({
      userCode: 'ABCD-EFGH',
      verificationUriComplete: `${serverUrl}/device?code=ABCD-EFGH`,
    });
  });

  it('format=json behaves the same as --json', async () => {
    const login = await freshLogin();
    const out: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...a) => { out.push(a.join(' ')); });
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const code = await login({ server: serverUrl, format: 'json' });

    expect(code).toBe(0);
    expect(JSON.parse(out.join('\n')).status).toBe('authenticated');
  });
});
