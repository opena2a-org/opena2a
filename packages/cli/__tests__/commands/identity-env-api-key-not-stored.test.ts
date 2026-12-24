import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer, type Server, type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';

// A credential from the environment is never persisted. Each command that
// saves the agent connection runs here against a temporary config folder
// (OPENA2A_HOME), with the real saveServerConfig, and every file the command
// left in that folder is read back: none may hold the value of
// OPENA2A_INTERNAL_API_KEY. The login store and aim-core are mocks, so the
// test reads and writes no real auth file, keychain entry or identity.

const state = vi.hoisted(() => ({
  auth: null as null | { serverUrl: string; accessToken: string; expiresAt: string },
  dataDir: '',
  authSaves: [] as unknown[],
}));

vi.mock('../../src/util/auth.js', () => ({
  loadAuth: () => state.auth,
  saveAuth: (creds: unknown) => {
    state.authSaves.push(creds);
    return 'file';
  },
  isAuthValid: (c: { expiresAt: string }) => Date.now() < new Date(c.expiresAt).getTime() - 60_000,
}));

vi.mock('@opena2a/aim-core', () => ({
  AIMCore: class {
    getDataDir(): string { return state.dataDir; }
    getIdentity() {
      return { agentId: 'local-agent', agentName: 'probe-agent', publicKey: 'not-a-real-public-key', createdAt: '2026-10-13T00:00:00.000Z' };
    }
    logEvent() {}
  },
}));

import { identity } from '../../src/commands/identity.js';
import { saveServerConfig } from '../../src/util/aim-client.js';
import { AIM_API_KEY_ENV } from '../../src/util/env-api-key.js';
import { authFor, storableApiKey, apiKeyFromEnvOrFlag } from '../../src/util/identity-auth-lookup.js';
import { buildChildEnv } from '../../src/util/child-env.js';
import { CHILD_ENV_CONTRACTS, childEnv } from '../../src/adapters/registry.js';

const SRC = path.resolve(__dirname, '..', '..', 'src');

interface FakeAim {
  url: string;
  requests: Array<{ method: string; path: string; headers: IncomingHttpHeaders }>;
  close: () => Promise<void>;
}

/** An AIM stub that records every request and registers every agent as `agent-9`. */
async function startFakeAim(): Promise<FakeAim> {
  const requests: FakeAim['requests'] = [];
  const server: Server = createServer((req, res) => {
    requests.push({ method: req.method ?? '', path: req.url ?? '', headers: req.headers });
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ status: 'ok', agentId: 'agent-9', name: 'probe-agent', trustScore: 50 }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

/** Every file under `dir`, at any depth. */
function filesUnder(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? filesUnder(full) : [full];
  });
}

const LATER = new Date(Date.now() + 3_600_000).toISOString();
// Made-up values, used only against the stub server and the temporary folder below.
const ENV_KEY = 'FAKE-ENV-KEY-NOT-TO-BE-STORED';
const TYPED_KEY = 'FAKE-TYPED-KEY-1234';

let aim: FakeAim;
let home: string;
let output: string;
const savedEnv: Record<string, string | undefined> = {};

/** The agent connection the command saved in the temporary config folder. */
function savedConnection(): Record<string, unknown> {
  const file = path.join(home, 'aim-core', 'identities', 'server.json');
  return JSON.parse(fs.readFileSync(file, 'utf-8')) as Record<string, unknown>;
}

/** No file in the temporary config folder, and nothing printed or saved as a login, holds `secret`. */
function expectNowhereStored(secret: string): void {
  const files = filesUnder(home);
  expect(files.length).toBeGreaterThan(0);
  for (const file of files) {
    expect(fs.readFileSync(file, 'utf-8'), file).not.toContain(secret);
  }
  expect(JSON.stringify(state.authSaves)).not.toContain(secret);
  expect(output).not.toContain(secret);
}

beforeEach(async () => {
  aim = await startFakeAim();
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-env-key-not-stored-'));
  state.auth = null;
  state.authSaves = [];
  state.dataDir = path.join(home, 'aim-core');
  fs.mkdirSync(state.dataDir, { recursive: true });
  fs.writeFileSync(path.join(state.dataDir, 'identity.json'), '{}');
  for (const name of ['OPENA2A_HOME', AIM_API_KEY_ENV]) savedEnv[name] = process.env[name];
  process.env.OPENA2A_HOME = home;
  process.env[AIM_API_KEY_ENV] = ENV_KEY;
  output = '';
  const capture = (chunk: string | Uint8Array): boolean => {
    output += String(chunk);
    return true;
  };
  vi.spyOn(process.stdout, 'write').mockImplementation(capture);
  vi.spyOn(process.stderr, 'write').mockImplementation(capture);
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  await aim.close();
  fs.rmSync(home, { recursive: true, force: true });
});

describe('a key from OPENA2A_INTERNAL_API_KEY is never written to the stored config', () => {
  it('identity create <name> --server <url> saves the connection without the key', async () => {
    expect(await identity({ subcommand: 'create', args: ['probe-agent'], server: aim.url, json: true })).toBe(0);

    expect(aim.requests.map((r) => `${r.method} ${r.path}`)).toContain('POST /api/v1/public/agents/register');
    expect(savedConnection()).toMatchObject({ serverUrl: aim.url, agentId: 'agent-9' });
    expect(savedConnection()).not.toHaveProperty('apiKey');
    expectNowhereStored(ENV_KEY);
  });

  it('identity init <name> --server <url> saves the connection without the key', async () => {
    expect(await identity({ subcommand: 'init', args: ['probe-agent'], server: aim.url, json: true })).toBe(0);

    expect(savedConnection()).toMatchObject({ serverUrl: aim.url, agentId: 'agent-9' });
    expect(savedConnection()).not.toHaveProperty('apiKey');
    expectNowhereStored(ENV_KEY);
  });

  it('identity connect <url> saves the connection without the key', async () => {
    expect(await identity({ subcommand: 'connect', args: [aim.url], json: true })).toBe(0);
    // No --api-key was typed, so there is nothing to say about one.
    expect(output).not.toContain('--api-key is not used');

    expect(aim.requests.map((r) => `${r.method} ${r.path}`)).toContain('POST /api/v1/public/agents/register');
    expect(savedConnection()).toMatchObject({ serverUrl: aim.url, agentId: 'agent-9' });
    expect(savedConnection()).not.toHaveProperty('apiKey');
    expectNowhereStored(ENV_KEY);
  });

  it('identity create with --api-key typed as well stores neither key: the environment key is the one used', async () => {
    expect(await identity({ subcommand: 'create', args: ['probe-agent'], server: aim.url, apiKey: TYPED_KEY, json: true })).toBe(0);

    expect(savedConnection()).not.toHaveProperty('apiKey');
    expectNowhereStored(ENV_KEY);
    expectNowhereStored(TYPED_KEY);
    // Which of the two keys is used is said once, by the variable's name.
    expect(output.split(`${AIM_API_KEY_ENV} is set`).length - 1).toBe(1);
    expect(output).toContain('--api-key is not used');
  });

  it('identity connect with --api-key typed as well stores neither key: the environment key is the one used', async () => {
    expect(await identity({ subcommand: 'connect', args: [aim.url], apiKey: TYPED_KEY, json: true })).toBe(0);

    expect(savedConnection()).not.toHaveProperty('apiKey');
    expectNowhereStored(ENV_KEY);
    expectNowhereStored(TYPED_KEY);
    // The same line as for create, once: the variable's key is the one used.
    expect(output.split(`${AIM_API_KEY_ENV} is set`).length - 1).toBe(1);
    expect(output).toContain('--api-key is not used');
    // The key that registered the agent is the environment's, in the header
    // the public registration endpoint is sent a typed key in; the typed key
    // left in no header of any request.
    const register = aim.requests.find((r) => r.path === '/api/v1/public/agents/register');
    expect(register?.headers['x-aim-api-key']).toBe(ENV_KEY);
    expect(JSON.stringify(aim.requests.map((r) => r.headers))).not.toContain(TYPED_KEY);
  });

  it('identity create with a login for the server registers with the environment key and stores no key', async () => {
    state.auth = { serverUrl: aim.url, accessToken: 'STORED-TOKEN', expiresAt: LATER };

    expect(await identity({ subcommand: 'create', args: ['probe-agent'], json: true })).toBe(0);

    expect(savedConnection()).toMatchObject({ serverUrl: aim.url, agentId: 'agent-9' });
    expect(savedConnection()).not.toHaveProperty('apiKey');
    expectNowhereStored(ENV_KEY);
  });
});

describe('where a key came from is kept beside the key', () => {
  it('authFor names the environment as the source, before --api-key and before the stored key', () => {
    saveServerConfig({ serverUrl: aim.url, agentId: 'agent-1', apiKey: 'FAKE-STORED-KEY-1234', registeredAt: LATER });

    expect(authFor(aim.url, { apiKey: TYPED_KEY })).toMatchObject({ apiKey: ENV_KEY, apiKeySource: 'env' });
    delete process.env[AIM_API_KEY_ENV];
    expect(authFor(aim.url, { apiKey: TYPED_KEY })).toMatchObject({ apiKey: TYPED_KEY, apiKeySource: 'flag' });
    expect(authFor(aim.url)).toMatchObject({ apiKey: 'FAKE-STORED-KEY-1234', apiKeySource: 'stored' });
  });

  it('apiKeyFromEnvOrFlag names the environment before --api-key', () => {
    expect(apiKeyFromEnvOrFlag(TYPED_KEY)).toEqual({ apiKey: ENV_KEY, apiKeySource: 'env' });
    delete process.env[AIM_API_KEY_ENV];
    expect(apiKeyFromEnvOrFlag(TYPED_KEY)).toEqual({ apiKey: TYPED_KEY, apiKeySource: 'flag' });
    expect(apiKeyFromEnvOrFlag(undefined)).toEqual({});
  });

  it('storableApiKey gives a typed or stored key, and never one from the environment or of no known source', () => {
    expect(storableApiKey({ apiKey: TYPED_KEY, apiKeySource: 'flag' })).toBe(TYPED_KEY);
    expect(storableApiKey({ apiKey: TYPED_KEY, apiKeySource: 'stored' })).toBe(TYPED_KEY);
    expect(storableApiKey({ apiKey: ENV_KEY, apiKeySource: 'env' })).toBeUndefined();
    expect(storableApiKey({ apiKey: TYPED_KEY })).toBeUndefined();
    expect(storableApiKey({})).toBeUndefined();
  });

  it('the source decides, not the value: a stored key equal to the environment key stays stored', () => {
    // The environment holds ENV_KEY, and the same value was typed or stored
    // earlier. It is storable, and saving the connection again keeps it.
    const kept = storableApiKey({ apiKey: ENV_KEY, apiKeySource: 'stored' });
    expect(kept).toBe(ENV_KEY);
    expect(storableApiKey({ apiKey: ENV_KEY, apiKeySource: 'flag' })).toBe(ENV_KEY);

    const connection = { serverUrl: aim.url, agentId: 'agent-1', apiKey: kept, registeredAt: LATER };
    saveServerConfig(connection);

    expect(savedConnection()).toMatchObject({ serverUrl: aim.url, agentId: 'agent-1', apiKey: ENV_KEY });
    // The caller's object is as it was.
    expect(connection.apiKey).toBe(ENV_KEY);
  });

  it('a connection saved with the environment key as its source holds no key', () => {
    const connection = {
      serverUrl: aim.url,
      agentId: 'agent-1',
      apiKey: storableApiKey(authFor(aim.url, { apiKey: TYPED_KEY })),
      registeredAt: LATER,
    };
    saveServerConfig(connection);

    expect(savedConnection()).toMatchObject({ serverUrl: aim.url, agentId: 'agent-1' });
    expect(savedConnection()).not.toHaveProperty('apiKey');
    expectNowhereStored(ENV_KEY);
    expectNowhereStored(TYPED_KEY);
  });
});

// StorableApiKey is a compile-time brand, and a cast would get past it. The
// cast is written once, in storableApiKey, which looks at the key's source.
// Every source file is read here, so a second cast anywhere fails this test.
describe('a key becomes storable in one place only', () => {
  const sourceFiles = filesUnder(SRC).filter((file) => /\.(ts|tsx|mts|cts)$/.test(file));
  const castsIn = (file: string): number =>
    (fs.readFileSync(file, 'utf-8').match(/\bas\s+StorableApiKey\b|<\s*StorableApiKey\s*>/g) ?? []).length;

  it('the only cast to StorableApiKey under src/ is the one in storableApiKey', () => {
    expect(sourceFiles.length).toBeGreaterThan(50);
    const withCast = sourceFiles
      .filter((file) => castsIn(file) > 0)
      .map((file) => `${path.relative(SRC, file).split(path.sep).join('/')}: ${castsIn(file)}`);
    expect(withCast).toEqual(['util/identity-auth-lookup.ts: 1']);
  });

  it('the type and the function that makes it do not import each other in a circle', () => {
    // identity-auth-lookup.ts imports the type from aim-client.ts; aim-client.ts
    // imports nothing from identity-auth-lookup.ts, and env-api-key.ts imports nothing.
    const importsOf = (file: string): string[] =>
      [...fs.readFileSync(path.join(SRC, 'util', file), 'utf-8').matchAll(/^import\s[^;]*?from\s+'([^']+)'/gm)].map((m) => m[1]);
    expect(importsOf('identity-auth-lookup.ts')).toContain('./aim-client.js');
    expect(importsOf('aim-client.ts')).not.toContain('./identity-auth-lookup.js');
    expect(importsOf('aim-client.ts')).toContain('./env-api-key.js');
    expect(importsOf('env-api-key.ts')).toEqual([]);
  });

  it('every saveServerConfig call that passes a key takes it from storableApiKey', () => {
    // A call that writes `apiKey` builds its object with storableApiKey; the
    // others (opena2a setup) save a login token and name no API key at all.
    const callers = sourceFiles.filter((file) => /\bsaveServerConfig\(/.test(fs.readFileSync(file, 'utf-8')));
    const keyed = callers.filter((file) => {
      const text = fs.readFileSync(file, 'utf-8');
      return /ServerConfigToSave\s*=\s*\{[^}]*\bapiKey\b/.test(text) || /saveServerConfig\(\{[^}]*\bapiKey\b/.test(text);
    });
    expect(keyed.map((file) => path.relative(SRC, file).split(path.sep).join('/'))).toEqual(['commands/identity.ts']);
    const identitySource = fs.readFileSync(path.join(SRC, 'commands', 'identity.ts'), 'utf-8');
    const written = identitySource.match(/ServerConfigToSave\s*=\s*\{[^}]*\}/g) ?? [];
    expect(written.length).toBe(2);
    for (const literal of written) {
      expect(literal).toMatch(/apiKey:\s*storableApiKey\(/);
    }
  });
});

// The environment a started program gets. An identity command starts none;
// for the programs other commands start, buildChildEnv keeps the variable out
// by its name, and the one binary given the parent environment whole is
// secretless-ai, the credential broker.
describe('which started programs receive OPENA2A_INTERNAL_API_KEY', () => {
  const parent = (extra: Record<string, string> = {}): NodeJS.ProcessEnv => ({
    PATH: '/usr/bin',
    HOME: home,
    OPENA2A_HOME: home,
    [AIM_API_KEY_ENV]: ENV_KEY,
    ...extra,
  });
  const holdsKey = (env: NodeJS.ProcessEnv): boolean =>
    Object.keys(env).some((name) => name.toUpperCase() === AIM_API_KEY_ENV) || Object.values(env).includes(ENV_KEY);

  it('identity starts no program', () => {
    const identitySource = fs.readFileSync(path.join(SRC, 'commands', 'identity.ts'), 'utf-8');
    expect(identitySource).not.toMatch(/child_process|\bspawn(Sync)?\(|\bexec(File)?(Sync)?\(/);
  });

  it('buildChildEnv leaves it out of the base environment', () => {
    const env = buildChildEnv({}, parent());
    expect(env.PATH).toBe('/usr/bin');
    expect(holdsKey(env)).toBe(false);
  });

  it('buildChildEnv leaves it out when a caller allows the OPENA2A_ prefix', () => {
    const env = buildChildEnv({ allowPrefixes: ['OPENA2A_'] }, parent());
    expect(env.OPENA2A_HOME).toBe(home);
    expect(holdsKey(env)).toBe(false);
  });

  it('buildChildEnv leaves it out when OPENA2A_CHILD_ENV_ALLOW widens by prefix', () => {
    const env = buildChildEnv({}, parent({ OPENA2A_CHILD_ENV_ALLOW: 'OPENA2A_*,OPENA2A_INTERNAL*' }));
    expect(holdsKey(env)).toBe(false);
  });

  it('passes it on only when OPENA2A_CHILD_ENV_ALLOW names it exactly', () => {
    const env = buildChildEnv({}, parent({ OPENA2A_CHILD_ENV_ALLOW: AIM_API_KEY_ENV }));
    expect(env[AIM_API_KEY_ENV]).toBe(ENV_KEY);
  });

  it('no declared child except secretless-ai receives it', () => {
    const inherits = Object.keys(CHILD_ENV_CONTRACTS).filter((binary) => CHILD_ENV_CONTRACTS[binary].envInherit);
    expect(inherits).toEqual(['secretless-ai']);

    const filtered = Object.keys(CHILD_ENV_CONTRACTS).filter((binary) => !CHILD_ENV_CONTRACTS[binary].envInherit);
    expect(filtered.sort()).toEqual(['ai-trust', 'claude', 'cryptoserve', 'docker', 'hackmyagent']);
    for (const binary of filtered) {
      // childEnv reads process.env, where beforeEach put the key.
      expect(process.env[AIM_API_KEY_ENV]).toBe(ENV_KEY);
      expect(holdsKey(childEnv(binary)), binary).toBe(false);
      for (const exact of CHILD_ENV_CONTRACTS[binary].envAllow ?? []) {
        expect(exact.toUpperCase(), binary).not.toBe(AIM_API_KEY_ENV);
      }
    }
  });
});

describe('with the variable not set, a key typed with --api-key is stored as before', () => {
  beforeEach(() => {
    delete process.env[AIM_API_KEY_ENV];
  });

  it('identity create <name> --server <url> --api-key <key>', async () => {
    expect(await identity({ subcommand: 'create', args: ['probe-agent'], server: aim.url, apiKey: TYPED_KEY, json: true })).toBe(0);
    expect(output).not.toContain(AIM_API_KEY_ENV);

    expect(savedConnection()).toMatchObject({ serverUrl: aim.url, agentId: 'agent-9', apiKey: TYPED_KEY });
  });

  it('identity connect <url> --api-key <key>', async () => {
    expect(await identity({ subcommand: 'connect', args: [aim.url], apiKey: TYPED_KEY, json: true })).toBe(0);

    expect(savedConnection()).toMatchObject({ serverUrl: aim.url, agentId: 'agent-9', apiKey: TYPED_KEY });
  });
});
