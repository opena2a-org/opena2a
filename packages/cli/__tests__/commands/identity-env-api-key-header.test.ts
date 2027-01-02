import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer, type Server, type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';

// With OPENA2A_INTERNAL_API_KEY set, every `opena2a identity` subcommand that
// sends to an AIM server sends that key in X-API-Key, the header the server
// reads an API key from, beside the login token when one is stored. One case
// per command asserts that exact header on every request the command makes.
// Two requests do not carry that key. A registration with a key typed with
// --api-key (create, connect) carries the typed key in X-API-Key. The renewal
// of an expired login, which any subcommand sends first, to the server that
// issued the login, carries no key: its cases are at the end.
//
// Credentials come from these mocks and from the variable only: the test
// never reads or writes a real auth file, server config, keychain entry or
// identity, and MCP configuration is read from a temporary home and project.

interface StoredLogin { serverUrl: string; accessToken: string; expiresAt: string; refreshToken?: string }
interface StoredConnection { serverUrl: string; agentId: string; accessToken?: string; apiKey?: string; registeredAt: string }

const state = vi.hoisted(() => ({
  auth: null as null | StoredLogin,
  serverConfig: null as null | StoredConnection,
  /** What create and connect handed to saveServerConfig; nothing is written. */
  saved: [] as StoredConnection[],
  /** What a renewed login handed to saveAuth; nothing is written. */
  savedLogins: [] as StoredLogin[],
  dataDir: '',
}));

vi.mock('../../src/util/auth.js', () => ({
  loadAuth: () => state.auth,
  saveAuth: (login: StoredLogin) => {
    state.savedLogins.push(login);
    state.auth = login;
  },
  isAuthValid: (c: { expiresAt: string }) => Date.now() < new Date(c.expiresAt).getTime() - 60_000,
}));

vi.mock('../../src/util/aim-client.js', async (importOriginal) => {
  const mod = await importOriginal<typeof import('../../src/util/aim-client.js')>();
  return {
    ...mod,
    loadServerConfig: () => state.serverConfig,
    saveServerConfig: (config: StoredConnection) => {
      state.saved.push(config);
    },
  };
});

vi.mock('@opena2a/aim-core', () => ({
  AIMCore: class {
    getDataDir(): string { return state.dataDir; }
    getIdentity() {
      return { agentId: 'local-agent', agentName: 'probe-agent', publicKey: 'not-a-real-public-key', createdAt: '2026-10-13T00:00:00.000Z' };
    }
    calculateTrust() { return { score: 40, grade: 'D', factors: { secretsManaged: 0 } }; }
    readAuditLog() { return []; }
    setTrustHints() {}
    logEvent() {}
  },
}));

import { identity, IDENTITY_NEXT_STEPS } from '../../src/commands/identity.js';
import { envApiKey, AIM_API_KEY_ENV, AIM_INTERNAL_API_KEY_ENV, UnusableEnvApiKeyError } from '../../src/util/identity-auth-lookup.js';

type IdentityOptions = Parameters<typeof identity>[0];
interface RecordedRequest { method: string; path: string; headers: IncomingHttpHeaders; body: string }
interface FakeAim {
  url: string;
  requests: RecordedRequest[];
  close: () => Promise<void>;
}

/** An AIM stub that answers every route the identity subcommands send to. */
async function startFakeAim(): Promise<FakeAim> {
  const requests: RecordedRequest[] = [];
  const server: Server = createServer((req, res) => {
    const method = req.method ?? '';
    const reqPath = (req.url ?? '').split('?')[0];
    const recorded: RecordedRequest = { method, path: reqPath, headers: req.headers, body: '' };
    requests.push(recorded);
    req.setEncoding('utf8');
    req.on('data', (chunk: string) => {
      recorded.body += chunk;
    });
    res.setHeader('Content-Type', 'application/json');
    const agent = { id: 'agent-1', name: 'probe-agent', status: 'active', trustScore: 50 };
    const answers: Record<string, unknown> = {
      'GET /health': { status: 'ok' },
      'POST /api/v1/auth/refresh': { accessToken: RENEWED_TOKEN, refreshToken: 'FAKE-next-refresh-token', expiresIn: 3600 },
      'GET /api/v1/agents': { agents: [agent], total: 1 },
      'POST /api/v1/agents': { id: 'agent-new', name: 'probe-agent', status: 'pending', trustScore: 0 },
      'GET /api/v1/agents/agent-1': agent,
      'GET /api/v1/agents/agent-1/audit-logs': { logs: [], total: 0 },
      'GET /api/v1/agents/agent-1/activity': { events: [], total: 0 },
      'GET /api/v1/admin/security-policies': { policies: [] },
      'GET /api/v1/tags': { tags: [] },
      'POST /api/v1/tags': { id: 'tag-1', key: 'environment', value: 'production' },
      'GET /api/v1/agents/agent-1/tags': { tags: [{ id: 'tag-1', key: 'environment', value: 'production' }] },
      'POST /api/v1/agents/agent-1/tags': {},
      'DELETE /api/v1/agents/agent-1/tags/tag-1': {},
      'GET /api/v1/agents/agent-1/mcp-servers': { mcpServers: [] },
      'PUT /api/v1/agents/agent-1/mcp-servers': {},
      'DELETE /api/v1/agents/agent-1/mcp-servers/mcp-1': {},
      'GET /api/v1/mcp-servers': { mcpServers: [], total: 0 },
      'POST /api/v1/mcp-servers': { id: 'mcp-1', name: 'probe-mcp' },
      'POST /api/v1/agents/agent-1/suspend': {},
      'POST /api/v1/agents/agent-1/reactivate': {},
      'POST /api/v1/agents/agent-1/revoke': {},
    };
    const answer = answers[`${method} ${reqPath}`];
    // The public registration route takes only a signed-in user's access token.
    const refusedHere = reqPath === '/api/v1/public/agents/register' && !req.headers.authorization;
    if (refusedHere || (refuseSignIn && reqPath !== '/health')) {
      res.statusCode = 401;
      res.end(JSON.stringify({ error: 'Invalid API key' }));
    } else if (answer === undefined) {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'not found' }));
    } else {
      res.end(JSON.stringify(answer));
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

const ENV_KEY = 'FAKE-key-from-the-environment';
const TYPED_KEY = 'FAKE-key-typed-with-the-flag';
const STORED_KEY = 'FAKE-key-stored-with-the-connection';
const LOGIN_TOKEN = 'FAKE-login-token';
const REFRESH_TOKEN = 'FAKE-refresh-token';
const RENEWED_TOKEN = 'FAKE-renewed-login-token';
const LATER = new Date(Date.now() + 3_600_000).toISOString();
const EARLIER = new Date(Date.now() - 3_600_000).toISOString();

/** When true, the AIM stub answers 401 to every route but the health probe. */
let refuseSignIn = false;
let aim: FakeAim | undefined;
let other: FakeAim | undefined;
let tmpRoot = '';
let projectDir = '';
let stdout = '';
let stderr = '';
const savedEnv: Record<string, string | undefined> = {};

function target(): FakeAim {
  if (!aim) throw new Error('the AIM stub did not start');
  return aim;
}
function sent(): string[] {
  return target().requests.map((r) => `${r.method} ${r.path}`);
}

function connectAgent(extra: Partial<StoredConnection> = {}): void {
  state.serverConfig = { serverUrl: target().url, agentId: 'agent-1', registeredAt: '2026-10-13T00:00:00.000Z', ...extra };
}

function logIn(serverUrl: string = target().url): void {
  state.auth = { serverUrl, accessToken: LOGIN_TOKEN, expiresAt: LATER };
}

/** A login that expired an hour ago, with the refresh token that renews it. */
function expiredLogin(serverUrl: string = target().url): void {
  state.auth = { serverUrl, accessToken: LOGIN_TOKEN, expiresAt: EARLIER, refreshToken: REFRESH_TOKEN };
}

/** The renewal of an expired login: the refresh token in the body, and no credential header at all. */
function expectRenewalWithoutKey(r: RecordedRequest | undefined): void {
  expect(r && `${r.method} ${r.path}`).toBe('POST /api/v1/auth/refresh');
  expect(JSON.parse(r?.body ?? '')).toEqual({ refreshToken: REFRESH_TOKEN });
  expect(r?.headers['x-api-key'], 'refresh x-api-key').toBeUndefined();
  expect(r?.headers['x-aim-api-key'], 'refresh x-aim-api-key').toBeUndefined();
  expect(r?.headers.authorization, 'refresh authorization').toBeUndefined();
  expect(JSON.stringify(r)).not.toContain(ENV_KEY);
}

/**
 * Every request the command made carries the environment key in X-API-Key,
 * and exactly `bearer` (or no Authorization header) and exactly `aimApiKey`
 * (or no X-AIM-API-Key header) beside it.
 */
function expectEnvKeyInXApiKey(beside: { bearer?: string; aimApiKey?: string } = {}): void {
  expect(target().requests.length).toBeGreaterThan(0);
  for (const r of target().requests) {
    const where = `${r.method} ${r.path}`;
    expect(r.headers['x-api-key'], `${where} x-api-key`).toBe(ENV_KEY);
    expect(r.headers.authorization, `${where} authorization`).toBe(beside.bearer ? `Bearer ${beside.bearer}` : undefined);
    expect(r.headers['x-aim-api-key'], `${where} x-aim-api-key`).toBe(beside.aimApiKey);
  }
}

beforeEach(async () => {
  for (const name of [AIM_API_KEY_ENV, AIM_INTERNAL_API_KEY_ENV, 'HOME', 'USERPROFILE']) savedEnv[name] = process.env[name];
  delete process.env[AIM_API_KEY_ENV];
  delete process.env[AIM_INTERNAL_API_KEY_ENV];
  state.auth = null;
  state.serverConfig = null;
  state.saved = [];
  state.savedLogins = [];
  refuseSignIn = false;
  stdout = '';
  stderr = '';
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stdout += String(chunk);
    return true;
  });
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
    stderr += String(chunk);
    return true;
  });
  // A temporary home and project: `mcp attach` reads MCP configuration from
  // both, and must find the project's one server and nothing of the machine's.
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-identity-env-key-'));
  const home = path.join(tmpRoot, 'home');
  projectDir = path.join(tmpRoot, 'project');
  state.dataDir = path.join(tmpRoot, 'aim-core');
  for (const dir of [home, projectDir, state.dataDir]) fs.mkdirSync(dir);
  fs.writeFileSync(path.join(state.dataDir, 'identity.json'), '{}');
  fs.writeFileSync(
    path.join(projectDir, '.mcp.json'),
    JSON.stringify({ mcpServers: { 'probe-mcp': { command: 'node', args: ['server.js'] } } }),
  );
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  aim = await startFakeAim();
  other = await startFakeAim();
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  await aim?.close();
  await other?.close();
  aim = undefined;
  other = undefined;
  if (tmpRoot) fs.rmSync(tmpRoot, { recursive: true, force: true });
});

interface CommandCase {
  /** The command as typed. */
  command: string;
  options: () => IdentityOptions;
  /** The requests the command makes, in order. */
  requests: string[];
  /** False when the command runs without a connected agent. */
  connected?: false;
}

const COMMANDS: CommandCase[] = [
  { command: 'list', options: () => ({ subcommand: 'list', json: true }), requests: ['GET /api/v1/agents/agent-1'] },
  { command: 'show', options: () => ({ subcommand: 'show', json: true }), requests: ['GET /api/v1/agents/agent-1'] },
  {
    command: 'list --server <url> (no agent connected)',
    options: () => ({ subcommand: 'list', server: target().url, json: true }),
    requests: ['GET /api/v1/agents'],
    connected: false,
  },
  { command: 'trust', options: () => ({ subcommand: 'trust', json: true, dir: projectDir }), requests: ['GET /api/v1/agents/agent-1'] },
  { command: 'audit', options: () => ({ subcommand: 'audit', json: true, dir: projectDir }), requests: ['GET /api/v1/agents/agent-1/audit-logs'] },
  {
    command: 'create --name probe-agent --server <url>',
    options: () => ({ subcommand: 'create', name: 'probe-agent', server: target().url, json: true }),
    requests: ['GET /health', 'POST /api/v1/agents'],
    connected: false,
  },
  {
    command: 'init --name probe-agent --server <url>',
    options: () => ({ subcommand: 'init', name: 'probe-agent', server: target().url, json: true }),
    requests: ['GET /health', 'POST /api/v1/agents'],
    connected: false,
  },
  {
    command: 'policy --server <url>',
    options: () => ({ subcommand: 'policy', server: target().url, json: true }),
    requests: ['GET /api/v1/admin/security-policies'],
    connected: false,
  },
  { command: 'tag list', options: () => ({ subcommand: 'tag', args: ['list'], json: true }), requests: ['GET /api/v1/tags'] },
  {
    command: 'tag add environment=production',
    options: () => ({ subcommand: 'tag', args: ['add', 'environment=production'], json: true }),
    requests: ['GET /api/v1/tags', 'POST /api/v1/tags', 'POST /api/v1/agents/agent-1/tags'],
  },
  {
    command: 'tag remove environment=production',
    options: () => ({ subcommand: 'tag', args: ['remove', 'environment=production'], json: true }),
    requests: ['GET /api/v1/agents/agent-1/tags', 'DELETE /api/v1/agents/agent-1/tags/tag-1'],
  },
  { command: 'mcp list', options: () => ({ subcommand: 'mcp', args: ['list'], json: true }), requests: ['GET /api/v1/agents/agent-1/mcp-servers'] },
  { command: 'mcp add mcp-1', options: () => ({ subcommand: 'mcp', args: ['add', 'mcp-1'], json: true }), requests: ['PUT /api/v1/agents/agent-1/mcp-servers'] },
  {
    command: 'mcp remove mcp-1',
    options: () => ({ subcommand: 'mcp', args: ['remove', 'mcp-1'], json: true }),
    requests: ['DELETE /api/v1/agents/agent-1/mcp-servers/mcp-1'],
  },
  {
    command: 'mcp attach',
    options: () => ({ subcommand: 'mcp', args: ['attach'], dir: projectDir, json: true }),
    requests: [
      'GET /api/v1/agents/agent-1/mcp-servers',
      'GET /api/v1/mcp-servers',
      'POST /api/v1/mcp-servers',
      'PUT /api/v1/agents/agent-1/mcp-servers',
    ],
  },
  { command: 'activity', options: () => ({ subcommand: 'activity', json: true }), requests: ['GET /api/v1/agents/agent-1/activity'] },
  { command: 'suspend', options: () => ({ subcommand: 'suspend', json: true }), requests: ['POST /api/v1/agents/agent-1/suspend'] },
  { command: 'reactivate', options: () => ({ subcommand: 'reactivate', json: true }), requests: ['POST /api/v1/agents/agent-1/reactivate'] },
  { command: 'revoke --ci', options: () => ({ subcommand: 'revoke', ci: true, json: true }), requests: ['POST /api/v1/agents/agent-1/revoke'] },
];

describe('with OPENA2A_INTERNAL_API_KEY set and no --api-key, each command sends the key in X-API-Key', () => {
  it.each(COMMANDS)('identity $command', async (c) => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    if (c.connected !== false) connectAgent();

    const code = await identity(c.options());

    expect(stderr).toBe('');
    expect(code).toBe(0);
    expect(sent()).toEqual(c.requests);
    expectEnvKeyInXApiKey();
    expect(other?.requests).toEqual([]);
    expect(stdout).not.toContain(ENV_KEY);
    // What a command saves is what it saved before: the variable's key is not in it.
    expect(JSON.stringify(state.saved)).not.toContain(ENV_KEY);
  });
});

describe('with the variable set, a login stored for the server is still sent, beside the key', () => {
  it.each(COMMANDS)('identity $command', async (c) => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    logIn();
    if (c.connected !== false) connectAgent();

    const code = await identity(c.options());

    expect(stderr).toBe('');
    expect(code).toBe(0);
    expect(sent()).toEqual(c.requests);
    expectEnvKeyInXApiKey({ bearer: LOGIN_TOKEN });
  });

  it('a login stored for another server is not sent with the key', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    logIn(other?.url);
    connectAgent();

    expect(await identity({ subcommand: 'suspend', json: true })).toBe(0);

    expect(sent()).toEqual(['POST /api/v1/agents/agent-1/suspend']);
    expectEnvKeyInXApiKey();
    expect(other?.requests).toEqual([]);
  });
});

describe('with the variable set, X-API-Key carries its key and a typed or stored key stays where it was sent before', () => {
  it('identity policy --server <url> --api-key <key> keeps the login token and the typed key in X-AIM-API-Key', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    logIn();

    expect(await identity({ subcommand: 'policy', server: target().url, apiKey: TYPED_KEY, json: true })).toBe(0);

    expect(sent()).toEqual(['GET /api/v1/admin/security-policies']);
    expectEnvKeyInXApiKey({ bearer: LOGIN_TOKEN, aimApiKey: TYPED_KEY });
  });

  it('identity show sends the variable\'s key in X-API-Key, not the key stored with the connection', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    connectAgent({ apiKey: STORED_KEY });

    expect(await identity({ subcommand: 'show', json: true })).toBe(0);

    expect(sent()).toEqual(['GET /api/v1/agents/agent-1']);
    expectEnvKeyInXApiKey({ aimApiKey: STORED_KEY });
  });

  it('identity trust sends the variable\'s key in X-API-Key, not the key typed with --api-key', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    connectAgent();

    expect(await identity({ subcommand: 'trust', apiKey: TYPED_KEY, json: true, dir: projectDir })).toBe(0);

    expect(sent()).toEqual(['GET /api/v1/agents/agent-1']);
    expectEnvKeyInXApiKey({ aimApiKey: TYPED_KEY });
  });

  it('identity create --server <url> --api-key <key> registers with the typed key, the one it saves, not the variable\'s key', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;

    expect(await identity({ subcommand: 'create', name: 'probe-agent', server: target().url, apiKey: TYPED_KEY, json: true })).toBe(0);

    expect(sent()).toEqual(['GET /health', 'POST /api/v1/agents']);
    const [health, register] = target().requests;
    expect(health.headers['x-api-key']).toBe(ENV_KEY);
    expect(register.headers['x-api-key']).toBe(TYPED_KEY);
    expect(register.headers.authorization).toBeUndefined();
    expect(state.saved.map((c) => [c.agentId, c.apiKey])).toEqual([['agent-new', TYPED_KEY]]);
  });

  it('identity create --server <url> without --api-key registers with the variable\'s key, not the key stored with the connection', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    connectAgent({ apiKey: STORED_KEY });

    expect(await identity({ subcommand: 'create', name: 'probe-agent', server: target().url, json: true })).toBe(0);

    expect(sent()).toEqual(['GET /health', 'POST /api/v1/agents']);
    expectEnvKeyInXApiKey({ aimApiKey: STORED_KEY });
  });

  it('identity connect <url> --api-key <key> registers with the typed key, the one it saves, not the variable\'s key', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;

    expect(await identity({ subcommand: 'connect', args: [target().url], apiKey: TYPED_KEY, json: true })).toBe(0);

    expect(sent()).toEqual(['GET /health', 'POST /api/v1/agents']);
    const [health, register] = target().requests;
    expect(health.headers['x-api-key']).toBe(ENV_KEY);
    expect(register.headers['x-api-key']).toBe(TYPED_KEY);
    expect(register.headers.authorization).toBeUndefined();
    expect(state.saved.map((c) => [c.agentId, c.apiKey])).toEqual([['agent-new', TYPED_KEY]]);
  });

  it('identity connect <url> without --api-key still asks for it and sends nothing', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;

    expect(await identity({ subcommand: 'connect', args: [target().url], json: true })).toBe(1);

    expect(sent()).toEqual([]);
    expect(stderr).toContain('Missing required option: --api-key <key>');
  });
});

describe('with the variable unset or blank, each command signs in as before', () => {
  it.each([undefined, '', '   '])('variable %j: identity tag list sends the login token and no API key header', async (value) => {
    if (value !== undefined) process.env[AIM_API_KEY_ENV] = value;
    logIn();
    connectAgent();

    expect(await identity({ subcommand: 'tag', args: ['list'], json: true })).toBe(0);

    expect(sent()).toEqual(['GET /api/v1/tags']);
    const [request] = target().requests;
    expect(request.headers.authorization).toBe(`Bearer ${LOGIN_TOKEN}`);
    expect(request.headers['x-api-key']).toBeUndefined();
    expect(request.headers['x-aim-api-key']).toBeUndefined();
  });

  it('identity suspend without a login sends nothing and exits 1', async () => {
    connectAgent();

    expect(await identity({ subcommand: 'suspend', json: true })).toBe(1);

    expect(sent()).toEqual([]);
    expect(stderr).toContain('Not logged in');
  });

  it('identity list --server <url> without a login or a connected agent sends nothing', async () => {
    expect(await identity({ subcommand: 'list', server: target().url, json: true })).toBe(0);

    expect(sent()).toEqual([]);
  });

  it('identity create --server <url> without a login or a key sends nothing and exits 1', async () => {
    expect(await identity({ subcommand: 'create', name: 'probe-agent', server: target().url, json: true })).toBe(1);

    expect(sent()).toEqual([]);
    expect(stderr).toContain('Not logged in');
  });

  it('identity create --server <url> --api-key <key> registers at /api/v1/agents with the typed key in X-API-Key', async () => {
    expect(await identity({ subcommand: 'create', name: 'probe-agent', server: target().url, apiKey: TYPED_KEY, json: true })).toBe(0);

    expect(stderr).toBe('');
    expect(sent()).toEqual(['GET /health', 'POST /api/v1/agents']);
    const register = target().requests[1];
    expect(register.headers['x-api-key']).toBe(TYPED_KEY);
    expect(register.headers.authorization).toBeUndefined();
    expect(JSON.parse(register.body)).toMatchObject({ name: 'probe-agent', displayName: 'probe-agent', agentType: 'custom' });
    expect(JSON.parse(stdout).server.id).toBe('agent-new');
    expect(state.saved.map((c) => [c.agentId, c.apiKey])).toEqual([['agent-new', TYPED_KEY]]);
  });

  it('identity create --server <url> without --api-key registers with the key stored for that server', async () => {
    connectAgent({ apiKey: STORED_KEY });

    expect(await identity({ subcommand: 'create', name: 'probe-agent', server: target().url, json: true })).toBe(0);

    expect(sent()).toEqual(['GET /health', 'POST /api/v1/agents']);
    expect(target().requests[1].headers['x-api-key']).toBe(STORED_KEY);
  });

  it('identity connect <url> --api-key <key> registers at /api/v1/agents with the typed key in X-API-Key and saves the new agent\'s ID', async () => {
    expect(await identity({ subcommand: 'connect', args: [target().url], apiKey: TYPED_KEY, json: true })).toBe(0);

    expect(stderr).toBe('');
    expect(sent()).toEqual(['GET /health', 'POST /api/v1/agents']);
    const register = target().requests[1];
    expect(register.headers['x-api-key']).toBe(TYPED_KEY);
    expect(register.headers['x-aim-api-key']).toBeUndefined();
    expect(register.headers.authorization).toBeUndefined();
    expect(JSON.parse(stdout).serverAgentId).toBe('agent-new');
    expect(state.saved.map((c) => [c.agentId, c.apiKey])).toEqual([['agent-new', TYPED_KEY]]);
  });

  it('identity policy --server <url> --api-key <key> sends the typed key in X-AIM-API-Key, without the login token', async () => {
    logIn();

    expect(await identity({ subcommand: 'policy', server: target().url, apiKey: TYPED_KEY, json: true })).toBe(0);

    const [request] = target().requests;
    expect(request.headers['x-aim-api-key']).toBe(TYPED_KEY);
    expect(request.headers['x-api-key']).toBeUndefined();
    expect(request.headers.authorization).toBeUndefined();
  });

  it('identity policy --server <url> without a login or a key sends nothing and exits 1', async () => {
    expect(await identity({ subcommand: 'policy', server: target().url, json: true })).toBe(1);

    expect(sent()).toEqual([]);
    expect(stderr).toContain('Not logged in');
  });

  it('identity show sends the key stored with the connection in X-API-Key and X-AIM-API-Key', async () => {
    connectAgent({ apiKey: STORED_KEY });

    expect(await identity({ subcommand: 'show', json: true })).toBe(0);

    const [request] = target().requests;
    expect(request.headers['x-api-key']).toBe(STORED_KEY);
    expect(request.headers['x-aim-api-key']).toBe(STORED_KEY);
    expect(request.headers.authorization).toBeUndefined();
  });
});

describe('a value that cannot be a header value is refused before anything is sent', () => {
  const UNUSABLE = ['FAKE-key\r\nX-Injected: 1', 'FAKE key with spaces', 'FAKE-key\u00e9'];
  const SENDING: Array<{ command: string; options: () => IdentityOptions }> = [
    { command: 'suspend', options: () => ({ subcommand: 'suspend', json: true }) },
    { command: 'show', options: () => ({ subcommand: 'show', json: true }) },
    { command: 'policy --server <url>', options: () => ({ subcommand: 'policy', server: target().url, json: true }) },
    {
      command: 'create --name probe-agent --server <url>',
      options: () => ({ subcommand: 'create', name: 'probe-agent', server: target().url, json: true }),
    },
    {
      command: 'connect <url> --api-key <key>',
      options: () => ({ subcommand: 'connect', args: [target().url], apiKey: TYPED_KEY, json: true }),
    },
  ];

  for (const value of UNUSABLE) {
    it.each(SENDING)(`with the variable set to ${JSON.stringify(value)}, identity $command exits 1, sends nothing and does not print the value`, async (c) => {
      process.env[AIM_API_KEY_ENV] = value;
      logIn();
      connectAgent();

      expect(await identity(c.options())).toBe(1);

      expect(sent()).toEqual([]);
      expect(stderr).toContain(`${AIM_API_KEY_ENV} cannot be sent`);
      expect(stderr + stdout).not.toContain(value);
      expect(stderr + stdout).not.toContain('X-Injected');
    });
  }

  it('a subcommand that sends to no server does not read the variable', async () => {
    process.env[AIM_API_KEY_ENV] = UNUSABLE[0];

    expect(await identity({ subcommand: 'disconnect', json: true })).toBe(0);

    expect(stderr).not.toContain(AIM_API_KEY_ENV);
    expect(sent()).toEqual([]);
  });

  // An expired login is renewed before any subcommand runs. That renewal is a
  // request to an AIM server too, and the first one: the value is refused
  // before it, so the login is neither renewed nor saved.
  for (const value of UNUSABLE) {
    it.each(SENDING)(`with an expired login to renew and the variable set to ${JSON.stringify(value)}, identity $command exits 1 and sends nothing, the renewal included`, async (c) => {
      process.env[AIM_API_KEY_ENV] = value;
      expiredLogin();
      connectAgent();

      expect(await identity(c.options())).toBe(1);

      expect(sent()).toEqual([]);
      expect(state.savedLogins).toEqual([]);
      expect(stderr).toContain(`${AIM_API_KEY_ENV} cannot be sent`);
      expect(stderr + stdout).not.toContain(value);
      expect(stderr + stdout).not.toContain('X-Injected');
    });
  }

  it('with an expired login to renew at another server, the value is refused before that renewal too', async () => {
    process.env[AIM_API_KEY_ENV] = UNUSABLE[0];
    expiredLogin(other?.url);
    connectAgent();

    expect(await identity({ subcommand: 'suspend', json: true })).toBe(1);

    expect(sent()).toEqual([]);
    expect(other?.requests).toEqual([]);
    expect(state.savedLogins).toEqual([]);
    expect(stderr).toContain(`${AIM_API_KEY_ENV} cannot be sent`);
  });

  it('a subcommand that sends to no server is refused as well when it would renew an expired login', async () => {
    process.env[AIM_API_KEY_ENV] = UNUSABLE[0];
    expiredLogin();

    expect(await identity({ subcommand: 'disconnect', json: true })).toBe(1);

    expect(sent()).toEqual([]);
    expect(state.savedLogins).toEqual([]);
    expect(stderr).toContain(`${AIM_API_KEY_ENV} cannot be sent`);
  });

  it('an expired login without a refresh token sends no renewal, so a subcommand that sends to no server still does not read the variable', async () => {
    process.env[AIM_API_KEY_ENV] = UNUSABLE[0];
    state.auth = { serverUrl: target().url, accessToken: LOGIN_TOKEN, expiresAt: EARLIER };

    expect(await identity({ subcommand: 'disconnect', json: true })).toBe(0);

    expect(stderr).not.toContain(AIM_API_KEY_ENV);
    expect(sent()).toEqual([]);
  });
});

describe('an expired login is renewed first, without the key, and the command\'s own requests carry the key', () => {
  it.each(COMMANDS)('identity $command', async (c) => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    expiredLogin();
    if (c.connected !== false) connectAgent();

    const code = await identity(c.options());

    expect(stderr).toBe('');
    expect(code).toBe(0);
    // The renewal comes first and carries the refresh token alone.
    const [renewal, ...own] = target().requests;
    expectRenewalWithoutKey(renewal);
    expect(state.savedLogins.map((l) => l.accessToken)).toEqual([RENEWED_TOKEN]);
    // Every request of the command itself carries the key, beside the renewed login.
    expect(own.map((r) => `${r.method} ${r.path}`)).toEqual(c.requests);
    for (const r of own) {
      const where = `${r.method} ${r.path}`;
      expect(r.headers['x-api-key'], `${where} x-api-key`).toBe(ENV_KEY);
      expect(r.headers.authorization, `${where} authorization`).toBe(`Bearer ${RENEWED_TOKEN}`);
      expect(r.headers['x-aim-api-key'], `${where} x-aim-api-key`).toBeUndefined();
    }
    expect(other?.requests).toEqual([]);
  });

  it('identity connect <url> --api-key <key> renews the login without the key, then sends its own requests', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    expiredLogin();

    expect(await identity({ subcommand: 'connect', args: [target().url], apiKey: TYPED_KEY, json: true })).toBe(0);

    const [renewal, ...own] = target().requests;
    expectRenewalWithoutKey(renewal);
    // The health check carries the variable's key, the registration the typed one.
    expect(own.map((r) => [`${r.method} ${r.path}`, r.headers['x-api-key']])).toEqual([
      ['GET /health', ENV_KEY],
      ['POST /api/v1/agents', TYPED_KEY],
    ]);
  });

  it('a login issued by another server is renewed there without the key: the key goes only to the server the command acts on', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    expiredLogin(other?.url);
    connectAgent();

    expect(await identity({ subcommand: 'suspend', json: true })).toBe(0);

    expect(other?.requests.length).toBe(1);
    expectRenewalWithoutKey(other?.requests[0]);
    expect(sent()).toEqual(['POST /api/v1/agents/agent-1/suspend']);
    expectEnvKeyInXApiKey();
  });

  it('a subcommand that sends nothing of its own renews the login without the key', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    expiredLogin();

    expect(await identity({ subcommand: 'disconnect', json: true })).toBe(0);

    expect(target().requests.length).toBe(1);
    expectRenewalWithoutKey(target().requests[0]);
  });

  it('with the variable unset, the renewal and the command are sent as before', async () => {
    expiredLogin();
    connectAgent();

    expect(await identity({ subcommand: 'suspend', json: true })).toBe(0);

    const [renewal, own] = target().requests;
    expectRenewalWithoutKey(renewal);
    expect(sent()).toEqual(['POST /api/v1/auth/refresh', 'POST /api/v1/agents/agent-1/suspend']);
    expect(own.headers.authorization).toBe(`Bearer ${RENEWED_TOKEN}`);
    expect(own.headers['x-api-key']).toBeUndefined();
    expect(own.headers['x-aim-api-key']).toBeUndefined();
  });
});

describe('a 401 names what to check', () => {
  it('names the variable first when it is set, and does not print its key', async () => {
    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    refuseSignIn = true;
    connectAgent();

    expect(await identity({ subcommand: 'suspend' })).toBe(1);

    expect(sent()).toEqual(['POST /api/v1/agents/agent-1/suspend']);
    expectEnvKeyInXApiKey();
    expect(stderr).toContain(`Authentication failed. Check the key in ${AIM_API_KEY_ENV}, or your --api-key, or reconnect:`);
    expect(stderr + stdout).not.toContain(ENV_KEY);
  });

  it('names --api-key alone, as before, when the variable is unset', async () => {
    refuseSignIn = true;
    logIn();
    connectAgent();

    expect(await identity({ subcommand: 'suspend' })).toBe(1);

    expect(stderr).toContain('Authentication failed. Check your --api-key, or reconnect:');
    expect(stderr).not.toContain(AIM_API_KEY_ENV);
  });
});

describe('envApiKey', () => {
  it('returns the key without the blanks around it', () => {
    process.env[AIM_API_KEY_ENV] = `  ${ENV_KEY}\n`;
    expect(envApiKey()).toBe(ENV_KEY);
  });

  it('returns no key for an unset or blank variable', () => {
    expect(envApiKey()).toBeUndefined();
    process.env[AIM_API_KEY_ENV] = ' \t ';
    expect(envApiKey()).toBeUndefined();
  });

  it('throws, without the value in the message, for a value with a line break, a space or a non-ASCII character', () => {
    for (const value of ['a\rb', 'a\nb', 'a b', 'a\tb', 'cl\u00e9']) {
      process.env[AIM_API_KEY_ENV] = value;
      let thrown: unknown;
      try {
        envApiKey();
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(UnusableEnvApiKeyError);
      expect((thrown as Error).message).toContain(AIM_API_KEY_ENV);
      expect((thrown as Error).message).not.toContain(value);
    }
  });

  it('prefers AIM_API_KEY over OPENA2A_INTERNAL_API_KEY and falls back to OPENA2A_INTERNAL_API_KEY', () => {
    process.env[AIM_INTERNAL_API_KEY_ENV] = 'internal-fallback-key';
    expect(envApiKey()).toBe('internal-fallback-key');

    process.env[AIM_API_KEY_ENV] = ENV_KEY;
    expect(envApiKey()).toBe(ENV_KEY);
  });
});

describe('the usage names the variable and the header', () => {
  it('identity with no subcommand prints both', async () => {
    expect(await identity({ subcommand: '' })).toBe(1);

    expect(stderr).toContain(AIM_API_KEY_ENV);
    expect(stderr).toContain('X-API-Key');
  });

  it('says the request that renews an expired login does not carry the key', async () => {
    expect(await identity({ subcommand: '' })).toBe(1);

    expect(stderr).toContain('The request that renews an expired login does not carry it.');
  });

  it('uses AIM_API_KEY and never expands it into --api-key in printed next steps', async () => {
    expect(AIM_API_KEY_ENV).toBe('AIM_API_KEY');
    for (const cmd of Object.values(IDENTITY_NEXT_STEPS)) {
      expect(cmd).not.toMatch(/--api-key/);
    }

    await identity({ subcommand: 'create', name: 'probe-agent', server: target().url });
    expect(stderr).toContain('AIM_API_KEY');
    expect(stderr).not.toMatch(/--api-key\s+[^\n]*AIM_API_KEY/);
  });
});
