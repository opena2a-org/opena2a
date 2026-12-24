import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer, type Server, type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';

// The identity server commands sign in with the key in OPENA2A_INTERNAL_API_KEY
// before --api-key and before what is stored. Credentials come from these
// mocks only: the test never reads or writes a real auth file, server config,
// keychain entry or identity.

const state = vi.hoisted(() => ({
  auth: null as null | { serverUrl: string; accessToken: string; expiresAt: string },
  serverConfig: null as null | {
    serverUrl: string;
    agentId: string;
    accessToken?: string;
    apiKey?: string;
    registeredAt: string;
  },
  dataDir: '',
}));

vi.mock('../../src/util/auth.js', () => ({
  loadAuth: () => state.auth,
  saveAuth: () => {
    throw new Error('saveAuth must not run in this test');
  },
  isAuthValid: (c: { expiresAt: string }) => Date.now() < new Date(c.expiresAt).getTime() - 60_000,
}));

vi.mock('../../src/util/aim-client.js', async (importOriginal) => {
  const mod = await importOriginal<typeof import('../../src/util/aim-client.js')>();
  return {
    ...mod,
    loadServerConfig: () => state.serverConfig,
    saveServerConfig: () => {},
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
  },
}));

import { identity } from '../../src/commands/identity.js';
import { AIM_API_KEY_ENV, redactEnvApiKey } from '../../src/util/env-api-key.js';

interface FakeAim {
  url: string;
  /** The status the stub answers with; 200 unless a case sets it. */
  answerStatus: number;
  /** The body the stub answers with, as text; the usual JSON body unless a case sets it. */
  answerBody?: string;
  requests: Array<{ method: string; path: string; headers: IncomingHttpHeaders }>;
  close: () => Promise<void>;
}

/**
 * An AIM stub that records every request and answers each with one body: an
 * id, one tag and empty lists, enough for every command below to finish.
 */
async function startFakeAim(): Promise<FakeAim> {
  const requests: FakeAim['requests'] = [];
  const fake: FakeAim = {
    url: '',
    answerStatus: 200,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
  const server: Server = createServer((req, res) => {
    requests.push({ method: req.method ?? '', path: req.url ?? '', headers: req.headers });
    res.statusCode = fake.answerStatus;
    res.setHeader('Content-Type', 'application/json');
    if (fake.answerBody !== undefined) {
      res.end(fake.answerBody);
      return;
    }
    res.end(JSON.stringify({
      id: 'tag-1',
      agents: [],
      tags: [{ id: 'tag-1', key: 'environment', value: 'production' }],
      mcpServers: [],
      policies: [],
      events: [],
      total: 0,
    }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  fake.url = `http://127.0.0.1:${port}`;
  return fake;
}

const LATER = new Date(Date.now() + 3_600_000).toISOString();
// Made-up values, used only against the stub server below.
const ENV_KEY = 'FAKE-ENV-KEY-1234';

let aim: FakeAim;
let savedEnv: string | undefined;
/** Everything the command wrote to stdout and stderr. */
let output: string;

beforeEach(async () => {
  aim = await startFakeAim();
  state.auth = null;
  state.serverConfig = null;
  state.dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-identity-env-key-'));
  fs.writeFileSync(path.join(state.dataDir, 'identity.json'), '{}');
  savedEnv = process.env[AIM_API_KEY_ENV];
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
  if (savedEnv === undefined) delete process.env[AIM_API_KEY_ENV];
  else process.env[AIM_API_KEY_ENV] = savedEnv;
  await aim.close();
  fs.rmSync(state.dataDir, { recursive: true, force: true });
});

// The AIM server's API-key check reads X-API-Key, and no other header. The
// client also has X-AIM-API-Key, which that check does not read, so each case
// asserts X-API-Key by name: a key that leaves only in the other header fails.
const SERVER_READS = 'x-api-key';
const OLDER_HEADER = 'x-aim-api-key';

/** `METHOD path` of every request the stub received, in order. */
const sent = () => aim.requests.map((r) => `${r.method} ${r.path}`);

/** Every request the stub received carries `key` in X-API-Key and no bearer token. */
function expectKeyInTheHeaderTheServerReads(key: string): void {
  expect(aim.requests.length).toBeGreaterThan(0);
  for (const r of aim.requests) {
    expect(r.headers[SERVER_READS]).toBe(key);
    expect(r.headers.authorization).toBeUndefined();
  }
}

/** As above, and the key is in that header alone: X-AIM-API-Key is not sent. */
function expectKeyOnlyInTheHeaderTheServerReads(key: string): void {
  expectKeyInTheHeaderTheServerReads(key);
  for (const r of aim.requests) {
    expect(r.headers[OLDER_HEADER]).toBeUndefined();
  }
}

/**
 * `identity policy` sends a key in X-AIM-API-Key, the header its endpoint is
 * sent a typed key in (identity-policy-server.test.ts pins that). Every
 * request carries `key` there, and in no other header.
 */
function expectKeyOnlyInThePolicyHeader(key: string): void {
  expect(aim.requests.length).toBeGreaterThan(0);
  for (const r of aim.requests) {
    expect(r.headers[OLDER_HEADER]).toBe(key);
    expect(r.headers[SERVER_READS]).toBeUndefined();
    expect(r.headers.authorization).toBeUndefined();
  }
}

describe('OPENA2A_INTERNAL_API_KEY signs in every identity server command', () => {
  it('is the variable opena2a admin reads, by name', () => {
    expect(AIM_API_KEY_ENV).toBe('OPENA2A_INTERNAL_API_KEY');
  });

  it('identity list --server <url> authenticates with no --api-key and no stored credentials', async () => {
    expect(await identity({ subcommand: 'list', server: aim.url, json: true })).toBe(0);
    expect(sent()).toEqual(['GET /api/v1/agents']);
    expectKeyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity policy --server <url> authenticates', async () => {
    expect(await identity({ subcommand: 'policy', server: aim.url, json: true })).toBe(0);
    expect(sent()).toEqual(['GET /api/v1/admin/security-policies']);
    expectKeyOnlyInThePolicyHeader(ENV_KEY);
  });

  it('identity policy reads it before --api-key and before a stored login token', async () => {
    state.auth = { serverUrl: aim.url, accessToken: 'STORED-TOKEN', expiresAt: LATER };
    expect(await identity({ subcommand: 'policy', server: aim.url, apiKey: 'TYPED-KEY', json: true })).toBe(0);
    expectKeyOnlyInThePolicyHeader(ENV_KEY);
  });

  it('identity policy with --api-key typed as well says once that the variable\'s key is the one used', async () => {
    expect(await identity({ subcommand: 'policy', server: aim.url, apiKey: 'TYPED-KEY', json: true })).toBe(0);
    expect(output.split(`${AIM_API_KEY_ENV} is set`).length - 1).toBe(1);
    expect(output).toContain('--api-key is not used');
    expect(output).not.toContain(ENV_KEY);
    expect(output).not.toContain('TYPED-KEY');
  });

  it('identity policy with only the variable set, or only --api-key typed, prints no such line', async () => {
    expect(await identity({ subcommand: 'policy', server: aim.url, json: true })).toBe(0);
    process.env[AIM_API_KEY_ENV] = '   ';
    expect(await identity({ subcommand: 'policy', server: aim.url, apiKey: 'TYPED-KEY', json: true })).toBe(0);
    expect(output).not.toContain('--api-key is not used');
  });

  it('identity policy ignores a blank value and uses --api-key', async () => {
    process.env[AIM_API_KEY_ENV] = '   ';
    expect(await identity({ subcommand: 'policy', server: aim.url, apiKey: 'TYPED-KEY', json: true })).toBe(0);
    expect(sent()).toEqual(['GET /api/v1/admin/security-policies']);
    expectKeyOnlyInThePolicyHeader('TYPED-KEY');
  });

  it('identity policy with a blank value and no --api-key signs in with the stored token', async () => {
    process.env[AIM_API_KEY_ENV] = '   ';
    state.auth = { serverUrl: aim.url, accessToken: 'STORED-TOKEN', expiresAt: LATER };
    expect(await identity({ subcommand: 'policy', server: aim.url, json: true })).toBe(0);
    expect(aim.requests[0].headers.authorization).toBe('Bearer STORED-TOKEN');
    expect(aim.requests[0].headers[SERVER_READS]).toBeUndefined();
    expect(aim.requests[0].headers[OLDER_HEADER]).toBeUndefined();
  });

  it('is read before --api-key and before the stored key', async () => {
    state.serverConfig = { serverUrl: aim.url, agentId: 'agent-1', apiKey: 'STORED-KEY', registeredAt: LATER };
    expect(await identity({ subcommand: 'list', server: aim.url, apiKey: 'TYPED-KEY', json: true })).toBe(0);
    expectKeyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('is read before a stored login token, which is not sent beside it', async () => {
    state.auth = { serverUrl: aim.url, accessToken: 'STORED-TOKEN', expiresAt: LATER };
    expect(await identity({ subcommand: 'tag', args: ['list'], server: aim.url, json: true })).toBe(0);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('a blank value is ignored and --api-key is used', async () => {
    process.env[AIM_API_KEY_ENV] = '   ';
    state.serverConfig = { serverUrl: aim.url, agentId: 'agent-1', registeredAt: LATER };
    expect(await identity({ subcommand: 'list', server: aim.url, apiKey: 'TYPED-KEY', json: true })).toBe(0);
    expectKeyInTheHeaderTheServerReads('TYPED-KEY');
  });
});

// One case for each command that acts on the connected agent. The variable is
// set, no --api-key is typed and no login is stored: the only credential there
// is to send is the environment key, and every request must carry it in the
// header the server reads.
describe('the environment key leaves in X-API-Key, with the variable set and no flag', () => {
  beforeEach(() => {
    state.serverConfig = { serverUrl: aim.url, agentId: 'agent-1', registeredAt: LATER };
  });

  it('a key the server refuses is reported, with no stored token sent in its place', async () => {
    state.auth = { serverUrl: aim.url, accessToken: 'STORED-TOKEN', expiresAt: LATER };
    aim.answerStatus = 401;
    expect(await identity({ subcommand: 'suspend', json: true })).toBe(1);
    expect(sent()).toEqual(['POST /api/v1/agents/agent-1/suspend']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity tag add', async () => {
    expect(await identity({ subcommand: 'tag', args: ['add', 'team=blue'], json: true })).toBe(0);
    expect(sent()).toEqual(['GET /api/v1/tags', 'POST /api/v1/tags', 'POST /api/v1/agents/agent-1/tags']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity tag remove', async () => {
    expect(await identity({ subcommand: 'tag', args: ['remove', 'environment=production'], json: true })).toBe(0);
    expect(sent()).toEqual(['GET /api/v1/agents/agent-1/tags', 'DELETE /api/v1/agents/agent-1/tags/tag-1']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity tag list', async () => {
    expect(await identity({ subcommand: 'tag', args: ['list'], json: true })).toBe(0);
    expect(sent()).toEqual(['GET /api/v1/tags']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity mcp list', async () => {
    expect(await identity({ subcommand: 'mcp', args: ['list'], json: true })).toBe(0);
    expect(sent()).toEqual(['GET /api/v1/agents/agent-1/mcp-servers']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity mcp add', async () => {
    expect(await identity({ subcommand: 'mcp', args: ['add', 'mcp-1'], json: true })).toBe(0);
    expect(sent()).toEqual(['PUT /api/v1/agents/agent-1/mcp-servers']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity mcp remove', async () => {
    expect(await identity({ subcommand: 'mcp', args: ['remove', 'mcp-1'], json: true })).toBe(0);
    expect(sent()).toEqual(['DELETE /api/v1/agents/agent-1/mcp-servers/mcp-1']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity activity', async () => {
    expect(await identity({ subcommand: 'activity', json: true })).toBe(0);
    expect(sent()).toEqual(['GET /api/v1/agents/agent-1/activity?pageSize=10']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity suspend', async () => {
    expect(await identity({ subcommand: 'suspend', json: true })).toBe(0);
    expect(sent()).toEqual(['POST /api/v1/agents/agent-1/suspend']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity reactivate', async () => {
    expect(await identity({ subcommand: 'reactivate', json: true })).toBe(0);
    expect(sent()).toEqual(['POST /api/v1/agents/agent-1/reactivate']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });

  it('identity revoke', async () => {
    expect(await identity({ subcommand: 'revoke', ci: true, json: true })).toBe(0);
    expect(sent()).toEqual(['POST /api/v1/agents/agent-1/revoke']);
    expectKeyOnlyInTheHeaderTheServerReads(ENV_KEY);
  });
});

// A server that answers with an error and repeats the key back does not get
// the key printed: the command's whole output, stdout and stderr, is read.
describe('an AIM server answer that repeats the environment key is printed without it', () => {
  beforeEach(() => {
    state.serverConfig = { serverUrl: aim.url, agentId: 'agent-1', registeredAt: LATER };
  });

  const commands: Array<[string, Parameters<typeof identity>[0]]> = [
    ['tag list', { subcommand: 'tag', args: ['list'] }],
    ['tag add', { subcommand: 'tag', args: ['add', 'team=blue'] }],
    ['tag remove', { subcommand: 'tag', args: ['remove', 'environment=production'] }],
    ['mcp list', { subcommand: 'mcp', args: ['list'] }],
    ['activity', { subcommand: 'activity' }],
    ['suspend', { subcommand: 'suspend' }],
    ['reactivate', { subcommand: 'reactivate' }],
    ['revoke', { subcommand: 'revoke', ci: true }],
  ];

  it.each(commands)('identity %s, answered 500 with the key in a JSON error', async (_name, options) => {
    aim.answerStatus = 500;
    aim.answerBody = JSON.stringify({ error: `key ${ENV_KEY} is not valid for this agent (${ENV_KEY})` });
    expect(await identity(options)).toBe(1);
    expect(aim.requests.length).toBeGreaterThan(0);
    expect(output).toContain('key [redacted] is not valid for this agent ([redacted])');
    expect(output).not.toContain(ENV_KEY);
  });

  it.each(commands)('identity %s --json, answered 400 with the key in a plain-text body', async (_name, options) => {
    aim.answerStatus = 400;
    aim.answerBody = `bad request: X-API-Key ${ENV_KEY} refused`;
    expect(await identity({ ...options, json: true })).toBe(1);
    expect(aim.requests.length).toBeGreaterThan(0);
    expect(output).not.toContain(ENV_KEY);
  });

  it('identity policy --server <url>, answered 500 with the key in the error', async () => {
    aim.answerStatus = 500;
    aim.answerBody = JSON.stringify({ message: `no policies for key ${ENV_KEY}` });
    expect(await identity({ subcommand: 'policy', server: aim.url })).toBe(1);
    expect(output).toContain('no policies for key [redacted]');
    expect(output).not.toContain(ENV_KEY);
  });

  it('identity suspend, answered 200 with a body that is not JSON and holds the key', async () => {
    aim.answerBody = `<html>${ENV_KEY}</html>`;
    expect(await identity({ subcommand: 'suspend' })).toBe(1);
    expect(output).toContain('<html>[redacted]</html>');
    expect(output).not.toContain(ENV_KEY);
  });

  it('redactEnvApiKey replaces every occurrence, and changes nothing when the variable is unset or blank', () => {
    expect(redactEnvApiKey(`a ${ENV_KEY} b ${ENV_KEY}`)).toBe('a [redacted] b [redacted]');
    expect(redactEnvApiKey('no key here')).toBe('no key here');
    process.env[AIM_API_KEY_ENV] = '   ';
    expect(redactEnvApiKey(`a ${ENV_KEY} b`)).toBe(`a ${ENV_KEY} b`);
    delete process.env[AIM_API_KEY_ENV];
    expect(redactEnvApiKey(`a ${ENV_KEY} b`)).toBe(`a ${ENV_KEY} b`);
  });
});

// Without the variable these commands sign in as they did: with the stored
// login token, and with no API key in any header.
describe('with the variable not set, the commands sign in as before', () => {
  beforeEach(() => {
    delete process.env[AIM_API_KEY_ENV];
    state.auth = { serverUrl: aim.url, accessToken: 'STORED-TOKEN', expiresAt: LATER };
    state.serverConfig = { serverUrl: aim.url, agentId: 'agent-1', registeredAt: LATER };
  });

  it('identity suspend sends the stored token and no key', async () => {
    expect(await identity({ subcommand: 'suspend', json: true })).toBe(0);
    expect(sent()).toEqual(['POST /api/v1/agents/agent-1/suspend']);
    expect(aim.requests[0].headers.authorization).toBe('Bearer STORED-TOKEN');
    expect(aim.requests[0].headers['x-api-key']).toBeUndefined();
    expect(aim.requests[0].headers['x-aim-api-key']).toBeUndefined();
  });

  it('identity suspend sends nothing when no token is stored, whatever --api-key is typed', async () => {
    state.auth = null;
    expect(await identity({ subcommand: 'suspend', apiKey: 'TYPED-KEY', json: true })).toBe(1);
    expect(sent()).toEqual([]);
    // It says why: nothing is stored to sign in with, and how to log in.
    expect(output).toContain('Not logged in');
    expect(output).toContain('opena2a login');
    expect(output).not.toContain('TYPED-KEY');
  });

  it('a server answer is printed as the server sent it', async () => {
    aim.answerStatus = 500;
    aim.answerBody = JSON.stringify({ error: `key ${ENV_KEY} seen` });
    expect(await identity({ subcommand: 'suspend' })).toBe(1);
    expect(output).toContain(`key ${ENV_KEY} seen`);
  });

  it('identity list with --api-key and no connected agent sends nothing', async () => {
    state.auth = null;
    state.serverConfig = null;
    expect(await identity({ subcommand: 'list', server: aim.url, apiKey: 'TYPED-KEY', json: true })).toBe(0);
    expect(sent()).toEqual([]);
  });
});
