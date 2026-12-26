import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

// `opena2a identity create --type <type>` records an agent type for the
// identity. The option did not exist: Commander accepted the unknown flag and
// no type was stored or sent. The type is one of the ten of AIP section 3.4.
// It is kept in agent-type.json beside identity.json, bound to the agent ID,
// and it is sent as agentType when the identity is registered on a server.
//
// The identity store is a directory of this test's own (OPENA2A_HOME). No
// login is stored and the server connection is never written: what create
// hands to saveServerConfig is kept in memory. The one server is a stub on a
// loopback port, and the API key is a made-up string.

const state = vi.hoisted(() => ({ saved: [] as unknown[] }));

vi.mock('../../src/util/auth.js', () => ({
  loadAuth: () => null,
  saveAuth: () => {
    throw new Error('saveAuth must not run in this test');
  },
  isAuthValid: () => false,
}));

vi.mock('../../src/util/aim-client.js', async (importOriginal) => {
  const mod = await importOriginal<typeof import('../../src/util/aim-client.js')>();
  return {
    ...mod,
    loadServerConfig: () => null,
    saveServerConfig: (config: unknown) => {
      state.saved.push(config);
    },
  };
});

import { identity } from '../../src/commands/identity.js';
import { AGENT_TYPES, readAgentType, writeAgentType } from '../../src/identity/agent-type.js';

type IdentityOptions = Parameters<typeof identity>[0];

describe('identity create --type', () => {
  let home: string;
  let stdout: string;
  let stderr: string;
  let savedHome: string | undefined;
  let savedEnvKey: string | undefined;

  async function run(options: IdentityOptions): Promise<{ code: number; out: string; err: string }> {
    stdout = '';
    stderr = '';
    const code = await identity(options);
    return { code, out: stdout, err: stderr };
  }

  const dataDir = (): string => path.join(home, 'aim-core');
  const identityFile = (): string => path.join(dataDir(), 'identity.json');
  const typeFile = (): string => path.join(dataDir(), 'agent-type.json');
  const storedAgentId = (): string => (JSON.parse(fs.readFileSync(identityFile(), 'utf-8')) as { agentId: string }).agentId;

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-create-type-home-'));
    savedHome = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = home;
    savedEnvKey = process.env.OPENA2A_INTERNAL_API_KEY;
    delete process.env.OPENA2A_INTERNAL_API_KEY;
    state.saved.length = 0;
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
  });

  afterEach(() => {
    vi.restoreAllMocks();
    if (savedHome === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = savedHome;
    if (savedEnvKey === undefined) delete process.env.OPENA2A_INTERNAL_API_KEY;
    else process.env.OPENA2A_INTERNAL_API_KEY = savedEnvKey;
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('records the type for the new identity, and create, list and the store all show it', async () => {
    const created = await run({ subcommand: 'create', name: 'deploy-agent', type: 'custom', format: 'json' });
    expect(created.code).toBe(0);
    const doc = JSON.parse(created.out);
    expect(doc).toMatchObject({ agentName: 'deploy-agent', agentType: 'custom', created: true });

    expect(JSON.parse(fs.readFileSync(typeFile(), 'utf-8'))).toEqual({ agentId: doc.agentId, agentType: 'custom' });
    if (process.platform !== 'win32') {
      expect(fs.statSync(typeFile()).mode & 0o777).toBe(0o600);
    }
    expect(fs.readdirSync(dataDir()).filter((name) => name.includes('.tmp.'))).toEqual([]);

    const listed = await run({ subcommand: 'list', format: 'json' });
    expect(JSON.parse(listed.out)).toMatchObject({ agentId: doc.agentId, agentType: 'custom' });

    const text = await run({ subcommand: 'list' });
    expect(text.out).toMatch(/^ {2}Type: {8}custom$/m);
  });

  it('prints the type in the text output of create', async () => {
    const created = await run({ subcommand: 'create', name: 'deploy-agent', type: 'mcp-server' });
    expect(created.code).toBe(0);
    expect(created.out).toContain('Identity created');
    expect(created.out).toMatch(/^ {2}Type: {8}mcp-server$/m);
  });

  it('takes each type of AIP section 3.4', async () => {
    expect([...AGENT_TYPES]).toEqual([
      'claude', 'gpt', 'gemini', 'langchain', 'crewai', 'autogen', 'semantic-kernel', 'mcp-server', 'a2a-agent', 'custom',
    ]);
    for (const type of AGENT_TYPES) {
      fs.rmSync(dataDir(), { recursive: true, force: true });
      const created = await run({ subcommand: 'create', name: 'deploy-agent', type, format: 'json' });
      expect(created.code, type).toBe(0);
      expect(JSON.parse(created.out).agentType).toBe(type);
    }
  });

  for (const type of ['robot', 'Custom', '', 'custom ', '../custom']) {
    it(`refuses --type ${JSON.stringify(type)} with exit 1 and creates nothing`, async () => {
      const created = await run({ subcommand: 'create', name: 'deploy-agent', type });
      expect(created.code).toBe(1);
      expect(created.err).toContain('Invalid --type value:');
      expect(created.err).toContain(`Valid values: ${AGENT_TYPES.join(', ')}`);
      expect(created.out).toBe('');
      expect(fs.existsSync(identityFile())).toBe(false);
      expect(fs.existsSync(typeFile())).toBe(false);
    });
  }

  it('stores no type without --type, as before', async () => {
    const created = await run({ subcommand: 'create', name: 'deploy-agent', format: 'json' });
    expect(created.code).toBe(0);
    expect(JSON.parse(created.out)).not.toHaveProperty('agentType');
    expect(fs.existsSync(typeFile())).toBe(false);

    const listed = await run({ subcommand: 'list', format: 'json' });
    expect(JSON.parse(listed.out)).not.toHaveProperty('agentType');
  });

  it('records the type for an identity that exists without one, and keeps the identity', async () => {
    expect((await run({ subcommand: 'create', name: 'deploy-agent' })).code).toBe(0);
    const keyFile = fs.readFileSync(identityFile(), 'utf-8');

    const again = await run({ subcommand: 'create', name: 'deploy-agent', type: 'langchain', format: 'json' });
    expect(again.code).toBe(0);
    expect(JSON.parse(again.out)).toMatchObject({ agentType: 'langchain', created: false });
    expect(fs.readFileSync(identityFile(), 'utf-8')).toBe(keyFile);
    expect(readAgentType(dataDir(), storedAgentId())).toBe('langchain');
  });

  it('exits 0 when the same type is given again', async () => {
    expect((await run({ subcommand: 'create', name: 'deploy-agent', type: 'custom' })).code).toBe(0);
    const again = await run({ subcommand: 'create', name: 'deploy-agent', type: 'custom', format: 'json' });
    expect(again.code).toBe(0);
    expect(JSON.parse(again.out)).toMatchObject({ agentType: 'custom', created: false });
  });

  it('exits 1 when the identity already has another type, and keeps that type', async () => {
    expect((await run({ subcommand: 'create', name: 'deploy-agent', type: 'custom' })).code).toBe(0);

    const other = await run({ subcommand: 'create', name: 'deploy-agent', type: 'claude' });
    expect(other.code).toBe(1);
    expect(other.err).toContain('The identity that already exists has the type custom; --type claude was not applied.');
    expect(other.out).toBe('');
    expect(readAgentType(dataDir(), storedAgentId())).toBe('custom');

    // Without --type the stored type is shown, not changed.
    const plain = await run({ subcommand: 'create', name: 'deploy-agent', format: 'json' });
    expect(plain.code).toBe(0);
    expect(JSON.parse(plain.out)).toMatchObject({ agentType: 'custom', created: false });
  });

  it('never reads a type recorded for another identity as the type of this one', async () => {
    fs.mkdirSync(dataDir(), { recursive: true });
    writeAgentType(dataDir(), 'aim_another-identity', 'gemini');

    const created = await run({ subcommand: 'create', name: 'deploy-agent', format: 'json' });
    expect(created.code).toBe(0);
    expect(JSON.parse(created.out)).not.toHaveProperty('agentType');
    expect(readAgentType(dataDir(), storedAgentId())).toBeUndefined();

    // A record with a value outside the vocabulary is not a type either.
    fs.writeFileSync(typeFile(), JSON.stringify({ agentId: storedAgentId(), agentType: 'robot' }), 'utf-8');
    expect(readAgentType(dataDir(), storedAgentId())).toBeUndefined();
  });

  describe('with --server', () => {
    const TYPED_KEY = 'FAKE-typed-api-key-for-tests';
    let server: Server;
    let url: string;
    let requests: Array<{ method: string; path: string; body: string }>;

    beforeEach(async () => {
      requests = [];
      server = createServer((req, res) => {
        const recorded = { method: req.method ?? '', path: (req.url ?? '').split('?')[0], body: '' };
        requests.push(recorded);
        req.setEncoding('utf8');
        req.on('data', (chunk: string) => {
          recorded.body += chunk;
        });
        req.on('end', () => {
          res.setHeader('Content-Type', 'application/json');
          if (recorded.path === '/health') res.end(JSON.stringify({ status: 'ok' }));
          else res.end(JSON.stringify({ agentId: 'agent-public', name: 'deploy-agent', status: 'pending', trustScore: 0 }));
        });
      });
      await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
      url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    });

    afterEach(async () => {
      await new Promise<void>((closed) => server.close(() => closed()));
    });

    const registrations = (): Array<Record<string, unknown>> =>
      requests.filter((r) => r.method === 'POST').map((r) => JSON.parse(r.body) as Record<string, unknown>);

    it('sends the type as agentType in the registration and records it for the local identity', async () => {
      const created = await run({ subcommand: 'create', name: 'deploy-agent', type: 'crewai', server: url, apiKey: TYPED_KEY, json: true });
      expect(created.code, created.err).toBe(0);

      expect(registrations()).toEqual([expect.objectContaining({ name: 'deploy-agent', agentType: 'crewai' })]);
      const doc = JSON.parse(created.out);
      expect(doc.server).toMatchObject({ id: 'agent-public', agentType: 'crewai' });
      expect(doc.local).toMatchObject({ agentName: 'deploy-agent', agentType: 'crewai' });
      expect(readAgentType(dataDir(), storedAgentId())).toBe('crewai');
    });

    it('sends custom without --type, as before, and records no local type', async () => {
      const created = await run({ subcommand: 'create', name: 'deploy-agent', server: url, apiKey: TYPED_KEY, json: true });
      expect(created.code, created.err).toBe(0);

      expect(registrations()).toEqual([expect.objectContaining({ name: 'deploy-agent', agentType: 'custom' })]);
      const doc = JSON.parse(created.out);
      expect(doc.server).not.toHaveProperty('agentType');
      expect(doc.local).not.toHaveProperty('agentType');
      expect(fs.existsSync(typeFile())).toBe(false);
    });

    it('sends nothing for a type outside the vocabulary', async () => {
      const created = await run({ subcommand: 'create', name: 'deploy-agent', type: 'robot', server: url, apiKey: TYPED_KEY, json: true });
      expect(created.code).toBe(1);
      expect(requests).toEqual([]);
      expect(state.saved).toEqual([]);
    });

    it('sends nothing when the local identity already has another type', async () => {
      expect((await run({ subcommand: 'create', name: 'deploy-agent', type: 'custom' })).code).toBe(0);

      const other = await run({ subcommand: 'create', name: 'deploy-agent', type: 'gpt', server: url, apiKey: TYPED_KEY, json: true });
      expect(other.code).toBe(1);
      expect(other.err).toContain('The identity that already exists has the type custom; --type gpt was not applied.');
      expect(requests).toEqual([]);
      expect(state.saved).toEqual([]);
    });
  });
});
