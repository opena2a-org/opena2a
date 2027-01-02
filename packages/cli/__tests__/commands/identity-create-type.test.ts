import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

// `opena2a identity create --type <type>` records an agent type for the
// identity. The option did not exist: Commander accepted the unknown flag and
// no type was stored or sent. The type is one of the ten of AIP section 3.4.
// aim-core stores it in identity.json, as agentType, and it is sent as
// agentType when the identity is registered on a server.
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
import { AGENT_TYPES } from '../../src/identity/agent-type.js';

type IdentityOptions = Parameters<typeof identity>[0];

describe('identity create --type', () => {
  let home: string;
  let stdout: string;
  let stderr: string;
  let savedHome: string | undefined;
  let savedEnvKey: string | undefined;
  let savedAimKey: string | undefined;

  async function run(options: IdentityOptions): Promise<{ code: number; out: string; err: string }> {
    stdout = '';
    stderr = '';
    const code = await identity(options);
    return { code, out: stdout, err: stderr };
  }

  const dataDir = (): string => path.join(home, 'aim-core');
  const identityFile = (): string => path.join(dataDir(), 'identity.json');
  const stored = (): Record<string, unknown> => JSON.parse(fs.readFileSync(identityFile(), 'utf-8')) as Record<string, unknown>;

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-create-type-home-'));
    savedHome = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = home;
    savedEnvKey = process.env.OPENA2A_INTERNAL_API_KEY;
    delete process.env.OPENA2A_INTERNAL_API_KEY;
    savedAimKey = process.env.AIM_API_KEY;
    delete process.env.AIM_API_KEY;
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
    if (savedAimKey === undefined) delete process.env.AIM_API_KEY;
    else process.env.AIM_API_KEY = savedAimKey;
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('records the type for the new identity, and create, list and the store all show it', async () => {
    const created = await run({ subcommand: 'create', name: 'deploy-agent', type: 'custom', format: 'json' });
    expect(created.code).toBe(0);
    const doc = JSON.parse(created.out);
    expect(doc).toMatchObject({ agentName: 'deploy-agent', agentType: 'custom', created: true });

    expect(doc).not.toHaveProperty('secretKey');

    expect(stored()).toMatchObject({ agentId: doc.agentId, agentName: 'deploy-agent', agentType: 'custom' });
    if (process.platform !== 'win32') {
      expect(fs.statSync(identityFile()).mode & 0o777).toBe(0o600);
    }
    // The type is in the identity itself: no file of its own beside it.
    expect(fs.readdirSync(dataDir()).sort()).toEqual(['audit.jsonl', 'identity.json']);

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
    });
  }

  it('stores no type without --type, as before', async () => {
    const created = await run({ subcommand: 'create', name: 'deploy-agent', format: 'json' });
    expect(created.code).toBe(0);
    expect(JSON.parse(created.out)).not.toHaveProperty('agentType');
    expect(stored()).not.toHaveProperty('agentType');

    const listed = await run({ subcommand: 'list', format: 'json' });
    expect(JSON.parse(listed.out)).not.toHaveProperty('agentType');
  });

  it('records the type for an identity that exists without one, and keeps the identity', async () => {
    expect((await run({ subcommand: 'create', name: 'deploy-agent' })).code).toBe(0);
    const before = stored();

    const again = await run({ subcommand: 'create', name: 'deploy-agent', type: 'langchain', format: 'json' });
    expect(again.code).toBe(0);
    expect(JSON.parse(again.out)).toMatchObject({ agentType: 'langchain', created: false });
    // The key pair, the name and the creation time are the ones it had.
    expect(stored()).toEqual({ ...before, agentType: 'langchain' });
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
    expect(stored().agentType).toBe('custom');

    // Without --type the stored type is shown, not changed.
    const plain = await run({ subcommand: 'create', name: 'deploy-agent', format: 'json' });
    expect(plain.code).toBe(0);
    expect(JSON.parse(plain.out)).toMatchObject({ agentType: 'custom', created: false });
  });

  it('shows a type another aim-core caller stored, without its control characters, and does not replace it', async () => {
    expect((await run({ subcommand: 'create', name: 'deploy-agent' })).code).toBe(0);
    fs.writeFileSync(identityFile(), JSON.stringify({ ...stored(), agentType: 'ro\u001b[31mbot' }), 'utf-8');

    const listed = await run({ subcommand: 'list' });
    expect(listed.out).toMatch(/^ {2}Type: {8}ro\[31mbot$/m);

    const other = await run({ subcommand: 'create', name: 'deploy-agent', type: 'custom' });
    expect(other.code).toBe(1);
    expect(other.err).toContain('The identity that already exists has the type ro[31mbot; --type custom was not applied.');
    expect(stored().agentType).toBe('ro\u001b[31mbot');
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
      expect(stored().agentType).toBe('crewai');
    });

    it('records the type for a local identity that existed without one, and keeps its key', async () => {
      expect((await run({ subcommand: 'create', name: 'deploy-agent' })).code).toBe(0);
      const before = stored();

      const created = await run({ subcommand: 'create', name: 'deploy-agent', type: 'crewai', server: url, apiKey: TYPED_KEY, json: true });
      expect(created.code, created.err).toBe(0);
      expect(JSON.parse(created.out).local).toMatchObject({ agentId: before.agentId, agentType: 'crewai' });
      expect(stored()).toEqual({ ...before, agentType: 'crewai' });
    });

    it('sends custom without --type, as before, and records no local type', async () => {
      const created = await run({ subcommand: 'create', name: 'deploy-agent', server: url, apiKey: TYPED_KEY, json: true });
      expect(created.code, created.err).toBe(0);

      expect(registrations()).toEqual([expect.objectContaining({ name: 'deploy-agent', agentType: 'custom' })]);
      const doc = JSON.parse(created.out);
      expect(doc.server).not.toHaveProperty('agentType');
      expect(doc.local).not.toHaveProperty('agentType');
      expect(stored()).not.toHaveProperty('agentType');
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
