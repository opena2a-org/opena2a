import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { basename, join } from 'node:path';
import {
  CI_VENDOR_ENV_VARS,
  CONTRIBUTION_ORIGINS,
  SEND_ORIGIN,
  TEST_RUNNER_ENV_VARS,
  detectOrigin,
} from '../src/origin.js';
import { buildBatch, clearQueue, queueEvent } from '../src/queue.js';
import { submitBatch } from '../src/client.js';
import { CONTRIBUTION_WIRE_KEYS, toWire } from '../src/wire.js';
import { opena2aHome } from '../src/home.js';
import type { ContributionBatch, ContributionEvent } from '../src/types.js';
import { useScratchHome } from './scratch-home.js';

// The tests below queue, clear and build batches: each gets an empty home.
useScratchHome();

const originalFetch = globalThis.fetch;

function env(vars: Record<string, string> = {}): NodeJS.ProcessEnv {
  return vars as NodeJS.ProcessEnv;
}

function scanEvent(): ContributionEvent {
  return {
    type: 'scan_result',
    tool: 'test-tool',
    toolVersion: '1.0.0',
    timestamp: '2026-01-01T00:00:00.000Z',
    package: { name: 'my-package', version: '1.0.0', ecosystem: 'npm' },
    scanSummary: { totalChecks: 10, passed: 9, critical: 0, high: 1, medium: 0, low: 0, score: 90, verdict: 'pass', durationMs: 500 },
  };
}

function batchOf(extra: Record<string, unknown> = {}): ContributionBatch {
  return {
    contributorToken: 'a'.repeat(64),
    events: [scanEvent()],
    submittedAt: '2026-01-01T00:01:00.000Z',
    ...extra,
  } as ContributionBatch;
}

describe('detectOrigin', () => {
  it('CI=true gives ci', () => {
    expect(detectOrigin(env({ CI: 'true' }))).toBe('ci');
  });

  it('VITEST=1 gives test', () => {
    expect(detectOrigin(env({ VITEST: '1' }))).toBe('test');
  });

  it('OPENA2A_OWN_MACHINE=1 gives own', () => {
    expect(detectOrigin(env({ OPENA2A_OWN_MACHINE: '1' }))).toBe('own');
  });

  it('none of the variables gives user', () => {
    expect(detectOrigin(env())).toBe('user');
    expect(detectOrigin(env({ HOME: '/home/dev', NODE_ENV: 'test', PATH: '/usr/bin' }))).toBe('user');
  });

  it('every CI variable of the list gives ci, and CONTINUOUS_INTEGRATION does too', () => {
    for (const name of [...CI_VENDOR_ENV_VARS, 'CONTINUOUS_INTEGRATION']) {
      expect(detectOrigin(env({ [name]: '1' })), name).toBe('ci');
    }
  });

  it('every test runner variable of the list gives test', () => {
    for (const name of TEST_RUNNER_ENV_VARS) {
      expect(detectOrigin(env({ [name]: '1' })), name).toBe('test');
    }
  });

  it('a variable set to an "off" spelling does not count', () => {
    for (const value of ['', '0', 'false', 'FALSE', 'no']) {
      expect(detectOrigin(env({ CI: value, VITEST: value, GITHUB_ACTIONS: value }))).toBe('user');
    }
  });

  it('OPENA2A_OWN_MACHINE counts only when it is 1', () => {
    for (const value of ['', '0', 'true', 'yes', '2']) {
      expect(detectOrigin(env({ OPENA2A_OWN_MACHINE: value }))).toBe('user');
    }
  });

  it('own comes before ci, and ci before test', () => {
    expect(detectOrigin(env({ OPENA2A_OWN_MACHINE: '1', CI: 'true', GITHUB_ACTIONS: 'true', VITEST: '1' }))).toBe('own');
    expect(detectOrigin(env({ CI: 'true', VITEST: '1' }))).toBe('ci');
  });

  it('reads this process when no environment is given', () => {
    // This file runs under a test runner, in CI or on a developer machine.
    expect(CONTRIBUTION_ORIGINS).toContain(detectOrigin());
    expect(detectOrigin()).not.toBe('user');
  });

  it('gives one of the four words and no part of a value it read', () => {
    const origin = detectOrigin(
      env({
        JENKINS_URL: 'https://ci.example.test/job/build-42',
        CODEBUILD_BUILD_ID: 'project:1234',
        GITHUB_ACTIONS: 'true',
        GITHUB_REPOSITORY: 'someone/project',
        HOSTNAME: 'build-machine',
      }),
    );
    expect(origin).toBe('ci');
    expect([...CONTRIBUTION_ORIGINS]).toEqual(['user', 'ci', 'test', 'own']);
    expect(Object.isFrozen(CONTRIBUTION_ORIGINS)).toBe(true);
  });
});

describe('the copied variable lists equal the telemetry lists', () => {
  const source = readFileSync(join(__dirname, '..', '..', 'telemetry', 'src', 'config.ts'), 'utf-8');

  function telemetryList(name: string): string[] {
    const block = source.match(new RegExp(`export const ${name} = \\[([\\s\\S]*?)\\] as const;`));
    expect(block, `could not find ${name} in the telemetry package`).toBeTruthy();
    return [...block![1].matchAll(/"([A-Z0-9_]+)"/g)].map((m) => m[1]);
  }

  it('CI_VENDOR_ENV_VARS', () => {
    const upstream = telemetryList('CI_VENDOR_ENV_VARS');
    expect(upstream.length).toBeGreaterThan(0);
    expect([...CI_VENDOR_ENV_VARS]).toEqual(upstream);
  });

  it('TEST_RUNNER_ENV_VARS', () => {
    const upstream = telemetryList('TEST_RUNNER_ENV_VARS');
    expect(upstream.length).toBeGreaterThan(0);
    expect([...TEST_RUNNER_ENV_VARS]).toEqual(upstream);
  });
});

describe('while SEND_ORIGIN is off', () => {
  beforeEach(() => clearQueue());
  afterEach(() => {
    clearQueue();
    globalThis.fetch = originalFetch;
  });

  it('the switch is off', () => {
    expect(SEND_ORIGIN).toBe(false);
  });

  it('buildBatch adds no origin', () => {
    queueEvent(scanEvent());
    const batch = buildBatch()!;
    expect(Object.keys(batch)).toEqual(['contributorToken', 'events', 'submittedAt']);
  });

  it('the queue these tests write and clear is in an empty home made for the test', () => {
    expect(basename(opena2aHome())).toMatch(/^contribute-home-/);
    expect(readdirSync(opena2aHome())).toEqual(['contribute-queue.json']);
    queueEvent(scanEvent());
    buildBatch();
    expect(readdirSync(opena2aHome()).sort()).toEqual(['contribute-queue.json', 'contributor-salt']);
  });

  it('submitBatch leaves origin out of the body of a batch that holds one', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200 });
    globalThis.fetch = fetchMock;

    expect(await submitBatch(batchOf({ origin: 'ci' }))).toBe(true);

    const body = fetchMock.mock.calls[0][1].body as string;
    expect(body).toBe(JSON.stringify(batchOf()));
    expect(body).not.toContain('origin');
  });
});

describe('with SEND_ORIGIN on', () => {
  type Queue = typeof import('../src/queue.js');
  type Client = typeof import('../src/client.js');
  type Wire = typeof import('../src/wire.js');
  type Index = typeof import('../src/index.js');
  let queue: Queue;
  let client: Client;
  let wire: Wire;
  let index: Index;

  /** The body `submitBatch` hands to a fetch that accepts. */
  async function sentBody(batch: ContributionBatch): Promise<string> {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200 });
    globalThis.fetch = fetchMock;
    expect(await client.submitBatch(batch)).toBe(true);
    expect(fetchMock).toHaveBeenCalledOnce();
    return fetchMock.mock.calls[0][1].body as string;
  }

  beforeEach(async () => {
    vi.resetModules();
    vi.doMock('../src/origin.js', async () => ({
      ...(await vi.importActual<typeof import('../src/origin.js')>('../src/origin.js')),
      SEND_ORIGIN: true,
    }));
    queue = await import('../src/queue.js');
    client = await import('../src/client.js');
    wire = await import('../src/wire.js');
    index = await import('../src/index.js');
    queue.clearQueue();
  });

  afterEach(() => {
    queue.clearQueue();
    vi.doUnmock('../src/origin.js');
    vi.resetModules();
    vi.unstubAllEnvs();
    globalThis.fetch = originalFetch;
  });

  /** This process's environment with none of the variables `detectOrigin` reads, then `vars`. */
  function stubOriginEnv(vars: Record<string, string>): void {
    for (const name of ['CI', 'CONTINUOUS_INTEGRATION', 'OPENA2A_OWN_MACHINE', ...CI_VENDOR_ENV_VARS, ...TEST_RUNNER_ENV_VARS]) {
      vi.stubEnv(name, '');
    }
    for (const [name, value] of Object.entries(vars)) vi.stubEnv(name, value);
  }

  const cases: Array<[Record<string, string>, string]> = [
    [{ CI: 'true' }, 'ci'],
    [{ VITEST: '1' }, 'test'],
    [{ OPENA2A_OWN_MACHINE: '1' }, 'own'],
    [{}, 'user'],
  ];

  for (const [vars, origin] of cases) {
    it(`buildBatch adds origin ${origin} and submitBatch sends it (${JSON.stringify(vars)})`, async () => {
      stubOriginEnv(vars);
      queue.queueEvent(scanEvent());

      const batch = queue.buildBatch()!;
      expect(Object.keys(batch)).toEqual(['contributorToken', 'events', 'submittedAt', 'origin']);
      expect(batch.origin).toBe(origin);

      const body = await sentBody(batch);
      expect(body).toBe(JSON.stringify(batch));
      expect(JSON.parse(body).origin).toBe(origin);
    });
  }

  it('the queue these tests write and clear is in an empty home made for the test', () => {
    expect(basename(opena2aHome())).toMatch(/^contribute-home-/);
    expect(readdirSync(opena2aHome())).toEqual(['contribute-queue.json']);
  });

  it('contribute.flush sends the origin with the queued events', async () => {
    stubOriginEnv({ CI: 'true' });
    queue.queueEvent(scanEvent());
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200 });
    globalThis.fetch = fetchMock;

    expect(await index.contribute.flush()).toBe(true);

    const sent = JSON.parse(fetchMock.mock.calls[0][1].body as string);
    expect(sent.origin).toBe('ci');
    expect(sent.events).toEqual([scanEvent()]);
    expect(queue.getQueuedEvents()).toEqual([]);
  });

  it('origin is the only key the switch adds: the batch keys sent are those of CONTRIBUTION_WIRE_KEYS', async () => {
    const sent = JSON.parse(await sentBody(batchOf({ origin: 'user', hostname: 'build-machine' })));
    const batchKeys = wire.CONTRIBUTION_WIRE_KEYS.filter((key) => !key.includes('.'));
    expect(Object.keys(sent).sort()).toEqual([...batchKeys].sort());
  });

  it('a value outside the four words is left out, and the batch is sent all the same', async () => {
    for (const value of ['build-machine', 'CI', '', 7, null, ['ci'], { name: 'ci' }]) {
      const { batch, dropped } = wire.toWire(batchOf({ origin: value }));
      expect(dropped).toEqual([]);
      expect(batch).toEqual(batchOf());

      const body = await sentBody(batchOf({ origin: value }));
      expect(body).toBe(JSON.stringify(batchOf()));
    }
  });

  it('the same events are sent whatever the origin is', async () => {
    for (const origin of CONTRIBUTION_ORIGINS) {
      const sent = JSON.parse(await sentBody(batchOf({ origin })));
      expect(sent).toEqual(batchOf({ origin }));
    }
  });
});

describe('origin in the format', () => {
  it('is one key of the batch in CONTRIBUTION_WIRE_KEYS, after submittedAt', () => {
    expect(CONTRIBUTION_WIRE_KEYS.slice(0, 4)).toEqual(['contributorToken', 'events', 'submittedAt', 'origin']);
    expect(CONTRIBUTION_WIRE_KEYS.filter((key) => /origin/i.test(key))).toEqual(['origin']);
  });

  it('toWire reports no dropped event for a batch that holds an origin', () => {
    expect(toWire(batchOf({ origin: 'own' })).dropped).toEqual([]);
  });
});

describe('what is written about OPENA2A_OWN_MACHINE', () => {
  const root = join(__dirname, '..', '..', '..');
  const readme = readFileSync(join(__dirname, '..', 'README.md'), 'utf-8');
  const code = readFileSync(join(__dirname, '..', 'src', 'origin.ts'), 'utf-8');
  const NOT_SET = 'No workflow of this repository sets it.';

  /** Whether a workflow of this repository names the variable. */
  function aWorkflowSetsIt(): boolean {
    const dir = join(root, '.github', 'workflows');
    if (!existsSync(dir)) return false;
    return readdirSync(dir)
      .filter((name) => /\.ya?ml$/.test(name))
      .some((name) => readFileSync(join(dir, name), 'utf-8').includes('OPENA2A_OWN_MACHINE'));
  }

  it('the README says no workflow sets it exactly while none does', () => {
    expect(readme.includes(NOT_SET)).toBe(!aWorkflowSetsIt());
  });

  it('neither the README nor origin.ts says the project sets it while no workflow does', () => {
    if (aWorkflowSetsIt()) return;
    for (const [name, text] of [['README.md', readme], ['src/origin.ts', code]] as const) {
      const flat = text.replace(/^\s*\*\s?/gm, '').replace(/\s+/g, ' ');
      expect(flat, name).not.toMatch(/\b(project|pipelines|machines) sets? (this|it)\b/i);
      expect(flat, name).not.toMatch(/\bSet to `1` on\b/);
    }
  });

  it('this package reads the variable and sets it nowhere', () => {
    const src = join(__dirname, '..', 'src');
    for (const name of readdirSync(src)) {
      const text = readFileSync(join(src, name), 'utf-8');
      expect(text, name).not.toMatch(/env(\.OPENA2A_OWN_MACHINE|\[OWN_MACHINE_ENV_VAR\])\s*=[^=]/);
    }
  });
});
