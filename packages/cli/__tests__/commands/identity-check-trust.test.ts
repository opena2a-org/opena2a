import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

// `opena2a identity check-trust --min-score <0..1>` is the step a pipeline
// fails on: it compares the local trust score, the one `identity trust`
// shows, with the minimum. It exits 0 at or above it, 1 below it, and 2 when
// nothing was compared. Before it existed the word was an unknown subcommand
// and --min-score was not an option.
//
// The identity store is a directory of this test's own (OPENA2A_HOME), and no
// login or server connection is stored: nothing under the real home
// directory is read or written, and nothing is sent.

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
    saveServerConfig: () => {
      throw new Error('saveServerConfig must not run in this test');
    },
  };
});

import { identity } from '../../src/commands/identity.js';

type IdentityOptions = Parameters<typeof identity>[0];

describe('identity check-trust', () => {
  let home: string;
  let work: string;
  let stdout: string;
  let stderr: string;
  let savedHome: string | undefined;

  async function run(options: IdentityOptions): Promise<{ code: number; out: string; err: string }> {
    stdout = '';
    stderr = '';
    const code = await identity({ dir: work, ...options });
    return { code, out: stdout, err: stderr };
  }

  const identityFile = (): string => path.join(home, 'aim-core', 'identity.json');

  /** The score `identity trust` reports, on the 0 to 1 scale. */
  async function shownScore(): Promise<number> {
    const shown = await run({ subcommand: 'trust', format: 'json' });
    expect(shown.code).toBe(0);
    return (JSON.parse(shown.out) as { overall: number }).overall;
  }

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-check-trust-home-'));
    work = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-check-trust-work-'));
    savedHome = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = home;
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
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(work, { recursive: true, force: true });
  });

  describe('with a local identity', () => {
    beforeEach(async () => {
      expect((await run({ subcommand: 'create', name: 'deploy-agent' })).code).toBe(0);
    });

    it('exits 1 when the score is below the minimum: the case of the pipeline example', async () => {
      const score = await shownScore();
      expect(score).toBeLessThan(0.7);

      const checked = await run({ subcommand: 'check-trust', name: 'deploy-agent', minScore: '0.7' });
      expect(checked.code).toBe(1);
      expect(checked.out).toContain(`Trust check failed: the local trust score ${score.toFixed(2)} is below the minimum 0.7.`);
      expect(checked.out).not.toContain('Unknown identity subcommand');
      expect(checked.err).toBe('');
    });

    it('exits 0 when the score equals the minimum, and 1 one hundredth above it', async () => {
      const score = await shownScore();
      expect(score).toBeGreaterThan(0);

      const atScore = await run({ subcommand: 'check-trust', minScore: score.toFixed(2) });
      expect(atScore.code).toBe(0);
      expect(atScore.out).toContain(`Trust check passed: the local trust score ${score.toFixed(2)} is at or above the minimum ${score.toFixed(2)}.`);

      const above = await run({ subcommand: 'check-trust', minScore: (score + 0.01).toFixed(2) });
      expect(above.code).toBe(1);
      expect(above.out).toContain('Trust check failed');
    });

    it('compares the score identity trust shows: one that rises passes a minimum it failed', async () => {
      const before = await shownScore();
      const minimum = (before + 0.05).toFixed(2);
      expect((await run({ subcommand: 'check-trust', minScore: minimum })).code).toBe(1);

      // An audit event raises the audit-log factor of the local score.
      expect((await run({ subcommand: 'log', action: 'db:read', target: 'customers' })).code).toBe(0);
      const after = await shownScore();
      expect(after).toBeGreaterThanOrEqual(Number(minimum));

      expect((await run({ subcommand: 'check-trust', minScore: minimum })).code).toBe(0);
    });

    it('gives the same exit code under --format json, with one JSON document that carries the result', async () => {
      const score = await shownScore();

      const failed = await run({ subcommand: 'check-trust', minScore: '0.7', format: 'json' });
      expect(failed.code).toBe(1);
      const failedDoc = JSON.parse(failed.out);
      expect(failedDoc).toMatchObject({ checked: true, passed: false, score, minScore: 0.7, agentName: 'deploy-agent' });
      expect(typeof failedDoc.agentId).toBe('string');
      expect(failedDoc.factors.identity).toBe(1);

      const passed = await run({ subcommand: 'check-trust', minScore: '0', json: true });
      expect(passed.code).toBe(0);
      expect(JSON.parse(passed.out)).toMatchObject({ checked: true, passed: true, score, minScore: 0 });
    });

    it('exits 2 without --min-score: no default lets a pipeline pass', async () => {
      const checked = await run({ subcommand: 'check-trust' });
      expect(checked.code).toBe(2);
      expect(checked.err).toContain('Missing required option: --min-score <score>');
      expect(checked.out).toBe('');
    });

    for (const value of ['70', '1.5', '-0.1', '0.7x', 'abc', '', '1e-1', 'NaN', ' 0.7']) {
      it(`exits 2 for --min-score ${JSON.stringify(value)}, which is not a number from 0 to 1`, async () => {
        const checked = await run({ subcommand: 'check-trust', minScore: value });
        expect(checked.code).toBe(2);
        expect(checked.err).toContain('Invalid --min-score value:');
        expect(checked.err).toContain('It is a number from 0 to 1, for example 0.7.');
        expect(checked.out).toBe('');
      });
    }

    it('exits 2 when --name is not the name of the local identity, whatever the minimum', async () => {
      const checked = await run({ subcommand: 'check-trust', name: 'another-agent', minScore: '0' });
      expect(checked.code).toBe(2);
      expect(checked.err).toContain('The local identity is named deploy-agent, not another-agent. Trust was not checked.');
      expect(checked.out).toBe('');

      const asJson = await run({ subcommand: 'check-trust', name: 'another-agent', minScore: '0', format: 'json' });
      expect(asJson.code).toBe(2);
      expect(JSON.parse(asJson.out)).toMatchObject({ checked: false, passed: false });
    });
  });

  describe('without a local identity', () => {
    it('exits 2 and creates no identity, even for a minimum of 0', async () => {
      const checked = await run({ subcommand: 'check-trust', minScore: '0' });
      expect(checked.code).toBe(2);
      expect(checked.err).toContain('No identity found. Trust was not checked.');
      expect(checked.out).toBe('');
      expect(fs.existsSync(identityFile())).toBe(false);
    });

    it('exits 2 and leaves an identity file it cannot read as it is', async () => {
      fs.mkdirSync(path.dirname(identityFile()), { recursive: true });
      fs.writeFileSync(identityFile(), '{ not json', 'utf-8');

      const checked = await run({ subcommand: 'check-trust', minScore: '0' });
      expect(checked.code).toBe(2);
      expect(checked.err).toContain('No identity found. Trust was not checked.');
      expect(fs.readFileSync(identityFile(), 'utf-8')).toBe('{ not json');
    });

    it('exits 2 for a bad --min-score before any identity is looked for', async () => {
      const checked = await run({ subcommand: 'check-trust', minScore: '70' });
      expect(checked.code).toBe(2);
      expect(checked.err).toContain('Invalid --min-score value: 70');
      expect(fs.existsSync(identityFile())).toBe(false);
    });
  });
});

// The same commands through the built CLI, as a pipeline step runs them:
// the parser takes --min-score and --type and the process exits with the code.
describe('opena2a identity check-trust, from the build', () => {
  const CLI_PATH = path.resolve(__dirname, '../../dist/index.js');
  let root: string;
  let env: NodeJS.ProcessEnv;

  function cli(args: string[]): { status: number | null; out: string; err: string } {
    const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
      cwd: path.join(root, 'project'),
      encoding: 'utf8',
      timeout: 60_000,
      input: '',
      env,
    });
    return { status: res.status, out: res.stdout ?? '', err: res.stderr ?? '' };
  }

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-check-trust-cli-'));
    const home = path.join(root, 'home');
    fs.mkdirSync(path.join(root, 'project'), { recursive: true });
    fs.mkdirSync(home, { recursive: true });
    // Built from scratch, not from process.env: no login, server or key of
    // the shell that runs the test reaches the commands.
    env = {
      PATH: process.env.PATH,
      HOME: home,
      OPENA2A_HOME: path.join(home, '.opena2a'),
      TMPDIR: root,
      NODE_OPTIONS: '',
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      OPENA2A_AUTH_FORCE_FILE: '1',
      XDG_CONFIG_HOME: path.join(home, '.config'),
      CI: 'true',
    };
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('create --type, then check-trust --min-score fails the step with exit 1 and passes it with exit 0', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);

    const created = cli(['identity', 'create', '--name', 'deploy-agent', '--type', 'custom', '--format', 'json']);
    expect(created.status, created.err).toBe(0);
    expect(JSON.parse(created.out)).toMatchObject({ agentName: 'deploy-agent', agentType: 'custom', created: true });

    const failed = cli(['identity', 'check-trust', '--name', 'deploy-agent', '--min-score', '0.7']);
    expect(failed.status, failed.err).toBe(1);
    expect(failed.out).toMatch(/Trust check failed: the local trust score 0\.\d\d is below the minimum 0\.7\./);
    expect(failed.err).not.toContain('Unknown identity subcommand');

    const passed = cli(['identity', 'check-trust', '--name', 'deploy-agent', '--min-score', '0.1']);
    expect(passed.status, passed.err).toBe(0);
    expect(passed.out).toMatch(/Trust check passed: the local trust score 0\.\d\d is at or above the minimum 0\.1\./);

    const noMinimum = cli(['identity', 'check-trust', '--name', 'deploy-agent']);
    expect(noMinimum.status).toBe(2);
    expect(noMinimum.err).toContain('Missing required option: --min-score <score>');
  }, 180_000);

  it('check-trust --help prints its own help and compares nothing', () => {
    const help = cli(['identity', 'check-trust', '--help']);
    expect(help.status).toBe(0);
    expect(help.out.startsWith('Usage: opena2a identity check-trust')).toBe(true);
    expect(help.out).toContain('--min-score <score>');
  }, 60_000);
});
