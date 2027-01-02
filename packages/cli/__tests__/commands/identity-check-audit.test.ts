import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { identity } from '../../src/commands/identity.js';

// `opena2a identity check <capability>` answers whether the local policy
// allows a capability. Every check, refused or allowed, leaves one line in
// the local audit log, written before the answer is printed. A log that
// cannot be written changes neither the answer nor the exit code: one line on
// stderr says that the check was not recorded.
//
// The policy of these tests: nothing is allowed by default, and db:read is
// allowed to the plugin "reports" alone. Every name here is made up.
const POLICY = JSON.stringify({
  version: '1',
  defaultAction: 'deny',
  rules: [{ capability: 'db:read', action: 'allow', plugins: ['reports'] }],
});

interface Line {
  timestamp: string;
  plugin: string;
  action: string;
  target: string;
  result: string;
  seq?: number;
  prevHash?: string;
}

interface Ran {
  code: number;
  out: string;
  err: string;
  /** Lines in the audit log when the command first wrote to stdout. */
  linesAtFirstPrint: number | undefined;
}

const ANSI = /\x1b\[[0-9;]*m/g;

describe('identity check writes each check to the local audit log', () => {
  let home: string;
  let work: string;
  let stdout: string;
  let stderr: string;
  let linesAtFirstPrint: number | undefined;
  let savedHome: string | undefined;

  const dataDir = (): string => path.join(home, 'aim-core');
  const auditFile = (): string => path.join(dataDir(), 'audit.jsonl');

  /** The lines of the audit log, oldest first; none when there is no log. */
  function lines(): Line[] {
    let raw: string;
    try {
      raw = fs.readFileSync(auditFile(), 'utf-8');
    } catch {
      return [];
    }
    return raw.split('\n').filter((line) => line.trim() !== '').map((line) => JSON.parse(line) as Line);
  }

  /** Run one identity command and return its exit code with what it printed. */
  async function run(options: Parameters<typeof identity>[0]): Promise<Ran> {
    stdout = '';
    stderr = '';
    linesAtFirstPrint = undefined;
    const code = await identity(options);
    return { code, out: stdout.replace(ANSI, ''), err: stderr, linesAtFirstPrint };
  }

  /** Run one check and return it with the lines it added to the log. */
  async function check(options: { capability: string; plugin?: string; format?: string }): Promise<Ran & { added: Line[] }> {
    const before = lines();
    const ran = await run({ subcommand: 'check', ...options });
    const after = lines();
    expect(after.slice(0, before.length)).toEqual(before);
    return { ...ran, added: after.slice(before.length) };
  }

  /** Put a directory where the log file goes, so no line can be appended. */
  function makeLogUnwritable(): void {
    fs.mkdirSync(auditFile(), { recursive: true });
  }

  beforeEach(async () => {
    // The policy and the audit log are in a directory of this test's own:
    // nothing under the real home directory is read or written.
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-check-audit-home-'));
    work = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-check-audit-work-'));
    savedHome = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = home;
    stdout = '';
    stderr = '';
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
      if (linesAtFirstPrint === undefined) linesAtFirstPrint = lines().length;
      stdout += String(chunk);
      return true;
    });
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stderr += String(chunk);
      return true;
    });

    const file = path.join(work, 'policy.json');
    fs.writeFileSync(file, POLICY, 'utf-8');
    const loaded = await run({ subcommand: 'policy', file, format: 'json' });
    expect(loaded.err).toBe('');
    expect(loaded.code).toBe(0);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    if (savedHome === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = savedHome;
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(work, { recursive: true, force: true });
  });

  describe('a refused check', () => {
    it('adds one line with the result denied and exits 1', async () => {
      const checked = await check({ capability: 'db:write', plugin: 'reports' });

      expect(checked.added).toHaveLength(1);
      expect(checked.added[0]).toMatchObject({
        action: 'capability:check',
        target: 'db:write',
        result: 'denied',
        plugin: 'reports',
      });
      expect(checked.code).toBe(1);
      expect(checked.out).toBe('DENIED  db:write (plugin: reports)\n');
      expect(checked.err).toBe('');
    });

    it('is refused for a plugin the rule does not name, and the line names that plugin', async () => {
      const checked = await check({ capability: 'db:read', plugin: 'other' });

      expect(checked.added).toHaveLength(1);
      expect(checked.added[0]).toMatchObject({
        action: 'capability:check',
        target: 'db:read',
        result: 'denied',
        plugin: 'other',
      });
      expect(checked.code).toBe(1);
    });

    it('with no policy in the store adds its line as well', async () => {
      fs.rmSync(path.join(dataDir(), 'policy.yaml'));

      const checked = await check({ capability: 'db:read' });

      expect(checked.added).toHaveLength(1);
      expect(checked.added[0]).toMatchObject({ action: 'capability:check', target: 'db:read', result: 'denied' });
      expect(checked.code).toBe(1);
      expect(checked.out).toBe('DENIED  db:read\n');
    });

    it('with --format json adds the same line and prints the same JSON, exit 0', async () => {
      const checked = await check({ capability: 'db:write', plugin: 'reports', format: 'json' });

      expect(checked.added).toHaveLength(1);
      expect(checked.added[0]).toMatchObject({
        action: 'capability:check',
        target: 'db:write',
        result: 'denied',
        plugin: 'reports',
      });
      expect(checked.code).toBe(0);
      expect(checked.out).toBe(
        JSON.stringify({ capability: 'db:write', allowed: false, plugin: 'reports' }, null, 2) + '\n',
      );
      expect(checked.err).toBe('');
    });
  });

  describe('an allowed check', () => {
    it('adds one line with the result allowed and exits 0', async () => {
      const checked = await check({ capability: 'db:read', plugin: 'reports' });

      expect(checked.added).toHaveLength(1);
      expect(checked.added[0]).toMatchObject({
        action: 'capability:check',
        target: 'db:read',
        result: 'allowed',
        plugin: 'reports',
      });
      expect(checked.code).toBe(0);
      expect(checked.out).toBe('ALLOWED  db:read (plugin: reports)\n');
      expect(checked.err).toBe('');
    });

    it('with --format json adds the same line and prints the same JSON, exit 0', async () => {
      const text = await check({ capability: 'db:read', plugin: 'reports' });
      const json = await check({ capability: 'db:read', plugin: 'reports', format: 'json' });

      expect(json.added).toHaveLength(1);
      const fields = ({ action, target, result, plugin }: Line) => ({ action, target, result, plugin });
      expect(fields(json.added[0])).toEqual(fields(text.added[0]));
      expect(json.code).toBe(0);
      expect(json.out).toBe(
        JSON.stringify({ capability: 'db:read', allowed: true, plugin: 'reports' }, null, 2) + '\n',
      );
      expect(json.err).toBe('');
    });
  });

  describe('the line', () => {
    it('is in the log before the answer is printed', async () => {
      for (const format of [undefined, 'json']) {
        for (const capability of ['db:read', 'db:write']) {
          const before = lines().length;
          const checked = await check({ capability, plugin: 'reports', format });
          expect(checked.out).not.toBe('');
          expect(checked.linesAtFirstPrint).toBe(before + 1);
        }
      }
    });

    it('names no plugin of its own when the check names none', async () => {
      const checked = await check({ capability: 'db:read', format: 'json' });

      expect(checked.added).toHaveLength(1);
      // The audit log fills in "unknown" for an event without a plugin.
      expect(checked.added[0]).toMatchObject({ action: 'capability:check', target: 'db:read', plugin: 'unknown' });
      expect(JSON.parse(checked.out)).toEqual({ capability: 'db:read', allowed: false, plugin: null });
    });

    it('has the format of every other line of the log and continues its chain', async () => {
      const logged = await run({ subcommand: 'log', action: 'db:read', target: 'customers', format: 'json' });
      expect(logged.code).toBe(0);
      const other = lines().at(-1)!;

      const checked = await check({ capability: 'db:write', plugin: 'reports' });

      const line = checked.added[0];
      expect(Object.keys(line).sort()).toEqual(Object.keys(other).sort());
      expect(line.seq).toBe(other.seq! + 1);
      expect(Number.isNaN(Date.parse(line.timestamp))).toBe(false);
    });

    it('is one per check: three checks add three lines, in the order asked', async () => {
      const first = await check({ capability: 'db:write', plugin: 'reports' });
      const second = await check({ capability: 'db:read', plugin: 'reports' });
      const third = await check({ capability: 'db:read', plugin: 'other', format: 'json' });

      expect([first, second, third].map((checked) => checked.added.length)).toEqual([1, 1, 1]);
      expect(lines().slice(-3).map((line) => `${line.result} ${line.target} ${line.plugin}`)).toEqual([
        'denied db:write reports',
        'allowed db:read reports',
        'denied db:read other',
      ]);
    });
  });

  describe('a check without a capability', () => {
    it('is a usage error and adds no line', async () => {
      const checked = await check({ capability: '' });

      expect(checked.code).toBe(1);
      expect(checked.err).toContain('Missing capability to check.');
      expect(checked.added).toEqual([]);
    });
  });

  describe('a log that cannot be written', () => {
    const cases = [
      { title: 'a refused check', capability: 'db:write', format: undefined },
      { title: 'an allowed check', capability: 'db:read', format: undefined },
      { title: 'a refused check with --format json', capability: 'db:write', format: 'json' },
      { title: 'an allowed check with --format json', capability: 'db:read', format: 'json' },
    ];

    for (const { title, capability, format } of cases) {
      it(`${title}: the answer and the exit code stand, and stderr says the check was not recorded`, async () => {
        const recorded = await check({ capability, plugin: 'reports', format });
        expect(recorded.added).toHaveLength(1);
        expect(recorded.err).toBe('');

        fs.rmSync(auditFile());
        makeLogUnwritable();
        const unrecorded = await run({ subcommand: 'check', capability, plugin: 'reports', format });

        expect(unrecorded.out).toBe(recorded.out);
        expect(unrecorded.code).toBe(recorded.code);
        expect(unrecorded.err).toMatch(/^Audit log not written: the check of db:(read|write) is not recorded \(.+\)\n$/);
        expect(unrecorded.err.trimEnd().split('\n')).toHaveLength(1);
        // Nothing was left behind that would hold up the next writer.
        expect(fs.readdirSync(dataDir()).filter((name) => name.startsWith('audit.lock'))).toEqual([]);
      });
    }

    it('a refused check still exits 1 and prints DENIED', async () => {
      makeLogUnwritable();

      const checked = await run({ subcommand: 'check', capability: 'db:write', plugin: 'reports' });

      expect(checked.code).toBe(1);
      expect(checked.out).toBe('DENIED  db:write (plugin: reports)\n');
      expect(checked.err).toContain('Audit log not written');
    });
  });
});
