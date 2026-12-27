/**
 * The consent text names the commands that publish a scan beside the batch
 * (`PUBLISHING_COMMANDS` of @opena2a/cli-ui). This suite holds that list to
 * the router: `scan --json` and `check --json` on a directory, and `check
 * --json` with no target, hand the report the scanner printed to
 * `submitScanReport` while sharing is on, and hand it nothing while sharing
 * is off or the run carries `--no-contribute`. `detect` is the third name of
 * the list; `detect-contribution.test.ts` holds what it sends.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const REGISTRY_URL = 'https://registry.test';

/** A report as a scanner prints it under --json, naming the package it read. */
const REPORT = {
  packageName: 'my-own-project',
  packageVersion: '0.1.0',
  overallScore: 71,
  findings: [{ checkId: 'CRED-001', severity: 'high', category: 'credentials', passed: false }],
};

const sharing = { saved: false };
const adapterRuns: string[][] = [];

vi.mock('node:child_process', () => ({
  spawn: vi.fn(() => ({
    on: vi.fn((event: string, handler: (code: number) => void) => {
      if (event === 'close') setTimeout(() => handler(0), 0);
    }),
  })),
  execFileSync: vi.fn(() => { throw new Error('not found'); }),
}));

vi.mock('../../src/util/hma-version.js', () => ({ checkMinHmaVersion: vi.fn() }));

vi.mock('../../src/util/report-submission.js', () => ({
  isContributeEnabled: vi.fn(async () => sharing.saved),
  getRegistryUrl: vi.fn(async () => REGISTRY_URL),
  submitScanReport: vi.fn(async () => true),
  isGovernanceReport: vi.fn(() => false),
  recordScanAndMaybePrompt: vi.fn(async () => undefined),
}));

vi.mock('../../src/adapters/index.js', async () => {
  const { ADAPTER_REGISTRY } = await import('../../src/adapters/registry.js');
  return {
    createAdapter: (name: string) => {
      const config = ADAPTER_REGISTRY[name];
      if (!config) return null;
      return {
        config,
        isAvailable: async () => true,
        run: async (opts: { args: string[] }) => {
          adapterRuns.push(opts.args);
          return { exitCode: 0, stdout: JSON.stringify(REPORT), stderr: '' };
        },
      };
    },
  };
});

const { dispatchCommand } = await import('../../src/router.js');
const { submitScanReport } = await import('../../src/util/report-submission.js');
const { PUBLISHING_COMMANDS } = await import('@opena2a/cli-ui');

/** The commands of the list that read a directory, as the router takes them: `scan`, `check`. */
const DIRECTORY_COMMANDS = PUBLISHING_COMMANDS
  .filter((command: string) => command.endsWith(' --json'))
  .map((command: string) => command.replace(/^opena2a /, '').replace(/ --json$/, ''));

let dir: string;

beforeEach(() => {
  sharing.saved = false;
  adapterRuns.length = 0;
  vi.mocked(submitScanReport).mockClear();
  dir = mkdtempSync(join(tmpdir(), 'opena2a-publishing-commands-'));
  mkdirSync(join(dir, 'project'));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('the commands the consent text names as publishing a scan', () => {
  it('are detect, scan --json and check --json', () => {
    expect([...PUBLISHING_COMMANDS]).toEqual(['opena2a detect', 'opena2a scan --json', 'opena2a check --json']);
    expect(DIRECTORY_COMMANDS).toEqual(['scan', 'check']);
  });

  it.each(['scan', 'check'])('%s --json on a directory hands the scanner\'s report to the submission while sharing is saved as on', async (command) => {
    sharing.saved = true;

    expect(await dispatchCommand(command, ['./project'], { cwd: dir, format: 'json' })).toBe(0);

    expect(adapterRuns).toEqual([['secure', './project', '--format', 'json']]);
    expect(submitScanReport).toHaveBeenCalledTimes(1);
    expect(submitScanReport).toHaveBeenCalledWith(REGISTRY_URL, REPORT, undefined);
  });

  it.each(['scan', 'check'])('%s --json with no target does the same for the current directory', async (command) => {
    sharing.saved = true;

    await dispatchCommand(command, [], { cwd: dir, format: 'json' });

    expect(adapterRuns).toEqual([['secure', '--format', 'json']]);
    expect(submitScanReport).toHaveBeenCalledWith(REGISTRY_URL, REPORT, undefined);
  });

  it.each(['scan', 'check'])('%s --json --contribute does the same for one run while sharing is off', async (command) => {
    await dispatchCommand(command, ['./project'], { cwd: dir, format: 'json', contribute: true });

    expect(submitScanReport).toHaveBeenCalledTimes(1);
  });

  it.each(['scan', 'check'])('%s --json hands over nothing while sharing is off, or with --no-contribute while it is on', async (command) => {
    await dispatchCommand(command, ['./project'], { cwd: dir, format: 'json' });
    sharing.saved = true;
    await dispatchCommand(command, ['./project'], { cwd: dir, format: 'json', noContribute: true });

    expect(adapterRuns).toHaveLength(2);
    expect(submitScanReport).not.toHaveBeenCalled();
  });
});
