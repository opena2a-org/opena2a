/**
 * The consent text of @opena2a/cli-ui names `detect` as the one command that
 * publishes a scan beside the batch (`PUBLISHING_COMMANDS`), and says that
 * `scan` and `check` on a directory (`DIRECTORY_SCAN_COMMANDS`) add one
 * event to a batch, which names the directory. This suite holds both
 * statements to what the two commands print.
 *
 * The fixtures under `__tests__/directory-scan/fixtures` are kept from real
 * runs of `opena2a scan --json` and `opena2a check --json` on a folder with
 * a package.json that names it and on a folder with no package file
 * (`__tests__/directory-scan/capture.ts` makes them again). Here:
 *
 * - the commands are run again, with sharing off, and what they print is
 *   compared with the fixtures by shape;
 * - each fixture, and what each run printed, goes through the router and
 *   the submission function as they are, with sharing on. The package that
 *   queues a batch event, the Registry client and `fetch` are stand-ins that
 *   record a call and send nothing.
 *
 * `detect-contribution.test.ts` holds what `detect` sends.
 */
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  CASES,
  FOLDERS,
  NAMED_PACKAGE,
  fixturePath,
  queuedFixturePath,
  runDirectoryScan,
  scanResultEvent,
  shapeOf,
  trim,
  type Command,
  type DirectoryScanRun,
  type Folder,
} from '../directory-scan/capture.js';
import { keyPaths } from '../egress/harness.js';

const REGISTRY_URL = 'https://registry.test';

const sharing = { saved: false };
const adapterRuns: string[][] = [];
/** What the stand-in scanner prints for the next command. */
const scanner = { stdout: '' };

const queueScanResult = vi.fn(async () => undefined);
// The answer carries no `accepted: true`, so no share is noted in the history file of the machine.
const publishScan = vi.fn(async () => ({}));
const registryClients: unknown[] = [];
const makeSalt = vi.fn();

vi.mock('node:child_process', async (importOriginal) => ({
  // spawnSync stays real: the runs of the built CLI below use it.
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn(() => ({
    on: vi.fn((event: string, handler: (code: number) => void) => {
      if (event === 'close') setTimeout(() => handler(0), 0);
    }),
  })),
  execFileSync: vi.fn(() => { throw new Error('not found'); }),
}));

vi.mock('../../src/util/hma-version.js', () => ({ checkMinHmaVersion: vi.fn() }));

// The submission function is the real one, called through a spy that keeps
// what it returned. The saved choice and the Registry address are set here.
vi.mock('../../src/util/report-submission.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/util/report-submission.js')>();
  return {
    ...real,
    isContributeEnabled: vi.fn(async () => sharing.saved),
    getRegistryUrl: vi.fn(async () => REGISTRY_URL),
    submitScanReport: vi.fn(real.submitScanReport),
    recordScanAndMaybePrompt: vi.fn(async () => undefined),
  };
});

// Where a report that is sent goes: the batch queue, the Registry client and
// the salt of the device token. Each records the call and sends nothing.
vi.mock('@opena2a/contribute', () => ({ contribute: { scanResult: queueScanResult } }));
vi.mock('@opena2a/registry-client', () => ({
  RegistryClient: class {
    constructor(options: unknown) { registryClients.push(options); }
    publishScan = publishScan;
  },
  RegistryApiError: class extends Error { statusCode = 0; },
  firstPartySignerFromEnv: () => undefined,
}));
vi.mock('../../src/util/contributor-token.js', () => ({ ensureContributorSalt: makeSalt }));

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
          return { exitCode: 0, stdout: scanner.stdout, stderr: '' };
        },
      };
    },
  };
});

const { dispatchCommand } = await import('../../src/router.js');
const { submitScanReport } = await import('../../src/util/report-submission.js');
const {
  PUBLISHING_COMMANDS,
  DIRECTORY_SCAN_COMMANDS,
  CONTRIBUTION_KEY_PHRASES,
  contributionConsentText,
} = await import('@opena2a/cli-ui');

const PINNED_SCANNER = (JSON.parse(readFileSync(resolve(__dirname, '../../package.json'), 'utf8')) as {
  dependencies: Record<string, string>;
}).dependencies.hackmyagent;

const label = (c: { command: Command; folder: Folder }): string => `${c.command} --json on the ${c.folder} folder`;

function readFixture(command: Command, folder: Folder): string {
  return readFileSync(fixturePath(command, folder), 'utf8');
}

function readQueuedFixture(folder: Folder): Record<string, unknown> {
  return JSON.parse(readFileSync(queuedFixturePath(folder), 'utf8')) as Record<string, unknown>;
}

/** The consent text on one line. */
const consent = contributionConsentText().replace(/\s+/g, ' ');

let dir: string;
const fetchSpy = vi.spyOn(globalThis, 'fetch');

beforeEach(() => {
  sharing.saved = false;
  adapterRuns.length = 0;
  registryClients.length = 0;
  scanner.stdout = '';
  vi.mocked(submitScanReport).mockClear();
  queueScanResult.mockClear();
  publishScan.mockClear();
  makeSalt.mockClear();
  fetchSpy.mockClear();
  dir = mkdtempSync(join(tmpdir(), 'opena2a-publishing-commands-'));
  for (const { dir: folder } of Object.values(FOLDERS)) mkdirSync(join(dir, folder));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** Run `command --json ./<folder>` through the router with `stdout` as what the scanner printed. */
async function dispatch(command: Command, folder: Folder, stdout: string, options: Record<string, unknown> = {}): Promise<number> {
  scanner.stdout = stdout;
  return dispatchCommand(command, [`./${FOLDERS[folder].dir}`], { cwd: dir, format: 'json', ...options });
}

/** Nothing was queued, no Registry client was made, no request went out and no token salt was made. */
function expectNothingSent(): void {
  expect(queueScanResult).not.toHaveBeenCalled();
  expect(registryClients).toHaveLength(0);
  expect(publishScan).not.toHaveBeenCalled();
  expect(fetchSpy).not.toHaveBeenCalled();
  expect(makeSalt).not.toHaveBeenCalled();
}

describe('what scan --json and check --json print for a directory (fixtures)', () => {
  it.each(CASES)('$command --json, $folder folder: the fixture is output of the scanner version the CLI pins', ({ command, folder }) => {
    const printed = JSON.parse(readFixture(command, folder));

    expect(printed.hackmyagentVersion).toBe(PINNED_SCANNER);
    expect(Array.isArray(printed.findings)).toBe(true);
    expect(printed.findings.length).toBeGreaterThan(0);
  });

  it.each(CASES)('$command --json, $folder folder: the output names no package, at any depth', ({ command, folder }) => {
    const text = readFixture(command, folder);
    const paths = keyPaths(JSON.parse(text));

    expect(paths.filter((keyPath) => /packageName|overallScore/.test(keyPath))).toEqual([]);
    // The name the package.json gives the folder is nowhere in the output.
    expect(text).not.toContain(NAMED_PACKAGE);
  });
});

describe('what scan --json and check --json print for a directory (real runs, sharing off)', () => {
  const runs = new Map<string, DirectoryScanRun>();

  beforeAll(() => {
    for (const c of CASES) runs.set(label(c), runDirectoryScan(c.command, c.folder));
  }, 300_000);

  it.each(CASES)('$command --json, $folder folder: the run prints the shape the fixture holds', (c) => {
    const run = runs.get(label(c)) as DirectoryScanRun;
    const printed = JSON.parse(run.stdout) as Record<string, unknown>;
    const fixture = JSON.parse(readFixture(c.command, c.folder)) as Record<string, unknown>;

    expect(shapeOf(printed)).toEqual(shapeOf(fixture));
    expect(keyPaths(trim(printed)).filter((keyPath) => /packageName|overallScore/.test(keyPath))).toEqual([]);
    expect(keyPaths(printed).filter((keyPath) => /packageName|overallScore/.test(keyPath))).toEqual([]);
    expect(printed.hackmyagentVersion).toBe(fixture.hackmyagentVersion);
  });

  it.each(CASES)('$command --json, $folder folder: the run with sharing off tries no outside host and queues no event', (c) => {
    const run = runs.get(label(c)) as DirectoryScanRun;

    expect(run.outsideHosts).toEqual([]);
    expect(run.queued).toEqual([]);
  });

  it.each(CASES)('$command --json, $folder folder: what the run printed is handed to the submission, which sends nothing', async (c) => {
    const run = runs.get(label(c)) as DirectoryScanRun;
    sharing.saved = true;

    await dispatch(c.command, c.folder, run.stdout);

    expect(submitScanReport).toHaveBeenCalledTimes(1);
    expect(submitScanReport).toHaveBeenCalledWith(REGISTRY_URL, JSON.parse(run.stdout), undefined);
    expect(await vi.mocked(submitScanReport).mock.results[0].value).toBe(false);
    expectNothingSent();
  });
});

describe('scan --json and check --json on a directory, through the router and the submission function', () => {
  it.each(CASES)('$command --json, $folder folder: with sharing saved as on, the report is handed over and nothing is queued or published', async ({ command, folder }) => {
    const stdout = readFixture(command, folder);
    sharing.saved = true;

    expect(await dispatch(command, folder, stdout)).toBe(0);

    expect(adapterRuns).toEqual([['secure', `./${FOLDERS[folder].dir}`, '--format', 'json']]);
    expect(submitScanReport).toHaveBeenCalledTimes(1);
    expect(submitScanReport).toHaveBeenCalledWith(REGISTRY_URL, JSON.parse(stdout), undefined);
    // The submission returns false before the queue and before the request.
    expect(await vi.mocked(submitScanReport).mock.results[0].value).toBe(false);
    expectNothingSent();
  });

  it.each(CASES)('$command --json --contribute, $folder folder: the same for one run while sharing is off, and the scanner is given the flag', async ({ command, folder }) => {
    await dispatch(command, folder, readFixture(command, folder), { contribute: true });

    expect(adapterRuns).toEqual([['secure', `./${FOLDERS[folder].dir}`, '--format', 'json', '--contribute']]);
    expect(submitScanReport).toHaveBeenCalledTimes(1);
    expect(await vi.mocked(submitScanReport).mock.results[0].value).toBe(false);
    expectNothingSent();
  });

  it.each(['scan', 'check'] as const)('%s --json with no target reads the current directory, and sends as little', async (command) => {
    sharing.saved = true;
    scanner.stdout = readFixture(command, 'named');

    await dispatchCommand(command, [], { cwd: join(dir, FOLDERS.named.dir), format: 'json' });

    expect(adapterRuns).toEqual([['secure', '--format', 'json']]);
    expect(submitScanReport).toHaveBeenCalledTimes(1);
    expect(await vi.mocked(submitScanReport).mock.results[0].value).toBe(false);
    expectNothingSent();
  });

  it.each(CASES)('$command --json, $folder folder: nothing is handed over while sharing is off, or with --no-contribute while it is on', async ({ command, folder }) => {
    const stdout = readFixture(command, folder);
    await dispatch(command, folder, stdout);
    sharing.saved = true;
    await dispatch(command, folder, stdout, { noContribute: true });

    expect(adapterRuns).toHaveLength(2);
    expect(submitScanReport).not.toHaveBeenCalled();
    expectNothingSent();
  });

  // The stand-ins do record a report that is sent: the same output with a
  // package name put on it by this test, which no run of the scanner prints,
  // is queued and published. So the cases above send nothing for want of a
  // name, not because the stand-ins are never reached.
  it.each(['scan', 'check'] as const)('%s --json: the same report with a package name added by hand is queued and published', async (command) => {
    const named = { ...JSON.parse(readFixture(command, 'named')), packageName: 'named-by-this-test' };
    sharing.saved = true;

    await dispatch(command, 'named', JSON.stringify(named));

    expect(await vi.mocked(submitScanReport).mock.results[0].value).toBe(true);
    expect(queueScanResult).toHaveBeenCalledTimes(1);
    expect(publishScan).toHaveBeenCalledTimes(1);
    expect((publishScan.mock.calls[0] as unknown[])[0]).toMatchObject({ name: 'named-by-this-test' });
  });
});

describe('the event the scanner queues for a directory while sharing is on for one run (fixtures)', () => {
  it('names the folder by the name in its package.json', () => {
    expect(readQueuedFixture('named').package).toEqual({ name: NAMED_PACKAGE, version: '1.2.3', ecosystem: 'npm' });
  });

  it('names a folder with no package file by the name of the directory', () => {
    expect(readQueuedFixture('unnamed').package).toMatchObject({ name: FOLDERS.unnamed.dir });
  });

  it.each(['named', 'unnamed'] as const)('%s folder: the event holds counts and no finding, and every key the batch sends has a phrase in the consent text', (folder) => {
    const event = readQueuedFixture(folder);
    // `registry` is where the queue file keeps the address the event is for; it is not a key of the batch.
    const { registry: _registry, ...sent } = event;
    const phrased = new Set(CONTRIBUTION_KEY_PHRASES.map(([key]: readonly [string, string]) => key));

    expect(event.tool).toBe('hackmyagent');
    expect(event.toolVersion).toBe(PINNED_SCANNER);
    expect(keyPaths(event).filter((keyPath) => /finding/i.test(keyPath))).toEqual([]);
    expect(keyPaths(sent).map((keyPath) => `events[].${keyPath}`).filter((keyPath) => !phrased.has(keyPath))).toEqual([]);
  });
});

describe('the event the scanner queues for a directory while sharing is on for one run (real runs)', () => {
  const runs = new Map<Folder, DirectoryScanRun>();

  beforeAll(() => {
    // The Registry these runs are given is a closed loopback port, and the
    // preload refuses every other host.
    for (const folder of ['named', 'unnamed'] as const) runs.set(folder, runDirectoryScan('scan', folder, { contribute: true }));
  }, 300_000);

  it.each(['named', 'unnamed'] as const)('%s folder: scan --json --contribute queues one scan result with the keys and the package name the fixture holds', (folder) => {
    const run = runs.get(folder) as DirectoryScanRun;
    const event = scanResultEvent(run.queued) as Record<string, unknown>;
    const fixture = readQueuedFixture(folder);

    expect(run.queued.filter((queued) => queued.type === 'scan_result')).toHaveLength(1);
    expect(keyPaths(event).sort()).toEqual(keyPaths(fixture).sort());
    expect((event.package as { name: string }).name).toBe((fixture.package as { name: string }).name);
    expect(run.outsideHosts).toEqual([]);
    // What the same run printed still names no package.
    expect(keyPaths(JSON.parse(run.stdout)).filter((keyPath) => /packageName|overallScore/.test(keyPath))).toEqual([]);
  });
});

describe('the consent text says what the cases above show', () => {
  it('lists detect, and no scan of a directory, as publishing a scan', () => {
    expect([...PUBLISHING_COMMANDS]).toEqual(['opena2a detect']);
    for (const { command } of CASES) {
      expect(PUBLISHING_COMMANDS.filter((listed: string) => new RegExp(`\\b${command}\\b`).test(listed)), command).toEqual([]);
    }
    const sentAsWell = consent.slice(consent.indexOf('Sent as well by '), consent.indexOf(': the published scan:'));
    expect(sentAsWell).toBe('Sent as well by opena2a detect, for an installed MCP server package');
    expect(consent).not.toContain('A scan is sent under the package name its report carries');
  });

  it('names scan and check on a directory as adding one event to a batch, named as the queued events are', () => {
    expect([...DIRECTORY_SCAN_COMMANDS]).toEqual(CASES.map(({ command }) => `opena2a ${command}`).filter((c, i, all) => all.indexOf(c) === i));
    expect(consent).toContain(
      'opena2a scan and opena2a check on a directory add one event to a batch. The event names the directory as the package scanned: by the name in its package.json, or by the name of the directory where no package.json names it. The directory can be your own project.',
    );
    // The batch has no key for a finding, and the text says a key it does not list is not sent.
    expect(CONTRIBUTION_KEY_PHRASES.filter(([key]: readonly [string, string]) => /finding/i.test(key))).toEqual([]);
    expect(consent).toContain('Not sent: a batch key that is not listed above;');
  });
});
