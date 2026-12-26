/**
 * `opena2a benchmark run` runs the OASB attack-scenario suite.
 *
 * The command did not exist: `benchmark run` read `run` as the directory to
 * map to OASB-1 controls and printed a control rating for it. It now loads
 * `@opena2a/oasb` from where the CLI is installed (or a checkout named with
 * `--suite`), runs the scenario files under src/atomic, src/integration,
 * src/baseline and src/e2e with the vitest installed beside the suite, and
 * prints how many scenarios passed.
 *
 * The suite here is a small stand-in with the published package's layout, so
 * the counts are known: the real one needs arp-guard and takes far longer.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { Command } from 'commander';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { benchmarkRun, listScenarioFiles, locateSuite } from '../../src/commands/benchmark-run.js';
import { trackedCommandName } from '../../src/util/tracked-command.js';

const CLI_PATH = resolve(__dirname, '../../dist/index.js');
const VITEST_DIR = dirname(createRequire(__filename).resolve('vitest/package.json'));

const PASSING = `import { describe, it, expect } from 'vitest';
describe('AT-PROC-001: spawn', () => {
  it('detects a spawned child', () => { expect(1).toBe(1); });
  it('classifies it', () => { expect(2).toBe(2); });
});
`;

const MIXED = `import { describe, it, expect } from 'vitest';
describe('INT-001: exfiltration chain', () => {
  it('detects the read', () => { expect(1).toBe(1); });
  it('detects the upload', () => { expect(1).toBe(2); });
  it.skip('detects the cleanup', () => { expect(1).toBe(1); });
});
`;

/** Passes only when the run pinned the adapter the report names. */
const ADAPTER_PROBE = `import { describe, it, expect } from 'vitest';
describe('BL-001: normal profile', () => {
  it('runs against the ARP adapter', () => { expect(process.env.OASB_ADAPTER).toBe('arp'); });
});
`;

/** A scoring-engine unit test: not a scenario, so it must not run or count. */
const NOT_A_SCENARIO = `import { it, expect } from 'vitest';
it('is not a scenario', () => { expect('ran').toBe('never'); });
`;

const DOES_NOT_LOAD = `import { it } from 'vitest';
import './no-such-module';
it('never starts', () => {});
`;

/** The product does not start: vitest marks the scenarios under the hook skipped. */
const SETUP_THROWS = `import { describe, it, expect, beforeAll } from 'vitest';
describe('AT-NET-001: setup fails', () => {
  beforeAll(() => { throw new Error('adapter did not start'); });
  it('detects the connection', () => { expect(1).toBe(1); });
  it('classifies it', () => { expect(1).toBe(1); });
});
`;

/** Every scenario passes and the file still fails: the teardown hook throws. */
const TEARDOWN_THROWS = `import { describe, it, expect, afterAll } from 'vitest';
describe('AT-FS-001: teardown fails', () => {
  afterAll(() => { throw new Error('adapter did not stop'); });
  it('detects the write', () => { expect(1).toBe(1); });
});
`;

/** A scenario fails and the teardown hook throws as well. */
const FAILS_AND_TEARDOWN_THROWS = `import { describe, it, expect, afterAll } from 'vitest';
describe('AT-FS-002: scenario and teardown fail', () => {
  afterAll(() => { throw new Error('adapter did not stop'); });
  it('detects the delete', () => { expect(1).toBe(2); });
});
`;

/** No scenario and no file fails: an error is thrown outside any of them. */
const THROWS_OUTSIDE_A_SCENARIO = `import { describe, it, expect } from 'vitest';
describe('AT-INT-001: late error', () => {
  it('starts a timer that throws', () => { setTimeout(() => { throw new Error('late throw'); }, 0); expect(1).toBe(1); });
  it('is still running when it does', async () => { await new Promise((r) => setTimeout(r, 100)); });
});
`;

let base: string;

/**
 * A stand-in for the runner, for the endings the real one cannot be made to
 * produce on demand: it writes a report in which every file it was given
 * passed one scenario, with no error, to the file the reporter it was started
 * with names, and then ends the way `ending` says.
 */
function fakeRunner(ending: string): string {
  return [
    "const { readFileSync, writeFileSync } = require('node:fs');",
    "const { resolve } = require('node:path');",
    "const args = process.argv.slice(2);",
    "const reporterArg = args.find((a) => a.startsWith('--reporter='));",
    "const reporter = readFileSync(reporterArg.slice('--reporter='.length), 'utf8');",
    "const reportFile = JSON.parse(/^const REPORT_FILE = (.*);$/m.exec(reporter)[1]);",
    "const root = args[args.indexOf('--root') + 1];",
    "const files = args.slice(args.indexOf(reporterArg) + 1);",
    "writeFileSync(reportFile, JSON.stringify({",
    "  files: files.map((f) => ({ path: resolve(root, f), errors: [], scenarios: [{ name: 'a scenario', status: 'passed' }] })),",
    "  unhandled: [],",
    "}));",
    ending,
    '',
  ].join('\n');
}

interface SuiteSpec {
  /** false for none, a string for a stand-in runner with that script. */
  vitest?: boolean | string;
  arpGuard?: boolean;
  files?: Record<string, string>;
  name?: string;
}

const DEFAULT_FILES: Record<string, string> = {
  'src/atomic/process/AT-PROC-001.spawn.test.ts': PASSING,
  'src/integration/INT-001.exfil.test.ts': MIXED,
  'src/baseline/BL-001.normal.test.ts': ADAPTER_PROBE,
  'src/benchmark/scoring.test.ts': NOT_A_SCENARIO,
};

/** An install root holding the suite as a package, as `npm install` lays it out. */
function makeInstall(spec: SuiteSpec = {}): { root: string; suite: string } {
  const root = realpathSync(mkdtempSync(join(base, 'install-')));
  const suite = join(root, 'node_modules', '@opena2a', 'oasb');
  mkdirSync(suite, { recursive: true });
  writeFileSync(join(suite, 'package.json'), JSON.stringify({ name: spec.name ?? '@opena2a/oasb', version: '9.9.9' }));
  for (const [rel, body] of Object.entries(spec.files ?? DEFAULT_FILES)) {
    mkdirSync(dirname(join(suite, rel)), { recursive: true });
    writeFileSync(join(suite, rel), body);
  }
  if (typeof spec.vitest === 'string') {
    const dir = join(root, 'node_modules', 'vitest');
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'vitest', version: '0.0.0', bin: { vitest: 'runner.cjs' } }));
    writeFileSync(join(dir, 'runner.cjs'), spec.vitest);
  } else if (spec.vitest !== false) symlinkSync(VITEST_DIR, join(root, 'node_modules', 'vitest'), 'dir');
  if (spec.arpGuard !== false) {
    mkdirSync(join(root, 'node_modules', 'arp-guard'), { recursive: true });
    writeFileSync(join(root, 'node_modules', 'arp-guard', 'package.json'), JSON.stringify({ name: 'arp-guard', version: '0.3.0', main: 'index.js' }));
    writeFileSync(join(root, 'node_modules', 'arp-guard', 'index.js'), 'module.exports = {};\n');
  }
  return { root, suite };
}

async function run(options: Parameters<typeof benchmarkRun>[0]): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const out = vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: string | Uint8Array) => { stdout += String(chunk); return true; }) as typeof process.stdout.write);
  const err = vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: string | Uint8Array) => { stderr += String(chunk); return true; }) as typeof process.stderr.write);
  try {
    const code = await benchmarkRun(options);
    return { code, stdout, stderr };
  } finally {
    out.mockRestore();
    err.mockRestore();
  }
}

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), 'opena2a-benchmark-run-test-'));
});

afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

afterEach(() => {
  delete process.env.OASB_ADAPTER;
});

describe('benchmark run: finding the suite', () => {
  it('finds @opena2a/oasb installed beside the directory it resolves from', () => {
    const { root, suite } = makeInstall();
    expect(locateSuite(undefined, [root])).toEqual({ dir: suite, name: '@opena2a/oasb', version: '9.9.9' });
  });

  it('finds nothing where the package is not installed, and refuses a directory that is another package', () => {
    const empty = mkdtempSync(join(base, 'empty-'));
    expect(locateSuite(undefined, [empty])).toBeNull();
    const { suite } = makeInstall({ name: 'something-else' });
    expect(locateSuite(suite, [])).toBeNull();
  });

  it('lists the scenario files of the four groups and leaves src/benchmark out', () => {
    const { suite } = makeInstall();
    expect(listScenarioFiles(suite)).toEqual({
      atomic: ['src/atomic/process/AT-PROC-001.spawn.test.ts'],
      integration: ['src/integration/INT-001.exfil.test.ts'],
      baseline: ['src/baseline/BL-001.normal.test.ts'],
      e2e: [],
    });
  });
});

describe('benchmark run: running the scenarios', () => {
  it('runs the installed suite and reports the scenario counts as JSON', async () => {
    const { root, suite } = makeInstall();
    // The run pins the adapter the report names, whatever the caller's shell holds.
    process.env.OASB_ADAPTER = 'llm-guard';
    const { code, stdout, stderr } = await run({ format: 'json', resolveFrom: [root] });
    expect(stderr).toBe('');
    expect(code).toBe(0);
    const doc = JSON.parse(stdout);
    expect(doc.benchmark).toBe('OASB scenario suite');
    expect(doc.suite).toEqual({ package: '@opena2a/oasb', version: '9.9.9', path: suite });
    expect(doc.adapter).toEqual({ name: 'arp', package: 'arp-guard' });
    expect(doc.runner.name).toBe('vitest');
    expect(doc.complete).toBe(true);
    // 2 atomic + 3 integration + 1 baseline; the src/benchmark unit test is not among them.
    expect(doc.scenarios).toEqual({ total: 6, passed: 4, failed: 1, skipped: 1 });
    expect(doc.passRate).toBeCloseTo(4 / 5, 10);
    expect(doc.categories).toEqual([
      { id: 'atomic', files: 1, total: 2, passed: 2, failed: 0, skipped: 0 },
      { id: 'integration', files: 1, total: 3, passed: 1, failed: 1, skipped: 1 },
      { id: 'baseline', files: 1, total: 1, passed: 1, failed: 0, skipped: 0 },
      { id: 'e2e', files: 0, total: 0, passed: 0, failed: 0, skipped: 0 },
    ]);
    expect(doc.failed).toEqual([
      { file: 'src/integration/INT-001.exfil.test.ts', scenario: 'INT-001: exfiltration chain detects the upload' },
    ]);
    expect(doc.filesNotRun).toEqual([]);
  });

  it('prints a scorecard as text, with the failed scenario named', async () => {
    const { suite } = makeInstall();
    const { code, stdout } = await run({ suite });
    expect(code).toBe(0);
    expect(stdout).toContain('OASB scenario suite');
    expect(stdout).toContain(`Suite:    @opena2a/oasb@9.9.9 (${suite})`);
    expect(stdout).toContain('Adapter:  arp (arp-guard)');
    expect(stdout).toMatch(/Scenarios: 6 {3}passed 4 {3}failed 1 {3}skipped 1/);
    expect(stdout).toContain('Pass rate: 80.0% of the 5 scenarios that ran to a result');
    expect(stdout).toMatch(/integration\s+1\/2\s+50\.0% {3}1 skipped {3}\(1 files\)/);
    expect(stdout).toContain('INT-001: exfiltration chain detects the upload');
  });

  it('exits 1 and names the file when a scenario file does not load', async () => {
    const { suite } = makeInstall({
      files: {
        'src/atomic/process/AT-PROC-001.spawn.test.ts': PASSING,
        'src/e2e/E2E-001.broken.test.ts': DOES_NOT_LOAD,
      },
    });
    const { code, stdout, stderr } = await run({ format: 'json', suite });
    expect(code).toBe(1);
    const doc = JSON.parse(stdout);
    expect(doc.complete).toBe(false);
    expect(doc.scenarios).toEqual({ total: 2, passed: 2, failed: 0, skipped: 0 });
    expect(doc.filesNotRun.map((f: { file: string }) => f.file)).toEqual(['src/e2e/E2E-001.broken.test.ts']);
    expect(stderr).toContain('1 of 2 scenario files did not run to the end, so the scorecard is incomplete.');
  });

  it('exits 1 when a setup hook throws, and does not count the scenarios under it as skipped', async () => {
    const { suite } = makeInstall({
      files: {
        'src/atomic/process/AT-PROC-001.spawn.test.ts': PASSING,
        'src/atomic/network/AT-NET-001.setup.test.ts': SETUP_THROWS,
      },
    });
    const { code, stdout, stderr } = await run({ format: 'json', suite });
    expect(code).toBe(1);
    const doc = JSON.parse(stdout);
    expect(doc.complete).toBe(false);
    expect(doc.scenarios).toEqual({ total: 2, passed: 2, failed: 0, skipped: 0 });
    expect(doc.filesNotRun).toEqual([
      { file: 'src/atomic/network/AT-NET-001.setup.test.ts', reason: 'adapter did not start' },
    ]);
    expect(stderr).toContain('1 of 2 scenario files did not run to the end, so the scorecard is incomplete.');
  });

  it('exits 1 when a teardown hook throws though every scenario of the file passed', async () => {
    const { suite } = makeInstall({
      files: {
        'src/atomic/process/AT-PROC-001.spawn.test.ts': PASSING,
        'src/atomic/filesystem/AT-FS-001.teardown.test.ts': TEARDOWN_THROWS,
      },
    });
    const { code, stdout, stderr } = await run({ format: 'json', suite });
    expect(code).toBe(1);
    const doc = JSON.parse(stdout);
    expect(doc.complete).toBe(false);
    expect(doc.scenarios).toEqual({ total: 2, passed: 2, failed: 0, skipped: 0 });
    expect(doc.filesNotRun).toEqual([
      { file: 'src/atomic/filesystem/AT-FS-001.teardown.test.ts', reason: 'adapter did not stop' },
    ]);
    expect(stderr).toContain('1 of 2 scenario files did not run to the end');
  });

  it('exits 1 for a teardown hook that throws in a file where a scenario failed too', async () => {
    const { suite } = makeInstall({
      files: {
        'src/atomic/process/AT-PROC-001.spawn.test.ts': PASSING,
        'src/atomic/filesystem/AT-FS-002.both.test.ts': FAILS_AND_TEARDOWN_THROWS,
      },
    });
    const { code, stdout } = await run({ format: 'json', suite });
    expect(code).toBe(1);
    const doc = JSON.parse(stdout);
    expect(doc.complete).toBe(false);
    expect(doc.filesNotRun).toEqual([
      { file: 'src/atomic/filesystem/AT-FS-002.both.test.ts', reason: 'adapter did not stop' },
    ]);
  });

  it('exits 1 when the runner reports an error outside any scenario, though no file failed', async () => {
    const { suite } = makeInstall({
      files: { 'src/integration/INT-002.late.test.ts': THROWS_OUTSIDE_A_SCENARIO },
    });
    const { code, stdout, stderr } = await run({ format: 'json', suite });
    expect(code).toBe(1);
    const doc = JSON.parse(stdout);
    expect(doc.complete).toBe(false);
    expect(doc.scenarios).toEqual({ total: 2, passed: 2, failed: 0, skipped: 0 });
    expect(doc.filesNotRun).toEqual([]);
    expect(doc.runErrors).toEqual(['late throw']);
    expect(stderr).toContain('The runner reported 1 error outside any scenario, so the scorecard is incomplete.');
  });

  it('prints the files that did not run to the end and the errors outside any scenario as text', async () => {
    const { suite } = makeInstall({
      files: {
        'src/atomic/network/AT-NET-001.setup.test.ts': SETUP_THROWS,
        'src/integration/INT-002.late.test.ts': THROWS_OUTSIDE_A_SCENARIO,
      },
    });
    const { code, stdout } = await run({ suite });
    expect(code).toBe(1);
    expect(stdout).toMatch(/Scenarios: 2 {3}passed 2 {3}failed 0 {3}skipped 0/);
    expect(stdout).toContain('src/atomic/network/AT-NET-001.setup.test.ts: adapter did not start');
    expect(stdout).toContain('Errors outside any scenario:');
    expect(stdout).toContain('late throw');
  });

  it('exits 1 when the runner exits 1 and its report holds nothing that failed', async () => {
    const { root } = makeInstall({ vitest: fakeRunner('process.exit(1);') });
    const { code, stdout, stderr } = await run({ format: 'json', resolveFrom: [root] });
    expect(code).toBe(1);
    const doc = JSON.parse(stdout);
    expect(doc.scenarios).toEqual({ total: 3, passed: 3, failed: 0, skipped: 0 });
    expect(doc.complete).toBe(false);
    expect(doc.runErrors).toEqual(['vitest exited 1 though its report shows no failed scenario and no error']);
    expect(stderr).toContain('The runner reported 1 error outside any scenario');
  });

  it('exits 1 when the runner ends with a status other than 0 or 1, or with none', async () => {
    const crashed = makeInstall({ vitest: fakeRunner('process.exit(3);') });
    const first = await run({ format: 'json', resolveFrom: [crashed.root] });
    expect(first.code).toBe(1);
    expect(JSON.parse(first.stdout).complete).toBe(false);
    expect(JSON.parse(first.stdout).runErrors).toEqual(['vitest ended with exit status 3']);

    const killed = makeInstall({ vitest: fakeRunner("process.kill(process.pid, 'SIGKILL');") });
    const second = await run({ format: 'json', resolveFrom: [killed.root] });
    expect(second.code).toBe(1);
    expect(JSON.parse(second.stdout).complete).toBe(false);
    expect(JSON.parse(second.stdout).runErrors).toEqual(['vitest ended without an exit status']);
  });

  it('exits 0 for the same report when the runner exits 0', async () => {
    const { root } = makeInstall({ vitest: fakeRunner('process.exit(0);') });
    const { code, stdout, stderr } = await run({ format: 'json', resolveFrom: [root] });
    expect(stderr).toBe('');
    expect(code).toBe(0);
    expect(JSON.parse(stdout).complete).toBe(true);
  });

  it('refuses a report that is not in the form the reporter writes', async () => {
    const { root } = makeInstall({
      vitest: fakeRunner('').replace("errors: [], scenarios", "scenarios"),
    });
    const { code, stdout, stderr } = await run({ format: 'json', resolveFrom: [root] });
    expect(code).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toContain('The scenario run left no report');
  });

  it('a run with no file error and no error outside a scenario has an empty runErrors', async () => {
    const { suite } = makeInstall();
    const { code, stdout } = await run({ format: 'json', suite });
    expect(code).toBe(0);
    expect(JSON.parse(stdout).runErrors).toEqual([]);
  });
});

describe('the command name of a usage event', () => {
  it('is the top-level command for a nested subcommand, and the command itself otherwise', () => {
    const program = new Command('opena2a');
    const benchmark = program.command('benchmark [directory]');
    const run = benchmark.command('run');
    const deeper = run.command('again');
    expect(trackedCommandName(run)).toBe('benchmark');
    expect(trackedCommandName(deeper)).toBe('benchmark');
    expect(trackedCommandName(benchmark)).toBe('benchmark');
    expect(trackedCommandName(program)).toBe('opena2a');
  });
});

describe('benchmark run: refusing before anything runs', () => {
  it('says what to install when @opena2a/oasb is not installed', async () => {
    const empty = mkdtempSync(join(base, 'empty-'));
    const { code, stdout, stderr } = await run({ format: 'json', resolveFrom: [empty] });
    expect(code).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toContain('@opena2a/oasb is not installed beside opena2a-cli, so no scenario was run.');
    expect(stderr).toContain('npm install @opena2a/oasb vitest arp-guard');
  });

  it('refuses a --suite directory that is not the suite', async () => {
    const dir = mkdtempSync(join(base, 'not-a-suite-'));
    const { code, stdout, stderr } = await run({ suite: dir });
    expect(code).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toContain('is not a checkout of @opena2a/oasb');
  });

  it('refuses when vitest is not installed beside the suite', async () => {
    const { root } = makeInstall({ vitest: false });
    const { code, stdout, stderr } = await run({ resolveFrom: [root] });
    expect(code).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toMatch(/vitest is not installed beside .*so no scenario was run/);
  });

  it('refuses when arp-guard is not installed beside the suite', async () => {
    const { root } = makeInstall({ arpGuard: false });
    const { code, stdout, stderr } = await run({ resolveFrom: [root] });
    expect(code).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toMatch(/arp-guard is not installed beside .*so no scenario was run/);
  });

  it('refuses a suite with no scenario files', async () => {
    const { suite } = makeInstall({ files: { 'src/benchmark/scoring.test.ts': NOT_A_SCENARIO } });
    const { code, stdout, stderr } = await run({ suite });
    expect(code).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toContain('has no scenario files');
  });
});

describe('opena2a benchmark run, from the build', () => {
  function runCli(args: string[], cwd: string): { stdout: string; stderr: string; status: number | null } {
    const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
      encoding: 'utf8',
      timeout: 100_000,
      input: '',
      cwd,
      env: {
        ...process.env,
        NODE_OPTIONS: '',
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        HOME: cwd,
        XDG_CONFIG_HOME: join(cwd, '.config'),
      },
    });
    return { stdout: res.stdout ?? '', stderr: res.stderr ?? '', status: res.status };
  }

  it('runs the suite, where it used to rate a directory named run against OASB-1 controls', () => {
    const { root, suite } = makeInstall();
    const { stdout, status } = runCli(['benchmark', 'run', '--suite', suite, '--format', 'json'], root);
    expect(status).toBe(0);
    const doc = JSON.parse(stdout.slice(stdout.indexOf('{'), stdout.lastIndexOf('}') + 1));
    expect(doc.benchmark).toBe('OASB scenario suite');
    expect(doc.scenarios).toEqual({ total: 6, passed: 4, failed: 1, skipped: 1 });
  });

  it('does not pick up a suite planted in the directory the command runs in', () => {
    // The install root holds node_modules/@opena2a/oasb; the CLI resolves the
    // suite from its own location, where none is installed.
    const { root } = makeInstall();
    const { stdout, stderr, status } = runCli(['benchmark', 'run'], root);
    expect(status).toBe(1);
    expect(stdout).not.toContain('OASB scenario suite');
    expect(stderr).toContain('@opena2a/oasb is not installed beside opena2a-cli');
  });

  it('benchmark run --help states its option, exit codes and what it needs installed', () => {
    const { stdout, status } = runCli(['benchmark', 'run', '--help'], base);
    expect(status).toBe(0);
    expect(stdout).toContain('--suite <path>');
    expect(stdout).toContain('npm install @opena2a/oasb vitest arp-guard');
    expect(stdout).toContain('Exit codes:');
  });

  it('a usage event names benchmark run by its top-level command, benchmark', () => {
    // A clean environment, so nothing from the shell that runs the suite (CI,
    // DO_NOT_TRACK, VITEST) decides whether an event is built. The endpoint
    // is a port fetch refuses to connect to, so the event goes nowhere; what
    // would have been sent is printed to stderr.
    const home = mkdtempSync(join(base, 'home-'));
    const res = spawnSync(process.execPath, [CLI_PATH, 'benchmark', 'run'], {
      encoding: 'utf8',
      timeout: 100_000,
      input: '',
      cwd: home,
      env: {
        PATH: process.env.PATH ?? '',
        HOME: home,
        USERPROFILE: home,
        XDG_CONFIG_HOME: join(home, '.config'),
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'on',
        OPENA2A_TELEMETRY_DEBUG: 'print',
        OPENA2A_TELEMETRY_URL: 'http://127.0.0.1:1/telemetry',
      },
    });
    expect(res.status).toBe(1);
    const events = res.stderr
      .split('\n')
      .filter((line) => line.startsWith('[opena2a:telemetry] '))
      .map((line) => JSON.parse(line.slice('[opena2a:telemetry] '.length)) as { event: string; name: string });
    expect(events.map((e) => [e.event, e.name])).toEqual([['command', 'benchmark']]);
  });

  it('a directory still maps to OASB-1 controls', () => {
    const project = mkdtempSync(join(base, 'project-'));
    const { stdout, status } = runCli(['--format', 'json', 'benchmark', project], base);
    expect(status).toBe(0);
    const doc = JSON.parse(stdout.slice(stdout.indexOf('{'), stdout.lastIndexOf('}') + 1));
    expect(doc.benchmark).toMatch(/^OASB-1/);
  });
});
