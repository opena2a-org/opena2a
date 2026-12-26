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
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { benchmarkRun, listScenarioFiles, locateSuite } from '../../src/commands/benchmark-run.js';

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

let base: string;

interface SuiteSpec {
  vitest?: boolean;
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
  if (spec.vitest !== false) symlinkSync(VITEST_DIR, join(root, 'node_modules', 'vitest'), 'dir');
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
    expect(stderr).toContain('1 of 2 scenario files did not run, so the scorecard is incomplete.');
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

  it('a directory still maps to OASB-1 controls', () => {
    const project = mkdtempSync(join(base, 'project-'));
    const { stdout, status } = runCli(['--format', 'json', 'benchmark', project], base);
    expect(status).toBe(0);
    const doc = JSON.parse(stdout.slice(stdout.indexOf('{'), stdout.lastIndexOf('}') + 1));
    expect(doc.benchmark).toMatch(/^OASB-1/);
  });
});
