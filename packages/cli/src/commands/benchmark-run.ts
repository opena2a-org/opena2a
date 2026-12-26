/**
 * benchmark run.
 *
 * Runs the OASB attack-scenario suite, the scenarios `@opena2a/oasb` ships
 * under `src/atomic`, `src/integration`, `src/baseline` and `src/e2e`, and
 * prints a scorecard of how many passed.
 *
 * This is a different measurement from `opena2a benchmark [directory]`, which
 * maps a project directory to OASB-1 controls. The scenarios evaluate a
 * runtime security product: each one injects an attack (or, for the baseline
 * group, ordinary behaviour) and checks what the product reports.
 *
 * WHAT IS LOADED, AND FROM WHERE
 *
 *   @opena2a/oasb   the scenario files. Resolved from where this CLI is
 *                   installed, so a package placed in the directory the
 *                   command happens to run in is never picked up; `--suite`
 *                   names a checkout of the suite instead.
 *   vitest          the scenarios are vitest files and import it, and the
 *                   suite does not ship a runner of its own. Resolved beside
 *                   the suite, where the scenario files resolve it too.
 *   arp-guard       the product the scenarios drive. Resolved beside the
 *                   suite. Most scenario files construct the ARP adapter
 *                   directly, so the suite as published evaluates ARP and no
 *                   other product; the run pins OASB_ADAPTER to match, and
 *                   the report names the adapter rather than implying a
 *                   choice the suite does not honour.
 *
 * A missing piece is refused before anything runs, naming what to install:
 * a scorecard of scenarios that all failed to import would read as a product
 * that detects nothing.
 */

import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { childEnv } from '../adapters/registry.js';

export const OASB_PACKAGE = '@opena2a/oasb';

/** The product the published scenarios drive, and the package that provides it. */
const ADAPTER = 'arp';
const ADAPTER_PACKAGE = 'arp-guard';

/** Scenario groups, in the order the suite documents them. */
const SCENARIO_GROUPS = ['atomic', 'integration', 'baseline', 'e2e'] as const;
type ScenarioGroup = (typeof SCENARIO_GROUPS)[number];

export interface BenchmarkRunOptions {
  /** A checkout of the suite to run instead of the installed package. */
  suite?: string;
  ci?: boolean;
  format?: string;
  verbose?: boolean;
  /**
   * Directories module resolution starts from, in order, when no `suite` is
   * given. Defaults to this CLI's own location. A seam for tests.
   */
  resolveFrom?: string[];
}

export interface LocatedSuite {
  dir: string;
  name: string;
  version: string;
}

interface GroupCount {
  id: ScenarioGroup;
  files: number;
  total: number;
  passed: number;
  failed: number;
  skipped: number;
}

interface VitestAssertion {
  fullName?: string;
  title?: string;
  status?: string;
}

interface VitestFileResult {
  name?: string;
  status?: string;
  message?: string;
  assertionResults?: VitestAssertion[];
}

function readJson(file: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(file, 'utf8'));
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** The path with symlinks resolved, or the path itself when that fails. */
function realPath(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return p;
  }
}

/** The directory of `pkg` as resolved from each of `bases` in turn, or null. */
function packageDirFrom(pkg: string, bases: string[]): string | null {
  for (const base of bases) {
    try {
      const manifest = createRequire(join(base, 'noop.js')).resolve(`${pkg}/package.json`);
      return dirname(manifest);
    } catch {
      // not resolvable from this base; try the next
    }
  }
  return null;
}

/**
 * Find the suite: the directory `--suite` names, or `@opena2a/oasb` as
 * resolved from `bases`. Returns null when there is none, and for a
 * directory whose package.json does not name the suite.
 */
export function locateSuite(suite: string | undefined, bases: string[]): LocatedSuite | null {
  const found = suite ? resolve(suite) : packageDirFrom(OASB_PACKAGE, bases);
  if (!found) return null;
  // The runner reports files by their real path, so the suite is named by its
  // real path too and the two compare.
  const dir = realPath(found);
  const manifest = readJson(join(dir, 'package.json'));
  if (!manifest || manifest.name !== OASB_PACKAGE) return null;
  return {
    dir,
    name: OASB_PACKAGE,
    version: typeof manifest.version === 'string' ? manifest.version : 'unknown',
  };
}

function walkTestFiles(dir: string, out: string[]): void {
  let entries: string[];
  try {
    entries = readdirSync(dir).sort();
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry === 'node_modules') continue;
    const full = join(dir, entry);
    let isDir = false;
    try {
      isDir = statSync(full).isDirectory();
    } catch {
      continue;
    }
    if (isDir) walkTestFiles(full, out);
    else if (/\.test\.[cm]?[jt]s$/.test(entry)) out.push(full);
  }
}

/** The scenario files of a suite, by group, as paths relative to the suite. */
export function listScenarioFiles(suiteDir: string): Record<ScenarioGroup, string[]> {
  const groups = {} as Record<ScenarioGroup, string[]>;
  for (const group of SCENARIO_GROUPS) {
    const found: string[] = [];
    walkTestFiles(join(suiteDir, 'src', group), found);
    groups[group] = found.map((f) => relative(suiteDir, f).split(sep).join('/'));
  }
  return groups;
}

/** The entry script of the vitest installed at `vitestDir`, or null. */
function vitestEntry(vitestDir: string): string | null {
  const manifest = readJson(join(vitestDir, 'package.json'));
  const bin = manifest?.bin;
  const rel = typeof bin === 'string'
    ? bin
    : bin && typeof bin === 'object' ? (bin as Record<string, unknown>).vitest : undefined;
  if (typeof rel !== 'string') return null;
  const entry = join(vitestDir, rel);
  return existsSync(entry) ? entry : null;
}

interface RunnerResult {
  code: number | null;
  /** The last of what the runner printed, for a run that left no report. */
  tail: string;
}

function runVitest(entry: string, suiteDir: string, files: string[], reportFile: string, verbose: boolean): Promise<RunnerResult> {
  return new Promise((resolvePromise) => {
    const child = spawn(
      process.execPath,
      [entry, 'run', '--root', suiteDir, '--reporter=json', `--outputFile=${reportFile}`, ...files],
      {
        cwd: suiteDir,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: childEnv('vitest', { set: { OASB_ADAPTER: ADAPTER } }),
      },
    );
    let tail = '';
    const keep = (chunk: Buffer): void => {
      // The runner's own output goes to stderr under --verbose, so stdout
      // stays the scorecard (and, with --format json, one JSON document).
      if (verbose) process.stderr.write(chunk);
      tail = (tail + chunk.toString('utf8')).slice(-2000);
    };
    child.stdout.on('data', keep);
    child.stderr.on('data', keep);
    child.on('error', (err) => resolvePromise({ code: null, tail: `${tail}${err.message}\n` }));
    child.on('close', (code) => resolvePromise({ code, tail }));
  });
}

function refuse(message: string): number {
  process.stderr.write(`${message}\n`);
  return 1;
}

function percent(rate: number | null): string {
  return rate === null ? 'n/a' : `${(rate * 100).toFixed(1)}%`;
}

export async function benchmarkRun(options: BenchmarkRunOptions = {}): Promise<number> {
  const isJson = options.format === 'json';
  const bases = options.resolveFrom ?? [__dirname];

  const suite = locateSuite(options.suite, bases);
  if (!suite) {
    return refuse(options.suite
      ? `${resolve(options.suite)} is not a checkout of ${OASB_PACKAGE} (no package.json naming it), so no scenario was run.`
      : `${OASB_PACKAGE} is not installed beside opena2a-cli, so no scenario was run.\n` +
        `Install the suite, the runner its scenarios use and the product they drive where opena2a-cli is installed:\n` +
        `  npm install ${OASB_PACKAGE} vitest ${ADAPTER_PACKAGE}\n` +
        `or name a checkout of the suite: opena2a benchmark run --suite <path>`);
  }

  const groups = listScenarioFiles(suite.dir);
  const files = SCENARIO_GROUPS.flatMap((g) => groups[g]);
  if (files.length === 0) {
    return refuse(`${suite.name}@${suite.version} at ${suite.dir} has no scenario files under src/{${SCENARIO_GROUPS.join(',')}}, so no scenario was run.`);
  }

  const vitestDir = packageDirFrom('vitest', [suite.dir]);
  const entry = vitestDir ? vitestEntry(vitestDir) : null;
  if (!vitestDir || !entry) {
    return refuse(`vitest is not installed beside ${suite.dir}, so no scenario was run.\n` +
      `The scenarios are vitest files. Install it next to the suite: npm install vitest`);
  }
  const vitestVersion = readJson(join(vitestDir, 'package.json'))?.version;

  if (!packageDirFrom(ADAPTER_PACKAGE, [suite.dir])) {
    return refuse(`${ADAPTER_PACKAGE} is not installed beside ${suite.dir}, so no scenario was run.\n` +
      `The scenarios drive ARP, which ${ADAPTER_PACKAGE} provides. Install it next to the suite: npm install ${ADAPTER_PACKAGE}`);
  }

  if (!isJson) {
    process.stdout.write(`\n  OASB scenario suite\n`);
    process.stdout.write(`  Suite:    ${suite.name}@${suite.version} (${suite.dir})\n`);
    process.stdout.write(`  Adapter:  ${ADAPTER} (${ADAPTER_PACKAGE})\n`);
    process.stdout.write(`  Running ${files.length} scenario files with vitest ${String(vitestVersion ?? 'unknown')} ...\n`);
  }

  const started = Date.now();
  const workDir = mkdtempSync(join(tmpdir(), 'opena2a-benchmark-run-'));
  let report: Record<string, unknown> | null;
  let runner: RunnerResult;
  try {
    const reportFile = join(workDir, 'report.json');
    runner = await runVitest(entry, suite.dir, files, reportFile, options.verbose ?? false);
    report = readJson(reportFile);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
  const durationMs = Date.now() - started;

  if (!report || !Array.isArray(report.testResults)) {
    return refuse(`The scenario run left no report (vitest exited ${runner.code ?? 'without a status'}), so there is no scorecard.\n${runner.tail.trimEnd()}`);
  }

  // Count by the files that were asked for: a result for any other file is
  // not a scenario, and a file with no result did not run.
  const byFile = new Map<string, VitestFileResult>();
  for (const fileResult of report.testResults as VitestFileResult[]) {
    if (typeof fileResult?.name !== 'string') continue;
    byFile.set(relative(suite.dir, realPath(fileResult.name)).split(sep).join('/'), fileResult);
  }

  const categories: GroupCount[] = [];
  const failed: Array<{ file: string; scenario: string }> = [];
  const notRun: Array<{ file: string; reason: string }> = [];
  for (const group of SCENARIO_GROUPS) {
    const count: GroupCount = { id: group, files: groups[group].length, total: 0, passed: 0, failed: 0, skipped: 0 };
    for (const file of groups[group]) {
      const fileResult = byFile.get(file);
      const assertions = fileResult?.assertionResults ?? [];
      if (!fileResult || (assertions.length === 0 && fileResult.status === 'failed')) {
        const reason = (fileResult?.message ?? '').split('\n')[0].trim();
        notRun.push({ file, reason: reason || 'the runner reported no result for this file' });
        continue;
      }
      for (const assertion of assertions) {
        count.total += 1;
        if (assertion.status === 'passed') count.passed += 1;
        else if (assertion.status === 'failed') {
          count.failed += 1;
          failed.push({ file, scenario: assertion.fullName ?? assertion.title ?? '(unnamed)' });
        } else count.skipped += 1;
      }
    }
    categories.push(count);
  }

  const sum = (pick: (c: GroupCount) => number): number => categories.reduce((n, c) => n + pick(c), 0);
  const scenarios = {
    total: sum((c) => c.total),
    passed: sum((c) => c.passed),
    failed: sum((c) => c.failed),
    skipped: sum((c) => c.skipped),
  };
  const decided = scenarios.passed + scenarios.failed;
  const passRate = decided > 0 ? scenarios.passed / decided : null;
  const complete = notRun.length === 0 && scenarios.total > 0;

  if (isJson) {
    process.stdout.write(JSON.stringify({
      benchmark: 'OASB scenario suite',
      suite: { package: suite.name, version: suite.version, path: suite.dir },
      adapter: { name: ADAPTER, package: ADAPTER_PACKAGE },
      runner: { name: 'vitest', version: typeof vitestVersion === 'string' ? vitestVersion : null },
      complete,
      scenarios,
      /** passed / (passed + failed); skipped scenarios are in neither. null when none was decided. */
      passRate,
      categories,
      failed,
      filesNotRun: notRun,
      durationMs,
    }, null, 2) + '\n');
  } else {
    process.stdout.write(`\n  Scenarios: ${scenarios.total}   passed ${scenarios.passed}   failed ${scenarios.failed}   skipped ${scenarios.skipped}\n`);
    process.stdout.write(`  Pass rate: ${percent(passRate)} of the ${decided} scenarios that ran to a result\n\n`);
    for (const c of categories) {
      const rate = c.passed + c.failed > 0 ? c.passed / (c.passed + c.failed) : null;
      process.stdout.write(`  ${c.id.padEnd(12)} ${String(c.passed).padStart(4)}/${String(c.passed + c.failed).padEnd(4)} ${percent(rate).padStart(6)}` +
        `${c.skipped > 0 ? `   ${c.skipped} skipped` : ''}   (${c.files} files)\n`);
    }
    if (failed.length > 0) {
      const shown = options.verbose ? failed : failed.slice(0, 10);
      process.stdout.write(`\n  Failed scenarios:\n`);
      for (const f of shown) process.stdout.write(`    ${f.scenario}\n      ${f.file}\n`);
      if (shown.length < failed.length) {
        process.stdout.write(`    ... and ${failed.length - shown.length} more (--verbose lists them all)\n`);
      }
    }
    if (notRun.length > 0) {
      process.stdout.write(`\n  Files that did not run (their scenarios are in no count above):\n`);
      for (const f of notRun) process.stdout.write(`    ${f.file}: ${f.reason}\n`);
    }
    process.stdout.write('\n');
  }

  if (!complete) {
    return refuse(scenarios.total === 0
      ? 'No scenario ran, so the scorecard is empty.'
      : `${notRun.length} of ${files.length} scenario files did not run, so the scorecard is incomplete.`);
  }
  return 0;
}
