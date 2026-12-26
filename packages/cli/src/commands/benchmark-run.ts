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
 *
 * WHAT COUNTS
 *
 * A scenario is counted when its file ran from its first setup hook to its
 * last teardown hook with no error outside a scenario. A file that did not
 * load, or one of whose setup or teardown hooks threw, is counted nowhere and
 * is named instead: the runner marks the scenarios under a failed setup hook
 * skipped, which would read as scenarios the suite chose not to run. The
 * scorecard is complete, and the exit status 0, only when every file was
 * counted, the runner reported no error outside a scenario, and its exit
 * status is one the counted scenarios account for.
 *
 * The runner's own JSON report cannot tell these apart (a file is `failed`
 * whether a scenario or a hook failed, and an error thrown outside a test
 * fails no file in it), so the run is read through RUN_REPORTER below.
 */

import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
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

/** One scenario file as RUN_REPORTER wrote it. */
interface ReportedFile {
  path: string;
  /** Errors outside a scenario: the file did not load, or a hook of a suite threw. */
  errors: string[];
  scenarios: Array<{ name: string; status: string }>;
}

/** What RUN_REPORTER wrote, once its shape has been checked. */
interface RunReport {
  files: ReportedFile[];
  /** Errors the runner caught outside any file's tests. */
  unhandled: string[];
}

/**
 * The reporter the runner is started with, written beside the report it
 * writes. It is plain JavaScript in a string because the runner imports it:
 * a file of this package's build would be CommonJS inside a transformed
 * module graph. It reads the runner's task tree: a file is a suite with
 * `tasks`, a suite carries the errors of its own hooks in `result.errors`,
 * and a test has `result.state`. `onTestRunEnd` is the end-of-run hook of
 * vitest 4, which this was run against (4.1.11); `onFinished` is the one
 * earlier releases call, and where both are called they write the same
 * report. A runner that calls neither leaves no report, and a run with no
 * report is refused, not scored.
 *
 * A scenario whose state is not pass, fail, skip or todo did not finish, and
 * is written as an error of its file and not as a result.
 */
const RUN_REPORTER = `import { writeFileSync } from 'node:fs';

const messages = (errors) => (Array.isArray(errors) ? errors : []).map((e) => String((e && e.message) || e));

function walk(suite, titles, out) {
  for (const task of Array.isArray(suite.tasks) ? suite.tasks : []) {
    if (Array.isArray(task.tasks)) {
      out.errors.push(...messages(task.result && task.result.errors));
      walk(task, [...titles, task.name], out);
      continue;
    }
    const name = [...titles, task.name].join(' ');
    const state = (task.result && task.result.state) || task.mode;
    if (state === 'pass') out.scenarios.push({ name, status: 'passed' });
    else if (state === 'fail') out.scenarios.push({ name, status: 'failed' });
    else if (state === 'skip' || state === 'todo') out.scenarios.push({ name, status: 'skipped' });
    else out.errors.push('the scenario "' + name + '" did not finish');
  }
}

export default class BenchmarkRunReporter {
  write(files, unhandled) {
    const report = { files: [], unhandled: messages(unhandled) };
    for (const file of Array.isArray(files) ? files : []) {
      const out = { path: file.filepath, errors: messages(file.result && file.result.errors), scenarios: [] };
      walk(file, [], out);
      report.files.push(out);
    }
    writeFileSync(REPORT_FILE, JSON.stringify(report));
  }
  onFinished(files, errors) { this.write(files, errors); }
  onTestRunEnd(modules, errors) { this.write((Array.isArray(modules) ? modules : []).map((m) => m.task), errors); }
}
`;

/** The report at `file` when it has the shape RUN_REPORTER writes, or null. */
function readRunReport(file: string): RunReport | null {
  const parsed = readJson(file);
  if (!parsed || !Array.isArray(parsed.files) || !Array.isArray(parsed.unhandled)) return null;
  const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');
  if (!strings(parsed.unhandled)) return null;
  for (const f of parsed.files as unknown[]) {
    const r = f as Partial<ReportedFile> | null;
    if (!r || typeof r.path !== 'string' || !strings(r.errors) || !Array.isArray(r.scenarios)) return null;
    if (!r.scenarios.every((s) => s && typeof s.name === 'string' && typeof s.status === 'string')) return null;
  }
  return { files: parsed.files as ReportedFile[], unhandled: parsed.unhandled };
}

/** The first line of an error message, for a one-line reason. */
function firstLine(message: string): string {
  return message.split('\n')[0].trim();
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

function runVitest(entry: string, suiteDir: string, files: string[], reporterFile: string, verbose: boolean): Promise<RunnerResult> {
  return new Promise((resolvePromise) => {
    const child = spawn(
      process.execPath,
      [entry, 'run', '--root', suiteDir, `--reporter=${reporterFile}`, ...files],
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
  let report: RunReport | null;
  let runner: RunnerResult;
  try {
    const reportFile = join(workDir, 'report.json');
    const reporterFile = join(workDir, 'reporter.mjs');
    writeFileSync(reporterFile, `const REPORT_FILE = ${JSON.stringify(reportFile)};\n${RUN_REPORTER}`);
    runner = await runVitest(entry, suite.dir, files, reporterFile, options.verbose ?? false);
    report = readRunReport(reportFile);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
  const durationMs = Date.now() - started;

  if (!report) {
    return refuse(`The scenario run left no report (vitest exited ${runner.code ?? 'without a status'}), so there is no scorecard.\n${runner.tail.trimEnd()}`);
  }

  // Count by the files that were asked for: a result for any other file is
  // not a scenario, and a file with no result did not run.
  const byFile = new Map<string, ReportedFile>();
  for (const reported of report.files) {
    byFile.set(relative(suite.dir, realPath(reported.path)).split(sep).join('/'), reported);
  }

  const categories: GroupCount[] = [];
  const failed: Array<{ file: string; scenario: string }> = [];
  const notRun: Array<{ file: string; reason: string }> = [];
  for (const group of SCENARIO_GROUPS) {
    const count: GroupCount = { id: group, files: groups[group].length, total: 0, passed: 0, failed: 0, skipped: 0 };
    for (const file of groups[group]) {
      const reported = byFile.get(file);
      // The one place a file is admitted to the counts: it has a result, no
      // error outside a scenario, and at least one scenario.
      const reason = !reported
        ? 'the runner reported no result for this file'
        : reported.errors.length > 0
          ? firstLine(reported.errors[0]) || 'an error outside a scenario, with no message'
          : reported.scenarios.length === 0
            ? 'the file holds no scenario'
            : null;
      if (!reported || reason !== null) {
        notRun.push({ file, reason: reason ?? '' });
        continue;
      }
      for (const scenario of reported.scenarios) {
        count.total += 1;
        if (scenario.status === 'passed') count.passed += 1;
        else if (scenario.status === 'failed') {
          count.failed += 1;
          failed.push({ file, scenario: scenario.name || '(unnamed)' });
        } else count.skipped += 1;
      }
    }
    categories.push(count);
  }

  // Errors that belong to no counted scenario and to no file named above.
  const runErrors = report.unhandled.map((message) => firstLine(message) || 'an error with no message');
  // The runner's exit status is its own verdict on the whole run: 0 for a
  // clean one and 1 for one in which something failed. A failed scenario, a
  // file named above or an error listed here accounts for a 1; with none of
  // them something failed that the report does not show. Any other status,
  // or none, is a runner that did not end in its ordinary way. Neither is
  // called complete on the report's word.
  if (runner.code !== 0 && runner.code !== 1) {
    runErrors.push(`vitest ended ${runner.code === null ? 'without an exit status' : `with exit status ${runner.code}`}`);
  } else if (runner.code === 1 && failed.length === 0 && notRun.length === 0 && runErrors.length === 0) {
    runErrors.push('vitest exited 1 though its report shows no failed scenario and no error');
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
  const complete = notRun.length === 0 && runErrors.length === 0 && scenarios.total > 0;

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
      /** Files counted nowhere above: no result, no scenario, or an error outside a scenario (a failed import, a setup or teardown hook that threw). */
      filesNotRun: notRun,
      /** Errors the runner reported outside any scenario and any one file. */
      runErrors,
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
      process.stdout.write(`\n  Files that did not run to the end (their scenarios are in no count above):\n`);
      for (const f of notRun) process.stdout.write(`    ${f.file}: ${f.reason}\n`);
    }
    if (runErrors.length > 0) {
      process.stdout.write(`\n  Errors outside any scenario:\n`);
      for (const message of runErrors) process.stdout.write(`    ${message}\n`);
    }
    process.stdout.write('\n');
  }

  if (!complete) {
    const why: string[] = [];
    if (notRun.length > 0) why.push(`${notRun.length} of ${files.length} scenario files did not run to the end, so the scorecard is incomplete.`);
    if (runErrors.length > 0) why.push(`The runner reported ${runErrors.length} error${runErrors.length === 1 ? '' : 's'} outside any scenario, so the scorecard is incomplete.`);
    if (scenarios.total === 0) why.push('No scenario was counted, so the scorecard is empty.');
    return refuse(why.join('\n'));
  }
  return 0;
}
