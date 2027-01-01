/**
 * The exit code of `opena2a init` follows the findings it shows once the
 * repository's policy file is applied: 1 while a critical finding is shown,
 * 0 otherwise. A CI job gates on that code, so a finding the policy file
 * removed must not fail the job, and one it left in must.
 *
 * Every case runs the built command (dist/index.js, so `npm run build`
 * first) on a small project in a temporary folder, once for the text
 * assessment and once for `--json`, and holds three things together: the
 * process exit code, the critical findings in the report, and the critical
 * findings printed. __tests__/commands/init-project-file.test.ts holds what
 * the policy file removes, for the value `init()` returns in this process;
 * this file holds the code the command exits with.
 *
 * Nothing leaves the machine: the Registry advisory request and telemetry
 * are off, and HOME is a temporary folder, so the shell history check reads
 * nothing of the machine that runs the suite.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { INIT_CHECKS } from '../../src/commands/init.js';

const CLI_PATH = path.resolve(__dirname, '../../dist/index.js');

/** Two runs of the command per case, each well under this. */
const CASE_TIMEOUT_MS = 90_000;

/** The file of the fixture that holds the credential, and the one that holds none. */
const CREDENTIAL_FILE = 'config/provider.js';
const OTHER_FILE = 'lib/other.js';

/**
 * Shaped like a provider key and assembled here from parts, so that no line
 * of this file holds a key or the start of one.
 */
const fakeKey = `${['sk', 'ant', 'api03'].join('-')}-${'A'.repeat(85)}`;

interface Finding {
  findingId: string;
  severity: string;
  locations: { file: string; line: number }[];
}

interface Report {
  directory: string;
  findings: Finding[];
  projectFile?: { name: string; pathsRemoved: number; checksRemoved: number; checksSkipped: string[] };
}

interface Outcome {
  /** Exit code of the text run. */
  code: number | null;
  /** The text assessment, as printed. */
  text: string;
  /** Lines of the text assessment that print a critical finding. */
  criticalLines: string[];
  /** Exit code of the `--json` run. */
  jsonCode: number | null;
  report: Report;
  /** Critical findings of the report. */
  critical: Finding[];
  /** Paths, relative to the project, that a critical finding points at. */
  criticalPaths: string[];
}

let scratch: string;
let home: string;
let tmp: string;
let project: string;
let projects = 0;

function runCli(args: string[]): { code: number | null; stdout: string; stderr: string } {
  // A clean environment: no variable of the shell that runs the suite reaches
  // the shell environment check, and nothing is written under the real home.
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    HOME: home,
    USERPROFILE: home,
    TMPDIR: tmp,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
  };
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  const result = spawnSync(process.execPath, [CLI_PATH, 'init', project, '--no-advisories', ...args], {
    cwd: project,
    env,
    encoding: 'utf-8',
    timeout: CASE_TIMEOUT_MS / 2,
  });
  if (result.error) throw result.error;
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** Runs init on the project in both formats. */
function assess(): Outcome {
  const textRun = runCli([]);
  const jsonRun = runCli(['--json']);
  let report: Report;
  try {
    report = JSON.parse(jsonRun.stdout) as Report;
  } catch {
    throw new Error(`init --json printed no report (exit ${jsonRun.code}):\n${jsonRun.stdout}\n${jsonRun.stderr}`);
  }
  const critical = report.findings.filter(f => f.severity === 'critical');
  return {
    code: textRun.code,
    text: textRun.stdout,
    criticalLines: textRun.stdout.split('\n').filter(line => /^\s*CRITICAL\s/.test(line)),
    jsonCode: jsonRun.code,
    report,
    critical,
    criticalPaths: critical
      .flatMap(f => f.locations.map(l => path.relative(report.directory, l.file).split(path.sep).join('/')))
      .sort(),
  };
}

/**
 * The rule itself, whatever the case: both formats exit with the same code,
 * and that code is 1 exactly when a critical finding is shown, in the report
 * and in the text.
 */
function expectCodeFollowsFindings(outcome: Outcome): void {
  const expected = outcome.critical.length > 0 ? 1 : 0;
  expect(outcome.criticalLines.length, outcome.text).toBe(outcome.critical.length);
  expect(outcome.jsonCode, JSON.stringify(outcome.report.findings)).toBe(expected);
  expect(outcome.code, outcome.text).toBe(expected);
}

/** The line of the text assessment that says a policy file was read. */
function policyLines(outcome: Outcome): string[] {
  return outcome.text.split('\n').filter(line => /^\s*Project file\s/.test(line));
}

function write(rel: string, content: string): void {
  const file = path.join(project, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}

/** The credential of cases 1, 3, 4 and 5: the project's only critical finding. */
function writeCredential(): void {
  write(CREDENTIAL_FILE, `const key = "${fakeKey}";\n`);
}

describe('init exit code once the policy file is applied', () => {
  beforeAll(() => {
    if (!fs.existsSync(CLI_PATH)) {
      throw new Error(`${CLI_PATH} is missing: run \`npm run build\` before this suite`);
    }
    // realpath: the report names the directory as resolved, and /tmp is a link on macOS.
    scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-init-exit-')));
    home = path.join(scratch, 'home');
    tmp = path.join(scratch, 'tmp');
    fs.mkdirSync(home);
    fs.mkdirSync(tmp);
  });

  afterAll(() => {
    if (scratch) fs.rmSync(scratch, { recursive: true, force: true });
  });

  beforeEach(() => {
    project = path.join(scratch, `project-${++projects}`);
    fs.mkdirSync(project);
    write('package.json', JSON.stringify({ name: 'exit-code-fixture', version: '1.0.0' }));
    write('package-lock.json', '{}');
    write('.gitignore', '.env\nnode_modules\n');
    write(OTHER_FILE, 'module.exports = 1;\n');
  });

  it('case 1, a hardcoded credential and no policy file: the critical finding is printed and init exits 1', () => {
    writeCredential();

    const outcome = assess();

    expectCodeFollowsFindings(outcome);
    expect(outcome.code).toBe(1);
    expect(outcome.jsonCode).toBe(1);
    expect(outcome.criticalPaths).toEqual([CREDENTIAL_FILE]);
    expect(outcome.criticalLines).toHaveLength(1);
    expect(outcome.text).toContain(`${CREDENTIAL_FILE}:1`);
    // No policy file: none is reported as read.
    expect(policyLines(outcome)).toEqual([]);
    expect(outcome.report.projectFile).toBeUndefined();
  }, CASE_TIMEOUT_MS);

  it('case 2, findings but none critical: they are printed and init exits 0', () => {
    // A .env file that .gitignore does not cover: a finding below critical.
    write('.gitignore', 'node_modules\n');
    write('.env', 'PORT=3000\n');

    const outcome = assess();

    expectCodeFollowsFindings(outcome);
    expect(outcome.report.findings.length).toBeGreaterThan(0);
    expect(outcome.critical).toEqual([]);
    expect(outcome.criticalLines).toEqual([]);
    expect(outcome.text).toMatch(/^\s*(HIGH|MEDIUM|LOW)\s/m);
    expect(outcome.code).toBe(0);
    expect(outcome.jsonCode).toBe(0);
  }, CASE_TIMEOUT_MS);

  it('case 3, the policy file excludes the file that holds the credential: no finding, the file is named as read, and init exits 0', () => {
    writeCredential();
    write('.opena2a.yaml', `version: 1\nscan:\n  exclude:\n    - ${CREDENTIAL_FILE}\n`);

    const outcome = assess();

    expectCodeFollowsFindings(outcome);
    expect(outcome.critical).toEqual([]);
    expect(outcome.criticalLines).toEqual([]);
    expect(outcome.text).not.toContain(CREDENTIAL_FILE);
    expect(policyLines(outcome)).toHaveLength(1);
    expect(policyLines(outcome)[0]).toContain('.opena2a.yaml read: 1 path and 0 checks left out of this scan');
    expect(outcome.report.projectFile?.name).toBe('.opena2a.yaml');
    expect(outcome.code).toBe(0);
    expect(outcome.jsonCode).toBe(0);
  }, CASE_TIMEOUT_MS);

  it('case 4, the policy file switches off the check that found the credential: no finding, and init exits 0', () => {
    writeCredential();
    // scan.checks limits the run to the checks it names: every check but the
    // one that reads source files for credentials.
    const kept = INIT_CHECKS.filter(check => check !== 'credentials');
    write('.opena2a.yaml', `version: 1\nscan:\n  checks:\n${kept.map(check => `    - ${check}\n`).join('')}`);

    const outcome = assess();

    expectCodeFollowsFindings(outcome);
    expect(outcome.critical).toEqual([]);
    expect(outcome.criticalLines).toEqual([]);
    expect(outcome.text).not.toContain(CREDENTIAL_FILE);
    expect(policyLines(outcome)).toHaveLength(1);
    expect(policyLines(outcome)[0]).toContain('.opena2a.yaml read: 0 paths and 1 check left out of this scan');
    expect(outcome.report.projectFile?.checksSkipped).toEqual(['credentials']);
    expect(outcome.code).toBe(0);
    expect(outcome.jsonCode).toBe(0);
  }, CASE_TIMEOUT_MS);

  it('case 5, the policy file excludes another file: the finding is still printed and init still exits 1', () => {
    writeCredential();
    write('.opena2a.yaml', `version: 1\nscan:\n  exclude:\n    - ${OTHER_FILE}\n`);

    const outcome = assess();

    expectCodeFollowsFindings(outcome);
    // The policy file was applied: the other file is the one path left out.
    expect(policyLines(outcome)).toHaveLength(1);
    expect(policyLines(outcome)[0]).toContain('.opena2a.yaml read: 1 path and 0 checks left out of this scan');
    expect(outcome.report.projectFile?.pathsRemoved).toBe(1);
    expect(outcome.criticalPaths).toEqual([CREDENTIAL_FILE]);
    expect(outcome.criticalLines).toHaveLength(1);
    expect(outcome.text).toContain(`${CREDENTIAL_FILE}:1`);
    expect(outcome.code).toBe(1);
    expect(outcome.jsonCode).toBe(1);
  }, CASE_TIMEOUT_MS);
});
