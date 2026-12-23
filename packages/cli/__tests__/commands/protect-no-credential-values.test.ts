/**
 * protect never prints a complete credential value.
 *
 * `protect --format json` serialized every result with the whole match,
 * `value` included, keyed its liveness results by the value, and printed a
 * failed store's error message as the store wrote it. Each run below captures
 * standard output and standard error, reads every report and project file the
 * run wrote, and compares them with the strings planted in the project.
 */
import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

/**
 * protect writes broker policies, and after a failed store the shell profile,
 * under the home directory. A throwaway HOME keeps both off the developer's
 * own; it is set before protect is imported because some modules read the
 * home directory when they load.
 */
const sandbox = await vi.hoisted(async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-values-home-'));
  const home = path.join(root, 'home');
  fs.mkdirSync(home);
  const keys = ['HOME', 'USERPROFILE', 'XDG_CONFIG_HOME'] as const;
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.XDG_CONFIG_HOME = path.join(home, '.config');
  return { root, home, saved };
});

/** The store protect migrates into: in memory, and failing when a test says so. */
const store = vi.hoisted(() => ({
  secrets: [] as Array<{ name: string; value: string }>,
  failWith: null as null | ((name: string, value: string) => Error),
}));

vi.mock('secretless-ai', () => {
  class SecretStore {
    async setSecret(name: string, value: string): Promise<void> {
      if (store.failWith) throw store.failWith(name, value);
      store.secrets.push({ name, value });
    }
  }
  return { SecretStore, readBackendConfig: () => 'local' };
});

// Without --ci protect asks before it migrates, and afterwards where to keep
// the credentials. The answers: yes, and where they are.
vi.mock('@inquirer/prompts', () => ({
  confirm: vi.fn(async () => true),
  select: vi.fn(async () => 'local'),
  input: vi.fn(async () => ''),
}));

import { protect, _protectInternals, type ProtectOptions } from '../../src/commands/protect.js';

afterAll(() => {
  for (const [key, value] of Object.entries(sandbox.saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(sandbox.root, { recursive: true, force: true });
});

// Made-up values in the shape of an Anthropic key and a GitHub token,
// assembled at run time so no credential-shaped literal is committed.
const ANTHROPIC_VALUE = 'sk-ant-api03-' + 'Q7vK2mXp9LrT4wZb'.repeat(5) + 'Hn3c8';
const GITHUB_VALUE = 'ghp_' + 'R4tY8uIo2pAs6dFg0hJk3lZx7cVb5nMq1wEr';
const VALUES = [ANTHROPIC_VALUE, GITHUB_VALUE];

const SOURCE = `const anthropic = "${ANTHROPIC_VALUE}";\nconst github = "${GITHUB_VALUE}";\n`;

interface Run {
  exitCode: number;
  out: string;
  err: string;
}

async function run(options: ProtectOptions): Promise<Run> {
  const out: string[] = [];
  const err: string[] = [];
  const origOut = process.stdout.write;
  const origErr = process.stderr.write;
  process.stdout.write = ((chunk: unknown) => { out.push(String(chunk)); return true; }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: unknown) => { err.push(String(chunk)); return true; }) as typeof process.stderr.write;
  try {
    const exitCode = await protect(options);
    return { exitCode, out: out.join(''), err: err.join('') };
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

/** Every file under `dir`, as `relative path -> content`. */
function readTree(dir: string, base = dir): Map<string, string> {
  const files = new Map<string, string>();
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) for (const [k, v] of readTree(full, base)) files.set(k, v);
    else if (entry.isFile()) files.set(path.relative(base, full), fs.readFileSync(full, 'utf-8'));
  }
  return files;
}

/**
 * The report in standard output. With --verbose a migration prints one status
 * line per credential ahead of it.
 */
function jsonReport(out: string): any {
  return JSON.parse(out.slice(out.indexOf('{')));
}

function expectNoValue(text: string, where: string, values: readonly string[] = VALUES): void {
  for (const value of values) {
    expect(text.includes(value), `${where} holds a complete credential value`).toBe(false);
  }
}

describe('protect prints no complete credential value', () => {
  let project: string;
  let reports: string;
  let stdinTty: PropertyDescriptor | undefined;

  beforeEach(() => {
    project = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-values-'));
    reports = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-protect-values-report-'));
    fs.writeFileSync(path.join(project, 'package.json'), '{"name": "two-values"}\n');
    fs.writeFileSync(path.join(project, 'config.js'), SOURCE);
    store.secrets.length = 0;
    store.failWith = null;
    stdinTty = Object.getOwnPropertyDescriptor(process.stdin, 'isTTY');
    vi.stubGlobal('fetch', vi.fn(async () => ({ status: 403 })));
  });

  afterEach(() => {
    if (stdinTty) Object.defineProperty(process.stdin, 'isTTY', stdinTty);
    else delete (process.stdin as { isTTY?: boolean }).isTTY;
    vi.unstubAllGlobals();
    fs.rmSync(project, { recursive: true, force: true });
    fs.rmSync(reports, { recursive: true, force: true });
  });

  /** Without --ci protect asks only on a terminal; give it one. */
  function onTerminal(): void {
    Object.defineProperty(process.stdin, 'isTTY', { value: true, configurable: true });
  }

  const formats = ['json', 'text'] as const;
  const ciModes = [true, false] as const;

  for (const format of formats) {
    for (const ci of ciModes) {
      const label = `--format ${format}${ci ? ' --ci' : ''}`;

      it(`--dry-run ${label}: no stream and no report holds a value, and no project file changes`, async () => {
        const before = readTree(project);
        const reportPath = path.join(reports, 'report.html');

        const r = await run({ targetDir: project, dryRun: true, ci, format, verbose: true, report: reportPath });

        expect(r.exitCode).toBe(0);
        expectNoValue(r.out, 'standard output');
        expectNoValue(r.err, 'standard error');
        expectNoValue(fs.readFileSync(reportPath, 'utf-8'), 'the HTML report');
        // The preview is a preview: the project is as it was, values and all.
        expect(readTree(project)).toEqual(before);
        expect(store.secrets).toEqual([]);

        // The fixture was detected, or the absence above proves nothing.
        if (format === 'json') {
          const report = jsonReport(r.out);
          expect(report.totalFound).toBe(2);
          expect(report.results).toHaveLength(2);
          for (const result of report.results) {
            expect(result.credential).not.toHaveProperty('value');
            expect(result.credential.filePath).toBe(path.join(project, 'config.js'));
            expect(result.credential.line).toBeGreaterThan(0);
            expect(result.credential.findingId).toMatch(/^[A-Z]+-/);
            expect(result.credential.envVar).toMatch(/^[A-Z][A-Z0-9_]*$/);
          }
        } else {
          expect(r.out).toContain('Found 2 credential(s)');
        }
      });

      it(`apply ${label}: no stream, no report and no file left in the project holds a value`, async () => {
        if (!ci) onTerminal();
        const reportPath = path.join(reports, 'report.html');

        const r = await run({ targetDir: project, ci, format, verbose: true, report: reportPath });

        expect(r.exitCode).toBe(0);
        expectNoValue(r.out, 'standard output');
        expectNoValue(r.err, 'standard error');
        expectNoValue(fs.readFileSync(reportPath, 'utf-8'), 'the HTML report');
        for (const [file, content] of readTree(project)) expectNoValue(content, file);

        // The migration ran: both values went to the store and left the source.
        expect(store.secrets.map((s) => s.value).sort()).toEqual([...VALUES].sort());
        if (format === 'json') {
          const report = jsonReport(r.out);
          expect(report.totalFound).toBe(2);
          expect(report.migrated).toBe(2);
          expect(report.results).toHaveLength(2);
          for (const result of report.results) {
            expect(result.credential).not.toHaveProperty('value');
            expect(result.stored).toBe(true);
            expect(result.replaced).toBe(true);
          }
        } else {
          expect(r.out).toContain('Found 2 credential(s)');
        }
      });
    }

    it(`apply --format ${format} with no --ci and no terminal: the refusal holds no value`, async () => {
      const r = await run({ targetDir: project, format, verbose: true });

      expect(r.exitCode).toBe(2);
      expectNoValue(r.out, 'standard output');
      expectNoValue(r.err, 'standard error');
      expect(store.secrets).toEqual([]);
      expect(fs.readFileSync(path.join(project, 'config.js'), 'utf-8')).toBe(SOURCE);
    });

    it(`apply --format ${format} --ci when the store fails with an error that quotes the value: no stream holds it`, async () => {
      store.failWith = (name, value) => new Error(`backend rejected the write of ${name}="${value}" (quota exceeded)`);

      const r = await run({ targetDir: project, ci: true, format, verbose: true });

      expectNoValue(r.out, 'standard output');
      expectNoValue(r.err, 'standard error');
      // The failure is still reported, with the rest of the store's message.
      expect(r.err).toMatch(/Failed to store \w+ in vault: backend rejected the write of \w+="\[redacted\]" \(quota exceeded\)/);
      expect(store.secrets).toEqual([]);
      if (format === 'json') {
        const report = jsonReport(r.out);
        expect(report.results).toHaveLength(2);
        for (const result of report.results) expect(result.credential).not.toHaveProperty('value');
      }
    });
  }

  it('--format json replaces the value in a result\'s error, and keeps the rest of the report as it was', () => {
    const credential = {
      value: GITHUB_VALUE,
      filePath: path.join(project, 'config.js'),
      line: 2,
      findingId: 'CRED-003',
      envVar: 'GITHUB_TOKEN',
      severity: 'critical',
      title: 'GitHub Token',
    };
    const printed = _protectInternals.serializeReport({
      targetDir: project,
      totalFound: 1,
      migrated: 0,
      failed: 1,
      skipped: 0,
      results: [{
        credential,
        stored: false,
        replaced: false,
        policyCreated: false,
        error: `could not write ${GITHUB_VALUE} to the store`,
      }],
      verificationPassed: false,
      durationMs: 12,
    });

    expectNoValue(printed, 'the serialized report');
    expect(JSON.parse(printed)).toEqual({
      targetDir: project,
      totalFound: 1,
      migrated: 0,
      failed: 1,
      skipped: 0,
      results: [{
        credential: {
          filePath: credential.filePath,
          line: 2,
          findingId: 'CRED-003',
          envVar: 'GITHUB_TOKEN',
          severity: 'critical',
          title: 'GitHub Token',
        },
        stored: false,
        replaced: false,
        policyCreated: false,
        error: 'could not write [redacted] to the store',
      }],
      verificationPassed: false,
      durationMs: 12,
    });
  });

  describe('--format json reports one liveness result for each drift finding', () => {
    // Made-up values in the shape of Google API keys and an AWS access key ID.
    const GOOGLE_A = 'AIza' + 'k3Tq9ZrW1xVb7NmP5sLd2HgF8jC4yUoE6aX';
    const GOOGLE_B = 'AIza' + 'w8Ln2RvB6tYk4JpS0dQh9XcM3fZg7AeU1iO';
    const AWS_ID = 'AKIA' + 'Q7M2X9T4B6K1Z8W3';
    const DRIFT_VALUES = [GOOGLE_A, GOOGLE_B, AWS_ID];

    interface Entry {
      result: number;
      filePath: string;
      line: number;
      envVar: string;
      findingId: string;
      checked: boolean;
      live: boolean;
      escalatedSeverity: string;
      error?: string;
    }

    /**
     * The key check answers 200 for the keys in `live` and 403 for the rest,
     * and the answers for the keys in `slow` arrive after all the others.
     */
    function answerKeyCheck(live: string[], slow: string[] = []): ReturnType<typeof vi.fn> {
      const check = vi.fn(async (url: unknown) => {
        const asked = String(url);
        if (slow.some((key) => asked.includes(key))) await new Promise((resolve) => setTimeout(resolve, 40));
        return live.some((key) => asked.includes(key))
          ? { status: 200, json: async () => ({ models: [{}, {}] }) }
          : { status: 403 };
      });
      vi.stubGlobal('fetch', check);
      return check;
    }

    async function driftReport(dryRun: boolean): Promise<{ results: any[]; livenessResults: Entry[] }> {
      const r = await run({ targetDir: project, dryRun, ci: true, format: 'json', skipVerify: true });
      expect(r.exitCode).toBe(0);
      expectNoValue(r.out, 'standard output', DRIFT_VALUES);
      expectNoValue(r.err, 'standard error', DRIFT_VALUES);
      return jsonReport(r.out);
    }

    /**
     * Every drift finding of `results[]` has exactly one entry, in the order
     * of `results[]`, and the entry names the finding it stands for.
     */
    function expectOneEntryForEachDriftFinding(report: { results: any[]; livenessResults: Entry[] }): void {
      const drift = report.results
        .map((result, index) => ({ credential: result.credential, index }))
        .filter(({ credential }) => credential.findingId.startsWith('DRIFT-'));
      expect(Array.isArray(report.livenessResults)).toBe(true);
      expect(report.livenessResults.map(({ result, filePath, line, envVar, findingId }) => ({ result, filePath, line, envVar, findingId })))
        .toEqual(drift.map(({ credential, index }) => ({
          result: index,
          filePath: credential.filePath,
          line: credential.line,
          envVar: credential.envVar,
          findingId: credential.findingId,
        })));
    }

    const modes = [
      { name: '--dry-run', dryRun: true },
      { name: 'apply', dryRun: false },
    ] as const;

    beforeEach(() => {
      fs.writeFileSync(path.join(project, 'config.js'), 'module.exports = {};\n');
    });

    for (const { name, dryRun } of modes) {
      for (const slow of ['first', 'second'] as const) {
        it(`${name}: two keys on one line, the ${slow} answered last, each have their own`, async () => {
          const file = path.join(project, 'maps.js');
          fs.writeFileSync(file, `const keys = ["${GOOGLE_A}", "${GOOGLE_B}"];\n`);
          // The second key on the line is the live one.
          answerKeyCheck([GOOGLE_B], [slow === 'first' ? GOOGLE_A : GOOGLE_B]);

          const report = await driftReport(dryRun);

          expect(report.results.map((x) => [x.credential.findingId, x.credential.filePath, x.credential.line, x.credential.severity]))
            .toEqual([['DRIFT-001', file, 1, 'high'], ['DRIFT-001', file, 1, 'critical']]);
          expectOneEntryForEachDriftFinding(report);
          expect(report.livenessResults.map(({ result, live, escalatedSeverity }) => ({ result, live, escalatedSeverity })))
            .toEqual([
              { result: 0, live: false, escalatedSeverity: 'high' },
              { result: 1, live: true, escalatedSeverity: 'critical' },
            ]);
        });
      }

      it(`${name}: a Google key and an AWS key ID in one-line JSON each have their own`, async () => {
        const file = path.join(project, 'settings.json');
        fs.writeFileSync(file, JSON.stringify({ maps: GOOGLE_A, aws: AWS_ID }) + '\n');
        answerKeyCheck([GOOGLE_A]);

        const report = await driftReport(dryRun);

        expect(report.results.map((x) => [x.credential.findingId, x.credential.filePath, x.credential.line]))
          .toEqual([['DRIFT-001', file, 1], ['DRIFT-002', file, 1]]);
        expectOneEntryForEachDriftFinding(report);
        // No secret key stands beside the key ID, so that one is not checked.
        expect(report.livenessResults.map(({ findingId, checked, live }) => ({ findingId, checked, live })))
          .toEqual([
            { findingId: 'DRIFT-001', checked: true, live: true },
            { findingId: 'DRIFT-002', checked: false, live: false },
          ]);
      });

      it(`${name}: a key that is in two files is checked once and has an entry for each file`, async () => {
        const files = [path.join(project, 'a.js'), path.join(project, 'b.js')];
        fs.writeFileSync(files[0], `const other = "${GOOGLE_B}";\nconst key = "${GOOGLE_A}";\n`);
        fs.writeFileSync(files[1], `const key = "${GOOGLE_A}";\n`);
        const check = answerKeyCheck([GOOGLE_A]);

        const report = await driftReport(dryRun);

        expect(check).toHaveBeenCalledTimes(2);
        expect(report.results.map((x) => [x.credential.filePath, x.credential.line, x.credential.severity]))
          .toEqual([[files[0], 1, 'high'], [files[0], 2, 'critical'], [files[1], 1, 'critical']]);
        expectOneEntryForEachDriftFinding(report);
        expect(report.livenessResults.map(({ result, filePath, line, live }) => ({ result, filePath, line, live })))
          .toEqual([
            { result: 0, filePath: files[0], line: 1, live: false },
            { result: 1, filePath: files[0], line: 2, live: true },
            { result: 2, filePath: files[1], line: 1, live: true },
          ]);
      });

      it(`${name}: a key written twice in one file is one finding, at its first line, with one entry`, async () => {
        const file = path.join(project, 'maps.js');
        fs.writeFileSync(file, `const a = "${GOOGLE_A}";\nconst b = "${GOOGLE_A}";\n`);
        answerKeyCheck([GOOGLE_A]);

        const report = await driftReport(dryRun);

        expect(report.results.map((x) => [x.credential.filePath, x.credential.line])).toEqual([[file, 1]]);
        expectOneEntryForEachDriftFinding(report);
        expect(report.livenessResults).toHaveLength(1);
        expect(report.livenessResults[0].live).toBe(true);
      });

      it(`${name}: a request error that quotes the key is reported without it`, async () => {
        fs.writeFileSync(path.join(project, 'maps.js'), `const a = "${GOOGLE_A}";\nconst b = "${GOOGLE_B}";\n`);
        // A request error that quotes the URL it was sent to, key and all.
        vi.stubGlobal('fetch', vi.fn(async (url: unknown) => {
          throw new Error(`request to ${String(url)} failed`);
        }));

        const report = await driftReport(dryRun);

        expectOneEntryForEachDriftFinding(report);
        expect(report.livenessResults).toHaveLength(2);
        for (const entry of report.livenessResults) {
          expect(entry.error).toMatch(/^request to https:\/\/\S+\?key=\[redacted\] failed$/);
        }
      });
    }

    it('findings that share a file, a line and an environment variable name still have an entry each', () => {
      const credential = {
        value: GOOGLE_A,
        filePath: path.join(project, 'maps.js'),
        line: 1,
        findingId: 'DRIFT-001',
        envVar: 'GOOGLE_API_KEY',
        severity: 'high',
        title: 'Google API Key (Gemini drift risk)',
      };
      const result = (value: string, live: boolean) => ({
        findingId: 'DRIFT-001',
        checked: true,
        live,
        originalSeverity: 'high',
        escalatedSeverity: live ? 'critical' : 'high',
        detail: live ? 'Gemini access confirmed' : `no Gemini access for ${value}`,
      });
      const findings = [
        credential,
        { ...credential, findingId: 'CRED-003', value: GITHUB_VALUE },
        { ...credential, value: GOOGLE_B },
      ];

      const results = findings.map((found) => ({ credential: found }));

      const entries = _protectInternals.livenessOfResults(results, new Map([
        [GOOGLE_B, result(GOOGLE_B, true)],
        [GOOGLE_A, result(GOOGLE_A, false)],
      ]));

      const at = { filePath: credential.filePath, line: 1, envVar: 'GOOGLE_API_KEY' };
      expect(entries).toEqual([
        { result: 0, ...at, ...result(GOOGLE_A, false) },
        { result: 2, ...at, ...result(GOOGLE_B, true) },
      ]);
      // No check ran: nothing is reported, rather than an empty list.
      expect(_protectInternals.livenessOfResults(results, undefined)).toBeUndefined();
    });
  });
});
