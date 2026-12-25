// Regression: `opena2a review` sends nothing to the Registry when sharing is
// turned on.
//
// A review reads the user's own project. It sent that project as an npm
// package under its package.json name, with the title and detail text of each
// finding (a detail names a file and line of the project) and, for a finding
// with no id, an id made from its position in the list. The name is the
// user's own, not a package another user can look up, so the review now
// builds no report for any tree. It still counts the scan toward the prompt
// that offers sharing, and --quiet still keeps that prompt off the terminal.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

const mockHome = vi.hoisted(() => ({ dir: '' }));

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return {
    ...actual,
    homedir: () => mockHome.dir || actual.homedir(),
  };
});

const submission = vi.hoisted(() => ({
  recordScanAndMaybePrompt: vi.fn(async (_opts?: { machineReadable?: boolean }) => undefined),
  isContributeEnabled: vi.fn(async () => true),
  submitScanReport: vi.fn(async () => true),
}));

vi.mock('../../src/util/report-submission.js', () => ({
  recordScanAndMaybePrompt: submission.recordScanAndMaybePrompt,
  isContributeEnabled: submission.isContributeEnabled,
  getRegistryUrl: async () => 'https://api.oa2a.org',
  submitScanReport: submission.submitScanReport,
}));

import { review } from '../../src/commands/review.js';

// Text mode: the JSON branch returns before the scan is counted.
async function runReview(targetDir: string, options: { quiet?: boolean } = {}): Promise<number> {
  const origOut = process.stdout.write;
  const origErr = process.stderr.write;
  process.stdout.write = (() => true) as typeof process.stdout.write;
  process.stderr.write = (() => true) as typeof process.stderr.write;
  try {
    return await review({
      targetDir,
      format: 'text',
      reportPath: path.join(targetDir, 'review.html'),
      autoOpen: false,
      skipHma: true,
      ci: true,
      ...options,
    });
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

describe('review with sharing turned on', () => {
  let tempDir: string;
  let tempHome: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-review-contrib-'));
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-review-contrib-home-'));
    mockHome.dir = tempHome;
    for (const fn of Object.values(submission)) fn.mockClear();
    // The advisory check reads the Registry; this file tests sharing only.
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('offline'); }));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    mockHome.dir = '';
    fs.rmSync(tempDir, { recursive: true, force: true });
    fs.rmSync(tempHome, { recursive: true, force: true });
  });

  // Each case checks that the review ran to its end, where the scan is
  // counted; a run that stopped earlier would send nothing for another reason.
  function expectCountedAndNothingSent(): void {
    expect(fs.existsSync(path.join(tempDir, 'review.html'))).toBe(true);
    expect(submission.recordScanAndMaybePrompt).toHaveBeenCalledTimes(1);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
  }

  // The tree a review sent before: a Node.js project whose package.json name
  // has the form of an npm package name.
  it('a named Node.js project is not sent under its package.json name', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'revfix', version: '1.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\nnode_modules\n');
    fs.mkdirSync(path.join(tempDir, '.git'));

    await runReview(tempDir);

    expectCountedAndNothingSent();
  });

  it('a project with findings is not sent: no title, detail text or finding id leaves the machine', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'revfix', version: '2.3.4' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n');
    fs.writeFileSync(path.join(tempDir, 'config.ts'), `const key = "${'sk-ant-api03-' + 'A'.repeat(85)}";\n`);

    await runReview(tempDir);

    expectCountedAndNothingSent();
  });

  it.each([
    ['a Go module', 'go.mod', 'module github.com/example/revfix\n\ngo 1.22\n'],
    ['a Python project', 'pyproject.toml', '[project]\nname = "revfixpy"\nversion = "1.0.0"\n'],
    ['a directory with no manifest', 'README.md', '# nothing here\n'],
  ])('%s is not sent either', async (_label, file, content) => {
    fs.writeFileSync(path.join(tempDir, file), content);

    await runReview(tempDir);

    expectCountedAndNothingSent();
  });

  it('the review does not ask whether sharing is on, or where the Registry is, in order to send', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'revfix', version: '1.0.0' }));

    await runReview(tempDir);

    expect(submission.isContributeEnabled).not.toHaveBeenCalled();
  });

  it('--quiet counts the scan with the prompt off', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'revfix', version: '1.0.0' }));

    await runReview(tempDir, { quiet: true });

    expectCountedAndNothingSent();
    expect(submission.recordScanAndMaybePrompt).toHaveBeenCalledWith({ machineReadable: true });
  });
});
