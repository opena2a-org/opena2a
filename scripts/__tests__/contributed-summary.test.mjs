/**
 * What `review` and `identity trust` send to the Registry when sharing is on:
 * nothing. `review` sent the user's own project under its package.json name,
 * with each finding's title and detail text; `identity trust` sent every
 * user's trust factors under the one name `agent-trust`. Neither name is a
 * package another user can look up, so neither command builds a report now.
 * Both still count the run toward the prompt that offers sharing.
 *
 * Loads the built CLI modules (`packages/cli/dist`), so `npm run build` comes
 * first. The submission module's functions are replaced with a recorder, so
 * nothing is sent; HOME and OPENA2A_HOME point into a temporary directory, so
 * no file of the user running the test is read or written.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI_DIR = path.resolve(HERE, '..', '..', 'packages', 'cli');
const DIST = path.join(CLI_DIR, 'dist');
const require = createRequire(import.meta.url);

const sent = [];
const counted = [];
const submission = require(path.join(DIST, 'util', 'report-submission.js'));
Object.assign(submission, {
  recordScanAndMaybePrompt: async (opts) => { counted.push(opts); },
  isContributeEnabled: async () => true,
  getRegistryUrl: async () => 'https://registry.example.test',
  submitScanReport: async (_url, report) => { sent.push(report); return true; },
});
const { review } = require(path.join(DIST, 'commands', 'review.js'));
const { identity } = require(path.join(DIST, 'commands', 'identity.js'));

/** Runs `fn` with HOME in a temporary directory, output silenced and no network. */
async function isolated(t, fn) {
  const root = mkdtempSync(path.join(os.tmpdir(), 'contributed-summary-'));
  const saved = { HOME: process.env.HOME, OPENA2A_HOME: process.env.OPENA2A_HOME, fetch: globalThis.fetch };
  const out = process.stdout.write;
  const err = process.stderr.write;
  process.env.HOME = root;
  process.env.OPENA2A_HOME = path.join(root, '.opena2a');
  globalThis.fetch = async () => { throw new Error('offline'); };
  process.stdout.write = () => true;
  process.stderr.write = () => true;
  sent.length = 0;
  counted.length = 0;
  try {
    return await fn(root);
  } finally {
    process.stdout.write = out;
    process.stderr.write = err;
    globalThis.fetch = saved.fetch;
    for (const k of ['HOME', 'OPENA2A_HOME']) {
      if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
    }
    t.after(() => rmSync(root, { recursive: true, force: true }));
  }
}

test('review sends no report about a named project with a hardcoded key, and counts the scan', async (t) => {
  let reportWritten = false;
  await isolated(t, async (root) => {
    const dir = path.join(root, 'project');
    mkdirSync(dir);
    writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'revfix', version: '1.0.0' }));
    writeFileSync(path.join(dir, '.gitignore'), 'node_modules\n');
    writeFileSync(path.join(dir, 'config.ts'), `const key = "${'sk-ant-api03-' + 'A'.repeat(85)}";\n`);

    await review({
      targetDir: dir, format: 'text', reportPath: path.join(root, 'review.html'),
      autoOpen: false, skipHma: true, ci: true,
    });
    reportWritten = existsSync(path.join(root, 'review.html'));
  });

  assert.ok(reportWritten, 'the review ran to its end and wrote its report');
  assert.deepEqual(sent, []);
  assert.equal(counted.length, 1);
});

test('identity trust sends no report, and counts the run', async (t) => {
  let code;
  await isolated(t, async (root) => {
    code = await identity({ subcommand: 'trust', dir: root });
  });

  assert.equal(code, 0);
  assert.deepEqual(sent, []);
  assert.equal(counted.length, 1);
});
