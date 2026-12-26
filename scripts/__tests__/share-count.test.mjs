/**
 * `npm run share-count` counts what the sharing clients queue, send and drop.
 *
 * The command (scripts/share-count.mjs) starts a stand-in for the sharing
 * endpoint on 127.0.0.1 and hands @opena2a/contribute and @opena2a/telemetry
 * the same events twice, with sharing on and with sharing off. This file
 * runs it and holds it to four things:
 *
 *   - with sharing off there is no request of any kind;
 *   - with sharing on every queued event is accepted or dropped for a reason;
 *   - the table in packages/contribute/README.md is the one a fresh run prints;
 *   - the command itself fails when a client breaks one of its rules. Each
 *     rule is broken by a planted client in fixtures/share-count/, which
 *     wraps the built one.
 *
 * Loads the built clients (`packages/contribute/dist`, `packages/telemetry/dist`),
 * so `npm run build` comes first. Every run is a process with its own empty
 * HOME in a temporary directory; nothing leaves the machine. The runs take
 * about ten seconds, the time the contribute client waits for an answer, and
 * are started together.
 */
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { README, REASONS, pageBlock } from '../share-count.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const COMMAND = path.join(REPO_ROOT, 'scripts', 'share-count.mjs');
const FIXTURES = path.join(HERE, 'fixtures', 'share-count');
const BUILT = ['packages/contribute/dist/index.js', 'packages/telemetry/dist/index.js'];

const read = (rel) => readFileSync(path.join(REPO_ROOT, rel), 'utf8');

/** Runs the command, with a planted contribute client when one is named. */
function shareCount(planted) {
  const args = planted ? [COMMAND, `--contribute=${path.join(FIXTURES, planted)}`] : [COMMAND];
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { cwd: REPO_ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

/** The body rows of the table the command printed. */
function rows(stdout) {
  return stdout
    .split('\n')
    .filter((line) => /^\| (on|off) \|/.test(line))
    .map((line) => {
      const cells = line.split('|').slice(1, -1).map((cell) => cell.trim().replaceAll('**', ''));
      const [sharing, event, queued, requests, accepted, ...dropped] = cells;
      return {
        sharing,
        event,
        queued: Number(queued),
        requests: Number(requests),
        accepted: Number(accepted),
        dropped: dropped.map(Number),
      };
    });
}

/** The members of a union of string literals on the line that declares `key` in `source`. */
function union(source, key) {
  const line = new RegExp(`^\\s*${key}: (.*);$`, 'm').exec(source);
  assert.ok(line, `no "${key}:" line`);
  return [...line[1].matchAll(/['"]([a-z_]+)['"]/g)].map((m) => m[1]);
}

const PLANTED = ['ignores-consent.cjs', 'loses-an-event.cjs', 'sends-elsewhere.cjs', 'sends-without-fetch.cjs'];
const runs = {};

before(async () => {
  for (const rel of BUILT) {
    assert.ok(existsSync(path.join(REPO_ROOT, rel)), `${rel} is missing (run npm run build first)`);
  }
  const results = await Promise.all([shareCount(), ...PLANTED.map((name) => shareCount(name))]);
  runs.real = results[0];
  PLANTED.forEach((name, i) => { runs[name] = results[i + 1]; });
}, { timeout: 240_000 });

test('the command passes on the clients in the tree', () => {
  assert.equal(runs.real.code, 0, runs.real.stderr);
  assert.equal(runs.real.stderr, '');
});

test('package.json runs the command as `npm run share-count`', () => {
  const script = JSON.parse(read('package.json')).scripts['share-count'];
  assert.match(script, /node scripts\/share-count\.mjs$/);
});

test('the table has a row for every kind of event in types.ts, on and off', () => {
  const kinds = union(read('packages/contribute/src/types.ts'), 'type');
  assert.ok(kinds.length > 0);
  for (const sharing of ['on', 'off']) {
    const listed = rows(runs.real.stdout)
      .filter((r) => r.sharing === sharing && r.event.startsWith('contribution `'))
      .map((r) => r.event.slice('contribution `'.length, -1));
    assert.deepEqual(listed, kinds);
  }
});

test('every usage row is a kind of usage event, and only `install` has none', () => {
  const kinds = union(read('packages/telemetry/src/types.ts'), 'event');
  const listed = rows(runs.real.stdout)
    .filter((r) => r.sharing === 'on' && r.event.startsWith('usage `'))
    .map((r) => r.event.slice('usage `'.length, -1));
  assert.deepEqual(listed, kinds.filter((k) => k !== 'install'));
});

test('with sharing off the table shows no request, nothing queued and nothing accepted', () => {
  const off = rows(runs.real.stdout).filter((r) => r.sharing === 'off');
  assert.equal(off.length, rows(runs.real.stdout).length / 2);
  for (const row of off) {
    assert.deepEqual(
      { queued: row.queued, requests: row.requests, accepted: row.accepted },
      { queued: 0, requests: 0, accepted: 0 },
      row.event,
    );
  }
});

test('with sharing on every queued event is accepted or dropped for a reason', () => {
  const on = rows(runs.real.stdout).filter((r) => r.sharing === 'on');
  for (const row of on) {
    assert.ok(row.queued > 0, `${row.event}: nothing was queued`);
    assert.ok(row.requests > 0, `${row.event}: no request`);
    assert.equal(row.accepted + row.dropped.reduce((a, b) => a + b, 0), row.queued, row.event);
  }
});

test('the run meets every reason an event is dropped for', () => {
  const on = rows(runs.real.stdout).filter((r) => r.sharing === 'on');
  REASONS.forEach((reason, i) => {
    assert.ok(on.some((row) => row.dropped[i] > 0), `no event was dropped as "${reason}"`);
  });
  // Each kind of event meets the three reasons every client has.
  for (const row of on) {
    for (const reason of ['queue full', 'refused', 'timed out']) {
      assert.ok(row.dropped[REASONS.indexOf(reason)] > 0, `${row.event}: none dropped as "${reason}"`);
    }
  }
});

test(`the table in ${README} is the one a fresh run prints`, () => {
  const block = pageBlock(read(README));
  assert.notEqual(block, null, `${README} has no share-count markers`);
  assert.equal(
    block,
    runs.real.stdout.trim(),
    `${README} differs from a fresh run; write the page again with: npm run share-count -- --write`,
  );
});

test('a page with one count changed, or with a marker gone, does not pass for a fresh run', () => {
  const page = read(README);
  const fresh = runs.real.stdout.trim();
  const changed = page.replace('| on | contribution `scan_result` | 6 |', '| on | contribution `scan_result` | 7 |');
  assert.notEqual(changed, page);
  assert.notEqual(pageBlock(changed), fresh);
  assert.equal(pageBlock(page.replace('<!-- share-count:end -->', '')), null);
});

test('a client that sends with sharing off fails the command', () => {
  const { code, stdout, stderr } = runs['ignores-consent.cjs'];
  assert.equal(code, 1, stderr);
  assert.match(stderr, /FAIL: sharing off: \d+ request\(s\) left the process and \d+ reached the stand-in/);
  // The table still shows what was seen.
  const detection = rows(stdout).find((r) => r.sharing === 'off' && r.event === 'contribution `detection`');
  assert.ok(detection.requests > 0);
});

test('a client that loses a queued event fails the command', () => {
  const { code, stderr } = runs['loses-an-event.cjs'];
  assert.equal(code, 1, stderr);
  assert.match(stderr, /FAIL: sharing on: contribution `adoption`: 30 queued, 0 accepted, 0 dropped with a reason: 30 event\(s\) have no outcome/);
  assert.doesNotMatch(stderr, /sharing off/);
});

test('a client that sends to another address fails the command, and the request is not made', () => {
  const { code, stderr } = runs['sends-elsewhere.cjs'];
  assert.equal(code, 1, stderr);
  assert.match(stderr, /FAIL: sharing on: \d+ request\(s\) for http:\/\/192\.0\.2\.1:9, which is not the stand-in/);
});

test('a client that sends without fetch to another address fails the command', () => {
  const { code, stderr } = runs['sends-without-fetch.cjs'];
  assert.equal(code, 1, stderr);
  assert.match(stderr, /FAIL: sharing on: \d+ request\(s\) for 127\.0\.0\.1:9, which is not the stand-in/);
});
