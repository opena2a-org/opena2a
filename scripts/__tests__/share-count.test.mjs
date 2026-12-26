/**
 * `npm run share-count` (scripts/share-count.mjs) counts, per kind of event,
 * what the contribute client and the usage events SDK queue, send and drop,
 * with sharing on and with it off, against a stand-in on loopback.
 *
 * This runs the command seven times, side by side:
 *   - as it is: it passes, the table accounts for every queued event, the off
 *     rows are zero, and the table in packages/contribute/README.md is the
 *     one a fresh run prints;
 *   - with a client that sends while sharing is off: it fails;
 *   - with a client that loses queued events: it fails;
 *   - with a client that sends part of a batch and removes all of it: it fails;
 *   - with a client that empties a full queue: it fails;
 *   - with a usage events SDK that drops a call: it fails;
 *   - with a client that calls a second address: it fails.
 *
 * Drives the built clients (`packages/contribute/dist`,
 * `packages/telemetry/dist`), so `npm run build` comes first. No network: the
 * only address called is the command's own stand-in on 127.0.0.1.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { README_END, README_START, readmeTable } from '../share-count.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'share-count.mjs');
const README = path.join(REPO_ROOT, 'packages', 'contribute', 'README.md');
const FIXTURES = path.join(HERE, 'fixtures', 'share-count');

/** Run the command; resolves `{ code, stdout, stderr }` when it ends. */
function run(args = []) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SCRIPT, ...args], {
      cwd: REPO_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    const timer = setTimeout(() => child.kill(), 150_000);
    child.on('error', reject);
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });
}

function withClient(name) {
  return run(['--contribute-module', path.join(FIXTURES, `${name}.mjs`)]);
}

// Started together: each run waits out the clients' own timeouts.
const real = run();
const sendsWhenOff = withClient('sends-when-off');
const losesAnEvent = withClient('loses-an-event');
const sendsPartOfABatch = withClient('sends-part-of-a-batch');
const emptiesAFullQueue = withClient('empties-a-full-queue');
const usageEventsLoseAnEvent = run(['--telemetry-module', path.join(FIXTURES, 'usage-events-lose-an-event.mjs')]);
const callsElsewhere = withClient('calls-elsewhere');

/** The body rows of a Markdown table, as objects keyed by the header cells. */
function parseTable(markdown) {
  const lines = markdown.trim().split('\n').filter((line) => line.startsWith('|'));
  const cells = (line) => line.split('|').slice(1, -1).map((cell) => cell.trim());
  const head = cells(lines[0]);
  return lines.slice(2).map((line) => Object.fromEntries(cells(line).map((cell, i) => [head[i], cell])));
}

const number = (cell) => (cell === '-' ? 0 : Number(cell));
const droppedColumns = (row) => Object.keys(row).filter((key) => key.startsWith('Dropped: '));

test('the root package.json runs the command as `npm run share-count`', () => {
  const pkg = JSON.parse(readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['share-count'], 'node scripts/share-count.mjs');
});

test('the command passes and prints a row per kind of event, for sharing on and off', async () => {
  const { code, stdout, stderr } = await real;
  assert.equal(code, 0, `share-count failed:\n${stderr}`);
  const rows = parseTable(stdout);
  const types = readFileSync(path.join(REPO_ROOT, 'packages', 'contribute', 'src', 'types.ts'), 'utf8');
  const typeLine = types.split('\n').find((line) => line.trim().startsWith('type:'));
  const contributeKinds = [...typeLine.matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
  assert.ok(contributeKinds.length >= 6, 'the kinds of ContributionEvent were read from types.ts');
  for (const sharing of ['on', 'off']) {
    const kinds = rows.filter((r) => r.Sharing === sharing && r.Client === 'contribute').map((r) => r.Kind);
    assert.deepEqual(kinds, contributeKinds.map((kind) => `\`${kind}\``), `contribute rows, sharing ${sharing}`);
    const usage = rows.filter((r) => r.Sharing === sharing && r.Client === 'usage events').map((r) => r.Kind);
    assert.deepEqual(usage, ['`install`', '`start`', '`command`', '`error`'], `usage event rows, sharing ${sharing}`);
  }
});

test('with sharing on, every queued event is accepted or dropped for a named reason', async () => {
  const rows = parseTable((await real).stdout).filter((r) => r.Sharing === 'on');
  assert.ok(rows.length > 0);
  for (const row of rows) {
    const dropped = droppedColumns(row).reduce((sum, key) => sum + number(row[key]), 0);
    assert.equal(
      number(row['Events accepted']) + dropped,
      number(row['Events queued']),
      `${row.Client} ${row.Kind}: accepted + dropped is not the number queued`,
    );
  }
  // The sequence reaches every reason a client has, for every kind it sends.
  for (const row of rows.filter((r) => number(r['Events queued']) > 0)) {
    assert.ok(number(row['Events accepted']) > 0, `${row.Client} ${row.Kind}: nothing accepted`);
    for (const key of droppedColumns(row).filter((k) => row[k] !== '-')) {
      assert.ok(number(row[key]) > 0, `${row.Client} ${row.Kind}: no event under "${key}"`);
    }
  }
  const sending = rows.filter((r) => number(r['Events queued']) > 0).map((r) => `${r.Client} ${r.Kind}`);
  assert.equal(sending.length, rows.length - 1, 'every kind but the usage event `install` queues events');
});

test('with sharing off, the table shows zero requests and zero events of every kind', async () => {
  const rows = parseTable((await real).stdout).filter((r) => r.Sharing === 'off');
  assert.ok(rows.length > 0);
  for (const row of rows) {
    for (const [key, cell] of Object.entries(row)) {
      if (['Sharing', 'Client', 'Kind'].includes(key)) continue;
      assert.ok(cell === '0' || cell === '-', `${row.Client} ${row.Kind}: "${key}" is ${cell} with sharing off`);
    }
  }
});

test('the table in packages/contribute/README.md is the one a fresh run prints', async () => {
  const readme = readFileSync(README, 'utf8');
  const inReadme = readmeTable(readme);
  assert.notEqual(inReadme, null, `README.md has the markers ${README_START} and ${README_END}`);
  assert.equal(
    inReadme,
    (await real).stdout.trim(),
    'the README table differs from a fresh run; update it with `node scripts/share-count.mjs --write`',
  );
});

test('the command fails when sharing off produces a request', async () => {
  const { code, stdout, stderr } = await sendsWhenOff;
  assert.equal(code, 1, stderr);
  assert.match(stderr, /sharing off: \d+ request\(s\) left the process/);
  const off = parseTable(stdout).filter((r) => r.Sharing === 'off');
  assert.ok(off.some((r) => number(r['Requests made']) > 0), 'the table shows the requests made with sharing off');
});

test('the command fails when a queued event is neither sent nor dropped for a reason', async () => {
  const { code, stderr } = await losesAnEvent;
  assert.equal(code, 1, stderr);
  assert.match(stderr, /sharing on, contribute adoption: \d+ queued event\(s\) neither accepted nor dropped/);
  assert.doesNotMatch(stderr, /sharing off/);
});

/** The number of events a failed run reports with no outcome, for one row of the table. */
function withNoOutcome(stderr, row) {
  const found = stderr.match(new RegExp(`sharing on, ${row}: (\\d+) queued event\\(s\\) neither accepted nor dropped`));
  return found ? Number(found[1]) : 0;
}

test('the command fails when a request carries part of a batch and the client removes all of it', async () => {
  const { code, stdout, stderr } = await sendsPartOfABatch;
  assert.equal(code, 1, `a queued event that was in no request and that toWire did not rule out passed:\n${stdout}`);
  // One event short in each of the four flushes of two or more events: gone
  // with the batch when the stand-in accepts the rest, never sent when not.
  assert.equal(withNoOutcome(stderr, 'contribute adoption'), 4, stderr);
  assert.match(stderr, /contribute adoption: .*\(2 left the queue with no accepted request/);
  const row = parseTable(stdout).find((r) => r.Sharing === 'on' && r.Kind === '`adoption`');
  assert.equal(row['Dropped: left out'], '1', 'only the event toWire ruled out is counted as left out');
  assert.doesNotMatch(stderr, /sharing off/);
});

test('the command fails when a full queue is emptied instead of cut by one', async () => {
  const { code, stdout, stderr } = await emptiesAFullQueue;
  assert.equal(code, 1, `events that left a full queue with no request passed as "queue full":\n${stdout}`);
  // 100 queued when the 101st is handed over: all 100 go, and the limit accounts for none of them.
  assert.equal(withNoOutcome(stderr, 'contribute adoption'), 100, stderr);
  // The same for events that were each in a refused request before they went.
  assert.equal(withNoOutcome(stderr, 'contribute scan_result'), 100, stderr);
  for (const kind of ['`adoption`', '`scan_result`']) {
    const row = parseTable(stdout).find((r) => r.Sharing === 'on' && r.Kind === kind);
    assert.equal(row['Dropped: queue full'], '0', `${kind}: no event is counted as cut by the size limit`);
  }
  assert.doesNotMatch(stderr, /sharing off/);
});

test('the command fails when a usage event is neither sent nor dropped for a reason', async () => {
  const { code, stderr } = await usageEventsLoseAnEvent;
  assert.equal(code, 1, stderr);
  // 9 calls of `error`, and no request: nothing was sent for a later call to
  // be debounced after, and nothing is pending for the in-flight cap to count.
  assert.equal(withNoOutcome(stderr, 'telemetry error'), 9, stderr);
  assert.doesNotMatch(stderr, /sharing off/);
});

test('the command fails when a request goes to an address other than the stand-in', async () => {
  const { code, stderr } = await callsElsewhere;
  assert.equal(code, 1, stderr);
  assert.match(stderr, /address other than the stand-in's was refused, \d+ time\(s\): fetch http:\/\/127\.0\.0\.1:9\//);
});
