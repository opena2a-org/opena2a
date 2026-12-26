#!/usr/bin/env node
/**
 * npm run share-count
 *
 * Counts, per kind of event, what the two sharing clients queue, send and
 * drop: @opena2a/contribute (scan summaries) and @opena2a/telemetry (usage
 * events). It starts a stand-in for the sharing endpoint on 127.0.0.1,
 * hands both clients the same events twice, once with sharing switched on
 * and once with it off, and prints one table.
 *
 * The command fails (exit 1) when:
 *   - a request is seen with sharing off;
 *   - with sharing on, a queued event was neither accepted nor dropped for
 *     a reason the table has a column for;
 *   - a request was made for any address but the stand-in's;
 *   - the stand-in and the client disagree on what was sent.
 *
 * No real endpoint is touched and no network is needed. Each run is its own
 * process (scripts/share-count-run.mjs) with an empty HOME in a temporary
 * directory, so no file of the user running it is read or written.
 *
 * Usage:
 *   node scripts/share-count.mjs            print the table
 *   node scripts/share-count.mjs --write    and write it into packages/contribute/README.md
 *   --contribute=<file>  --telemetry=<file> measure another build of a client
 *
 * It loads the built clients, so `npm run build` comes first; the npm
 * script builds the two packages itself.
 */
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const RUN = path.join(HERE, 'share-count-run.mjs');
const RUN_TIMEOUT_MS = 90_000;

export const README = 'packages/contribute/README.md';
export const START_MARKER = '<!-- share-count:start -->';
export const END_MARKER = '<!-- share-count:end -->';
export const REASONS = ['queue full', 'refused', 'timed out', 'not in the format', 'too soon'];

const SECTIONS = {
  contribute: { noun: 'contribution', all: 'all contribution events' },
  telemetry: { noun: 'usage', all: 'all usage events' },
};

/** The value of `const NAME = <number>;` in a source file of a client. */
function limit(file, name) {
  const source = readFileSync(path.join(REPO_ROOT, file), 'utf8');
  const found = new RegExp(`^const ${name} = ([0-9_]+);`, 'm').exec(source);
  if (!found) throw new Error(`${file} has no constant ${name}`);
  return Number(found[1].replaceAll('_', ''));
}

/** The limits the clients drop events at, read from their source. */
export function readLimits() {
  return {
    flushAt: limit('packages/contribute/src/queue.ts', 'FLUSH_THRESHOLD'),
    maxQueue: limit('packages/contribute/src/queue.ts', 'MAX_QUEUE_SIZE'),
    contributeTimeoutMs: limit('packages/contribute/src/client.ts', 'TIMEOUT_MS'),
    debounceMs: limit('packages/telemetry/src/sender.ts', 'DEBOUNCE_MS'),
    maxInFlight: limit('packages/telemetry/src/sender.ts', 'MAX_IN_FLIGHT'),
    telemetryTimeoutMs: limit('packages/telemetry/src/sender.ts', 'SEND_TIMEOUT_MS'),
  };
}

/**
 * One run in its own process. Its environment holds a HOME and nothing
 * that switches sharing: no CI or test-runner variable, no DO_NOT_TRACK, no
 * OPENA2A_* setting. The temporary directory is put inside the HOME, so the
 * HOME does not read as a temporary one, which would turn usage events off
 * (the same step as `markPersistent` in packages/telemetry/src/test-support.ts).
 */
function run(mode, clients, limits) {
  const root = mkdtempSync(path.join(os.tmpdir(), 'share-count-'));
  const home = path.join(root, 'home');
  const tmp = path.join(home, 'tmp');
  mkdirSync(tmp, { recursive: true });
  const out = path.join(root, 'counts.json');
  const env = { PATH: process.env.PATH ?? '', HOME: home, USERPROFILE: home, TMPDIR: tmp, TMP: tmp, TEMP: tmp };
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  const job = JSON.stringify({ mode, out, limits, ...clients });

  return new Promise((resolve) => {
    const child = spawn(process.execPath, [RUN, job], { cwd: home, env, stdio: ['ignore', 'inherit', 'inherit'] });
    const timer = setTimeout(() => child.kill(), RUN_TIMEOUT_MS);
    const done = (problem) => {
      clearTimeout(timer);
      let result = null;
      if (!problem) {
        try {
          result = JSON.parse(readFileSync(out, 'utf8'));
        } catch {
          problem = 'wrote no counts';
        }
      }
      rmSync(root, { recursive: true, force: true });
      resolve(result ?? { mode, sections: [], failures: [`sharing ${mode}: the run ${problem}`] });
    };
    child.on('error', (error) => done(`did not start (${error.message})`));
    child.on('exit', (code, signal) => done(code === 0 ? null : `ended with ${signal ?? `exit code ${code}`}`));
  });
}

const sum = (rows, pick) => rows.reduce((total, row) => total + pick(row), 0);

/** Why the counts of the two runs fail the command; empty when they do not. */
export function judge(runs) {
  const failures = [];
  for (const result of runs) {
    failures.push(...result.failures);
    if (result.sections.length === 0) continue;
    const requests = sum(result.sections, (s) => s.requests);
    const arrived = sum(result.sections, (s) => s.arrived);
    if (result.mode === 'off' && requests + arrived > 0) {
      failures.push(
        `sharing off: ${requests} request(s) left the process and ${arrived} reached the stand-in; there must be none`,
      );
    }
    for (const section of result.sections) {
      const { noun } = SECTIONS[section.id];
      if (section.requests !== section.arrived) {
        failures.push(
          `sharing ${result.mode}: ${section.requests} ${noun} request(s) counted leaving the process, ${section.arrived} reached the stand-in`,
        );
      }
      for (const row of section.rows) {
        const what = `sharing ${result.mode}: ${noun} \`${row.kind}\``;
        if (result.mode === 'off' && row.queued > 0) {
          failures.push(`${what}: ${row.queued} event(s) queued with sharing off`);
        }
        // With sharing off nothing may be queued or sent; both are failures above.
        if (result.mode === 'off') continue;
        const settled = row.accepted + sum(REASONS, (reason) => row.dropped[reason]);
        if (row.noOutcome > 0 || settled !== row.queued) {
          failures.push(
            `${what}: ${row.queued} queued, ${row.accepted} accepted, ${settled - row.accepted} dropped with a reason: ` +
              `${Math.max(row.noOutcome, Math.abs(row.queued - settled))} event(s) have no outcome`,
          );
        }
        if (row.accepted !== row.acceptedAsSeenByClient) {
          failures.push(
            `${what}: the stand-in accepted ${row.accepted} event(s), the client was told ${row.acceptedAsSeenByClient} were`,
          );
        }
      }
    }
  }
  return failures;
}

/** The page: what was measured, the table, and what each column counts. */
export function render(runs, limits) {
  const first = runs.find((r) => r.sections.length > 0);
  const handed = (id) => first?.sections.find((s) => s.id === id)?.handed ?? 0;
  const head = ['Sharing', 'Event', 'Queued', 'Requests', 'Accepted', ...REASONS.map((r) => `Dropped: ${r}`)];
  const lines = [
    'Measured by `npm run share-count`, against a stand-in for the endpoint on `127.0.0.1`. ' +
      `Each run hands the clients the same ${handed('contribute') + handed('telemetry')} events ` +
      `(${handed('contribute')} contribution events, ${handed('telemetry')} usage events): ` +
      'once with sharing switched on, once with it off.',
    '',
    `| ${head.join(' | ')} |`,
    `|${head.map((cell) => '-'.repeat(cell.length + 2)).join('|')}|`,
  ];
  for (const result of runs) {
    for (const section of result.sections) {
      const { noun, all } = SECTIONS[section.id];
      const cells = (row) => [row.queued, row.requests, row.accepted, ...REASONS.map((r) => row.dropped[r])];
      for (const row of section.rows) {
        lines.push(`| ${[result.mode, `${noun} \`${row.kind}\``, ...cells(row)].join(' | ')} |`);
      }
      const total = {
        queued: sum(section.rows, (r) => r.queued),
        requests: section.requests,
        accepted: sum(section.rows, (r) => r.accepted),
        dropped: Object.fromEntries(REASONS.map((r) => [r, sum(section.rows, (row) => row.dropped[r])])),
      };
      lines.push(`| ${[result.mode, `**${all}**`, ...cells(total).map((n) => `**${n}**`)].join(' | ')} |`);
    }
  }
  lines.push(
    '',
    '- **Sharing**: `on` is `contribute.enabled: true` in `~/.opena2a/config.json` with usage events at their default; ' +
      '`off` is `contribute.enabled: false` and usage events turned off with `setOptOut(false)`, which is what `<tool> telemetry off` calls.',
    '- **Queued**: events handed to the client while it reported sharing on. With sharing off the client takes none.',
    '- **Requests**: requests that left the process with at least one event of that kind in the body. ' +
      'A contribution request is a batch and carries several kinds, so the `all` row counts each request once; a usage request is one event.',
    '- **Accepted**: events in a request the stand-in answered with 200.',
    `- **Dropped: queue full**: a contribution event that was the oldest of ${limits.maxQueue} in the queue file when another was queued; ` +
      `a usage event made while ${limits.maxInFlight} requests were waiting for an answer.`,
    '- **Dropped: refused**: the stand-in answered 503.',
    `- **Dropped: timed out**: the stand-in did not answer; a contribution request is given up after ${limits.contributeTimeoutMs / 1000} s, ` +
      `a usage request after ${limits.telemetryTimeoutMs / 1000} s.`,
    '- **Dropped: not in the format**: a contribution event `toWire` leaves out of the batch; it is removed from the queue when the rest of the batch is accepted.',
    `- **Dropped: too soon**: a usage event made within ${limits.debounceMs} ms of the one sent before it.`,
    '',
    'A contribution event that was refused or timed out stays in the queue file, and the next flush sends it again; ' +
      'the table counts it as dropped by the run that queued it. A usage event is sent once and never again. ' +
      `\`contribute.scanResult\` and \`contribute.detection\` send the batch themselves once ${limits.flushAt} events are queued; ` +
      'the other kinds have no helper, so the run does what a tool does: it asks `isContributeEnabled()` and calls `queueEvent` only when sharing is on. ' +
      'The telemetry SDK has a function for `start`, `command` and `error`, and none for `install`.',
    '',
    'With sharing off the command fails if one request is seen. With sharing on it fails if a queued event is neither accepted nor in a dropped column. ' +
      'A request for any address but the stand-in\'s fails it in either run.',
  );
  return lines.join('\n');
}

/** The text between the two markers of the README, or null when a marker is missing. */
export function pageBlock(markdown) {
  const start = markdown.indexOf(START_MARKER);
  const end = markdown.indexOf(END_MARKER);
  if (start === -1 || end === -1 || end < start) return null;
  return markdown.slice(start + START_MARKER.length, end).trim();
}

function writePage(block) {
  const file = path.join(REPO_ROOT, README);
  const markdown = readFileSync(file, 'utf8');
  if (pageBlock(markdown) === null) throw new Error(`${README} has no ${START_MARKER} ... ${END_MARKER} markers`);
  const start = markdown.indexOf(START_MARKER) + START_MARKER.length;
  const end = markdown.indexOf(END_MARKER);
  writeFileSync(file, `${markdown.slice(0, start)}\n${block}\n${markdown.slice(end)}`);
}

async function main(argv) {
  const option = (name) => argv.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
  const clients = {
    contribute: path.resolve(option('contribute') ?? path.join(REPO_ROOT, 'packages/contribute/dist/index.js')),
    telemetry: path.resolve(option('telemetry') ?? path.join(REPO_ROOT, 'packages/telemetry/dist/index.js')),
  };
  for (const file of Object.values(clients)) {
    if (!existsSync(file)) {
      process.stderr.write(`share-count: ${file} is missing; run npm run build first\n`);
      return 2;
    }
  }

  const limits = readLimits();
  const runs = await Promise.all(['on', 'off'].map((mode) => run(mode, clients, limits)));
  const failures = judge(runs);
  const block = render(runs, limits);
  process.stdout.write(`${block}\n`);

  if (failures.length > 0) {
    for (const failure of failures) process.stderr.write(`share-count: FAIL: ${failure}\n`);
    return 1;
  }
  if (argv.includes('--write')) {
    writePage(block);
    process.stderr.write(`share-count: wrote the table into ${README}\n`);
  }
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2));
}
