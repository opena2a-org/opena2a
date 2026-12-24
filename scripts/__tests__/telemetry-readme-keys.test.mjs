/**
 * The READMEs name the keys of a usage event as the event carries them.
 *
 * `OPENA2A_TELEMETRY_DEBUG=print` writes `JSON.stringify(event)` to stderr,
 * and the event is a `UsageEvent` (packages/telemetry/src/types.ts), so the
 * keys of that interface are the keys the print shows: `install_id`,
 * `node_major` and `duration_ms` in snake_case, not the `installId` and
 * `durationMs` the SDK uses in `status()` and `track()`.
 *
 * The telemetry package README lists every key in its "What's collected"
 * table, and the two READMEs with a Telemetry section name the keys of the
 * events `opena2a` sends. Each of the three says the install ID is derived
 * from the machine ID.
 *
 * It reads files only: no build step, no process, no network.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');

const TYPES = 'packages/telemetry/src/types.ts';
const TELEMETRY_README = 'packages/telemetry/README.md';
const CLI_README = 'packages/cli/README.md';
const ROOT_README = 'README.md';

/** The keys the SDK builds on every event, then the ones a command event adds, in the order they are printed. */
const PRINT_ORDER = [
  'tool',
  'version',
  'install_id',
  'event',
  'platform',
  'node_major',
  'name',
  'success',
  'duration_ms',
  'reason',
];

function read(rel) {
  return readFileSync(path.join(REPO_ROOT, rel), 'utf8');
}

/** The property names of `export interface UsageEvent { ... }`. */
function usageEventKeys(source) {
  const body = /export interface UsageEvent \{\n([\s\S]*?)\n\}/.exec(source);
  assert.ok(body, `${TYPES} has no UsageEvent interface`);
  return body[1]
    .split('\n')
    .map((line) => /^\s*([a-z_]+)\??:/i.exec(line))
    .filter(Boolean)
    .map((m) => m[1]);
}

/** The lines of a `## ` or `### ` section, up to the next heading of the same or a higher level. */
function section(markdown, heading) {
  const lines = markdown.split('\n');
  const start = lines.indexOf(heading);
  assert.notEqual(start, -1, `no heading "${heading}"`);
  const level = heading.indexOf(' ');
  const next = lines.findIndex(
    (l, i) => i > start && /^#{1,6} /.test(l) && l.indexOf(' ') <= level,
  );
  return lines.slice(start + 1, next === -1 ? undefined : next);
}

/** The first cell of each body row of the first table among `lines`, with its backticks dropped. */
function firstColumn(lines) {
  const rows = lines.filter((l) => l.startsWith('|'));
  return rows.slice(2).map((row) => row.split('|')[1].trim().replace(/^`|`$/g, ''));
}

/** Every code span in `text` that is one bare word. */
function wordSpans(text) {
  return [...text.matchAll(/`([A-Za-z_]+)`/g)].map((m) => m[1]);
}

const keys = usageEventKeys(read(TYPES));

test('the print order this test names is the UsageEvent interface, key for key', () => {
  assert.deepEqual([...keys].sort(), [...PRINT_ORDER].sort());
});

test("the telemetry README's table lists the keys of a usage event, and nothing else", () => {
  const table = firstColumn(section(read(TELEMETRY_README), "## What's collected"));
  assert.deepEqual(table, PRINT_ORDER);
});

test('the telemetry README spells no key of the table in camelCase', () => {
  const rows = section(read(TELEMETRY_README), "## What's collected").filter((l) => l.startsWith('|'));
  for (const row of rows) {
    assert.doesNotMatch(row, /installId|durationMs|nodeMajor|countryCode/, row);
  }
});

test('the event the telemetry README prints as an example has the keys a command event has, in order', () => {
  const lines = section(read(TELEMETRY_README), '## Audit');
  const printed = lines.filter((l) => l.startsWith('[opena2a:telemetry] '));
  assert.equal(printed.length, 1);
  const event = JSON.parse(printed[0].slice('[opena2a:telemetry] '.length));
  assert.deepEqual(Object.keys(event), PRINT_ORDER.filter((k) => k !== 'reason'));
  assert.equal(event.event, 'command');
});

test('the telemetry README says the install ID is derived from the machine ID, and when it is not', () => {
  const lines = section(read(TELEMETRY_README), '### The install ID').join('\n');
  assert.ok(lines.includes('`install_id` is derived from the OS machine ID.'));
  assert.ok(lines.includes('The ID is random only when the hostname cannot be used either'));
  assert.ok(read(TELEMETRY_README).includes('the ID is derived from the OS machine ID'));
});

for (const [file, expected] of [
  [ROOT_README, PRINT_ORDER],
  // The `opena2a` CLI passes no reason, so its events never carry that key.
  [CLI_README, PRINT_ORDER.filter((k) => k !== 'reason')],
]) {
  test(`${file} names the keys of an event in its Telemetry section, as the print shows them`, () => {
    const lines = section(read(file), '## Telemetry');
    const line = lines.find((l) => l.includes('`install_id`'));
    assert.ok(line, `${file} names no install_id key`);
    const named = wordSpans(line).filter((w) => PRINT_ORDER.includes(w));
    assert.deepEqual(named, expected);
    assert.doesNotMatch(lines.join('\n'), /installId|durationMs|nodeMajor/);
  });

  test(`${file} says the install ID is derived from the machine ID`, () => {
    const text = section(read(file), '## Telemetry').join('\n');
    assert.match(text, /[Tt]he ID is derived from the (OS|operating system's) machine ID/);
  });
}

test('a table that keeps a camelCase key, or leaves one out, fails the comparison', () => {
  const planted = [
    '| Key | Example | Purpose |',
    '|-----|---------|---------|',
    '| `tool` | `"dvaa"` | Which tool |',
    '| `installId` | a UUID | Unique installs |',
  ];
  assert.deepEqual(firstColumn(planted), ['tool', 'installId']);
  assert.notDeepEqual(firstColumn(planted), PRINT_ORDER);
});
