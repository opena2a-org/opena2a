/**
 * Telemetry and contribution texts make no anonymity claim.
 *
 * Every usage event carries an install ID that identifies the machine, so the
 * data is personal data. Contributed scans carry a contributor token, a hash
 * made on the machine from the hostname, the user name and a random salt. No
 * text listed below may call either of them anonymous, anonymised,
 * irreversible or free of personal data (or of PII), because none of those is
 * true of the install ID and none has been established for the contributor
 * token.
 *
 * The list is explicit, not a walk of the repository: "irreversible" is the
 * correct word elsewhere (the skill templates, the aim-core vault store's
 * `destroy()`), and a repository-wide check would fail on those uses. A file
 * that starts describing telemetry or contribution joins TEXTS.
 *
 * Change logs are records of what a release said, so they are fixed forward
 * and stay out of TEXTS: the telemetry library's 0.2.0 entry keeps the word
 * "irreversible", and its newest section must carry the notice and the
 * correction instead.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');

const BARRED =
  /anonymous|anonymi[sz]ed|irreversib|no personally identif|no personal data|\bno PII\b|does not identify you|cannot identify you/gi;

const TEXTS = [
  'README.md',
  'docs/commands.md',
  'packages/cli/README.md',
  'packages/cli/docs/testing/release-smoke.md',
  'packages/cli/src/index.ts',
  'packages/cli/src/util/report-submission.ts',
  'packages/cli/src/util/telemetry-help.ts',
  'packages/cli/src/contextual/advisor.ts',
  'packages/cli/src/identity/manifest.ts',
  'packages/cli-ui/src/contribution-consent.ts',
  'packages/cli-ui/src/telemetry-command.ts',
  'packages/contribute/README.md',
  'packages/contribute/src/client.ts',
  'packages/contribute/src/contributor.ts',
  'packages/contribute/src/index.ts',
  'packages/contribute/src/types.ts',
  'packages/shared/README.md',
  'packages/shared/src/user-config.ts',
  'packages/telemetry/README.md',
  'packages/telemetry/package.json',
  'packages/telemetry/src/config.ts',
  'packages/telemetry/src/index.ts',
  'packages/telemetry/src/types.ts',
];

// The sentence that replaces "anonymous" wherever a text describes the
// usage events, and the first 12 hex digits of its SHA-256 as approved.
const INSTALL_ID_SENTENCE =
  'Each event carries an install ID that identifies the machine, so the data is personal data.';
const INSTALL_ID_SENTENCE_SHA256_PREFIX = 'b036246bc8a8';

// The telemetry library's release notice, the first 12 hex digits of its
// SHA-256 as approved, and the sentence that corrects the 0.2.0 entry.
const TELEMETRY_CHANGELOG = 'packages/telemetry/CHANGELOG.md';
const RELEASE_NOTICE =
  "Privacy notice: since May 2026, `hackmyagent`, `opena2a` and `ai-trust` make a new telemetry install ID from the computer's hardware identifier or hostname where one can be used. The privacy policy promised to announce that change before it took effect, and we did not. Details, and how to turn telemetry off: https://opena2a.org/blogs/telemetry-install-id-late-notice";
const RELEASE_NOTICE_SHA256_PREFIX = '9bef4e089611';
const IRREVERSIBLE_CORRECTION =
  'The 0.2.0 entry in this file called the hash irreversible, which was misleading: a hash cannot be run backwards, but anyone who knows or guesses its inputs can compute it again.';

/** The text from the first `## ` heading of a change log up to the next one. */
function newestSection(changelog) {
  const lines = changelog.split('\n');
  const start = lines.findIndex((l) => l.startsWith('## '));
  if (start === -1) return '';
  const next = lines.findIndex((l, i) => i > start && l.startsWith('## '));
  return lines.slice(start, next === -1 ? undefined : next).join('\n');
}

/** One `<file>:<line>: <match>` entry per barred phrase in `text`. */
function barredHits(file, text) {
  const hits = [];
  text.split('\n').forEach((line, i) => {
    for (const m of line.matchAll(BARRED)) hits.push(`${file}:${i + 1}: ${m[0]}`);
  });
  return hits;
}

test('every listed text exists, so a moved file cannot pass by being absent', () => {
  const missing = TEXTS.filter((f) => !existsSync(path.join(REPO_ROOT, f)));
  assert.deepEqual(missing, []);
});

test('no listed telemetry or contribution text calls the data anonymous or the hash irreversible', () => {
  const hits = TEXTS.flatMap((f) => barredHits(f, readFileSync(path.join(REPO_ROOT, f), 'utf8')));
  assert.deepEqual(hits, []);
});

test('the check catches each barred phrase when one is planted', () => {
  const planted = [
    'Tier-1 anonymous usage telemetry SDK for OpenA2A CLIs and tools.',
    'Share anonymized scan results with OpenA2A community',
    'push anonymised results to the OpenA2A Registry',
    'the hash is irreversible',
    'no personally identifying information is collected',
    'No personal data, no source code.',
    '# Registry intelligence (opt-in, no PII, no source code)',
    'a random value that does not identify you',
    'the token cannot identify you',
  ];
  for (const line of planted) {
    assert.equal(barredHits('planted', line).length, 1, line);
  }
});

// The READMEs that describe the usage events. The two package READMEs join
// the sentence to a pointer at the privacy policy with a semicolon, so
// everything but its closing period must appear.
const EVENT_READMES = ['README.md', 'packages/cli/README.md', 'packages/telemetry/README.md'];

for (const file of EVENT_READMES) {
  test(`${file} states that each event carries an install ID that identifies the machine`, () => {
    assert.equal(
      createHash('sha256').update(INSTALL_ID_SENTENCE).digest('hex').slice(0, 12),
      INSTALL_ID_SENTENCE_SHA256_PREFIX,
    );
    const readme = readFileSync(path.join(REPO_ROOT, file), 'utf8');
    assert.ok(readme.includes(INSTALL_ID_SENTENCE.slice(0, -1)), `${file} lacks the install ID sentence`);
  });
}

test('the telemetry CHANGELOG carries the install ID notice and the "irreversible" correction in its newest section', () => {
  assert.equal(
    createHash('sha256').update(RELEASE_NOTICE).digest('hex').slice(0, 12),
    RELEASE_NOTICE_SHA256_PREFIX,
  );
  const newest = newestSection(readFileSync(path.join(REPO_ROOT, TELEMETRY_CHANGELOG), 'utf8'));
  assert.ok(newest.includes(RELEASE_NOTICE), 'release notice missing from the newest section');
  assert.ok(newest.includes(IRREVERSIBLE_CORRECTION), 'correction missing from the newest section');
});

test('the CHANGELOG check fails when the notice sits under an older release only', () => {
  const planted = ['# Changelog', '', '## Unreleased', '', '## 0.3.0', '', RELEASE_NOTICE, ''].join('\n');
  assert.equal(newestSection(planted).includes(RELEASE_NOTICE), false);
});

// opena2a-cli's retired change log keeps its history as well: its 0.9.0 entry
// still calls usage telemetry anonymous and its 0.9.1 entry calls a
// contributed summary anonymized. The root change log, where opena2a-cli's
// entries now go, carries the correction.
const ROOT_CHANGELOG = 'CHANGELOG.md';
const CLI_ANONYMITY_CORRECTION =
  'The 0.9.0 entry in `packages/cli/CHANGELOG.md` called usage telemetry anonymous and its 0.9.1 entry called a contributed summary anonymized, which was misleading: each event carries the install ID, and each contributed summary carries a contributor token made on the machine.';

test('the root CHANGELOG corrects the anonymity claims of the retired opena2a-cli change log', () => {
  const root = readFileSync(path.join(REPO_ROOT, ROOT_CHANGELOG), 'utf8');
  assert.ok(root.includes(CLI_ANONYMITY_CORRECTION), 'correction missing from the root CHANGELOG');
});

// A reader who opens the retired file meets those two entries there, not in
// the root change log, so the retired file carries the correction too, above
// the history it keeps.
const CLI_CHANGELOG = 'packages/cli/CHANGELOG.md';
const RETIRED_CLI_CORRECTION =
  'The 0.9.0 entry in this file called usage telemetry anonymous and its 0.9.1 entry called a contributed summary anonymized, which was misleading: each usage event carries the install ID, and each contributed summary is sent with a contributor token made on the machine.';

/** The text of a change log above its first `## ` heading. */
function aboveFirstRelease(changelog) {
  const lines = changelog.split('\n');
  const first = lines.findIndex((l) => l.startsWith('## '));
  return lines.slice(0, first === -1 ? undefined : first).join('\n');
}

test('the retired opena2a-cli change log corrects its 0.9.0 and 0.9.1 entries above its history', () => {
  const retired = readFileSync(path.join(REPO_ROOT, CLI_CHANGELOG), 'utf8');
  assert.ok(
    aboveFirstRelease(retired).includes(RETIRED_CLI_CORRECTION),
    'correction missing above the first release heading of packages/cli/CHANGELOG.md',
  );
});

test('the retired change log check fails when the correction sits under a release only', () => {
  const planted = ['# Changelog', '', '## 0.10.11', '', '## 0.9.0', '', RETIRED_CLI_CORRECTION, ''].join('\n');
  assert.equal(aboveFirstRelease(planted).includes(RETIRED_CLI_CORRECTION), false);
});
