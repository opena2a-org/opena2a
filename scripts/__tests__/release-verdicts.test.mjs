/**
 * scripts/release-verdicts.mjs: the verdicts of the release review in, the
 * set of tarballs a release run may publish out.
 *
 * The script decides, in the job that holds the publish identity, which of
 * the build job's tarballs are published. So the cases are held here, outside
 * the workflow: every tarball cleared; one failed with nothing depending on
 * it; one failed with a dependant two steps away; the CLI failed and the
 * libraries cleared; and every way a verdict list can be wrong, each of which
 * must publish nothing.
 *
 * The last part plants a fault for each of those: it writes a copy of the
 * script with ONE guard line taken out, runs the same case against the copy
 * and requires the case's assertion to fail there. A guard whose removal no
 * case notices would be a guard nothing tests.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import * as real from '../release-verdicts.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'release-verdicts.mjs');
const SOURCE = readFileSync(SCRIPT, 'utf8');

const sha256 = (text) => createHash('sha256').update(text).digest('hex');
const tarballName = (name, version) => `${name.replace('@', '').replace('/', '-')}-${version}.tgz`;

/**
 * A release run in memory: package.json objects in pack order, the review
 * exit code of each (0 unless `exits` says otherwise). Returns the manifest
 * text and the verdict list the review job would write for it.
 */
function run(packageJsons, exits = {}, logs = {}) {
  const entries = packageJsons.map((pj) => {
    const file = tarballName(pj.name, pj.version);
    return { pkg: pj.name, version: pj.version, file, sha256: sha256(`bytes of ${file}`) };
  });
  const manifestText = JSON.stringify({ entries }, null, 2);
  const byName = new Map(entries.map((e) => [e.pkg, e]));
  const fileOf = (name) => byName.get(name).file;
  const list = real.recordVerdicts({
    manifestText,
    results: new Map(entries.map((e) => [e.file, exits[e.pkg] ?? 0])),
    packageJsons: new Map(packageJsons.map((pj) => [fileOf(pj.name), pj])),
    digests: new Map(entries.map((e) => [e.file, e.sha256])),
    logs: new Map(Object.entries(logs).map(([name, log]) => [fileOf(name), log])),
  });
  return { entries, manifestText, list, fileOf };
}

/** `decide` as the publish job calls it, for a verdict list given as an object or as text. */
function plan(mod, { manifestText }, list, over = {}) {
  const verdictsText = typeof list === 'string' || list === null ? list : real.serializeVerdicts(list);
  return mod.decide({
    manifestText,
    verdictsText,
    reviewResult: 'failure',
    expectVerdictsSha256: verdictsText === null ? sha256('absent') : sha256(verdictsText),
    ...over,
  });
}

const published = (p) => p.packages.filter((x) => x.decision === 'publish').map((x) => x.pkg);
const heldBack = (p) => Object.fromEntries(p.packages.filter((x) => x.decision === 'held').map((x) => [x.pkg, x.reason]));

/** Three libraries in a chain (app -> mid -> base), one beside them, as exact pins on the packed versions. */
const CHAIN = [
  { name: '@opena2a/base', version: '1.0.0' },
  { name: '@opena2a/mid', version: '2.0.0', dependencies: { '@opena2a/base': '1.0.0', leftpad: '^1.0.0' } },
  { name: '@opena2a/beside', version: '0.3.0' },
  { name: '@opena2a/app', version: '3.0.0', optionalDependencies: { '@opena2a/mid': '2.0.0' } },
];

/** The eleven workspaces release.yml packs, in its order, with the package.json each has in this tree. */
const WORKSPACES = ['shared', 'cli-ui', 'contribute', 'ai-classifier', 'aim-core', 'registry-client', 'check-core', 'telemetry', 'credential-patterns', 'atx-verify', 'cli'];
const TREE = WORKSPACES.map((dir) => JSON.parse(readFileSync(path.join(REPO_ROOT, 'packages', dir, 'package.json'), 'utf8')));

const CENSUS_CREDENTIAL =
  'some output\ncensus: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=pass credential-scan=fail npm-audit=pass consumer-closure=precondition\n';

// --- The decision --------------------------------------------------------------

test('all cleared: every manifest entry is published, in manifest order, as the manifest states it', () => {
  const r = run(CHAIN);
  const p = plan(real, r, r.list);
  assert.equal(p.refused, null);
  assert.deepEqual(real.publishSet(p), r.entries);
  assert.deepEqual(heldBack(p), {});
  assert.deepEqual(real.publishLines(p, r.manifestText), r.entries);
});

test('one failed with no dependants: it is held back with its failing checks and the rest are published', () => {
  const r = run(CHAIN, { '@opena2a/beside': 1 }, { '@opena2a/beside': CENSUS_CREDENTIAL });
  const p = plan(real, r, r.list);
  assert.equal(p.refused, null);
  assert.deepEqual(published(p), ['@opena2a/base', '@opena2a/mid', '@opena2a/app']);
  assert.deepEqual(heldBack(p), { '@opena2a/beside': 'its review failed (credential-scan=fail, consumer-closure=precondition)' });
});

test('one failed with a dependant two steps away: the whole chain above it is held back, the package beside it is not', () => {
  const r = run(CHAIN, { '@opena2a/base': 1 }, { '@opena2a/base': CENSUS_CREDENTIAL });
  assert.deepEqual(
    r.list.verdicts.map((v) => [v.file, v.reviewExit, v.cleared, v.dependsOn]),
    [
      ['opena2a-base-1.0.0.tgz', 1, false, []],
      ['opena2a-mid-2.0.0.tgz', 0, false, ['opena2a-base-1.0.0.tgz']],
      ['opena2a-beside-0.3.0.tgz', 0, true, []],
      ['opena2a-app-3.0.0.tgz', 0, false, ['opena2a-mid-2.0.0.tgz']],
    ],
  );
  const p = plan(real, r, r.list);
  assert.equal(p.refused, null);
  assert.deepEqual(published(p), ['@opena2a/beside']);
  assert.deepEqual(heldBack(p), {
    '@opena2a/base': 'its review failed (credential-scan=fail, consumer-closure=precondition)',
    '@opena2a/mid': 'it pins @opena2a/base 1.0.0, which is held back',
    '@opena2a/app': 'it pins @opena2a/mid 2.0.0, which is held back',
  });
});

test('a pin on another exact version is no dependency on the packed tarball; a range or a tag is', () => {
  const entries = run(CHAIN).entries;
  const deps = (spec) => real.packedDependencies({ name: 'x', version: '1.0.0', dependencies: { '@opena2a/base': spec } }, entries);
  assert.deepEqual(deps('1.0.0'), ['opena2a-base-1.0.0.tgz']);
  assert.deepEqual(deps('0.9.0'), [], 'npm serves 0.9.0 from an earlier release');
  for (const spec of ['^1.0.0', '~0.9.0', '>=0.1.0', '*', 'latest', 'workspace:*', '']) {
    assert.deepEqual(deps(spec), ['opena2a-base-1.0.0.tgz'], `"${spec}" counts as a pin on the packed version`);
  }
  // devDependencies never ship.
  assert.deepEqual(real.packedDependencies({ name: 'x', devDependencies: { '@opena2a/base': '1.0.0' } }, entries), []);
  // A cycle ends, and takes both down when one fails.
  const cyc = run(
    [
      { name: '@opena2a/a', version: '1.0.0', dependencies: { '@opena2a/b': '1.0.0' } },
      { name: '@opena2a/b', version: '1.0.0', peerDependencies: { '@opena2a/a': '1.0.0' } },
    ],
    { '@opena2a/b': 1 },
  );
  assert.deepEqual(published(plan(real, cyc, cyc.list)), []);
});

test('the CLI failed and the libraries cleared: the ten libraries of this tree are published and the CLI is held back', () => {
  const r = run(TREE, { 'opena2a-cli': 1 }, { 'opena2a-cli': CENSUS_CREDENTIAL.replace(' consumer-closure=precondition', ' consumer-closure=pass') });
  assert.equal(r.entries.length, 11);
  const p = plan(real, r, r.list);
  assert.equal(p.refused, null);
  assert.deepEqual(published(p), TREE.slice(0, 10).map((pj) => pj.name));
  assert.deepEqual(heldBack(p), { 'opena2a-cli': 'its review failed (credential-scan=fail)' });

  const text = real.renderSummary({
    plan: p,
    published: TREE.slice(0, 4).map((pj) => `${pj.name}@${pj.version}`),
    skipped: TREE.slice(4, 10).map((pj) => `${pj.name}@${pj.version}`),
  });
  const lines = text.split('\n');
  assert.equal(lines[0], '## Release: 10 of 11 packages cleared, 1 held back');
  assert.ok(lines.includes(`| ${TREE[0].name} | ${TREE[0].version} | published |`));
  assert.ok(lines.includes(`| ${TREE[9].name} | ${TREE[9].version} | skipped (npm already serves it) |`));
  assert.ok(lines.includes(`| opena2a-cli | ${TREE[10].version} | held back: its review failed (credential-scan=fail) |`));
  assert.ok(lines.includes('The run ends red because 1 package was held back. The cleared packages are published or skipped as listed.'));
  assert.ok(lines.includes('GitHub release: not created. The `github-release` job runs only when every package is cleared, and 1 of 11 was held back.'));
  if (process.env.PRINT_RELEASE_SUMMARY) console.log(text);

  // A library the CLI pins at the packed version takes the CLI with it.
  const pinned = Object.entries(TREE[10].dependencies).find(([name, spec]) => TREE.some((pj) => pj.name === name && pj.version === spec));
  assert.ok(pinned, 'the CLI pins at least one workspace at the version packed with it');
  const lib = run(TREE, { [pinned[0]]: 1 });
  const held = heldBack(plan(real, lib, lib.list));
  assert.deepEqual(Object.keys(held).filter((name) => name === pinned[0] || name === 'opena2a-cli').length, 2);
  assert.match(held['opena2a-cli'], new RegExp(`^it pins ${pinned[0].replace('/', '\\/')} `));
});

test('the summary of a run with nothing held back says so, and one that stopped half way says how far it came', () => {
  const r = run(CHAIN);
  const p = plan(real, r, r.list);
  const text = real.renderSummary({ plan: p, published: ['@opena2a/base@1.0.0'], skipped: ['@opena2a/mid@2.0.0'] });
  assert.match(text, /^## Release: all 4 packages cleared\n/);
  assert.match(text, /\| @opena2a\/app \| 3\.0\.0 \| cleared, not published: the publish step stopped before it \|/);
  assert.match(text, /GitHub release: the `github-release` job creates it/);
  const refused = real.renderSummary({ plan: plan(real, r, null) });
  assert.match(refused, /^## Release: nothing published\n\nNothing is published in this run: there is no verdict list to read\.\n/);
  assert.match(refused, /GitHub release: not created/);
  assert.doesNotMatch(refused, /\| published \|/);
});

// --- The fail-closed cases -------------------------------------------------------

/** Take one field of one verdict and change it. */
const withVerdict = (list, file, change) => ({ ...list, verdicts: list.verdicts.map((v) => (v.file === file ? { ...v, ...change } : v)) });

/**
 * Every way a verdict list can be wrong. Each case gives what `decide` is
 * called with, the refusal it must give, and the guard line of the script
 * that gives it. `publishes` marks the guards with nothing behind them: with
 * that line gone the copy of the script publishes tarballs.
 */
const CASES = [
  {
    name: 'a missing verdict list',
    guard: 'verdicts-present',
    refusal: /^there is no verdict list to read$/,
    call: (r) => [null],
  },
  {
    name: 'an empty verdict list (no bytes)',
    refusal: /^the verdict list is not JSON$/,
    call: (r) => [''],
  },
  {
    name: 'an empty verdict list (no verdicts)',
    guard: 'every-entry-has-a-verdict',
    refusal: /^the verdict list has no verdict for opena2a-base-1\.0\.0\.tgz$/,
    call: (r) => [{ ...r.list, verdicts: [] }],
  },
  {
    name: 'a verdict list that leaves one tarball out',
    guard: 'every-entry-has-a-verdict',
    refusal: /^the verdict list has no verdict for opena2a-beside-0\.3\.0\.tgz$/,
    call: (r) => [{ ...r.list, verdicts: r.list.verdicts.filter((v) => v.file !== r.fileOf('@opena2a/beside')) }],
  },
  {
    name: 'a malformed verdict list (cut short)',
    refusal: /^the verdict list is not JSON$/,
    call: (r) => [real.serializeVerdicts(r.list).slice(0, 200)],
  },
  {
    name: 'a malformed verdict list (an array of file names)',
    refusal: /^the verdict list does not have the shape the review job writes$/,
    call: (r) => [JSON.stringify(r.entries.map((e) => e.file))],
  },
  {
    name: 'a malformed verdict (cleared is the string "false")',
    guard: 'verdict-shape-cleared',
    refusal: /^the verdict for opena2a-beside-0\.3\.0\.tgz does not say whether it is cleared$/,
    call: (r) => [withVerdict(r.list, r.fileOf('@opena2a/beside'), { cleared: 'false' })],
  },
  {
    name: 'a malformed verdict (the exit code is the string "0")',
    guard: 'verdict-shape-exit',
    refusal: /^the verdict for opena2a-beside-0\.3\.0\.tgz has no review exit code$/,
    call: (r) => [withVerdict(r.list, r.fileOf('@opena2a/beside'), { reviewExit: '0' })],
  },
  {
    name: 'a verdict list naming a file the manifest does not hold',
    guard: 'file-in-manifest',
    refusal: /^the verdict list names evil-9\.9\.9\.tgz, which the pack manifest does not hold$/,
    call: (r) => [{ ...r.list, verdicts: [...r.list.verdicts, { file: 'evil-9.9.9.tgz', sha256: sha256('evil'), reviewExit: 0, failing: [], dependsOn: [], cleared: true }] }],
  },
  {
    name: 'a verdict for a tarball whose digest differs',
    guard: 'verdict-digest',
    publishes: true,
    refusal: /^the verdict for opena2a-beside-0\.3\.0\.tgz is about other bytes than the pack manifest lists$/,
    call: (r) => [withVerdict(r.list, r.fileOf('@opena2a/beside'), { sha256: sha256('other bytes') })],
  },
  {
    name: 'two verdicts for one tarball, the second one clearing it',
    guard: 'one-verdict-per-file',
    publishes: true,
    refusal: /^the verdict list has two verdicts for opena2a-base-1\.0\.0\.tgz$/,
    exits: { '@opena2a/base': 1 },
    call: (r) => [
      { ...r.list, verdicts: [...r.list.verdicts, ...r.list.verdicts.map((v) => ({ ...v, reviewExit: 0, cleared: true })).filter((v) => v.file !== r.fileOf('@opena2a/beside'))] },
    ],
  },
  {
    name: 'a verdict that says cleared although its own review failed',
    guard: 'cleared-follows',
    publishes: true,
    refusal: /^the verdict for opena2a-base-1\.0\.0\.tgz says cleared=true, which its exit code and its pins do not give$/,
    exits: { '@opena2a/base': 1 },
    call: (r) => [withVerdict(r.list, r.fileOf('@opena2a/base'), { cleared: true })],
  },
  {
    name: 'a verdict list made for another manifest',
    guard: 'manifest-binding',
    publishes: true,
    refusal: /^the verdict list was made for another pack manifest$/,
    call: (r) => [{ ...r.list, manifestSha256: sha256('another manifest') }],
  },
  {
    name: 'a verdict list that is not the one the review job stated the digest of',
    guard: 'verdicts-digest',
    publishes: true,
    refusal: /^the verdict list is not the one the review job stated the digest of$/,
    call: (r) => [r.list, { expectVerdictsSha256: sha256('the list the review job wrote') }],
  },
  {
    name: 'a review job that stated no digest (it did not reach the end)',
    guard: 'review-stated-a-digest',
    refusal: /^the review job stated no digest for its verdict list, so it did not finish$/,
    call: (r) => [r.list, { expectVerdictsSha256: '' }],
  },
  ...['cancelled', 'skipped', '', undefined].map((result) => ({
    name: `a review job whose result is ${JSON.stringify(result)}`,
    guard: 'review-finished',
    publishes: true,
    refusal: /^the review job did not finish \(its result is /,
    call: (r) => [r.list, { reviewResult: result }],
  })),
];

/** The case's assertion: the plan is refused for the stated reason and publishes nothing. */
function assertRefused(mod, c) {
  const r = run(CHAIN, c.exits ?? {});
  const p = plan(mod, r, ...c.call(r));
  assert.deepEqual(published(p), [], `${c.name}: published`);
  assert.match(String(p.refused), c.refusal, c.name);
  assert.equal(p.packages.length, r.entries.length);
  assert.deepEqual(real.publishLines(p, r.manifestText), []);
  return p;
}

for (const c of CASES) {
  test(`fail closed: ${c.name} publishes nothing`, () => {
    assertRefused(real, c);
  });
}

test('a refusal never prints what the verdict list wrote in a form that could be a command or markup', () => {
  const r = run(CHAIN);
  const p = plan(real, r, { ...r.list, verdicts: [...r.list.verdicts, { file: '::error::x\n| a | `b` <img>.tgz' }] });
  assert.match(p.refused, /^the verdict list names \?\?error\?\?x\?\?\?a\?\?\?\?b\?\?\?img\?\.tgz, which/);
  assert.doesNotMatch(real.renderSummary({ plan: p }), /::|<img>/);
});

test('the review job states no verdicts unless every manifest entry was reviewed', () => {
  const r = run(CHAIN);
  const args = {
    manifestText: r.manifestText,
    results: new Map(r.entries.map((e) => [e.file, 0])),
    packageJsons: new Map(CHAIN.map((pj) => [r.fileOf(pj.name), pj])),
    digests: new Map(r.entries.map((e) => [e.file, e.sha256])),
  };
  assert.equal(real.recordVerdicts(args).verdicts.length, 4);
  const short = new Map(args.results);
  short.delete(r.fileOf('@opena2a/app'));
  assert.throws(() => real.recordVerdicts({ ...args, results: short }), /no review result for opena2a-app-3\.0\.0\.tgz/);
  assert.throws(() => real.recordVerdicts({ ...args, results: new Map([...args.results, ['extra-1.0.0.tgz', 0]]) }), /which the manifest does not hold/);
  const other = new Map(args.packageJsons);
  other.set(r.fileOf('@opena2a/app'), { name: '@opena2a/app', version: '3.0.1' });
  assert.throws(() => real.recordVerdicts({ ...args, packageJsons: other }), /the manifest says @opena2a\/app@3\.0\.0/);
});

// --- Planted faults ---------------------------------------------------------------

/** A copy of the script with the one line that carries `// guard:<id>` taken out, loaded as a module. */
async function withoutGuard(dir, id) {
  const lines = SOURCE.split('\n');
  const at = lines.map((line, i) => (line.includes(`// guard:${id}`) ? i : -1)).filter((i) => i >= 0);
  assert.equal(at.length, 1, `exactly one line carries // guard:${id}`);
  lines.splice(at[0], 1);
  const file = path.join(dir, `without-${id}.mjs`);
  writeFileSync(file, lines.join('\n'));
  return import(pathToFileURL(file).href);
}

test('planted faults: with its guard line removed from a copy of the script, each fail-closed case fails', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'release-verdicts-faults-'));
  try {
    const guards = [...SOURCE.matchAll(/\/\/ guard:([a-z-]+)/g)].map((m) => m[1]);
    assert.deepEqual([...new Set(guards)].sort(), [...new Set(CASES.filter((c) => c.guard).map((c) => c.guard))].sort(), 'every guard line has a case, and every case names a guard line that exists');
    for (const c of CASES.filter((x) => x.guard)) {
      const mutant = await withoutGuard(dir, c.guard);
      // The copy still decides the good cases as the script does: it is the script but for one line.
      const good = run(CHAIN);
      assert.deepEqual(published(plan(mutant, good, good.list)), CHAIN.map((pj) => pj.name));
      let failure;
      try {
        assertRefused(mutant, c);
      } catch (err) {
        failure = err;
      }
      assert.ok(failure, `${c.name}: the case still passes with guard:${c.guard} removed`);
      // Where the guard is the only thing in the way, the copy publishes.
      const r = run(CHAIN, c.exits ?? {});
      const leaked = published(plan(mutant, r, ...c.call(r)));
      if (c.publishes) assert.ok(leaked.length > 0, `${c.name}: without guard:${c.guard} the copy was expected to publish`);
      else assert.deepEqual(leaked, [], `${c.name}: another guard still holds without guard:${c.guard}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('planted faults: a copy that publishes without asking for a cleared verdict, or without following the pins, fails the decision cases', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'release-verdicts-faults-'));
  try {
    const mutate = async (name, from, to) => {
      assert.ok(SOURCE.includes(from), `the script still has: ${from}`);
      const file = path.join(dir, `${name}.mjs`);
      writeFileSync(file, SOURCE.replace(from, to));
      return import(pathToFileURL(file).href);
    };
    const r = run(CHAIN, { '@opena2a/base': 1 });
    assert.deepEqual(published(plan(real, r, r.list)), ['@opena2a/beside']);

    // No closure: a tarball is cleared by its own exit code alone.
    const noClosure = await mutate('no-closure', 'if (cleared.has(v.file) && v.dependsOn.some((dep) => !cleared.has(dep))) {', 'if (false) {');
    const flat = { ...r.list, verdicts: r.list.verdicts.map((v) => ({ ...v, cleared: v.reviewExit === 0 })) };
    assert.deepEqual(published(plan(noClosure, r, flat)), ['@opena2a/mid', '@opena2a/beside', '@opena2a/app'], 'the dependants ship without the closure');
    assert.deepEqual(published(plan(real, r, flat)), [], 'and the script refuses that list');

    // No verdict asked: every manifest entry is published.
    const noVerdict = await mutate('no-verdict', "if (v.cleared && cleared.has(e.file)) return { ...e, decision: 'publish', reason: null };", "if (true) return { ...e, decision: 'publish', reason: null };");
    assert.deepEqual(published(plan(noVerdict, r, r.list)), CHAIN.map((pj) => pj.name), 'the failed tarball ships without the verdict');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- The commands, as the workflow runs them --------------------------------------

test('the script imports nothing but Node itself: it runs where there is no checkout and no node_modules', () => {
  const specifiers = [...SOURCE.matchAll(/^\s*import\s[^'"]*['"]([^'"]+)['"]/gm)].map((m) => m[1]);
  assert.ok(specifiers.length >= 4);
  for (const s of specifiers) assert.match(s, /^node:/, `import of ${s}`);
  assert.doesNotMatch(SOURCE, /\brequire\(|\bimport\(/);
});

test('record, plan, list, summary and gate, run from a folder that holds only the artifact', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'release-verdicts-cli-'));
  try {
    const dist = path.join(root, 'dist');
    const logs = path.join(root, 'review', 'logs');
    mkdirSync(dist);
    mkdirSync(logs, { recursive: true });
    // The tarballs, each with its package.json inside, and the manifest of their digests.
    const entries = CHAIN.map((pj) => {
      const stage = path.join(root, 'stage', pj.name.replace('/', '-'), 'package');
      mkdirSync(stage, { recursive: true });
      writeFileSync(path.join(stage, 'package.json'), JSON.stringify(pj));
      const file = tarballName(pj.name, pj.version);
      execFileSync('tar', ['-czf', path.join(dist, file), '-C', path.dirname(stage), 'package']);
      return { pkg: pj.name, version: pj.version, file, sha256: sha256(readFileSync(path.join(dist, file))) };
    });
    const manifest = path.join(dist, 'pack-manifest.json');
    writeFileSync(manifest, JSON.stringify({ entries }, null, 2));
    // The script, copied beside them as the build job does.
    const copy = path.join(dist, 'release-verdicts.mjs');
    writeFileSync(copy, SOURCE);
    const node = (...args) => spawnSync(process.execPath, [copy, ...args], { encoding: 'utf8', cwd: dist });

    const results = path.join(root, 'review', 'results.tsv');
    writeFileSync(results, entries.map((e) => `${e.file}\t${e.pkg === '@opena2a/mid' ? 1 : 0}\n`).join(''));
    writeFileSync(path.join(logs, 'opena2a-mid-2.0.0.tgz.log'), CENSUS_CREDENTIAL);
    const verdicts = path.join(root, 'review', 'review-verdicts.json');
    const rec = node('record', '--manifest', manifest, '--results', results, '--tarballs', dist, '--logs', logs, '--out', verdicts);
    assert.equal(rec.status, 0, rec.stderr);
    const list = JSON.parse(readFileSync(verdicts, 'utf8'));
    assert.deepEqual(list.verdicts.map((v) => v.cleared), [true, false, true, false]);
    assert.deepEqual(list.verdicts[3].dependsOn, ['opena2a-mid-2.0.0.tgz']);

    const planFile = path.join(root, 'publish-plan.json');
    const planArgs = ['plan', '--manifest', 'pack-manifest.json', '--verdicts', verdicts, '--review-result', 'failure', '--out', planFile];
    const made = node(...planArgs, '--verdicts-sha256', sha256(readFileSync(verdicts)));
    assert.equal(made.status, 0, made.stderr + made.stdout);
    const listed = node('list', '--plan', planFile, '--manifest', 'pack-manifest.json');
    assert.equal(listed.status, 0, listed.stderr);
    assert.equal(listed.stdout, '@opena2a/base\t1.0.0\topena2a-base-1.0.0.tgz\n@opena2a/beside\t0.3.0\topena2a-beside-0.3.0.tgz\n');

    const publishedFile = path.join(root, 'published.txt');
    writeFileSync(publishedFile, '@opena2a/base\t1.0.0\n');
    const skippedFile = path.join(root, 'skipped.txt');
    writeFileSync(skippedFile, '@opena2a/beside\t0.3.0\n');
    const summary = node('summary', '--plan', planFile, '--published', publishedFile, '--skipped', skippedFile);
    assert.equal(summary.status, 0, summary.stderr);
    assert.match(summary.stdout, /^## Release: 2 of 4 packages cleared, 2 held back\n/);
    assert.match(summary.stdout, /\| @opena2a\/base \| 1\.0\.0 \| published \|/);
    assert.match(summary.stdout, /\| @opena2a\/beside \| 0\.3\.0 \| skipped \(npm already serves it\) \|/);
    assert.match(summary.stdout, /\| @opena2a\/mid \| 2\.0\.0 \| held back: its review failed \(credential-scan=fail, consumer-closure=precondition\) \|/);
    assert.match(summary.stdout, /\| @opena2a\/app \| 3\.0\.0 \| held back: it pins @opena2a\/mid 2\.0\.0, which is held back \|/);
    const gate = node('gate', '--plan', planFile);
    assert.equal(gate.status, 1);
    assert.match(gate.stdout, /^::error::2 packages were held back: @opena2a\/mid@2\.0\.0, @opena2a\/app@3\.0\.0\./);

    // A plan on disk that names a file the manifest does not hold lists nothing.
    const forged = JSON.parse(readFileSync(planFile, 'utf8'));
    forged.packages[0].file = 'evil-9.9.9.tgz';
    const forgedFile = path.join(root, 'forged-plan.json');
    writeFileSync(forgedFile, JSON.stringify(forged));
    const refusedList = node('list', '--plan', forgedFile, '--manifest', 'pack-manifest.json');
    assert.equal(refusedList.status, 1);
    assert.equal(refusedList.stdout, '');

    // The wrong digest, no list, and a review that was cancelled: exit 1, a plan that lists nothing, a gate that is red.
    for (const args of [
      [...planArgs, '--verdicts-sha256', sha256('other')],
      [...planArgs.map((a) => (a === verdicts ? path.join(root, 'absent.json') : a)), '--verdicts-sha256', sha256(readFileSync(verdicts))],
      [...planArgs.map((a) => (a === 'failure' ? 'cancelled' : a)), '--verdicts-sha256', sha256(readFileSync(verdicts))],
    ]) {
      const refused = node(...args);
      assert.equal(refused.status, 1, refused.stdout);
      assert.match(refused.stdout, /^::error::Nothing is published: /);
      assert.equal(node('list', '--plan', planFile, '--manifest', 'pack-manifest.json').stdout, '');
      assert.equal(node('gate', '--plan', planFile).status, 1);
      assert.match(node('summary', '--plan', planFile).stdout, /^## Release: nothing published\n/);
    }

    // All cleared: the gate is green.
    writeFileSync(results, entries.map((e) => `${e.file}\t0\n`).join(''));
    assert.equal(node('record', '--manifest', manifest, '--results', results, '--tarballs', dist, '--out', verdicts).status, 0);
    assert.equal(node(...planArgs.map((a) => (a === 'failure' ? 'success' : a)), '--verdicts-sha256', sha256(readFileSync(verdicts))).status, 0);
    assert.equal(node('gate', '--plan', planFile).status, 0);
    assert.equal(node('list', '--plan', planFile, '--manifest', 'pack-manifest.json').stdout.split('\n').length, 5);

    // A review that did not reach every tarball writes no list.
    rmSync(verdicts);
    writeFileSync(results, `${entries[0].file}\t0\n`);
    const partial = node('record', '--manifest', manifest, '--results', results, '--tarballs', dist, '--out', verdicts);
    assert.equal(partial.status, 1);
    assert.match(partial.stderr, /no verdict list written: no review result for opena2a-mid-2\.0\.0\.tgz/);
    assert.equal(spawnSync('test', ['-e', verdicts]).status, 1);
    assert.equal(node('gate', '--plan', path.join(root, 'absent-plan.json')).status, 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
