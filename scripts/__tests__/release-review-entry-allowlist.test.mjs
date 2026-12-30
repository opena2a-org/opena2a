/**
 * The release review's `entry-allowlist` check and the one file a package
 * ships on purpose outside `dist/`.
 *
 * @opena2a/check-core lists `schemas` in `files`: it ships its finding schema
 * as `schemas/finding-v1.schema.json`, for a consumer that does not run
 * JavaScript. The review admitted `dist/`, README.md, LICENSE and package.json
 * and nothing else, so every release failed on that tarball, whichever tag was
 * pushed. The review now admits that file, for that package, by exact path.
 *
 * These tests run the real script on tarballs built here and read the one
 * check. What `packages/check-core/schemas` holds in this tree is what the
 * first tarball carries, so a second schema file fails here until the review
 * names it. Nothing reaches an outside service: the registry is the npm double
 * the other script tests use, the advisories come from a file, and every child
 * runs with its proxies pointed at a closed local port and an empty home.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const FAKE_NPM = path.join(HERE, 'fixtures', 'fake-npm.mjs');
const CHECK_CORE = path.join(REPO_ROOT, 'packages', 'check-core');
const CHECK_CORE_MANIFEST = JSON.parse(readFileSync(path.join(CHECK_CORE, 'package.json'), 'utf8'));
const SCHEMA_FILES = readdirSync(path.join(CHECK_CORE, 'schemas')).sort();

const TIMEOUT_MS = 600_000;

const scratch = mkdtempSync(path.join(tmpdir(), 'review-entry-allowlist-'));
process.on('exit', () => rmSync(scratch, { recursive: true, force: true }));

/** A tarball named `name`, with a dist file, a README and the files given under `schemas/`. No directory entries, as npm packs. */
function tarballOf(name, schemaFiles) {
  const dir = mkdtempSync(path.join(scratch, 'pack-'));
  const pkg = path.join(dir, 'package');
  mkdirSync(path.join(pkg, 'dist'), { recursive: true });
  mkdirSync(path.join(pkg, 'schemas'));
  writeFileSync(path.join(pkg, 'package.json'), `${JSON.stringify({ name, version: '9.9.9', main: 'dist/index.js', license: 'Apache-2.0' }, null, 2)}\n`);
  writeFileSync(path.join(pkg, 'README.md'), `# ${name}\n`);
  writeFileSync(path.join(pkg, 'dist', 'index.js'), 'export const nothing = 0;\n');
  const entries = ['package/package.json', 'package/README.md', 'package/dist/index.js'];
  for (const [file, source] of Object.entries(schemaFiles)) {
    if (source === null) writeFileSync(path.join(pkg, 'schemas', file), '{}\n');
    else cpSync(source, path.join(pkg, 'schemas', file));
    entries.push(`package/schemas/${file}`);
  }
  const tarball = path.join(dir, 'subject.tgz');
  const packed = spawnSync('tar', ['-czf', tarball, '-C', dir, ...entries], { encoding: 'utf8' });
  assert.equal(packed.status, 0, packed.stderr);
  return tarball;
}

/** The status and the detail lines the review prints for `entry-allowlist` on `tarball`. */
function entryAllowlistOf(tarball, name) {
  const dir = mkdtempSync(path.join(scratch, 'run-'));
  const callLog = path.join(dir, 'npm-calls.jsonl');
  writeFileSync(callLog, '');
  const fixture = path.join(dir, 'scenario.json');
  writeFileSync(
    fixture,
    JSON.stringify({
      callLog,
      root: { name, version: '9.9.9' },
      scopedDeps: {},
      audit: { vulnerabilities: {}, metadata: { vulnerabilities: { critical: 0, high: 0, moderate: 0, low: 0, total: 0 } } },
      packuments: {
        hackmyagent: {
          repository: 'git+https://github.com/opena2a-org/hackmyagent.git',
          versions: { '0.1.0': { deprecated: 'stand-in deprecation notice' } },
        },
      },
    })
  );
  const advisories = path.join(dir, 'advisories.json');
  writeFileSync(advisories, JSON.stringify({ 'opena2a-org/opena2a': [], 'opena2a-org/hackmyagent': [] }));
  const bin = path.join(dir, 'bin');
  mkdirSync(bin);
  const shim = path.join(bin, 'npm');
  writeFileSync(shim, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(FAKE_NPM)} "$@"\n`);
  chmodSync(shim, 0o755);
  const home = path.join(dir, 'home');
  mkdirSync(home);

  const env = { ...process.env };
  for (const key of ['GH_TOKEN', 'GITHUB_TOKEN', 'XDG_CONFIG_HOME', 'OPENA2A_HOME', 'OPENA2A_TELEMETRY_URL']) delete env[key];
  const run = spawnSync(
    process.execPath,
    [path.join(REPO_ROOT, 'scripts', 'release-artifact-review.mjs'), '--tarball', tarball, '--advisory-states', 'published', '--advisories-file', advisories],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: TIMEOUT_MS,
      maxBuffer: 64 * 1024 * 1024,
      env: {
        ...env,
        PATH: `${bin}${path.delimiter}${process.env.PATH}`,
        FAKE_NPM_FIXTURE: fixture,
        HOME: home,
        // A closed local port: a request any child makes fails at once.
        NODE_USE_ENV_PROXY: '1',
        HTTP_PROXY: 'http://127.0.0.1:9',
        HTTPS_PROXY: 'http://127.0.0.1:9',
        http_proxy: 'http://127.0.0.1:9',
        https_proxy: 'http://127.0.0.1:9',
        NO_PROXY: '',
        no_proxy: '',
        OPENA2A_TELEMETRY: 'off',
        DO_NOT_TRACK: '1',
      },
    }
  );
  const out = `${run.stdout ?? ''}\n${run.stderr ?? ''}`;
  const lines = out.split('\n');
  const at = lines.findIndex((l) => l.startsWith('  check entry-allowlist: '));
  assert.notEqual(at, -1, `the review printed no entry-allowlist check:\n${out}`);
  const detail = [];
  for (const line of lines.slice(at + 1)) {
    if (!line.startsWith('    ')) break;
    detail.push(line.trim());
  }
  const census = (lines.find((l) => l.startsWith('census: ')) ?? '').split(' ').find((pair) => pair.startsWith('entry-allowlist='));
  return { status: lines[at].replace('  check entry-allowlist: ', '').trim(), detail, census, out };
}

const realSchemas = () => Object.fromEntries(SCHEMA_FILES.map((file) => [file, path.join(CHECK_CORE, 'schemas', file)]));

test('@opena2a/check-core passes with the schema files its package ships', { timeout: TIMEOUT_MS }, () => {
  assert.ok(CHECK_CORE_MANIFEST.files.includes('schemas'), 'packages/check-core/package.json lists schemas in files');
  assert.deepEqual(SCHEMA_FILES, ['finding-v1.schema.json'], 'what packages/check-core/schemas holds');

  const r = entryAllowlistOf(tarballOf(CHECK_CORE_MANIFEST.name, realSchemas()), CHECK_CORE_MANIFEST.name);
  assert.equal(r.status, 'pass', r.out);
  assert.equal(r.census, 'entry-allowlist=pass', r.out);
  assert.deepEqual(r.detail, ['4 entries, all inside package/dist/ + README.md + LICENSE + package.json + schemas/finding-v1.schema.json'], r.out);
});

test('the same file in another package is outside the allowlist', { timeout: TIMEOUT_MS }, () => {
  const r = entryAllowlistOf(tarballOf('@opena2a/shared', realSchemas()), '@opena2a/shared');
  assert.equal(r.status, 'fail', r.out);
  assert.equal(r.census, 'entry-allowlist=fail', r.out);
  assert.deepEqual(r.detail, ['entry outside the allowlist: package/schemas/finding-v1.schema.json'], r.out);
});

test('another file under schemas/ in @opena2a/check-core is outside the allowlist', { timeout: TIMEOUT_MS }, () => {
  const r = entryAllowlistOf(
    tarballOf(CHECK_CORE_MANIFEST.name, { ...realSchemas(), 'other.schema.json': null, 'finding-v1.schema.json.bak': null }),
    CHECK_CORE_MANIFEST.name
  );
  assert.equal(r.status, 'fail', r.out);
  assert.deepEqual(
    r.detail,
    ['entry outside the allowlist: package/schemas/other.schema.json', 'entry outside the allowlist: package/schemas/finding-v1.schema.json.bak'],
    r.out
  );
});
