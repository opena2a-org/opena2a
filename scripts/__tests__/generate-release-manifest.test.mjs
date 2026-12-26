/**
 * scripts/generate-release-manifest.mjs writes the release manifest by the
 * content rules release.yml's build job has, and is the one place they are
 * written down.
 *
 * The manifest ships in the `opena2a-cli` tarball. The tests that review that
 * tarball make it with this script, so what they prove about a tree is what
 * the release job will meet. The last test holds the script to the workflow:
 * while release.yml still carries its own inline step, that step is run here
 * on the same files and must write the same manifest; once the workflow calls
 * the script, the test checks that it does.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  buildReleaseManifest,
  listManifestArtifacts,
  serializeReleaseManifest,
} from '../generate-release-manifest.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'generate-release-manifest.mjs');
const WORKFLOW = path.join(REPO_ROOT, '.github', 'workflows', 'release.yml');

const sha256 = (text) => createHash('sha256').update(text).digest('hex');

/** A `packages/cli/dist` with the cases the rules turn on. Returns the scratch root. */
function fixtureTree() {
  const root = mkdtempSync(path.join(tmpdir(), 'release-manifest-test-'));
  const dist = path.join(root, 'packages', 'cli', 'dist');
  const files = {
    'index.js': 'root index\n',
    'index.d.ts': 'export {};\n',
    'index.js.map': '{}',
    // `a-b/` sorts before `a/` in byte order ("-" is 0x2d, "/" is 0x2f).
    'a/index.js': 'index of a\n',
    'a-b/index.js': 'index of a-b\n',
    'a/only-a.js': 'only a\n',
    'util/contributor-token.js': 'token\n',
    'semantic/command-index.json': '{}',
    'report/assets/app.css': 'body{}',
    'Zed.js': 'upper case sorts before lower\n',
  };
  for (const [rel, content] of Object.entries(files)) {
    const dest = path.join(dist, ...rel.split('/'));
    mkdirSync(path.dirname(dest), { recursive: true });
    writeFileSync(dest, content);
  }
  // `find -type f` neither lists nor follows a link.
  symlinkSync(path.join(dist, 'index.js'), path.join(dist, 'linked.js'));
  return { root, dist, files };
}

test('the manifest lists every .js and .d.ts under dist, by base name, in the byte order of the path', () => {
  const { root, dist, files } = fixtureTree();
  try {
    assert.deepEqual(listManifestArtifacts(dist), [
      'Zed.js',
      'a-b/index.js',
      'a/index.js',
      'a/only-a.js',
      'index.d.ts',
      'index.js',
      'util/contributor-token.js',
    ]);
    const m = buildReleaseManifest({ distDir: dist, version: 'cli-v9.9.9', now: new Date('2026-12-26T13:44:29.123Z') });
    assert.deepEqual(Object.keys(m), ['version', 'generatedAt', 'algorithm', 'artifacts']);
    assert.equal(m.version, 'cli-v9.9.9');
    assert.equal(m.generatedAt, '2026-12-26T13:44:29Z');
    assert.equal(m.algorithm, 'sha256');
    // A base name several files share keeps the place of the first file
    // visited and the digest of the last.
    assert.deepEqual(Object.keys(m.artifacts), ['Zed.js', 'index.js', 'only-a.js', 'index.d.ts', 'contributor-token.js']);
    assert.equal(m.artifacts['index.js'], sha256(files['index.js']));
    assert.equal(m.artifacts['only-a.js'], sha256(files['a/only-a.js']));
    assert.equal(m.artifacts['contributor-token.js'], sha256(files['util/contributor-token.js']));
    for (const value of Object.values(m.artifacts)) assert.match(value, /^[0-9a-f]{64}$/);
    const text = serializeReleaseManifest(m);
    assert.equal(text, JSON.stringify(m, null, 2));
    assert.ok(!text.endsWith('\n'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('the command writes dist/manifest.json, takes the label from --version or REF_NAME, and refuses to run without one', () => {
  const { root, dist } = fixtureTree();
  try {
    const env = { ...process.env };
    delete env.REF_NAME;
    const none = spawnSync(process.execPath, [SCRIPT, '--dist', dist], { encoding: 'utf8', env });
    assert.equal(none.status, 2, none.stderr);
    assert.match(none.stderr, /no version label/);

    const fromEnv = spawnSync(process.execPath, [SCRIPT, '--dist', dist], { encoding: 'utf8', env: { ...env, REF_NAME: 'shared-v0.1.4' } });
    assert.equal(fromEnv.status, 0, fromEnv.stderr);
    const written = readFileSync(path.join(dist, 'manifest.json'), 'utf8');
    assert.equal(JSON.parse(written).version, 'shared-v0.1.4');
    // Printed after it is written, as the workflow step ends with `cat`.
    assert.equal(fromEnv.stdout, `${written}\n`);

    const fromFlag = spawnSync(process.execPath, [SCRIPT, '--dist', dist, '--version', 'cli-v1.2.3', '--quiet'], {
      encoding: 'utf8',
      env: { ...env, REF_NAME: 'shared-v0.1.4' },
    });
    assert.equal(fromFlag.status, 0, fromFlag.stderr);
    assert.equal(fromFlag.stdout, '');
    const again = JSON.parse(readFileSync(path.join(dist, 'manifest.json'), 'utf8'));
    assert.equal(again.version, 'cli-v1.2.3');
    // The manifest is not one of its own artifacts, whichever run wrote it.
    assert.ok(!('manifest.json' in again.artifacts));

    const noDir = spawnSync(process.execPath, [SCRIPT, '--dist', path.join(root, 'absent'), '--version', 'x'], { encoding: 'utf8', env });
    assert.equal(noDir.status, 2, noDir.stderr);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

/** The `run:` text of release.yml's "Generate release manifest" step. */
function workflowStepScript() {
  const lines = readFileSync(WORKFLOW, 'utf8').split('\n');
  const start = lines.findIndex((l) => /^\s*- name: Generate release manifest\s*$/.test(l));
  assert.notEqual(start, -1, 'release.yml has no step named "Generate release manifest"');
  const indent = lines[start].indexOf('-');
  const body = [];
  for (let i = start + 1; i < lines.length; i += 1) {
    if (lines[i].trim() !== '' && lines[i].search(/\S/) <= indent) break;
    body.push(lines[i]);
  }
  const run = body.findIndex((l) => /^\s*run:\s*/.test(l));
  assert.notEqual(run, -1, 'the step has no run:');
  const inline = /^\s*run:\s*(\S.*)$/.exec(body[run])?.[1];
  if (inline && inline !== '|') return inline;
  const block = body.slice(run + 1);
  const width = Math.min(...block.filter((l) => l.trim() !== '').map((l) => l.search(/\S/)));
  return block.map((l) => l.slice(width)).join('\n');
}

test("release.yml's manifest step and this script write the same manifest", () => {
  const step = workflowStepScript();
  if (step.includes('scripts/generate-release-manifest.mjs')) {
    // The workflow calls the script: one source, nothing left to compare.
    assert.doesNotMatch(step, /writeFileSync|shasum/, 'the step calls the script and still writes a manifest of its own');
    return;
  }
  const { root, dist } = fixtureTree();
  try {
    // The step, as the workflow has it, in the C locale of the release runner.
    const res = spawnSync('bash', ['-c', step], {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, REF_NAME: 'shared-v0.1.4', LC_ALL: 'C' },
    });
    assert.equal(res.status, 0, `the workflow step failed here:\n${res.stdout}${res.stderr}`);
    const fromWorkflow = JSON.parse(readFileSync(path.join(dist, 'manifest.json'), 'utf8'));
    rmSync(path.join(dist, 'manifest.json'));

    const ours = buildReleaseManifest({ distDir: dist, version: 'shared-v0.1.4' });
    assert.match(fromWorkflow.generatedAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    assert.match(ours.generatedAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    // Byte for byte but for the time: key order is part of the comparison.
    assert.equal(
      serializeReleaseManifest({ ...ours, generatedAt: 'T' }),
      JSON.stringify({ ...fromWorkflow, generatedAt: 'T' }, null, 2)
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
