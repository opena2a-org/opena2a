/**
 * scripts/release-readiness.mjs: the parts that decide what it prints.
 *
 * The script runs the release review on every tarball the release packs and
 * prints one line each. Two things about that line are checked here without a
 * network: the workspaces come from release.yml's own pack step, and a check
 * the review could not run is printed `not measured`, never `pass`.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { NOT_MEASURED, REVIEW_CHECKS, parseCensus, releaseWorkspaces, renderLine, verdictOf } from '../release-readiness.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const workflow = readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'release.yml'), 'utf8');

test('the workspaces are the ones release.yml packs, each once, and each is a package of this repository', () => {
  const dirs = releaseWorkspaces(workflow);
  assert.ok(dirs.length > 0);
  assert.equal(new Set(dirs).size, dirs.length);
  assert.ok(dirs.includes('packages/cli'));
  for (const dir of dirs) {
    assert.ok(existsSync(path.join(REPO_ROOT, dir, 'package.json')), `${dir} has no package.json`);
    assert.ok(workflow.includes(`--workspace=${dir}`));
  }
});

test('the checks are the ones the review names in its census', () => {
  const review = readFileSync(path.join(REPO_ROOT, 'scripts', 'release-artifact-review.mjs'), 'utf8');
  const list = /const CHECKS = \[([^\]]+)\]/.exec(review)?.[1] ?? '';
  assert.deepEqual(REVIEW_CHECKS, [...list.matchAll(/'([^']+)'/g)].map((m) => m[1]));
});

test('a check the review did not bring to a verdict is printed "not measured", never "pass"', () => {
  const census = parseCensus(
    [
      '  check consumer-closure: precondition',
      'census: entry-allowlist=pass no-dotfiles=pass version-reuse=fail global-install-smoke=skip credential-scan=precondition npm-audit=passed',
      'release-artifact-review: FAIL (version-reuse); PRECONDITION (credential-scan)',
    ].join('\n')
  );
  assert.equal(verdictOf(census, 'entry-allowlist'), 'pass');
  assert.equal(verdictOf(census, 'version-reuse'), 'fail');
  assert.equal(verdictOf(census, 'global-install-smoke'), 'skip');
  // The review's word for "could not run".
  assert.equal(verdictOf(census, 'credential-scan'), NOT_MEASURED);
  // A word the review does not use, and a check its census does not name.
  assert.equal(verdictOf(census, 'npm-audit'), NOT_MEASURED);
  assert.equal(verdictOf(census, 'consumer-closure'), NOT_MEASURED);
  // A review that ended with no census at all measured nothing.
  for (const check of REVIEW_CHECKS) assert.equal(verdictOf(parseCensus('review aborted early'), check), NOT_MEASURED);

  const line = renderLine({ name: 'opena2a-cli', version: '1.2.3', served: null, census });
  assert.ok(line.startsWith(`opena2a-cli@1.2.3  npm: ${NOT_MEASURED}  review: `), line);
  assert.ok(line.includes(`credential-scan=${NOT_MEASURED}`), line);
  assert.ok(line.includes(`consumer-closure=${NOT_MEASURED}`), line);
  assert.equal(line.split('=pass').length - 1, 2, line);
  assert.ok(!line.includes('\n'));
  assert.match(renderLine({ name: 'a', version: '1.0.0', served: true, census }), /npm: served \(publish would skip it\)/);
  assert.match(renderLine({ name: 'a', version: '1.0.0', served: false, census }), /npm: not served \(publish would publish it\)/);
});

test('the script publishes nothing and reads no token of its own', () => {
  const source = readFileSync(path.join(REPO_ROOT, 'scripts', 'release-readiness.mjs'), 'utf8');
  const code = source.replace(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm, '');
  assert.doesNotMatch(code, /['"`]publish['"`]/);
  assert.doesNotMatch(code, /NODE_AUTH_TOKEN|NPM_TOKEN|_authToken/);
  const bad = spawnSync(process.execPath, [path.join(REPO_ROOT, 'scripts', 'release-readiness.mjs'), '--only', 'not-a-package-of-ours'], {
    encoding: 'utf8',
  });
  assert.equal(bad.status, 2, bad.stderr);
});
