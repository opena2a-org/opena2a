/**
 * The release review reaches a scanned verdict in a tree where no workspace
 * has been built.
 *
 * release.yml's `review` job checks the tagged commit out, runs
 * `npm ci --ignore-scripts` and then `scripts/release-artifact-review.mjs` on
 * every tarball the `build` job packed. It builds nothing. `npm ci` links the
 * installed scanner's `@opena2a/*` dependencies to `packages/` wherever a
 * workspace carries a version in the range the scanner asks for, and a link
 * has no `dist` until its workspace is built. The scanner therefore stopped at
 * `Cannot find module .../node_modules/@opena2a/registry-client/dist/index.js`
 * and the review of every tarball ended `credential-scan=precondition`: "the
 * tarball was not scanned". That is how the run for the tag `shared-v0.1.3`
 * failed, and why `@opena2a/shared` 0.1.3 was never published.
 *
 * These tests rebuild that job's tree in a scratch directory and run the real
 * script in it:
 *   - the workspaces are copied as sources only, so no `dist` exists anywhere;
 *   - `node_modules` holds the scanner as a copy and the same workspace links
 *     `npm ci` makes, so the scanner resolves its dependencies inside the
 *     scratch tree and not in this checkout, which may well be built;
 *   - the tarball is `@opena2a/shared`, compiled and packed apart from the
 *     scratch tree, so packing it builds nothing the review could lean on.
 *
 * Nothing here reaches an outside service. The registry is the npm double the
 * other script tests use (`fixtures/fake-npm.mjs`, put on PATH as `npm`), the
 * advisories come from a file through `--advisories-file`, and every child
 * runs with its proxies pointed at a closed local port and an empty home.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  appendFileSync,
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const FAKE_NPM = path.join(HERE, 'fixtures', 'fake-npm.mjs');
const PACKAGES = path.join(REPO_ROOT, 'packages');
const SHARED = JSON.parse(readFileSync(path.join(PACKAGES, 'shared', 'package.json'), 'utf8'));

const TIMEOUT_MS = 600_000;

/** A scratch root that can execute a file: the npm double is started through a shim on PATH. */
function execCapable(dir) {
  const probe = path.join(dir, 'exec-probe');
  writeFileSync(probe, '#!/bin/sh\nexit 7\n');
  chmodSync(probe, 0o755);
  const ran = spawnSync(probe, [], { encoding: 'utf8' });
  rmSync(probe, { force: true });
  return ran.status === 7;
}

let scratchRoot;
function scratchDir(prefix) {
  if (!scratchRoot) {
    for (const root of [tmpdir(), path.join(REPO_ROOT, 'node_modules', '.cache')]) {
      try {
        mkdirSync(root, { recursive: true });
        const dir = mkdtempSync(path.join(root, 'review-links-exec-'));
        const usable = execCapable(dir);
        rmSync(dir, { recursive: true, force: true });
        if (usable) {
          scratchRoot = root;
          break;
        }
      } catch {
        // Try the next candidate.
      }
    }
    if (!scratchRoot) throw new Error('no scratch directory here can execute a file, so the npm double cannot be put on PATH');
  }
  return mkdtempSync(path.join(scratchRoot, prefix));
}

/** The workspace directories of this repository. */
const WORKSPACES = readdirSync(PACKAGES)
  .filter((name) => existsSync(path.join(PACKAGES, name, 'package.json')))
  .sort();

/** Copy one workspace as the checkout holds it: sources and manifests, no build output. */
function copyWorkspaceSources(name, destRoot) {
  const from = path.join(PACKAGES, name);
  const to = path.join(destRoot, 'packages', name);
  mkdirSync(to, { recursive: true });
  for (const file of ['package.json', 'tsconfig.json', 'README.md', 'LICENSE']) {
    if (existsSync(path.join(from, file))) copyFileSync(path.join(from, file), path.join(to, file));
  }
  cpSync(path.join(from, 'src'), path.join(to, 'src'), { recursive: true });
  // The copies `npm ci` nests under a workspace are published packages, with
  // their own build output; they are the same whether or not anything is built.
  if (existsSync(path.join(from, 'node_modules'))) {
    symlinkSync(path.join(from, 'node_modules'), path.join(to, 'node_modules'), 'dir');
  }
  return to;
}

/**
 * The tree the `review` job runs in: the script, every workspace unbuilt, and
 * an installed tree whose scanner and `@opena2a/*` entries live in the scratch
 * directory, so Node resolves the scanner's dependencies there.
 */
function makeUnbuiltTree() {
  const root = scratchDir('review-links-tree-');
  for (const file of ['package.json', 'tsconfig.base.json']) copyFileSync(path.join(REPO_ROOT, file), path.join(root, file));
  mkdirSync(path.join(root, 'scripts'));
  copyFileSync(path.join(REPO_ROOT, 'scripts', 'release-artifact-review.mjs'), path.join(root, 'scripts', 'release-artifact-review.mjs'));
  for (const name of WORKSPACES) copyWorkspaceSources(name, root);

  const installed = path.join(REPO_ROOT, 'node_modules');
  const nm = path.join(root, 'node_modules');
  mkdirSync(path.join(nm, '.bin'), { recursive: true });
  symlinkSync(readlinkSync(path.join(installed, '.bin', 'hackmyagent')), path.join(nm, '.bin', 'hackmyagent'));
  for (const entry of readdirSync(installed)) {
    if (entry.startsWith('.')) continue;
    const from = path.join(installed, entry);
    const to = path.join(nm, entry);
    if (entry === 'hackmyagent') {
      cpSync(from, to, { recursive: true, verbatimSymlinks: true });
    } else if (entry === '@opena2a') {
      mkdirSync(to);
      for (const scoped of readdirSync(from)) {
        const link = path.join(from, scoped);
        if (lstatSync(link).isSymbolicLink()) {
          // A workspace link, relative as npm writes it: in the scratch tree it
          // points at the scratch tree's unbuilt copy.
          symlinkSync(readlinkSync(link), path.join(to, scoped), 'dir');
        } else {
          cpSync(link, path.join(to, scoped), { recursive: true, verbatimSymlinks: true });
        }
      }
    } else {
      symlinkSync(from, to, 'dir');
    }
  }
  return root;
}

const builtWorkspaces = (root) => WORKSPACES.filter((name) => existsSync(path.join(root, 'packages', name, 'dist')));

/** The workspace directories the installed scanner's own dependencies are linked to. */
function scannerLinkedWorkspaces() {
  const scanner = JSON.parse(readFileSync(path.join(REPO_ROOT, 'node_modules', 'hackmyagent', 'package.json'), 'utf8'));
  const nested = path.join(REPO_ROOT, 'node_modules', 'hackmyagent', 'node_modules');
  const linked = [];
  for (const name of Object.keys({ ...scanner.dependencies, ...scanner.optionalDependencies })) {
    if (existsSync(path.join(nested, name, 'package.json'))) continue; // its own nested copy wins
    const hoisted = path.join(REPO_ROOT, 'node_modules', name);
    if (existsSync(hoisted) && lstatSync(hoisted).isSymbolicLink()) linked.push(path.basename(readlinkSync(hoisted)));
  }
  return linked.sort();
}

/** Compile and pack `@opena2a/shared` apart from the tree under review. */
function packShared() {
  const stage = scratchDir('review-links-pack-');
  copyFileSync(path.join(REPO_ROOT, 'tsconfig.base.json'), path.join(stage, 'tsconfig.base.json'));
  symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(stage, 'node_modules'), 'dir');
  const dir = copyWorkspaceSources('shared', stage);
  const tsc = spawnSync(process.execPath, [path.join(REPO_ROOT, 'node_modules', 'typescript', 'bin', 'tsc')], {
    cwd: dir,
    encoding: 'utf8',
  });
  assert.equal(tsc.status, 0, `compiling @opena2a/shared for the tarball failed:\n${tsc.stdout}${tsc.stderr}`);
  const out = path.join(stage, 'out');
  mkdirSync(out);
  // The real npm, and a local operation: `pack` reads the directory and
  // writes a file. --offline makes a registry request an error, not a wait.
  const packed = spawnSync('npm', ['pack', '--ignore-scripts', '--offline', `--pack-destination=${out}`], {
    cwd: dir,
    encoding: 'utf8',
  });
  assert.equal(packed.status, 0, `npm pack of @opena2a/shared failed:\n${packed.stdout}${packed.stderr}`);
  const tgz = readdirSync(out).filter((f) => f.endsWith('.tgz'));
  assert.deepEqual(tgz, [`opena2a-shared-${SHARED.version}.tgz`]);
  return path.join(out, tgz[0]);
}

let sharedTarball;
const getSharedTarball = () => (sharedTarball ??= packShared());

const CLEAN_AUDIT = {
  vulnerabilities: {},
  metadata: { vulnerabilities: { critical: 0, high: 0, moderate: 0, low: 0, total: 0 } },
};

/**
 * Run the review the way the `review` job does, in `root`, with the registry
 * and the advisories replaced by their stand-ins.
 */
function runReview(root, tarball) {
  const dir = scratchDir('review-links-run-');
  const callLog = path.join(dir, 'npm-calls.jsonl');
  writeFileSync(callLog, '');
  const fixture = path.join(dir, 'scenario.json');
  writeFileSync(
    fixture,
    JSON.stringify({
      callLog,
      root: { name: SHARED.name, version: SHARED.version },
      scopedDeps: {},
      audit: CLEAN_AUDIT,
      // What the registry is modelled to serve: an older @opena2a/shared, not
      // the version under review, and the scanner with the deprecated version
      // the review reads to prove the deprecation feed answers at all.
      packuments: {
        [SHARED.name]: {
          repository: 'git+https://github.com/opena2a-org/opena2a.git',
          versions: { '0.1.2': { dependencies: { zod: '^3.24.0' } } },
        },
        hackmyagent: {
          repository: 'git+https://github.com/opena2a-org/hackmyagent.git',
          versions: { '0.1.0': { deprecated: 'stand-in deprecation notice' } },
        },
      },
    })
  );
  // One advisory, on another package of the repository, so the feed is not
  // empty and the packed version is compared with a range it is outside.
  const advisories = path.join(dir, 'advisories.json');
  writeFileSync(
    advisories,
    JSON.stringify({
      'opena2a-org/opena2a': [
        {
          ghsa_id: 'GHSA-0000-0000-0000',
          severity: 'high',
          state: 'published',
          vulnerabilities: [{ package: { ecosystem: 'npm', name: SHARED.name }, vulnerable_version_range: '< 0.0.1' }],
        },
      ],
      'opena2a-org/hackmyagent': [],
    })
  );

  const bin = path.join(dir, 'bin');
  mkdirSync(bin);
  const shim = path.join(bin, 'npm');
  writeFileSync(shim, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(FAKE_NPM)} "$@"\n`);
  chmodSync(shim, 0o755);
  const home = path.join(dir, 'home');
  mkdirSync(home);

  const env = { ...process.env };
  for (const name of ['GH_TOKEN', 'GITHUB_TOKEN', 'XDG_CONFIG_HOME', 'OPENA2A_HOME', 'OPENA2A_TELEMETRY_URL']) delete env[name];
  const run = spawnSync(
    process.execPath,
    [
      path.join(root, 'scripts', 'release-artifact-review.mjs'),
      '--tarball',
      tarball,
      '--advisory-states',
      'published',
      '--advisories-file',
      advisories,
    ],
    {
      cwd: root,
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
  const census = Object.fromEntries(
    (out.split('\n').find((l) => l.startsWith('census: ')) ?? '')
      .replace('census: ', '')
      .split(' ')
      .filter(Boolean)
      .map((pair) => pair.split('='))
  );
  const calls = readFileSync(callLog, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));
  return { status: run.status, out, census, calls };
}

test('a packed @opena2a/shared is scanned in a tree where no workspace is built', { timeout: TIMEOUT_MS }, () => {
  const tarball = getSharedTarball();
  const root = makeUnbuiltTree();
  try {
    assert.deepEqual(builtWorkspaces(root), [], 'the tree under review starts with no workspace dist');
    const linked = scannerLinkedWorkspaces();
    assert.ok(
      linked.includes('registry-client'),
      `the installed scanner is expected to load @opena2a/registry-client through a workspace link; linked: ${linked.join(', ')}`
    );

    const r = runReview(root, tarball);

    assert.ok(r.calls.length > 0, `the review never called the npm double, so it did not run this scenario:\n${r.out}`);
    assert.ok(!r.out.includes('fake npm:'), `the review made an npm call the double does not model:\n${r.out}`);
    assert.ok(r.out.includes(`packed: ${SHARED.name}@${SHARED.version}`), r.out);

    // The scan ran, and its planted control proves it could see a credential.
    assert.equal(r.census['credential-scan'], 'pass', r.out);
    assert.ok(r.out.includes('every control flagged; zero credential-class findings on shipped files'), r.out);
    assert.ok(!r.out.includes('the tarball was not scanned'), r.out);

    // Exactly the workspaces the scanner is linked to were compiled, each named.
    assert.deepEqual(builtWorkspaces(root), linked, r.out);
    for (const name of linked) {
      const manifest = JSON.parse(readFileSync(path.join(root, 'packages', name, 'package.json'), 'utf8'));
      assert.ok(r.out.includes(`compiled ${manifest.name}@${manifest.version} in packages/${name} for the scanner`), r.out);
    }

    // And the whole review of the shared package passes, as the job needs.
    assert.deepEqual(
      r.census,
      {
        'entry-allowlist': 'pass',
        'no-dotfiles': 'pass',
        'no-test-material': 'pass',
        'no-install-scripts': 'pass',
        'pinned-first-party-deps': 'pass',
        'version-reuse': 'pass',
        'global-install-smoke': 'skip',
        'credential-scan': 'pass',
        'npm-audit': 'pass',
        'consumer-closure': 'pass',
      },
      r.out
    );
    assert.equal(r.status, 0, r.out);

    // A second tarball of the same run finds the links compiled and compiles nothing.
    const again = runReview(root, tarball);
    assert.equal(again.census['credential-scan'], 'pass', again.out);
    assert.ok(!again.out.includes('for the scanner, which loads it through a workspace link'), again.out);
    assert.equal(again.status, 0, again.out);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('a workspace link that does not compile is a failed review, never a pass', { timeout: TIMEOUT_MS }, () => {
  const tarball = getSharedTarball();
  const root = makeUnbuiltTree();
  try {
    appendFileSync(
      path.join(root, 'packages', 'registry-client', 'src', 'index.ts'),
      "\nexport const notANumber: number = 'a string';\n"
    );
    const r = runReview(root, tarball);
    assert.equal(r.census['credential-scan'], 'precondition', r.out);
    assert.ok(r.out.includes('compiling it failed'), r.out);
    assert.ok(r.out.includes('the tarball was not scanned'), r.out);
    assert.notEqual(r.status, 0, r.out);
    assert.ok(r.out.includes('release-artifact-review: PRECONDITION (credential-scan)'), r.out);
    assert.ok(
      !existsSync(path.join(root, 'packages', 'registry-client', 'dist')),
      'a failed compile leaves no build output for a later review to take for a build'
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('a workspace link whose build is more than a compile is not run by the review', { timeout: TIMEOUT_MS }, () => {
  const tarball = getSharedTarball();
  const root = makeUnbuiltTree();
  try {
    const manifestPath = path.join(root, 'packages', 'registry-client', 'package.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    const marker = path.join(root, 'build-script-ran');
    manifest.scripts.build = `tsc && node -e "require('fs').writeFileSync('${marker}', '')"`;
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');

    const r = runReview(root, tarball);
    assert.equal(r.census['credential-scan'], 'precondition', r.out);
    assert.ok(r.out.includes('which this review does not run'), r.out);
    assert.notEqual(r.status, 0, r.out);
    assert.ok(!existsSync(marker), 'the build script was not started');
    assert.ok(!existsSync(path.join(root, 'packages', 'registry-client', 'dist')));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('a scanner that cannot start, or whose report cannot be parsed, is a failed review', { timeout: TIMEOUT_MS }, () => {
  const tarball = getSharedTarball();
  const root = makeUnbuiltTree();
  try {
    // An entry file is there, so the review compiles nothing for this link and
    // starts the scanner, which loads the file. First it throws: the scanner
    // stops before it writes a report.
    const dist = path.join(root, 'packages', 'registry-client', 'dist');
    const entry = path.join(dist, 'index.js');
    mkdirSync(dist);
    writeFileSync(entry, "throw new Error('stand-in: this link cannot be loaded');\n");

    const stopped = runReview(root, tarball);
    assert.ok(!stopped.out.includes('compiled @opena2a/registry-client@'), stopped.out);
    assert.equal(stopped.census['credential-scan'], 'precondition', stopped.out);
    assert.ok(stopped.out.includes('produced no parseable JSON report (exit 1,'), stopped.out);
    assert.ok(stopped.out.includes('stand-in: this link cannot be loaded'), stopped.out);
    assert.ok(stopped.out.includes('the tarball was not scanned'), stopped.out);
    assert.ok(stopped.out.includes('release-artifact-review: PRECONDITION (credential-scan)'), stopped.out);
    assert.notEqual(stopped.status, 0, stopped.out);

    // Then it ends the scanner with exit 0 and words that are no report: a
    // scanner that says nothing readable has not scanned, whatever its exit.
    writeFileSync(entry, "process.stdout.write('stand-in: no report here\\n');\nprocess.exit(0);\n");

    const silent = runReview(root, tarball);
    assert.equal(silent.census['credential-scan'], 'precondition', silent.out);
    assert.ok(silent.out.includes('produced no parseable JSON report (exit 0,'), silent.out);
    assert.ok(silent.out.includes('stand-in: no report here'), silent.out);
    assert.ok(silent.out.includes('the tarball was not scanned'), silent.out);
    assert.ok(silent.out.includes('release-artifact-review: PRECONDITION (credential-scan)'), silent.out);
    assert.notEqual(silent.status, 0, silent.out);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
