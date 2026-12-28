#!/usr/bin/env node
/**
 * Review one packed tarball between `build` and `publish` in release.yml.
 *
 * The build job packs eleven workspaces and the publish job signs whatever
 * bytes survived transport. Nothing between them ever looked INSIDE the bytes:
 * a tarball carrying a stray dotfile, a test fixture, an install script, a
 * floating first-party pin, a broken bin or a credential-shaped value would be
 * published with provenance attached — provenance proves where bytes came
 * from, not that they should ship. This script is that look. release.yml runs
 * it once per manifest entry (`--tarball <path>`) in a job holding
 * `contents: read` and nothing else; any non-zero exit blocks `publish`.
 *
 * Verdict discipline (QGF OPA-04): every check lands on exactly one of
 *   pass          — the check ran and found nothing
 *   fail          — the check ran and found something; the exit names it
 *   precondition  — the check COULD NOT run (missing input, unreachable feed,
 *                   unflagged control). Reported and non-zero, never a pass:
 *                   an unmeasured tarball is not a reviewed tarball.
 *   skip          — the check does not apply to this tarball by construction
 *                   (only `global-install-smoke`, which needs the CLI's bin).
 * Every check name appears in the closing `census:` line whatever happened,
 * so a reader can tell "passed" from "never ran" without reading the log.
 *
 * The credential scan extracts `package/dist/` entries FLAT — each file at its
 * path relative to `package/dist/`, with no `dist` path component — because
 * the shipped scanner's AST credential walk skips any directory named `dist`
 * (`scanner-bridge.js` SKIP_DIRS; measured on hackmyagent 0.25.0, 0.32.0 and
 * the #731 head). Scanning the tarball's own layout would therefore scan
 * nothing and pass, which is the worst direction to be wrong in. A control
 * file with a credential-named const (value assembled at runtime from parts;
 * no credential-shaped literal exists in this repository) is scanned APART
 * from the shipped files, in its own directory per batch: the scanner reports
 * one location per check id, so a control beside a shipped credential of the
 * same class masks one or the other. If the installed scanner does not flag
 * the control, the scan reports `precondition: control not flagged`, never a
 * pass.
 *
 * One finding the credential scan clears, and only by proof. The CLI tarball
 * ships `dist/manifest.json`, the release manifest: a map from the base name
 * of each built file to the SHA-256 of its bytes. Eleven of those names carry
 * a credential noun (`contributor-token.js`, `redact-url-password.js`), a
 * SHA-256 in hex is a 64-character run, and the scanner reads a credential
 * noun followed by such a run as a hardcoded secret (AST-CRED-003, anchored on
 * the first run in the file). That is how the release run for `shared-v0.1.4`
 * failed (2026-12-26). The digest of a file that ships in the same tarball is
 * not a secret: anyone holding the tarball computes it. So where the scanner
 * flags a JSON file that declares itself a SHA-256 manifest (`algorithm:
 * "sha256"` and an `artifacts` object), the review hashes the tarball's own
 * files and checks EVERY entry: the value must be the SHA-256 of a shipped
 * file the key names. Only when all of them are does it blank those values in
 * its scratch copy and scan the batch again, and the verdict is the second
 * scan's. One entry that is not such a digest and the finding stands as the
 * scanner made it; more, the check fails on that entry by itself
 * (`UNPROVEN-DIGEST`), scanner finding or none, for every shipped file that
 * makes the declaration. No file is passed over by its name or its path, the
 * file stays in the scan, and what is not a proven digest is judged by the
 * scanner exactly as before.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Check names, in census order. This array IS the census contract: a check
 * added to the script but not to this list would run without appearing in the
 * census line, and the census exists so that absence is impossible.
 */
const CHECKS = [
  'entry-allowlist',
  'no-dotfiles',
  'no-test-material',
  'no-install-scripts',
  'pinned-first-party-deps',
  'version-reuse',
  'global-install-smoke',
  'credential-scan',
  'npm-audit',
  'consumer-closure',
];

/**
 * The own-package roster for `consumer-closure`: every package the project
 * publishes under its own name, plus the @opena2a scope. A fresh-install
 * closure of the reviewed tarball must not contain a deprecated or advisory-
 * matched copy of any of these, nested or not — GHSA advisories on our own
 * packages describe OUR defects, and shipping a closure that resolves one is
 * shipping the defect regardless of which intermediate pinned it.
 */
const ROSTER_NAMES = [
  'hackmyagent',
  'secretless-ai',
  'ai-trust',
  'opena2a-cli',
  'arp-guard',
  'damn-vulnerable-ai-agent',
  'cryptoserve',
];
const ROSTER_SCOPE = '@opena2a/';

/**
 * Liveness canary for the deprecation feed: a version of an own package that
 * IS deprecated on the registry. If probing it returns empty, the feed is not
 * readable and every "not deprecated" answer this run produced is noise, so
 * the check reports a precondition instead of trusting them.
 * (Verified at authoring time against the registry packument: hackmyagent has
 * 128 deprecated versions and 0.1.0 carries the notice "red-team scored
 * jailbreak text 100% resilient..." (opena2a-org/hackmyagent#369). If upstream
 * ever un-deprecates it, this probe fails LOUD — replace it with another
 * known-deprecated own version.)
 */
const KNOWN_DEPRECATED = { name: 'hackmyagent', version: '0.1.0' };

const isRosterName = (name) => ROSTER_NAMES.includes(name) || name.startsWith(ROSTER_SCOPE);

// ---------------------------------------------------------------------------
// Small machinery.
// ---------------------------------------------------------------------------

function run(cmd, args, opts = {}) {
  return execFileSync(cmd, args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
    ...opts,
  });
}

/** Node stack frame, e.g. "    at foo (/x/y.js:3:7)". */
const STACK_FRAME = /(^|\n)\s+at\s+\S[^\n]*:\d+:\d+/;

const short = (s, n = 300) => String(s ?? '').trim().replace(/\s+/g, ' ').slice(0, n);

class Precondition extends Error {}

// ---------------------------------------------------------------------------
// Tarball reading.
// ---------------------------------------------------------------------------

function listEntries(tarball) {
  return run('tar', ['-tzf', tarball])
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
}

function extractTo(tarball, dir) {
  run('tar', ['-xzf', tarball, '-C', dir]);
}

function readPackedManifest(extractedRoot) {
  const p = path.join(extractedRoot, 'package', 'package.json');
  if (!existsSync(p)) return null;
  return JSON.parse(readFileSync(p, 'utf8'));
}

function* walkFiles(dir, rel = '') {
  for (const name of readdirSync(dir).sort()) {
    const abs = path.join(dir, name);
    const r = rel ? `${rel}/${name}` : name;
    if (statSync(abs).isDirectory()) yield* walkFiles(abs, r);
    else yield { abs, rel: r };
  }
}

// ---------------------------------------------------------------------------
// Structural checks (no network, no execution of tarball content).
// ---------------------------------------------------------------------------

/**
 * The entries a package ships on purpose beside `dist/`, README.md, LICENSE and
 * package.json: package name to exact entry paths. @opena2a/check-core ships
 * its finding schema as a JSON file for a consumer that does not run
 * JavaScript (its README says so and its `files` lists `schemas`).
 */
const SHIPPED_ON_PURPOSE = {
  '@opena2a/check-core': ['package/schemas/finding-v1.schema.json'],
};

function checkEntryAllowlist(entries, packageName) {
  // packages/*/package.json `files` is ["dist", "README.md"] across the
  // workspace, plus what npm always includes (package.json, LICENSE). Anything
  // else in a tarball got there by accident or by attack; either way it does
  // not ship. A file a package ships on purpose is named above, by package
  // and by exact path.
  const onPurpose = Object.hasOwn(SHIPPED_ON_PURPOSE, packageName ?? '') ? SHIPPED_ON_PURPOSE[packageName] : [];
  const allowedFile = (e) =>
    e === 'package/README.md' ||
    e === 'package/LICENSE' ||
    e === 'package/package.json' ||
    e.startsWith('package/dist/') ||
    onPurpose.includes(e);
  const allowedDir = (e) => e === 'package/' || e === 'package/dist/' || (e.startsWith('package/dist/') && e.endsWith('/'));
  const bad = entries.filter((e) => (e.endsWith('/') ? !allowedDir(e) : !allowedFile(e)));
  if (bad.length > 0) {
    return {
      status: 'fail',
      detail: bad.slice(0, 20).map((e) => `entry outside the allowlist: ${e}`),
    };
  }
  const named = entries.filter((e) => onPurpose.includes(e)).map((e) => ` + ${e.replace('package/', '')}`).join('');
  return { status: 'pass', detail: [`${entries.length} entries, all inside package/dist/ + README.md + LICENSE + package.json${named}`] };
}

function checkNoDotfiles(entries) {
  const bad = entries.filter((e) => e.split('/').some((part) => part.startsWith('.') && part !== ''));
  if (bad.length > 0) {
    return { status: 'fail', detail: bad.slice(0, 20).map((e) => `dotfile entry: ${e}`) };
  }
  return { status: 'pass', detail: ['no dotfile or dot-directory entries'] };
}

function checkNoTestMaterial(entries) {
  const patterns = ['__tests__', 'fixtures', 'test/'];
  const bad = [];
  for (const e of entries) {
    for (const p of patterns) {
      if (e.includes(p)) {
        bad.push(`entry contains "${p}": ${e}`);
        break;
      }
    }
  }
  if (bad.length > 0) return { status: 'fail', detail: bad.slice(0, 20) };
  return { status: 'pass', detail: ['no __tests__, fixtures or test/ entries'] };
}

function checkNoInstallScripts(manifest) {
  if (!manifest) {
    return { status: 'precondition', detail: ['the tarball carries no package/package.json to read scripts from'] };
  }
  const hooks = ['preinstall', 'install', 'postinstall'].filter((h) => manifest.scripts?.[h] != null);
  if (hooks.length > 0) {
    return {
      status: 'fail',
      detail: hooks.map((h) => `packed package.json declares a "${h}" script; nothing that runs on a consumer's install ships from here`),
    };
  }
  return { status: 'pass', detail: ['no preinstall/install/postinstall in the packed package.json'] };
}

// A complete semver version and nothing else: no operator, no wildcard, no
// dist-tag, no `v` prefix, no surrounding whitespace.
const EXACT_VERSION =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/;

function checkPinnedFirstPartyDeps(manifest) {
  if (!manifest) {
    return { status: 'precondition', detail: ['the tarball carries no package/package.json to read dependencies from'] };
  }
  const bad = [];
  // The install-affecting blocks. devDependencies never reach a consumer's
  // resolution, so a caret there is untidy but not a floating first-party pin.
  for (const block of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
    for (const [name, range] of Object.entries(manifest[block] ?? {})) {
      const firstParty = name.startsWith(ROSTER_SCOPE) || name === 'hackmyagent';
      // Admit what an exact pin is, rather than deny the range shapes someone
      // thought of: "*", "latest", ">=1.0.0" and "1.x" float at least as far as a caret.
      if (firstParty && !EXACT_VERSION.test(String(range))) {
        bad.push(`${block}: ${name}@"${range}" — first-party dependencies are exact pins, never ranges`);
      }
    }
  }
  if (bad.length > 0) return { status: 'fail', detail: bad };
  return { status: 'pass', detail: ['every @opena2a/* and hackmyagent dependency is an exact version'] };
}

// ---------------------------------------------------------------------------
// version-reuse — the publish job skips every name@version npm already
// serves, so that re-running it can finish a partial release. The skip cannot
// tell that re-run from a tree whose package changed without a version bump:
// the run still publishes the siblings, drops this tarball, and reports a
// notice, not a failure. Measured 2026-09-11: opena2a-cli 0.10.13 in the tree
// pinned @opena2a/cli-ui 0.6.0 while the published opena2a-cli@0.10.13 pins
// 0.5.2, so a release would have shipped cli-ui 0.6.0 and never the CLI that
// needs it.
//
// A different dependency set at a version npm already serves fails: what a
// user installs is not what this run reviewed, and publish will not change
// that. The same dependency set passes, because that is the re-run the skip
// exists for; when the bytes differ as well the detail says so, but does not
// fail on it, since a toolchain change alone can move the bytes of an
// unchanged package.
// ---------------------------------------------------------------------------

/** The dependency set npm resolves: an optionalDependencies entry overrides a dependencies entry of the same name. */
function installedDependencySet(m) {
  return {
    dependencies: { ...(m?.dependencies ?? {}), ...(m?.optionalDependencies ?? {}) },
    peerDependencies: { ...(m?.peerDependencies ?? {}) },
  };
}

function viewPublishedVersion(name, version) {
  const spec = `${name}@${version}`;
  let out;
  try {
    out = run('npm', ['view', spec, '--json']).trim();
  } catch (e) {
    const text = `${e.stdout ?? ''}${e.stderr ?? ''}${e.message ?? ''}`;
    if (/E404|404 Not Found|No match found/i.test(text)) return { notFound: true };
    return { error: `npm view ${spec} errored: ${short(e.stderr || e.message, 200)}` };
  }
  if (!out) return { notFound: true };
  let parsed;
  try {
    parsed = JSON.parse(out);
  } catch {
    return { error: `npm view ${spec} returned output that is not JSON: ${short(out, 200)}` };
  }
  const doc = Array.isArray(parsed) ? parsed.find((d) => d?.version === version) : parsed;
  if (!doc || doc.version !== version) {
    return { error: `npm view ${spec} answered for a version other than ${version}` };
  }
  return { doc };
}

function checkVersionReuse(tarball, manifest) {
  if (!manifest?.name || !manifest?.version) {
    return { status: 'precondition', detail: ['the tarball carries no package/package.json name and version to look up'] };
  }
  const spec = `${manifest.name}@${manifest.version}`;
  const published = viewPublishedVersion(manifest.name, manifest.version);
  if (published.notFound) {
    return { status: 'pass', detail: [`${spec} is not on the registry yet, so the publish job will publish these bytes`] };
  }
  if (published.error) {
    return {
      status: 'precondition',
      detail: [
        `could not ask the registry whether ${spec} is already published: ${published.error}`,
        'the publish job skips a version the registry serves, so an unread answer is not a pass',
      ],
    };
  }

  const here = installedDependencySet(manifest);
  const there = installedDependencySet(published.doc);
  const differences = [];
  for (const block of Object.keys(here)) {
    const names = [...new Set([...Object.keys(here[block]), ...Object.keys(there[block])])].sort();
    for (const name of names) {
      const a = here[block][name];
      const b = there[block][name];
      if (a === b) continue;
      differences.push(
        `${block}: ${name} is ${a === undefined ? 'absent' : `"${a}"`} in this tarball, ` +
          `${b === undefined ? 'absent' : `"${b}"`} in the published ${spec}`
      );
    }
  }
  if (differences.length > 0) {
    return {
      status: 'fail',
      detail: [
        `${spec} is already on npm with a different dependency set. The publish job skips a version the registry serves, ` +
          'so this tarball would never ship while the rest of the run still publishes:',
        ...differences,
        `Bump the version in ${manifest.name}'s package.json so the change can ship.`,
      ],
    };
  }

  const integrity = `sha512-${createHash('sha512').update(readFileSync(tarball)).digest('base64')}`;
  const publishedIntegrity = published.doc.dist?.integrity;
  if (publishedIntegrity === integrity) {
    return {
      status: 'pass',
      detail: [`${spec} is already on npm with these exact bytes; the publish job skips it, which is what finishing a partial release needs`],
    };
  }
  return {
    status: 'pass',
    detail: [
      `${spec} is already on npm with the same dependency set, so the publish job skips it`,
      publishedIntegrity
        ? `its published bytes differ from this tarball's (${publishedIntegrity} on npm, ${integrity} here), so these bytes never ship; if the source changed, bump the version`
        : 'the published copy carries no dist.integrity, so its bytes were not compared with this tarball',
    ],
  };
}

// ---------------------------------------------------------------------------
// Workspace siblings the registry cannot serve yet.
//
// release.yml packs every workspace into one directory and reviews each
// tarball before any of them is published, so a pin like opena2a-cli's
// `@opena2a/cli-ui: 0.6.0` can name a version npm does not serve until the
// publish job runs (measured 2026-09-22: npm served cli-ui up to 0.5.2). The
// tarball beside the target at exactly that version is the copy that will be
// published, so the installs below take it through `overrides` of a `file:`
// tarball, the way audit-consumer-resolution.mjs does for its candidate run.
// `overrides` and not `npm install -g <sibling>.tgz`: a global install gives
// each package its own nested tree, so the CLI's pin still went to the
// registry and the install stopped at ETARGET.
//
// A pin the registry serves stays on the registry, because that is what a
// user resolves. A pin neither the registry nor the tarballs beside the target
// carry is refused, naming both, rather than measured against some other
// version. Every decision is printed.
// ---------------------------------------------------------------------------

function readTarballManifest(tgz) {
  try {
    return JSON.parse(run('tar', ['-xzOf', tgz, 'package/package.json']));
  } catch {
    return null;
  }
}

function resolveWorkspaceSiblings(tarball, manifest) {
  const dir = path.dirname(tarball);
  const beside = new Map();
  for (const f of readdirSync(dir).filter((f) => f.endsWith('.tgz')).sort()) {
    const file = path.join(dir, f);
    if (file === tarball) continue;
    const m = readTarballManifest(file);
    if (m?.name && m?.version) beside.set(`${m.name}@${m.version}`, { file, manifest: m });
  }

  const overrides = {};
  const log = [];
  const refused = [];
  const unreadable = [];
  const seen = new Set();
  const queue = [manifest];
  while (queue.length > 0) {
    const m = queue.shift();
    for (const [name, pinned] of Object.entries(m.dependencies ?? {})) {
      if (!name.startsWith(ROSTER_SCOPE)) continue;
      const spec = `${name}@${pinned}`;
      if (seen.has(spec)) continue;
      seen.add(spec);

      const served = npmView(spec, 'version');
      if (!served.error && served.value) {
        log.push(`registry  ${spec}: published, a user resolves it from npm`);
        continue;
      }
      if (served.error && !served.error.notFound) {
        unreadable.push(served.error.message);
        continue;
      }
      const sibling = beside.get(spec);
      if (sibling && (!overrides[name] || overrides[name] === `file:${sibling.file}`)) {
        overrides[name] = `file:${sibling.file}`;
        log.push(`beside    ${spec}: unpublished, installed from ${path.basename(sibling.file)}`);
        // Its own first-party pins may be unpublished too.
        queue.push(sibling.manifest);
        continue;
      }
      if (sibling) {
        refused.push(`${spec} is pinned by ${m.name}, and ${overrides[name]} already stands in for ${name}; one override cannot serve two unpublished versions`);
        continue;
      }
      const others = [...beside.keys()].filter((k) => k.startsWith(`${name}@`));
      refused.push(
        `${spec} is pinned by ${m.name}; the registry does not serve that version and ` +
          (others.length > 0
            ? `the tarballs beside the target carry ${others.join(', ')}, not ${pinned}`
            : 'no tarball beside the target carries it')
      );
    }
  }
  return { overrides, log, refused, unreadable };
}

// ---------------------------------------------------------------------------
// global-install-smoke — install the CLI the way a user does, then run it in
// a world with nothing in it: empty HOME, empty cwd, proxies pointing at a
// closed port so any accidental network call fails instead of quietly
// succeeding. A CLI that only works next to a repo checkout or a warm config
// directory is broken for exactly the user who just installed it.
// ---------------------------------------------------------------------------

function checkGlobalInstallSmoke(tarball, manifest, siblings, scratchRoot) {
  if (!manifest) {
    return { status: 'precondition', detail: ['the tarball carries no package/package.json; nothing to install'] };
  }
  if (manifest.name !== 'opena2a-cli') {
    return { status: 'skip', detail: [`packed name is ${manifest.name}; only the opena2a-cli tarball carries the bin this check exercises`] };
  }
  if (siblings.unreadable.length > 0) {
    return {
      status: 'precondition',
      detail: [...siblings.unreadable.map((m) => `could not ask the registry for a first-party pin, so the CLI was never exercised: ${m}`)],
    };
  }
  if (siblings.refused.length > 0) {
    return {
      status: 'fail',
      detail: [
        ...siblings.refused.map((r) => `no user can install this: ${r}`),
        'Publish the pinned version, or pack it beside the target at exactly the pinned version.',
      ],
    };
  }

  // The install a user's `npm install -g` performs, rooted at a probe prefix
  // so the overrides above apply: npm reads `overrides` only from the root
  // package.json, and a global install has none.
  const prefix = mkdtempSync(path.join(scratchRoot, 'smoke-prefix-'));
  const cache = mkdtempSync(path.join(scratchRoot, 'smoke-cache-'));
  const installHome = mkdtempSync(path.join(scratchRoot, 'smoke-install-home-'));
  const detail = [...siblings.log];
  const probeManifest = { name: 'release-artifact-review-smoke', version: '1.0.0', private: true };
  if (Object.keys(siblings.overrides).length > 0) probeManifest.overrides = siblings.overrides;
  writeFileSync(path.join(prefix, 'package.json'), JSON.stringify(probeManifest) + '\n');

  try {
    run('npm', [
      'install',
      '--omit=dev',
      '--ignore-scripts',
      '--no-audit',
      '--no-fund',
      '--loglevel=error',
      `--cache=${cache}`,
      tarball,
    ], { cwd: prefix, env: { ...process.env, HOME: installHome } });
  } catch (e) {
    return {
      status: 'precondition',
      detail: [...detail, `npm install of the tarball did not complete, so the CLI was never exercised: ${short(e.stderr || e.message)}`],
    };
  }

  const bin = path.join(prefix, 'node_modules', '.bin', 'opena2a');
  if (!existsSync(bin)) {
    return { status: 'fail', detail: [...detail, 'install completed but produced no .bin/opena2a — the packed bin map does not ship a working entry point'] };
  }
  const binReal = realpathSync(bin);

  const failures = [];
  for (const args of [['--version'], ['--help'], ['init', '--ci', '--format', 'json']]) {
    const cwd = mkdtempSync(path.join(scratchRoot, 'smoke-cwd-'));
    const emptyHome = mkdtempSync(path.join(scratchRoot, 'smoke-home-'));
    const res = spawnSync(process.execPath, [binReal, ...args], {
      cwd,
      encoding: 'utf8',
      timeout: 120_000,
      maxBuffer: 64 * 1024 * 1024,
      env: {
        // Deliberately NOT process.env: an empty HOME and a dead proxy are the
        // point. A closed local port makes any network attempt fail fast and
        // visibly rather than hang or quietly succeed.
        PATH: `${path.join(prefix, 'node_modules', '.bin')}:${path.dirname(process.execPath)}`,
        HOME: emptyHome,
        TERM: 'dumb',
        HTTP_PROXY: 'http://127.0.0.1:9',
        HTTPS_PROXY: 'http://127.0.0.1:9',
        http_proxy: 'http://127.0.0.1:9',
        https_proxy: 'http://127.0.0.1:9',
        NO_PROXY: '',
      },
    });
    const label = `opena2a ${args.join(' ')}`;
    const output = `${res.stdout ?? ''}${res.stderr ?? ''}`;
    if (res.error) {
      failures.push(`${label}: did not run (${res.error.message})`);
    } else if (res.status !== 0) {
      failures.push(`${label}: exited ${res.status}${res.signal ? ` (signal ${res.signal})` : ''}: ${short(output, 200)}`);
    } else if (STACK_FRAME.test(output)) {
      failures.push(`${label}: exited 0 but printed a stack trace: ${short(output.match(STACK_FRAME)?.[0], 200)}`);
    } else {
      detail.push(`${label}: exit 0, no stack trace`);
    }
  }
  if (failures.length > 0) return { status: 'fail', detail: [...detail, ...failures] };
  return { status: 'pass', detail };
}

// ---------------------------------------------------------------------------
// credential-scan — see the header for why the extraction is FLAT and why a
// planted control decides whether the scanner's silence means anything.
// ---------------------------------------------------------------------------

function resolveHackmyagent() {
  // Read the installed copy directly rather than through require.resolve: the
  // package's `exports` map does not expose ./package.json, and the .bin shim
  // below points into this same top-level install anyway.
  const pkgPath = path.join(REPO_ROOT, 'node_modules', 'hackmyagent', 'package.json');
  if (!existsSync(pkgPath)) {
    throw new Precondition(
      'hackmyagent is not installed at the repository root — run `npm ci --ignore-scripts` first; the release job does'
    );
  }
  const version = JSON.parse(readFileSync(pkgPath, 'utf8')).version;
  const bin = path.join(REPO_ROOT, 'node_modules', '.bin', 'hackmyagent');
  if (!existsSync(bin)) {
    throw new Precondition('node_modules/.bin/hackmyagent does not exist — run `npm ci --ignore-scripts` first');
  }
  return { bin: realpathSync(bin), version, dir: realpathSync(path.dirname(pkgPath)) };
}

// ---------------------------------------------------------------------------
// The scanner's workspace links.
//
// `npm ci` satisfies a dependency of the installed scanner with a link into
// `packages/` whenever a workspace carries a version in the range it asks for
// (hackmyagent 0.33.0: @opena2a/registry-client, shared, check-core,
// contribute and telemetry). A link has no `dist` until that workspace is
// built, and release.yml's `review` job installs and builds nothing: the
// scanner stopped at `Cannot find module
// .../node_modules/@opena2a/registry-client/dist/index.js`, so the tarball was
// not scanned and the review of every tarball failed, whichever package the
// tag named (run for `shared-v0.1.3`, 2026-10-25).
//
// So the script compiles the links itself, before the scanner starts, and
// only those: the packages reached from the scanner through `dependencies`
// and `optionalDependencies`, resolved the way Node resolves them, whose real
// path is in this repository's source and whose entry file is not there. A
// package whose build is more than `tsc` is not run from here; it is named
// and the scan reports a precondition. So does a compile that fails, and one
// that leaves the entry file missing: a scanner that cannot load is never a
// pass. Each package built is named in the check's detail.
// ---------------------------------------------------------------------------

function readManifest(dir) {
  try {
    return JSON.parse(readFileSync(path.join(dir, 'package.json'), 'utf8'));
  } catch {
    return null;
  }
}

/** The directory Node loads `name` from when a file under `fromDir` requires it, or null. */
function resolveInstalledPackage(fromDir, name) {
  for (let dir = fromDir; ; dir = path.dirname(dir)) {
    const candidate = path.join(dir, 'node_modules', name);
    if (existsSync(path.join(candidate, 'package.json'))) return realpathSync(candidate);
    if (path.dirname(dir) === dir) return null;
  }
}

/** True for a directory in this repository's own source, which is what a workspace link resolves to. */
function isWorkspaceSource(dir) {
  const rel = path.relative(realpathSync(REPO_ROOT), dir);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel) && !rel.split(path.sep).includes('node_modules');
}

/**
 * Workspace packages the scanner can load, each after the workspace packages
 * it needs itself, so a compile finds the declarations of the one before it.
 */
function scannerWorkspaceLinks(scannerDir) {
  const seen = new Set();
  const links = [];
  const visit = (dir, withDev) => {
    if (seen.has(dir)) return;
    seen.add(dir);
    const manifest = readManifest(dir);
    if (!manifest) return;
    const workspace = dir !== scannerDir && isWorkspaceSource(dir);
    // A workspace is compiled against its devDependencies too; an installed
    // package never loads its own.
    const names = Object.keys({
      ...(manifest.dependencies ?? {}),
      ...(manifest.optionalDependencies ?? {}),
      ...(withDev || workspace ? manifest.devDependencies ?? {} : {}),
    }).sort();
    for (const name of names) {
      const dep = resolveInstalledPackage(dir, name);
      // Only links are followed out of a workspace's devDependencies: its
      // compiler and test runner are not the scanner's to load.
      if (dep && (!workspace || isWorkspaceSource(dep))) visit(dep, false);
    }
    if (workspace) links.push({ dir, manifest });
  };
  visit(scannerDir, false);
  return links;
}

/** Compile every workspace link of the scanner that has no entry file. Returns the detail lines. */
function buildScannerWorkspaceLinks(scanner) {
  const built = [];
  for (const { dir, manifest } of scannerWorkspaceLinks(scanner.dir)) {
    const entry = path.join(dir, manifest.main ?? 'index.js');
    if (existsSync(entry)) continue;
    const label = `${manifest.name}@${manifest.version}`;
    const where = path.relative(REPO_ROOT, dir) || dir;
    const why = `hackmyagent@${scanner.version} loads ${label} through a link to ${where}, and ${path.relative(dir, entry)} is not there`;
    const build = manifest.scripts?.build;
    if (build !== 'tsc') {
      throw new Precondition(
        `${why}; its build script is ${build === undefined ? 'absent' : `"${build}"`}, which this review does not run, so the tarball was not scanned`
      );
    }
    let tsc;
    try {
      tsc = createRequire(path.join(dir, 'package.json')).resolve('typescript/bin/tsc');
    } catch {
      throw new Precondition(`${why}; typescript is not installed to compile it — run \`npm ci --ignore-scripts\` first`);
    }
    // A whole compile, not an incremental one: every workspace is a composite
    // project that keeps tsconfig.tsbuildinfo beside its sources, and with
    // that record present and `dist` gone a plain `tsc` emits nothing and
    // exits 0. --noEmitOnError: a compile that fails leaves no entry file
    // behind for the next review of this run to take for a build.
    const res = spawnSync(process.execPath, [tsc, '--composite', 'false', '--incremental', 'false', '--noEmitOnError'], {
      cwd: dir,
      encoding: 'utf8',
      timeout: 300_000,
      maxBuffer: 64 * 1024 * 1024,
    });
    if (res.error || res.status !== 0) {
      throw new Precondition(
        `${why}; compiling it failed (${res.error ? res.error.message : `exit ${res.status}`}), so the tarball was not scanned: ${short(`${res.stdout ?? ''}${res.stderr ?? ''}`, 300)}`
      );
    }
    if (!existsSync(entry)) {
      throw new Precondition(`${why}; compiling it produced no ${path.relative(dir, entry)}, so the tarball was not scanned`);
    }
    built.push(`compiled ${label} in ${where} for the scanner, which loads it through a workspace link that had no ${path.relative(dir, entry)}`);
  }
  return built;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;

/**
 * The proof that clears a credential finding on a digest manifest, or the
 * reason there is none.
 *
 * `text` is the content of a shipped file the scanner flagged. `digestsOf`
 * answers, for a name, with the SHA-256 of every shipped file that name names:
 * the file at that path under `dist`, or the files with that base name (the
 * release manifest keys by base name, and several files share one).
 *
 * Returns null when the file is not a JSON document that declares itself a
 * SHA-256 manifest; the finding then stands with nothing to add. Otherwise
 * `{ entries, unproven, residue }`: `unproven` lists the keys whose value is
 * not the SHA-256 of a shipped file the key names, and `residue` is `text`
 * with every proven value emptied in place (same lines, same keys), or null
 * when any entry is unproven or there is no entry at all.
 */
function proveDigestManifest(text, digestsOf) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    return null;
  }
  const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
  if (!isObject(doc) || doc.algorithm !== 'sha256' || !isObject(doc.artifacts)) return null;
  const entries = Object.entries(doc.artifacts);
  const unproven = entries
    .filter(([key, value]) => !(typeof value === 'string' && SHA256_HEX.test(value) && digestsOf(key).has(value)))
    .map(([key]) => key);
  if (entries.length === 0 || unproven.length > 0) return { entries: entries.length, unproven, residue: null };
  // Emptied pair by pair, each where its own key stands, so a second pair
  // written under the same key with another value is left for the scanner.
  const escape = (str) => str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  let residue = text;
  for (const [key, value] of entries) {
    const pair = new RegExp(`(${escape(JSON.stringify(key))}\\s*:\\s*")${value}(")`, 'g');
    residue = residue.replace(pair, '$1$2');
  }
  return { entries: entries.length, unproven, residue };
}

function checkCredentialScan(extractedRoot, scratchRoot) {
  const distRoot = path.join(extractedRoot, 'package', 'dist');
  if (!existsSync(distRoot)) {
    return { status: 'precondition', detail: ['the tarball has no package/dist/ entries; nothing was scanned, and nothing scanned is not a pass'] };
  }

  let scanner;
  let compiled;
  try {
    scanner = resolveHackmyagent();
    compiled = buildScannerWorkspaceLinks(scanner);
  } catch (e) {
    if (e instanceof Precondition) return { status: 'precondition', detail: [e.message] };
    throw e;
  }

  // FLAT extraction: each shipped file at its path relative to package/dist/,
  // never under a directory named `dist` (the scanner's AST walk skips those).
  //
  // BATCHED, and the batch size is load-bearing: the scanner caps its compile
  // set at 200 files (MAX_FILES_PER_SCAN, scanner-bridge.js) and the CLI
  // tarball ships 460+. In a single scan the control — deliberately named
  // zz-* so it sorts last — fell off the cap and the control gate correctly
  // reported the scan blind (measured here on the real tarball). 100 shipped
  // files plus one control per batch keeps every batch far under the cap, and
  // every batch carries its OWN control so no batch's silence goes unproven.
  const shippedFiles = [...walkFiles(distRoot)];
  const detail = [...compiled];
  for (const f of shippedFiles) {
    if (f.rel.split('/').includes('dist')) {
      // A dist/ directory nested inside dist/ would be skipped by the scanner
      // even after flattening. Say so rather than silently under-scanning.
      detail.push(`warning: ${f.rel} keeps a "dist" path component after flattening; the scanner will skip it`);
    }
  }

  // The planted control: a credential-named const whose value is assembled AT
  // RUNTIME, HERE, from parts (the OpenAI-shaped prefix + 48 repeated
  // characters), so no credential-shaped literal exists in this repository —
  // only the scratch file the scanner is about to read carries the contiguous
  // shape, which is what its format matcher requires of raw bytes.
  // hackmyagent 0.25.0 and 0.32.0 flag this as AST-CRED-001/AST-CRED-003
  // (re-measured on 0.32.0 while building this script); if the installed
  // version does not, the scan has proven itself blind and the verdict below
  // is a precondition, never a pass.
  const CONTROL = 'zz-planted-credential-control.js';
  const controlValue = 'sk-' + 'proj-' + 'A'.repeat(48);
  const controlSource =
    '// Planted control for the release credential scan (OPA-04). If the scanner\n' +
    '// does not flag this file, the scan of everything beside it proves nothing.\n' +
    `const OPENAI_API_KEY = '${controlValue}';\n` +
    'module.exports = { OPENAI_API_KEY };\n';

  const BATCH = 100;
  const isControl = (f) => String(f.file ?? '').endsWith(CONTROL);
  // Only findings that FIRED: the report also carries passed check records.
  const credClass = (f) =>
    f.passed !== true && (/CRED/.test(String(f.checkId ?? '')) || String(f.checkId ?? '') === 'CONFIG-004');

  const hits = new Set();
  const batches = Math.ceil(shippedFiles.length / BATCH);

  // The SHA-256 of every shipped file, by the names a manifest key can use for
  // it: its path under dist, and its base name. Hashed from the extracted
  // tarball, and only when a flagged file asks.
  let shippedDigests;
  const shippedDigestsOf = (name) => {
    if (!shippedDigests) {
      shippedDigests = new Map();
      const add = (key, digest) => shippedDigests.set(key, (shippedDigests.get(key) ?? new Set()).add(digest));
      for (const f of shippedFiles) {
        const digest = createHash('sha256').update(readFileSync(f.abs)).digest('hex');
        add(f.rel, digest);
        add(path.posix.basename(f.rel), digest);
      }
    }
    return shippedDigests.get(name) ?? new Set();
  };
  const proofNotes = [];
  const unprovenNotes = [];

  // Every shipped file that declares itself a SHA-256 manifest is held to its
  // declaration before the scanner speaks, and whatever the scanner says: one
  // value that is not the SHA-256 of a shipped file its key names fails the
  // check. The scanner alone does not carry this: measured on hackmyagent
  // 0.33.0, a `manifest.json` holding the planted control's value under the
  // key of a shipped file is reported with no finding at all. The text never
  // carries a value: the value may be real.
  const fullyProven = new Map();
  for (const f of shippedFiles) {
    if (statSync(f.abs).size > 16 * 1024 * 1024) continue;
    const text = readFileSync(f.abs, 'utf8');
    if (!text.trimStart().startsWith('{')) continue;
    const proof = proveDigestManifest(text, shippedDigestsOf);
    if (proof === null) continue;
    if (proof.residue !== null) {
      fullyProven.set(f.rel, proof);
    } else if (proof.entries === 0) {
      unprovenNotes.push(`${f.rel} declares a sha256 manifest and lists no artifact, so nothing in it is proven a digest; a finding on it stands`);
    } else {
      // A key is printed only where it is the name of a shipped file, which
      // the tarball's listing already shows; any other key may be anything.
      const named = proof.unproven.slice(0, 5).map((key) => (shippedDigestsOf(key).size > 0 ? key : 'a key that names no shipped file'));
      hits.add(
        `UNPROVEN-DIGEST at ${f.rel}: ${proof.unproven.length} of ${proof.entries} value(s) of its artifacts map are not the SHA-256 of a shipped file the key names (${named.join(', ')}${proof.unproven.length > 5 ? ', ...' : ''})`
      );
    }
  }

  // One scan of a directory yields one report; the scanner reports ONE location
  // per check id, so a planted control scanned beside a shipped file that
  // carries the same credential class masks it in either direction: the control
  // wins and the shipped credential is silent, or the shipped file wins and the
  // control reads "not flagged" (measured on the poisoned-dist fixture: census
  // credential-scan=precondition on the very tarball that should FAIL). So two
  // scans per batch, never one: the shipped files alone, the control alone in
  // its own directory. The control scan still runs per batch so every batch's
  // scanner invocation is proven to flag the class it is silent about.
  const scanOnce = (dir, label) => {
    const res = spawnSync(process.execPath, [scanner.bin, 'secure', '--ci', '--format', 'json'], {
      cwd: dir,
      encoding: 'utf8',
      timeout: 300_000,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env },
    });
    if (res.error) {
      return { precondition: [`hackmyagent@${scanner.version} did not run (${label}): ${res.error.message}`] };
    }
    // `--ci` exits non-zero when findings exist — expected on the control scan,
    // the control IS a finding. Only an unparseable report means no scan happened.
    try {
      return { findings: parseScanFindings(res.stdout) };
    } catch {
      return {
        precondition: [
          `hackmyagent@${scanner.version} produced no parseable JSON report (exit ${res.status}, ${label}); the tarball was not scanned`,
          `scanner said: ${short(res.stdout || res.stderr, 300)}`,
        ],
      };
    }
  };

  for (let b = 0; b < batches; b += 1) {
    const scanDir = mkdtempSync(path.join(scratchRoot, `credscan-${b}-`));
    for (const f of shippedFiles.slice(b * BATCH, (b + 1) * BATCH)) {
      const dest = path.join(scanDir, f.rel);
      mkdirSync(path.dirname(dest), { recursive: true });
      copyFileSync(f.abs, dest);
    }
    const controlDir = mkdtempSync(path.join(scratchRoot, `credscan-${b}-control-`));
    writeFileSync(path.join(controlDir, CONTROL), controlSource);

    const control = scanOnce(controlDir, `control, batch ${b + 1}/${batches}`);
    if (control.precondition) return { status: 'precondition', detail: control.precondition };
    if (!control.findings.some((f) => isControl(f) && credClass(f))) {
      return {
        status: 'precondition',
        detail: [`control not flagged by hackmyagent@${scanner.version} (batch ${b + 1}/${batches}) — the credential walk did not see the planted control, so its silence about the shipped files proves nothing`],
      };
    }

    let shipped = scanOnce(scanDir, `shipped files, batch ${b + 1}/${batches}`);
    if (shipped.precondition) return { status: 'precondition', detail: shipped.precondition };
    const flagged = (findings) => findings.filter((f) => !isControl(f) && credClass(f) && f.file != null);

    // A finding on a digest manifest is cleared by proof or not at all (see
    // the header). Each flagged file is tried once. A file whose every entry
    // is proven has those values emptied in the scratch copy, and the batch is
    // scanned again: the whole batch, because the scanner's one location per
    // check id means the finding just explained may have stood in front of
    // another. The findings of the last scan are the verdict.
    const tried = new Set();
    for (;;) {
      let emptied = false;
      for (const file of new Set(flagged(shipped.findings).map((f) => String(f.file)))) {
        const abs = path.resolve(scanDir, file);
        const rel = path.relative(scanDir, abs);
        if (tried.has(abs) || rel.startsWith('..') || path.isAbsolute(rel) || !existsSync(abs) || !statSync(abs).isFile()) continue;
        tried.add(abs);
        // Only a manifest proven entry by entry above; any other finding stands.
        const proof = fullyProven.get(rel.split(path.sep).join('/'));
        if (!proof) continue;
        writeFileSync(abs, proof.residue);
        emptied = true;
        proofNotes.push(
          `${rel}: the scanner flagged it; all ${proof.entries} value(s) of its artifacts map are the SHA-256 of a shipped file the key names, computed here from the tarball, so they are not secrets; scanned again with those values emptied`
        );
      }
      if (!emptied) break;
      shipped = scanOnce(scanDir, `shipped files with proven digests emptied, batch ${b + 1}/${batches}`);
      if (shipped.precondition) return { status: 'precondition', detail: shipped.precondition };
    }

    // Findings on shipped files: named by checkId and file:line, NEVER by the
    // matched text — this log is public CI output and the finding may be real.
    for (const f of flagged(shipped.findings)) hits.add(`${f.checkId} at ${f.file}:${f.line ?? '?'}`);
  }

  if (hits.size > 0) return { status: 'fail', detail: [...hits, ...unprovenNotes, ...proofNotes] };
  return {
    status: 'pass',
    detail: [
      ...detail,
      ...unprovenNotes,
      ...proofNotes,
      `hackmyagent@${scanner.version} scanned ${shippedFiles.length} shipped file(s) flat in ${batches} batch(es), the planted control scanned apart from each batch`,
      'every control flagged; zero credential-class findings on shipped files',
    ],
  };
}

/** Accept the report shapes hackmyagent emits: an array, or {findings: []}, or {results: []}. */
function parseScanFindings(stdout) {
  const text = String(stdout ?? '').trim();
  const start = text.search(/[[{]/);
  if (start === -1) throw new Error('no JSON in scanner output');
  const parsed = JSON.parse(text.slice(start));
  const list = Array.isArray(parsed) ? parsed : parsed.findings ?? parsed.results ?? parsed.issues;
  if (!Array.isArray(list)) throw new Error('scanner JSON carries no findings array');
  return list.map((f) => ({
    checkId: f.checkId ?? f.check_id ?? f.ruleId ?? f.id,
    file: f.file ?? f.path ?? f.location?.file,
    line: f.line ?? f.location?.line,
    passed: f.passed,
  }));
}

// ---------------------------------------------------------------------------
// The consumer-resolution pair: one scratch `--package-lock-only` install of
// THIS tarball feeds both `npm-audit` (the public advisory floor) and
// `consumer-closure` (our own packages held to our own advisories and
// deprecations, which npm audit does not check for unpublished-yet closures).
// ---------------------------------------------------------------------------

function resolveClosure(tarball, siblings, scratchRoot) {
  // The same sibling decisions as global-install-smoke: without them an
  // unpublished first-party pin stops resolution at ETARGET, and both checks
  // fed from here report precondition on a tarball set that is fine.
  if (siblings.unreadable.length > 0) throw new Error(siblings.unreadable.join('; '));
  if (siblings.refused.length > 0) throw new Error(`no closure to resolve: ${siblings.refused.join('; ')}`);
  const probe = mkdtempSync(path.join(scratchRoot, 'closure-'));
  const probeManifest = { name: 'release-artifact-review-probe', version: '1.0.0', private: true };
  if (Object.keys(siblings.overrides).length > 0) probeManifest.overrides = siblings.overrides;
  writeFileSync(path.join(probe, 'package.json'), JSON.stringify(probeManifest) + '\n');
  // --package-lock-only: resolution without reification — nothing lands in an
  // executable position. --ignore-scripts belt-and-braces on top.
  run('npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', tarball], { cwd: probe });
  const lockPath = path.join(probe, 'package-lock.json');
  if (!existsSync(lockPath)) throw new Error('npm wrote no package-lock.json, so no closure was resolved');
  return { probe, lock: JSON.parse(readFileSync(lockPath, 'utf8')) };
}

function checkNpmAudit(closure) {
  if (closure.error) {
    return { status: 'precondition', detail: [`the fresh-install closure did not resolve: ${closure.error}`] };
  }
  let raw;
  try {
    raw = run('npm', ['audit', '--omit=dev', '--package-lock-only', '--json'], { cwd: closure.probe });
  } catch (e) {
    // npm audit exits non-zero whenever it finds anything; the report is still
    // on stdout and is the entire point of the call.
    raw = e.stdout ?? '';
  }
  let report;
  try {
    report = JSON.parse(raw);
  } catch {
    return { status: 'precondition', detail: [`npm audit produced no parseable report; the closure was never measured: ${short(raw || '(nothing)')}`] };
  }
  // The advisory-database-unreachable shape parses as JSON but has no
  // vulnerabilities map; reading it as "0 high" would invert the gate
  // (see scripts/audit-consumer-resolution.mjs, which met this live).
  const counts = report.metadata?.vulnerabilities;
  if (!report.vulnerabilities || typeof report.vulnerabilities !== 'object' || !counts || typeof counts.high !== 'number' || typeof counts.critical !== 'number') {
    return { status: 'precondition', detail: [`npm audit returned no usable counts; an unreachable advisory database is not a clean tree: ${short(report?.message ?? raw)}`] };
  }
  if (counts.high + counts.critical > 0) {
    const named = [];
    for (const [name, v] of Object.entries(report.vulnerabilities)) {
      if (v.severity !== 'high' && v.severity !== 'critical') continue;
      const ids = (v.via ?? []).filter((x) => typeof x === 'object' && x.url).map((x) => x.url.split('/').pop());
      named.push(`${name} (${v.severity}${ids.length ? `: ${ids.join(', ')}` : ''})`);
    }
    return { status: 'fail', detail: [`${counts.critical} critical / ${counts.high} high in the consumer closure: ${named.join('; ') || '(unnamed)'}`] };
  }
  return { status: 'pass', detail: [`npm audit --omit=dev: 0 high, 0 critical (${counts.moderate ?? 0} moderate, ${counts.low ?? 0} low)`] };
}

// --- registry + advisories plumbing for consumer-closure --------------------

const npmViewCache = new Map();
function npmView(spec, field) {
  const key = `${spec} ${field}`;
  if (npmViewCache.has(key)) return npmViewCache.get(key);
  let out;
  try {
    out = run('npm', ['view', spec, field]).trim();
  } catch (e) {
    const err = new Error(`npm view ${spec} ${field} errored: ${short(e.stderr || e.message, 200)}`);
    err.notFound = /E404|404 Not Found|No match found/i.test(String(e.stderr ?? '') + String(e.message ?? ''));
    npmViewCache.set(key, { error: err });
    return { error: err };
  }
  const value = { value: out };
  npmViewCache.set(key, value);
  return value;
}

function parseGithubRepo(url) {
  const m = /github\.com[:/]+([^/\s]+)\/([^/\s#?]+?)(?:\.git)?(?:[#?].*)?$/.exec(String(url ?? ''));
  return m ? `${m[1]}/${m[2]}` : null;
}

/**
 * Advisories read from a local JSON file (`--advisories-file`) instead of
 * api.github.com: an object mapping `owner/repo` to that repository's
 * advisory list, in the endpoint's own shape. For tests that must reach a
 * verdict without the endpoint (no token, exhausted rate limit). release.yml
 * never passes it, and every run that does says so in its detail lines.
 */
function readAdvisoriesFile(file) {
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'));
  } catch (e) {
    return { error: `advisories file ${file} is unreadable: ${short(e.message, 200)}` };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { error: `advisories file ${file} is not an object mapping owner/repo to advisory lists` };
  }
  return { byRepo: parsed };
}

const advisoryCache = new Map();
async function fetchAdvisories(repo, states, advisoriesFile) {
  if (advisoriesFile) {
    if (advisoriesFile.error) return { error: advisoriesFile.error };
    const list = advisoriesFile.byRepo[repo];
    if (list === undefined) return { error: `advisories file has no entry for ${repo}` };
    return Array.isArray(list) ? { advisories: list } : { error: `advisories file entry for ${repo} is not a list` };
  }
  const key = `${repo} ${states}`;
  if (advisoryCache.has(key)) return advisoryCache.get(key);
  const stateParam = states === 'published' ? '&state=published' : '';
  const url = `https://api.github.com/repos/${repo}/security-advisories?per_page=100${stateParam}`;
  const headers = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'opena2a-release-artifact-review',
  };
  const token = process.env.GH_TOKEN || process.env.GITHUB_TOKEN;
  if (token) headers.Authorization = `Bearer ${token}`;
  let result;
  try {
    const res = await fetch(url, { headers });
    if (!res.ok) {
      const body = short(await res.text().catch(() => ''), 200);
      result = { error: `advisories endpoint for ${repo} returned ${res.status}: ${body}` };
    } else {
      const list = await res.json();
      result = Array.isArray(list) ? { advisories: list } : { error: `advisories endpoint for ${repo} returned a non-list` };
    }
  } catch (e) {
    result = { error: `advisories endpoint for ${repo} unreachable: ${short(e.message, 200)}` };
  }
  advisoryCache.set(key, result);
  return result;
}

async function checkConsumerClosure(closure, packedManifest, advisoryStates, advisoriesFilePath) {
  if (closure.error) {
    return { status: 'precondition', detail: [`the fresh-install closure did not resolve: ${closure.error}`] };
  }
  let semver;
  try {
    semver = createRequire(path.join(REPO_ROOT, 'package.json'))('semver');
  } catch {
    return { status: 'precondition', detail: ['the semver package is not resolvable from the repository root — run `npm ci --ignore-scripts` first'] };
  }

  const detail = [`advisory-states read: ${advisoryStates}`];
  const fails = [];
  const preconditions = [];
  const advisoriesFile = advisoriesFilePath ? readAdvisoriesFile(advisoriesFilePath) : null;
  if (advisoriesFilePath) {
    detail.push(`advisories source: ${advisoriesFilePath} (--advisories-file; api.github.com NOT read, advisory-states not applied)`);
  }

  // Alias-aware roster rows out of the lockfile: an entry's real name is its
  // `name` field when aliased, else the tail of its node_modules path. The
  // packed package itself is always a row, roster or not — it is the copy the
  // consumer actually asked for.
  const rows = new Map();
  for (const [key, node] of Object.entries(closure.lock.packages ?? {})) {
    if (key === '' || !node?.version) continue;
    const name = node.name ?? key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
    const isPackedSelf = packedManifest && name === packedManifest.name;
    if (isRosterName(name) || isPackedSelf) rows.set(`${name}@${node.version}`, { name, version: node.version });
  }
  if (packedManifest && !rows.has(`${packedManifest.name}@${packedManifest.version}`)) {
    rows.set(`${packedManifest.name}@${packedManifest.version}`, { name: packedManifest.name, version: packedManifest.version });
  }
  if (rows.size === 0) {
    return { status: 'precondition', detail: [...detail, 'the resolved closure contains no roster package and no packed self — an empty examination is not a pass'] };
  }

  // Liveness canary 1: the deprecation feed must be able to say "deprecated"
  // at all, proven on a version known to be deprecated, or every clean answer
  // below is unfalsifiable.
  const canary = npmView(`${KNOWN_DEPRECATED.name}@${KNOWN_DEPRECATED.version}`, 'deprecated');
  if (canary.error || !canary.value) {
    preconditions.push(
      `deprecation probe on known-deprecated ${KNOWN_DEPRECATED.name}@${KNOWN_DEPRECATED.version} returned ${canary.error ? `an error (${canary.error.message})` : 'empty'} — the deprecation feed is not readable, so "not deprecated" cannot be trusted this run`
    );
  }

  // Repositories to read advisories from: the repos of the closure's roster
  // rows, plus the repos of the full fixed roster. The union exists for the
  // second liveness canary — zero advisories across ALL of these means the
  // feed is silent in a way this repo's history says it never truly is, and a
  // silently empty feed is indistinguishable from a broken one.
  const repoOf = new Map();
  for (const row of rows.values()) {
    const r = npmView(row.name, 'repository.url');
    if (r.error) {
      preconditions.push(
        r.error.notFound && packedManifest && row.name === packedManifest.name
          ? `the packed package ${row.name} has no registry packument yet and its repository cannot be read (first publish?): ${r.error.message}`
          : `packument/npm view for ${row.name} errored: ${r.error.message}`
      );
      continue;
    }
    const repo = parseGithubRepo(r.value);
    if (!repo) {
      preconditions.push(`repository URL for ${row.name} is missing or not a github.com repository ("${r.value}"), so its advisories cannot be read`);
      continue;
    }
    repoOf.set(row.name, repo);
  }
  const canaryRepos = new Set(repoOf.values());
  for (const name of ROSTER_NAMES) {
    if (repoOf.has(name)) continue;
    const r = npmView(name, 'repository.url');
    if (r.error) continue; // canary-only resolution; a roster name absent from the registry is not this closure's problem
    const repo = parseGithubRepo(r.value);
    if (repo) canaryRepos.add(repo);
  }

  let advisoriesRead = 0;
  const advisoriesByRepo = new Map();
  for (const repo of canaryRepos) {
    const res = await fetchAdvisories(repo, advisoryStates, advisoriesFile);
    if (res.error) {
      // Only load-bearing when a closure row needs this repo; recorded either
      // way so a half-dead feed is visible in the log.
      if ([...repoOf.values()].includes(repo)) preconditions.push(res.error);
      else detail.push(`note: ${res.error} (canary-only repository)`);
      continue;
    }
    advisoriesByRepo.set(repo, res.advisories);
    advisoriesRead += res.advisories.length;
  }
  if (advisoriesRead === 0) {
    preconditions.push(
      "the advisories feed returned zero advisories across the roster's repositories — a silently empty feed is indistinguishable from a broken one, and this roster is measured to carry published advisories"
    );
  }

  // The rows themselves.
  let examined = 0;
  for (const row of [...rows.values()].sort((a, b) => a.name.localeCompare(b.name))) {
    examined += 1;
    const rowNotes = [];

    // Deprecation. `npm view name@version deprecated` E404s on a version that
    // is not on the registry yet — which at review time describes the packed
    // package itself, since publish deliberately has not run. A version the
    // registry has never seen cannot carry a deprecation notice, so that one
    // shape is read as "no notice", provided the packument itself is readable.
    const dep = npmView(`${row.name}@${row.version}`, 'deprecated');
    if (dep.error) {
      const packument = npmView(row.name, 'name');
      if (dep.error.notFound && !packument.error) {
        rowNotes.push('version not on the registry yet (publish runs after this review); no deprecation notice can exist for it');
      } else {
        preconditions.push(`packument/npm view for ${row.name}@${row.version} errored: ${dep.error.message}`);
        detail.push(`examined ${row.name}@${row.version}: UNREADABLE`);
        continue;
      }
    } else if (dep.value) {
      fails.push(`${row.name}@${row.version} is deprecated on the registry: "${short(dep.value, 120)}"`);
      detail.push(`examined ${row.name}@${row.version}: DEPRECATED`);
      continue;
    }

    // Advisories: GitHub joins multiple ranges with ", "; npm semver reads
    // that as a space-separated AND. includePrerelease so a prerelease of a
    // vulnerable line does not slide through the default semver carve-out.
    const repo = repoOf.get(row.name);
    const matched = [];
    if (repo && advisoriesByRepo.has(repo)) {
      for (const adv of advisoriesByRepo.get(repo)) {
        for (const vuln of adv.vulnerabilities ?? []) {
          if (vuln.package?.ecosystem !== 'npm' || vuln.package?.name !== row.name) continue;
          const range = vuln.vulnerable_version_range;
          if (!range) continue;
          let hit = false;
          try {
            hit = semver.satisfies(row.version, range.split(', ').join(' '), { includePrerelease: true });
          } catch {
            preconditions.push(`advisory ${adv.ghsa_id} carries a range for ${row.name} that npm semver cannot parse ("${range}")`);
            continue;
          }
          if (hit) matched.push(`${adv.ghsa_id} (${adv.severity ?? '?'}, "${range}")`);
        }
      }
    }
    if (matched.length > 0) {
      fails.push(`${row.name}@${row.version} inside ${matched.join(' and ')}`);
      detail.push(`examined ${row.name}@${row.version} (${repo}): ADVISORY-MATCHED`);
    } else {
      detail.push(`examined ${row.name}@${row.version}${repo ? ` (${repo})` : ''}: clean${rowNotes.length ? ` — ${rowNotes.join('; ')}` : ''}`);
    }
  }

  detail.push(`advisories read: ${advisoriesRead} across ${advisoriesByRepo.size} repositories (states: ${advisoryStates})`);
  detail.push(`rows: ${examined} own cop${examined === 1 ? 'y' : 'ies'} examined, ${fails.length} fail, ${preconditions.length} precondition`);

  if (fails.length > 0) return { status: 'fail', detail: [...detail, ...fails.map((f) => `FAIL ${f}`), ...preconditions.map((p) => `precondition alongside: ${p}`)] };
  if (preconditions.length > 0) return { status: 'precondition', detail: [...detail, ...preconditions] };
  return { status: 'pass', detail };
}

// ---------------------------------------------------------------------------
// Driver.
// ---------------------------------------------------------------------------

function usage(msg) {
  console.error(msg);
  console.error('usage: node scripts/release-artifact-review.mjs --tarball <path> [--advisory-states published|all] [--advisories-file <path>]');
  process.exit(2);
}

async function main() {
  const argv = process.argv.slice(2);
  const ti = argv.indexOf('--tarball');
  if (ti === -1 || !argv[ti + 1]) usage('--tarball <path> is required.');
  const tarball = path.resolve(argv[ti + 1]);
  const si = argv.indexOf('--advisory-states');
  const advisoryStates = si === -1 ? 'all' : argv[si + 1];
  if (!['published', 'all'].includes(advisoryStates)) usage(`--advisory-states must be "published" or "all", got "${advisoryStates}".`);
  if (!existsSync(tarball)) usage(`no such tarball: ${tarball}`);
  const ai = argv.indexOf('--advisories-file');
  if (ai !== -1 && !argv[ai + 1]) usage('--advisories-file needs a path.');
  const advisoriesFile = ai === -1 ? null : path.resolve(argv[ai + 1]);

  const scratchRoot = mkdtempSync(path.join(tmpdir(), 'release-artifact-review-'));
  const results = new Map();
  try {
    console.log(`release-artifact-review: ${path.basename(tarball)}`);

    const entries = listEntries(tarball);
    const extracted = mkdtempSync(path.join(scratchRoot, 'extracted-'));
    extractTo(tarball, extracted);
    const manifest = readPackedManifest(extracted);
    if (manifest) console.log(`  packed: ${manifest.name}@${manifest.version} (${entries.length} entries)`);

    const record = (name, result) => {
      results.set(name, result);
      console.log(`  check ${name}: ${result.status}`);
      for (const line of result.detail) console.log(`    ${line}`);
    };

    record('entry-allowlist', checkEntryAllowlist(entries, manifest?.name));
    record('no-dotfiles', checkNoDotfiles(entries));
    record('no-test-material', checkNoTestMaterial(entries));
    record('no-install-scripts', checkNoInstallScripts(manifest));
    record('pinned-first-party-deps', checkPinnedFirstPartyDeps(manifest));
    record('version-reuse', checkVersionReuse(tarball, manifest));
    const siblings = manifest
      ? resolveWorkspaceSiblings(tarball, manifest)
      : { overrides: {}, log: [], refused: [], unreadable: [] };
    record('global-install-smoke', checkGlobalInstallSmoke(tarball, manifest, siblings, scratchRoot));
    record('credential-scan', checkCredentialScan(extracted, scratchRoot));

    let closure;
    try {
      closure = resolveClosure(tarball, siblings, scratchRoot);
    } catch (e) {
      closure = { error: short(e.stderr || e.message) };
    }
    record('npm-audit', checkNpmAudit(closure));
    record('consumer-closure', await checkConsumerClosure(closure, manifest, advisoryStates, advisoriesFile));
  } catch (e) {
    // A crash before the census would be a verdictless exit; convert it into
    // preconditions on everything that never ran, so the census still says so.
    for (const name of CHECKS) {
      if (!results.has(name)) {
        results.set(name, { status: 'precondition', detail: [`never ran: ${short(e.message)}`] });
      }
    }
    console.error(`  review aborted early: ${short(e.stack ?? e.message, 500)}`);
  } finally {
    rmSync(scratchRoot, { recursive: true, force: true });
  }

  // The census: every check, one line, whatever happened.
  console.log(`census: ${CHECKS.map((c) => `${c}=${results.get(c)?.status ?? 'precondition'}`).join(' ')}`);

  const failed = CHECKS.filter((c) => results.get(c)?.status === 'fail');
  const blocked = CHECKS.filter((c) => results.get(c)?.status === 'precondition');
  if (failed.length > 0 || blocked.length > 0) {
    const parts = [];
    if (failed.length > 0) parts.push(`FAIL (${failed.join(', ')})`);
    if (blocked.length > 0) parts.push(`PRECONDITION (${blocked.join(', ')})`);
    console.error(`release-artifact-review: ${parts.join('; ')}`);
    process.exit(1);
  }
  console.log('release-artifact-review: PASS');
}

await main();
