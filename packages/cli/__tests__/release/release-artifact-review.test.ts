/**
 * Behavioural tests for scripts/release-artifact-review.mjs: every check is
 * named in the census line whatever its verdict, fails on the defect it
 * exists to catch, and passes on a clean tarball.
 *
 * Red first, per check: every blocking check is proven able to FAIL on a
 * tarball poisoned with exactly the defect it exists to catch, before the
 * clean cases are trusted. A gate that has never been seen red is
 * indistinguishable from a gate that cannot fire.
 *
 * Three kinds of subject:
 *  - poisoned tarballs, built in a temp dir with `tar` so entries npm would
 *    refuse to pack (dotfiles, fixtures/) can exist at all;
 *  - a clean fixture tarball that must come back green on every check;
 *  - the real `opena2a-cli` tarball packed from THIS tree, with the release
 *    manifest the release job writes into it (`dist/manifest.json`, by
 *    scripts/generate-release-manifest.mjs), which must pass
 *    every check whose verdict needs no network reading. Its
 *    `consumer-closure` verdict may honestly be `fail` (a pinned dependency
 *    inside a published advisory blocks the release and is upstream's defect,
 *    not this criterion's) — but it may never be `precondition`: a check that
 *    could not run is not a check that passed.
 *
 * There is NO offline tolerance and NO CI detection anywhere in this file
 * (the own-tarball case reads neither `CI` nor
 * `GITHUB_ACTIONS`). The tag push is the publish event and it is made on a
 * machine where those variables are unset; a tolerance conditioned on them
 * would exempt the publish path itself. A precondition here is a test
 * failure in every environment — the failure message names the check, what
 * was missing, and the command that satisfies it where one exists.
 *
 * The clean fixture cases read the registry and say so. They are skipped,
 * never passed, with a named reason when a probe of registry.npmjs.org (run
 * once, before the review) finds it unreachable, or when the review child
 * outlives its own timeout on a loaded machine. The own-tarball and poisoned
 * cases have no such exception. The clean fixture does NOT read api.github.com:
 * its review is given `--advisories-file` with a fixture advisory list, so its
 * `consumer-closure` verdict holds with no token and an exhausted rate limit
 * (an unauthenticated address gets 60 requests an hour), and any precondition
 * fails it.
 */
import { describe, expect, it, type TestContext } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'release-artifact-review.mjs');
const CLI_DIR = path.join(REPO_ROOT, 'packages', 'cli');
/** The one script that writes the release manifest; release.yml's build job writes the same file before it packs. */
const GENERATE_MANIFEST = path.join(REPO_ROOT, 'scripts', 'generate-release-manifest.mjs');

/** Write `<distDir>/manifest.json` with the release's own script. */
function generateReleaseManifest(distDir: string, label: string): string {
  execFileSync(process.execPath, [GENERATE_MANIFEST, '--version', label, '--dist', distDir, '--quiet'], {
    encoding: 'utf8',
  });
  return path.join(distDir, 'manifest.json');
}

/** Every check the script runs, in the order its census line names them. */
const ALL_CHECKS = [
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

/** The checks whose verdict needs no network reading (the checks the own-tarball case must pass). */
const NETWORK_FREE_CHECKS = [
  'entry-allowlist',
  'no-dotfiles',
  'no-test-material',
  'no-install-scripts',
  'pinned-first-party-deps',
  'global-install-smoke',
  'credential-scan',
];

/**
 * Commands that satisfy a check's precondition, where one exists. Used to
 * build the failure message when a check reports `precondition`
 * on a subject where that is never acceptable.
 */
const PRECONDITION_REMEDY: Record<string, string> = {
  'credential-scan': 'npm ci --ignore-scripts   (installs node_modules/.bin/hackmyagent at the repo root)',
  'npm-audit': 'no single command; the registry advisory feed must be reachable from this machine',
  'consumer-closure': 'no single command; registry.npmjs.org and api.github.com must be reachable from this machine',
  'global-install-smoke': 'npm run build   (the packed tarball must carry a working dist/)',
};

/** The failure message for a precondition that is never tolerable. */
function preconditionFailure(check: string, out: string): string {
  const detail = out
    .split('\n')
    .filter((l) => l.trim().startsWith('check ' + check) || l.includes(check))
    .join('\n');
  const remedy = PRECONDITION_REMEDY[check];
  return [
    `${check} = precondition; a check that could not run is not a check that passed, in ANY environment.`,
    `missing precondition, as the script reported it:\n${detail}`,
    remedy ? `command that satisfies it: ${remedy}` : 'no known command satisfies this precondition; read the script output above',
    `full output:\n${out}`,
  ].join('\n');
}

interface ReviewResult {
  status: number | null;
  /** True when the review child was killed for outliving its timeout. */
  timedOut: boolean;
  out: string;
  census: Record<string, string>;
  failNames: string[];
  preconditionNames: string[];
}

/** The review child's own limit. */
const REVIEW_TIMEOUT_MS = 840_000;
/**
 * A test that runs the review waits for the child's timeout plus this margin
 * (the fixture build, and the probe), so a loaded machine ends in the named
 * skip below rather than in vitest cancelling the test first.
 */
const TEST_TIMEOUT_MS = REVIEW_TIMEOUT_MS + 120_000;

/**
 * The hosts the clean fixture's review reads: the registry only. Its advisories
 * come from a fixture file, never from api.github.com.
 */
const NETWORK_HOSTS = ['https://registry.npmjs.org/'];

/**
 * Why the network the clean fixture needs is not there, or null when every host
 * answered. Any HTTP answer counts as reachable; only a failure to connect is
 * unreachable. Probed once, in a child so the suite's offline
 * fetch stub does not stand in for the network.
 */
let networkProbe: string | null | undefined;
function networkUnreachable(): string | null {
  if (networkProbe !== undefined) return networkProbe;
  const probe = [
    'const hosts = process.argv.slice(1);',
    'const down = [];',
    'for (const h of hosts) {',
    '  try { await fetch(h, { method: "HEAD", signal: AbortSignal.timeout(15000) }); }',
    '  catch (e) { down.push(h + " (" + (e?.cause?.code ?? e?.name ?? "error") + ")"); }',
    '}',
    'if (down.length) { console.log(down.join(", ")); process.exit(1); }',
  ].join('\n');
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probe, ...NETWORK_HOSTS], {
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, NODE_USE_ENV_PROXY: '1' },
  });
  networkProbe = res.status === 0 ? null : (res.stdout ?? '').trim() || `probe did not complete (${res.error?.message ?? `exit ${res.status}`})`;
  return networkProbe;
}

/**
 * The clean fixture's review, or a skip with a named reason when it could not
 * have run to a verdict: the network it reads is unreachable, or the machine
 * was too loaded for it to finish inside its timeout.
 */
function cleanResultOrSkip(ctx: TestContext): ReviewResult {
  const down = networkUnreachable();
  if (down) {
    const note = `network-dependent: the clean fixture's review reads registry.npmjs.org, and cannot reach: ${down}`;
    console.warn(note);
    ctx.skip(note);
  }
  const r = getCleanResult();
  if (r.timedOut) {
    const note = `load-dependent: the clean fixture's review did not finish inside ${REVIEW_TIMEOUT_MS / 1000}s, so no verdict was read`;
    console.warn(note);
    ctx.skip(note);
  }
  return r;
}

function runReview(tarball: string, extraArgs: string[] = []): ReviewResult {
  // Every review this file runs against the live feed reads published
  // advisories only. The output is quoted into delivery reports, and a
  // developer token can read draft (embargoed) advisories, so no call site
  // may choose `all` or omit the flag and inherit the script's default.
  const si = extraArgs.indexOf('--advisory-states');
  if (si !== -1 && extraArgs[si + 1] !== 'published') {
    throw new Error(`runReview reads published advisories only; got --advisory-states ${extraArgs[si + 1]}`);
  }
  const args = si === -1 ? [...extraArgs, '--advisory-states', 'published'] : extraArgs;
  const res = spawnSync(process.execPath, [SCRIPT, '--tarball', tarball, ...args], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: REVIEW_TIMEOUT_MS,
    env: { ...process.env },
  });
  const out = `${res.stdout ?? ''}\n${res.stderr ?? ''}`;
  const censusLine = out.split('\n').find((l) => l.startsWith('census: '));
  const census: Record<string, string> = {};
  for (const pair of (censusLine ?? '').replace('census: ', '').split(' ')) {
    const [name, status] = pair.split('=');
    if (name && status) census[name] = status;
  }
  const failNames = /FAIL \(([^)]+)\)/.exec(out)?.[1]?.split(', ') ?? [];
  const preconditionNames = /PRECONDITION \(([^)]+)\)/.exec(out)?.[1]?.split(', ') ?? [];
  const timedOut = (res.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT';
  return { status: res.status, timedOut, out, census, failNames, preconditionNames };
}

interface FixtureSpec {
  name: string;
  version: string;
  files?: Record<string, string>;
  manifestExtra?: Record<string, unknown>;
  /**
   * Give the fixture a release manifest: `dist/manifest.json`, written by the
   * release's own script over the fixture's `dist`, then handed to this
   * function to change before the tarball is made.
   */
  releaseManifest?: (manifest: { artifacts: Record<string, string> } & Record<string, unknown>) => void;
}

/**
 * Build a tarball by hand with `tar`, not `npm pack`: half of the poisoned
 * cases are entries npm pack would refuse to produce, which is the point —
 * the review defends against tarballs that did NOT come from a well-behaved
 * pack step.
 */
function buildTarball(scratch: string, spec: FixtureSpec): string {
  const dir = mkdtempSync(path.join(scratch, 'fixture-'));
  const root = path.join(dir, 'package');
  mkdirSync(root, { recursive: true });
  writeFileSync(
    path.join(root, 'package.json'),
    JSON.stringify({ name: spec.name, version: spec.version, ...spec.manifestExtra }, null, 2)
  );
  for (const [rel, content] of Object.entries(spec.files ?? {})) {
    const dest = path.join(root, rel);
    mkdirSync(path.dirname(dest), { recursive: true });
    writeFileSync(dest, content);
  }
  if (spec.releaseManifest) {
    const file = generateReleaseManifest(path.join(root, 'dist'), `fixture-v${spec.version}`);
    const manifest = JSON.parse(readFileSync(file, 'utf8'));
    spec.releaseManifest(manifest);
    writeFileSync(file, JSON.stringify(manifest, null, 2));
  }
  const tgz = path.join(dir, `${spec.name.replace('@', '').replace('/', '-')}-${spec.version}.tgz`);
  execFileSync('tar', ['-czf', tgz, '-C', dir, 'package'], { encoding: 'utf8' });
  return tgz;
}

/** A dist/index.js that behaves: exit 0 on anything, JSON for init --ci. */
const WELL_BEHAVED_BIN = [
  '#!/usr/bin/env node',
  "const args = process.argv.slice(2);",
  "if (args[0] === 'init') { console.log(JSON.stringify({ ok: true, checks: [], format: 'json' })); }",
  "else { console.log('0.0.0-fixture'); }",
  '',
].join('\n');

/**
 * A credential-named const carrying a value of the control's class (flagged by
 * hackmyagent's AST credential walk as AST-CRED-001/003). Assembled HERE at
 * test runtime, so the repository carries no credential-shaped literal — the
 * contiguous shape exists only in the poisoned fixture's bytes, where the
 * scanner's raw-content format gate needs it.
 */
const CONTROL_CLASS_LINE = `const OPENAI_API_KEY = '${'sk-' + 'proj-' + 'A'.repeat(48)}';\nmodule.exports = { OPENAI_API_KEY };\n`;

/** The value of the control's class, alone. Assembled at test runtime, as above. */
const CONTROL_VALUE = 'sk-' + 'proj-' + 'A'.repeat(48);

/**
 * The `dist` of the release-manifest fixtures. Two base names carry a
 * credential noun, as eleven of the CLI's own do: a manifest that maps such a
 * name to a SHA-256 is what the scanner reports as AST-CRED-003.
 */
const MANIFEST_FIXTURE_FILES: Record<string, string> = {
  'dist/index.js': 'module.exports = {};\n',
  'dist/token-cache.js': 'module.exports = { cache: new Map() };\n',
  'dist/credential-store.js': 'module.exports = { open() { return null; } };\n',
  'dist/credential-store.d.ts': 'export declare function open(): null;\n',
};

const scratch = mkdtempSync(path.join(tmpdir(), 'release-artifact-review-tests-'));

/** `owner/repo` of the opena2a-cli repository, as its package.json names it. */
function cliRepo(): string {
  const url = (JSON.parse(readFileSync(path.join(CLI_DIR, 'package.json'), 'utf8')) as { repository?: { url?: string } })
    .repository?.url;
  const m = /github\.com[:/]+([^/\s]+)\/([^/\s#?]+?)(?:\.git)?$/.exec(url ?? '');
  if (!m) throw new Error(`packages/cli/package.json names no github.com repository ("${url}")`);
  return `${m[1]}/${m[2]}`;
}

/**
 * The clean fixture's advisories, handed to the review with
 * `--advisories-file` so its consumer-closure verdict needs no api.github.com
 * read. One published advisory on opena2a-cli whose range the fixture's
 * version is outside: non-empty, so the empty-feed canary stays quiet, and
 * matched against the row, so the range comparison runs.
 */
function writeCleanAdvisories(): string {
  const file = path.join(mkdtempSync(path.join(scratch, 'advisories-')), 'advisories.json');
  const advisories = {
    [cliRepo()]: [
      {
        ghsa_id: 'GHSA-0000-0000-0000',
        severity: 'high',
        state: 'published',
        vulnerabilities: [
          { package: { ecosystem: 'npm', name: 'opena2a-cli' }, vulnerable_version_range: '>= 0.1.0, < 0.1.5' },
        ],
      },
    ],
  };
  writeFileSync(file, JSON.stringify(advisories, null, 2));
  return file;
}

/** Memoised heavy runs, so several tests can assert on one invocation. */
let cleanResult: ReviewResult | undefined;
function getCleanResult(): ReviewResult {
  cleanResult ??= runReview(
    buildTarball(scratch, {
      name: 'opena2a-cli',
      version: '0.0.0-qgf-clean',
      manifestExtra: { bin: { opena2a: 'dist/index.js' } },
      files: { 'dist/index.js': WELL_BEHAVED_BIN, 'README.md': '# clean fixture\n' },
    }),
    ['--advisory-states', 'published', '--advisories-file', writeCleanAdvisories()]
  );
  return cleanResult;
}

let ownTarball: string | undefined;
function packOwn(): string {
  if (!ownTarball) {
    if (!existsSync(path.join(CLI_DIR, 'dist', 'index.js'))) {
      // Not a skip: the own-tarball case runs in every environment, and a
      // missing build is a precondition whose satisfying command is known.
      throw new Error(
        'own-tarball case: packages/cli/dist/index.js is missing, so the tarball this tree would publish cannot be packed. Command that satisfies it: npm run build'
      );
    }
    const dir = mkdtempSync(path.join(scratch, 'own-pack-'));
    const pack = (cwd: string) =>
      execFileSync('npm', ['pack', '--ignore-scripts', `--pack-destination=${dir}`], {
        cwd,
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
      });
    // The workspace siblings the CLI pins go beside it, packed from this tree,
    // as release.yml's build job lays them out: a pinned sibling version may not
    // be on the registry until publish runs (measured 2026-09-22:
    // @opena2a/cli-ui@0.6.0, pinned by opena2a-cli 0.10.13, while npm served up
    // to 0.5.2), and the review installs it from beside the target.
    const cliDeps =
      (JSON.parse(readFileSync(path.join(CLI_DIR, 'package.json'), 'utf8')) as {
        dependencies?: Record<string, string>;
      }).dependencies ?? {};
    const packagesDir = path.dirname(CLI_DIR);
    for (const entry of readdirSync(packagesDir).sort()) {
      const manifest = path.join(packagesDir, entry, 'package.json');
      if (path.join(packagesDir, entry) === CLI_DIR || !existsSync(manifest)) continue;
      const name = (JSON.parse(readFileSync(manifest, 'utf8')) as { name?: string }).name;
      if (name && name in cliDeps) pack(path.join(packagesDir, entry));
    }
    const before = new Set(readdirSync(dir));
    // release.yml's build job writes dist/manifest.json before it runs the
    // tests and before it packs, so the tarball a tag publishes carries it. A
    // tree packed without it is another subject: ci.yml was green on the commit
    // whose release run failed on exactly this file (shared-v0.1.4,
    // 2026-12-26). So the manifest is written here, by the same script, and the
    // tree is put back as it was found: the file is removed again, or, where
    // the release job had already written one, its bytes are restored.
    const manifestFile = path.join(CLI_DIR, 'dist', 'manifest.json');
    const found = existsSync(manifestFile) ? readFileSync(manifestFile) : null;
    try {
      generateReleaseManifest(path.join(CLI_DIR, 'dist'), `cli-v${cliVersion()}`);
      pack(CLI_DIR);
    } finally {
      if (found === null) rmSync(manifestFile, { force: true });
      else writeFileSync(manifestFile, found);
    }
    const tgz = readdirSync(dir).find((f) => f.endsWith('.tgz') && !before.has(f));
    if (!tgz) throw new Error('npm pack produced no tarball');
    ownTarball = path.join(dir, tgz);
  }
  return ownTarball;
}

/** The version in packages/cli/package.json. */
function cliVersion(): string {
  return (JSON.parse(readFileSync(path.join(CLI_DIR, 'package.json'), 'utf8')) as { version: string }).version;
}

let ownResult: ReviewResult | undefined;
function getOwnResult(): ReviewResult {
  ownResult ??= runReview(packOwn());
  return ownResult;
}

/** The review exactly as release.yml's `review` job runs it. */
let ownPublishedResult: ReviewResult | undefined;
function getOwnPublishedResult(): ReviewResult {
  ownPublishedResult ??= runReview(packOwn(), ['--advisory-states', 'published']);
  return ownPublishedResult;
}

/**
 * consumer-closure findings on our own tarball that nothing in this repository
 * can clear, each named here rather than silently tolerated. Any FAIL row not
 * matched here blocks the release job, and so fails this file.
 *   - hackmyagent in GHSA-ccp3-g7fv-9cqr: published critical, range
 *     `>= 0.17.11` with no patched version, so every release matches.
 *   - hackmyagent@0.17.11 deprecated: reached only through ai-trust, whose
 *     latest release still pins a deprecated hackmyagent; `overrides` are not
 *     published, so no edit here reaches a consumer.
 *
 * A third row, @opena2a/aim-sdk@1.0.2 (GHSA-m735, GHSA-r2hq), pinned by
 * hackmyagent 0.30.0-0.32.0, was cleared on 2026-12-23: packages/cli pins
 * hackmyagent 0.33.0, which pins aim-sdk 1.3.1. That scanner reports DEP-001
 * for every tree without a lock file, so benchmark rates a project holding a
 * package.json and no lock file "Needs Improvement"; the record is passed
 * through as the scanner reports it.
 *
 * Tracking (issue #473), last checked 2026-11-25 against the registry:
 *   - GHSA-ccp3-g7fv-9cqr still lists no patched version.
 *   - ai-trust `^0.2.23` resolves to 0.2.25 (hackmyagent `^0.17.1`, so the
 *     deprecated 0.17.11); ai-trust latest 0.7.6 pins hackmyagent 0.23.11,
 *     also deprecated.
 * To clear: delete the deprecation row once an ai-trust release in range pins
 * a non-deprecated hackmyagent; delete the GHSA-ccp3 row once the advisory
 * gains a patched range the pin satisfies.
 */
const UNCLEARABLE_CLOSURE_ROWS = [
  /^FAIL hackmyagent@\S+ inside GHSA-ccp3-g7fv-9cqr \(critical, ">= 0\.17\.11"\)$/,
  /^FAIL hackmyagent@0\.17\.11 is deprecated on the registry: /,
];

// ---------------------------------------------------------------------------
// Red: one poisoned tarball per check.
// ---------------------------------------------------------------------------

interface PoisonCase {
  title: string;
  check: string;
  spec: FixtureSpec;
  /**
   * Hand the review the fixture advisory list, so the case reads nothing from
   * api.github.com (60 requests an hour without a token). For cases whose
   * verdict is on a check that reads no advisory.
   */
  advisoriesFromFile?: boolean;
}

/** The arguments that make a review read its advisories from the fixture file. */
const fixtureAdvisoryArgs = (): string[] => ['--advisory-states', 'published', '--advisories-file', writeCleanAdvisories()];

const POISON_CASES: PoisonCase[] = [
  {
    title: 'a dotfile entry fails no-dotfiles',
    check: 'no-dotfiles',
    spec: {
      name: 'opena2a-qgf-dotfile',
      version: '0.0.0',
      // Inside dist/, so the entry allowlist stays green and the dotfile rule
      // alone is what fires.
      files: { 'dist/index.js': 'module.exports = {};\n', 'dist/.hidden.js': 'module.exports = {};\n' },
    },
  },
  {
    title: 'a fixtures/ entry fails no-test-material',
    check: 'no-test-material',
    spec: {
      name: 'opena2a-qgf-fixtures',
      version: '0.0.0',
      files: { 'dist/index.js': 'module.exports = {};\n', 'dist/fixtures/sample.json': '{}\n' },
    },
  },
  {
    title: 'a postinstall script fails no-install-scripts',
    check: 'no-install-scripts',
    spec: {
      name: 'opena2a-qgf-postinstall',
      version: '0.0.0',
      manifestExtra: { scripts: { postinstall: 'node -e "process.exit(0)"' } },
      files: { 'dist/index.js': 'module.exports = {};\n' },
    },
  },
  {
    title: 'a caret range on an @opena2a/ dependency fails pinned-first-party-deps',
    check: 'pinned-first-party-deps',
    spec: {
      name: 'opena2a-qgf-caret-scope',
      version: '0.0.0',
      manifestExtra: { dependencies: { '@opena2a/cli-ui': '^0.5.2' } },
      files: { 'dist/index.js': 'module.exports = {};\n' },
    },
  },
  {
    title: 'a caret range on hackmyagent fails pinned-first-party-deps',
    check: 'pinned-first-party-deps',
    spec: {
      name: 'opena2a-qgf-caret-hma',
      version: '0.0.0',
      manifestExtra: { dependencies: { hackmyagent: '^0.30.0' } },
      files: { 'dist/index.js': 'module.exports = {};\n' },
    },
  },
  {
    // The shape opena2a-cli itself shipped through 0.10.13: no caret or tilde,
    // so a check that denied only those two prefixes passed it.
    title: 'a "*" range on an @opena2a/ optional dependency fails pinned-first-party-deps',
    check: 'pinned-first-party-deps',
    spec: {
      name: 'opena2a-qgf-star-optional',
      version: '0.0.0',
      manifestExtra: { optionalDependencies: { '@opena2a/aim-core': '*' } },
      files: { 'dist/index.js': 'module.exports = {};\n' },
    },
  },
  {
    title: 'a dist-tag on an @opena2a/ dependency fails pinned-first-party-deps',
    check: 'pinned-first-party-deps',
    spec: {
      name: 'opena2a-qgf-dist-tag',
      version: '0.0.0',
      manifestExtra: { dependencies: { '@opena2a/cli-ui': 'latest' } },
      files: { 'dist/index.js': 'module.exports = {};\n' },
    },
  },
  {
    title: 'a dist/index.js that exits 1 on --version fails global-install-smoke',
    check: 'global-install-smoke',
    spec: {
      // Packed name opena2a-cli, because the smoke check only exercises the
      // tarball that ships the bin.
      name: 'opena2a-cli',
      version: '0.0.0-qgf-smokefail',
      manifestExtra: { bin: { opena2a: 'dist/index.js' } },
      files: { 'dist/index.js': '#!/usr/bin/env node\nprocess.exit(1);\n', 'README.md': '# broken\n' },
    },
  },
  {
    title:
      'a first-party pin that neither the registry nor a tarball beside the target serves fails global-install-smoke',
    check: 'global-install-smoke',
    spec: {
      // A well-behaved bin, so the pin alone is what fires. The fixture sits
      // alone in its directory, so nothing beside it can stand in for the pin.
      name: 'opena2a-cli',
      version: '0.0.0-qgf-unserved-pin',
      manifestExtra: {
        bin: { opena2a: 'dist/index.js' },
        dependencies: { '@opena2a/cli-ui': '0.0.0-qgf-never-published' },
      },
      files: { 'dist/index.js': WELL_BEHAVED_BIN, 'README.md': '# unserved pin\n' },
    },
  },
  {
    title: 'a version npm already serves, packed with a different dependency set, fails version-reuse',
    check: 'version-reuse',
    spec: {
      // The published @opena2a/cli-ui@0.5.2 depends on chalk "^5.3.0", and a
      // published version never changes. The exact pin is the one difference:
      // publish would skip this tarball and ship none of it.
      name: '@opena2a/cli-ui',
      version: '0.5.2',
      manifestExtra: { dependencies: { chalk: '5.3.0' } },
      files: { 'dist/index.js': 'module.exports = {};\n' },
    },
  },
  {
    title: 'a dist/ file carrying a value of the control class fails credential-scan',
    check: 'credential-scan',
    spec: {
      name: 'opena2a-qgf-cred',
      version: '0.0.0',
      files: { 'dist/index.js': 'module.exports = {};\n', 'dist/config-helper.js': CONTROL_CLASS_LINE },
    },
  },
  {
    // The planted fault for the one finding the scan clears by proof: the
    // control's value, under the key of a file that does ship. It is not the
    // digest of that file, so nothing is cleared.
    title: "a release manifest carrying the control's value under the key of a shipped file fails credential-scan",
    check: 'credential-scan',
    advisoriesFromFile: true,
    spec: {
      name: 'opena2a-qgf-manifest-control-value',
      version: '0.0.0',
      files: MANIFEST_FIXTURE_FILES,
      releaseManifest: (m) => {
        m.artifacts['token-cache.js'] = CONTROL_VALUE;
      },
    },
  },
  {
    // A digest in every respect but one: it is the SHA-256 of other bytes.
    title: 'a release manifest carrying a SHA-256 that is not the digest of the file its key names fails credential-scan',
    check: 'credential-scan',
    advisoriesFromFile: true,
    spec: {
      name: 'opena2a-qgf-manifest-other-digest',
      version: '0.0.0',
      files: MANIFEST_FIXTURE_FILES,
      releaseManifest: (m) => {
        m.artifacts['token-cache.js'] = createHash('sha256').update('not the bytes of dist/token-cache.js').digest('hex');
      },
    },
  },
  {
    // A true digest of a shipped file, under a key that names no shipped file.
    title: 'a release manifest carrying a digest under a key that names no shipped file fails credential-scan',
    check: 'credential-scan',
    advisoriesFromFile: true,
    spec: {
      name: 'opena2a-qgf-manifest-unnamed-key',
      version: '0.0.0',
      files: MANIFEST_FIXTURE_FILES,
      releaseManifest: (m) => {
        m.artifacts['signing-secret.js'] = m.artifacts['token-cache.js'];
      },
    },
  },
];

describe('release-artifact-review: poisoned tarballs go red', () => {
  for (const { title, check, spec, advisoriesFromFile } of POISON_CASES) {
    it(
      title,
      () => {
        const r = runReview(buildTarball(scratch, spec), advisoriesFromFile ? fixtureAdvisoryArgs() : []);
        // The targeted check must report FAIL — a precondition is not a pass,
        // and it is not a red verdict either: it means the check never ran.
        expect(r.census[check], `census: ${JSON.stringify(r.census)}\n${r.out}`).toBe('fail');
        expect(r.status, 'a failing review must exit non-zero').not.toBe(0);
        expect(r.failNames, 'the exit must NAME the failing check').toContain(check);
      },
      600_000
    );
  }

  it(
    'a dependency on a deprecated hackmyagent version fails consumer-closure',
    () => {
      const deprecated = findDeprecatedHackmyagentVersion();
      // No offline tolerance: this red case must actually run, everywhere.
      // Command that satisfies the precondition: none — registry.npmjs.org
      // must be reachable, and hackmyagent's packument is measured to carry
      // deprecated versions (128 at authoring time).
      expect(
        deprecated,
        'consumer-closure red case: no deprecated hackmyagent version discoverable via `npm view` — the registry deprecation feed must be reachable for this red case to run, and unread is not red'
      ).not.toBeNull();
      const { version, notice } = deprecated!;
      // The version this test used, named in the output as the contract asks.
      console.log(`consumer-closure red case uses hackmyagent@${version} (deprecated: ${notice.slice(0, 100)})`);

      const r = runReview(
        buildTarball(scratch, {
          name: 'opena2a-qgf-deprecated-dep',
          version: '0.0.0',
          // An exact pin, so pinned-first-party-deps stays green and the
          // deprecation row alone is what fires.
          manifestExtra: { dependencies: { hackmyagent: version } },
          files: { 'dist/index.js': 'module.exports = {};\n' },
        })
      );
      expect(r.census['consumer-closure'], r.out).toBe('fail');
      expect(r.status).not.toBe(0);
      expect(r.failNames).toContain('consumer-closure');
      expect(r.out).toContain(`hackmyagent@${version}`);
      expect(r.out.toLowerCase()).toContain('deprecated');
    },
    600_000
  );

  it(
    'a tarball with no dist/ exits non-zero with a precondition',
    () => {
      const r = runReview(
        buildTarball(scratch, {
          name: 'opena2a-qgf-nodist',
          version: '0.0.0',
          files: { 'README.md': '# nothing shipped\n' },
        })
      );
      expect(r.status).not.toBe(0);
      expect(r.out).toContain('precondition');
      // Specifically: nothing was scanned, and nothing scanned is not a pass.
      expect(r.census['credential-scan']).toBe('precondition');
    },
    600_000
  );
});

describe('release-artifact-review: a version npm already serves passes version-reuse only with the same dependencies', () => {
  it(
    'the published tarball itself passes, so re-running publish to finish a partial release stays possible',
    () => {
      const dir = mkdtempSync(path.join(scratch, 'published-'));
      execFileSync('npm', ['pack', '@opena2a/cli-ui@0.5.2', '--ignore-scripts', `--pack-destination=${dir}`], {
        encoding: 'utf8',
      });
      const r = runReview(path.join(dir, 'opena2a-cli-ui-0.5.2.tgz'));
      expect(r.census['version-reuse'], r.out).toBe('pass');
      expect(r.out).toContain('@opena2a/cli-ui@0.5.2 is already on npm with these exact bytes');
    },
    600_000
  );

  it(
    'the same dependency set with different bytes passes and says those bytes never ship',
    () => {
      const r = runReview(
        buildTarball(scratch, {
          name: '@opena2a/cli-ui',
          version: '0.5.2',
          manifestExtra: { dependencies: { chalk: '^5.3.0' } },
          files: { 'dist/index.js': 'module.exports = {};\n' },
        })
      );
      expect(r.census['version-reuse'], r.out).toBe('pass');
      expect(r.out).toContain('@opena2a/cli-ui@0.5.2 is already on npm with the same dependency set');
      expect(r.out).toContain('so these bytes never ship');
    },
    600_000
  );
});

function findDeprecatedHackmyagentVersion(): { version: string; notice: string } | null {
  // `npm view 'pkg@*' deprecated --json` answers per-version for every
  // version carrying the field; fall back to probing the oldest few.
  try {
    const raw = execFileSync('npm', ['view', 'hackmyagent@*', 'deprecated', '--json'], {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    }).trim();
    if (raw) {
      const parsed = JSON.parse(raw);
      if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
        for (const [version, notice] of Object.entries(parsed)) {
          if (typeof notice === 'string' && notice) return { version, notice };
        }
      }
    }
  } catch {
    // fall through to the probe below
  }
  try {
    const versions: string[] = JSON.parse(
      execFileSync('npm', ['view', 'hackmyagent', 'versions', '--json'], { encoding: 'utf8' })
    );
    for (const version of versions.slice(0, 15)) {
      try {
        const notice = execFileSync('npm', ['view', `hackmyagent@${version}`, 'deprecated'], {
          encoding: 'utf8',
        }).trim();
        if (notice) return { version, notice };
      } catch {
        // unreadable version — keep probing
      }
    }
  } catch {
    return null;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Green: the clean fixture, then the tarball this tree would publish.
// ---------------------------------------------------------------------------

describe('release-artifact-review: clean subjects go green', () => {
  it(
    'a clean fixture tarball exits 0 with every check pass',
    (ctx) => {
      const r = cleanResultOrSkip(ctx);
      // The advisories came from the fixture file, not api.github.com.
      expect(r.out, r.out).toContain('--advisories-file; api.github.com NOT read');
      for (const check of ALL_CHECKS) {
        if (r.census[check] === 'precondition') {
          expect.fail(preconditionFailure(check, r.out));
        }
        expect(r.census[check], `${check} on the clean fixture\n${r.out}`).toBe('pass');
      }
      expect(r.status, `every check passed, so the exit must be 0\n${r.out}`).toBe(0);
    },
    TEST_TIMEOUT_MS
  );

  it(
    'the census line names every check, whatever its verdict',
    (ctx) => {
      const r = cleanResultOrSkip(ctx);
      expect(Object.keys(r.census).sort()).toEqual([...ALL_CHECKS].sort());
    },
    TEST_TIMEOUT_MS
  );

  it('--advisory-states is honoured and the states read are printed', { timeout: TEST_TIMEOUT_MS }, (ctx) => {
    // The clean run above passed `--advisory-states published`.
    expect(cleanResultOrSkip(ctx).out).toContain('advisory-states read: published');
    // And an unknown value is refused rather than silently defaulted.
    const bogus = spawnSync(process.execPath, [SCRIPT, '--tarball', 'x.tgz', '--advisory-states', 'draft'], {
      encoding: 'utf8',
    });
    expect(bogus.status).toBe(2);
  });

  it(
    'a release manifest whose every value is the SHA-256 of the shipped file its key names passes credential-scan, by proof',
    () => {
      const r = runReview(
        buildTarball(scratch, {
          name: 'opena2a-qgf-manifest-honest',
          version: '0.0.0',
          files: MANIFEST_FIXTURE_FILES,
          releaseManifest: () => {},
        }),
        fixtureAdvisoryArgs()
      );
      expect(r.census['credential-scan'], r.out).toBe('pass');
      // Not passed over: the scanner flagged the file, and the review says what
      // it proved before it scanned again.
      expect(r.out).toContain(
        'manifest.json: the scanner flagged it; all 4 value(s) of its artifacts map are the SHA-256 of a shipped file the key names, computed here from the tarball'
      );
    },
    600_000
  );

  it('the own tarball carries the release manifest the release job writes, and packing leaves dist as it was found', () => {
    const manifestFile = path.join(CLI_DIR, 'dist', 'manifest.json');
    const found = existsSync(manifestFile) ? readFileSync(manifestFile, 'utf8') : null;
    const entries = execFileSync('tar', ['-tzf', packOwn()], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }).split('\n');
    expect(entries).toContain('package/dist/manifest.json');
    expect(existsSync(manifestFile) ? readFileSync(manifestFile, 'utf8') : null).toBe(found);
  });

  it(
    'the opena2a-cli tarball packed from this tree passes every network-free check',
    () => {
      // Never skipped, never conditioned on the environment: the tag push is
      // the publish event and it happens where CI variables are unset, so a
      // tolerance here would exempt the publish path itself.
      const r = getOwnResult();

      for (const check of NETWORK_FREE_CHECKS) {
        if (r.census[check] === 'precondition') {
          expect.fail(preconditionFailure(check, r.out));
        }
        expect(r.census[check], `${check} on our own tarball\n${r.out}`).toBe('pass');
      }

      // The exit code is 0 exactly when no check is fail or precondition.
      const bad = ALL_CHECKS.filter((c) => r.census[c] === 'fail' || r.census[c] === 'precondition');
      expect(r.status === 0, `exit ${r.status} vs census ${JSON.stringify(r.census)}`).toBe(bad.length === 0);

      // consumer-closure and npm-audit may be pass or an HONEST fail (a
      // pinned dependency inside a published advisory blocks the release and
      // is quoted below for the delivery report) — but never a precondition:
      // unread feeds are not clean feeds. version-reuse likewise: it fails
      // honestly while the tree's version is already published with other
      // dependencies, which only a version bump clears.
      for (const check of ['npm-audit', 'consumer-closure', 'version-reuse']) {
        if (r.census[check] === 'precondition') {
          expect.fail(preconditionFailure(check, r.out));
        }
        expect(['pass', 'fail']).toContain(r.census[check]);
      }

      if (r.census['consumer-closure'] === 'fail' || r.census['npm-audit'] === 'fail') {
        // Verbatim, for the delivery report and for whoever unblocks the
        // release: the census line plus every FAIL row.
        console.log('[own-tarball verbatim]');
        for (const line of r.out.split('\n')) {
          if (line.startsWith('census: ') || line.includes('FAIL')) console.log(line);
        }
      }
    },
    TEST_TIMEOUT_MS
  );

  it(
    'the release job\'s consumer-closure on our own tarball fails only on rows this repository cannot clear',
    () => {
      const r = getOwnPublishedResult();
      if (r.census['consumer-closure'] === 'precondition') {
        expect.fail(preconditionFailure('consumer-closure', r.out));
      }
      const section = r.out.split('check consumer-closure:')[1]?.split('\ncensus: ')[0] ?? '';
      const unretained = section
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => l.startsWith('FAIL '))
        .filter((l) => !UNCLEARABLE_CLOSURE_ROWS.some((re) => re.test(l)));
      expect(unretained, `consumer-closure rows not listed as unclearable\n${r.out}`).toEqual([]);
    },
    TEST_TIMEOUT_MS
  );
});
