#!/usr/bin/env node
/**
 * What stands between a tag on this tree and a publish, measured and printed.
 *
 * release.yml packs a list of workspaces, reviews every tarball with
 * scripts/release-artifact-review.mjs and publishes the versions npm does not
 * serve yet. Nothing on main said whether a tag would pass that review: the
 * review ran only after a tag was pushed. This script does the release job's
 * part that needs no publish identity, on this tree:
 *
 *   1. writes the release manifest with scripts/generate-release-manifest.mjs,
 *      as the build job does before it packs, and puts packages/cli/dist back
 *      as it found it once the tarballs exist;
 *   2. packs the workspaces release.yml names (read from the workflow file, so
 *      the list is the release's own), all into one directory, as the build
 *      job lays them out;
 *   3. for each tarball, asks npm whether it serves that version (the publish
 *      job skips a version npm serves) and runs the review the way the
 *      `review` job runs it: `--advisory-states published`.
 *
 * One line per workspace:
 *   <name>@<version>  npm: <served | not served | not measured>  review: <check>=<verdict> ...
 *
 * A verdict is the review's own word, with one change: where the review says
 * `precondition` (the check could not run: no network, no token, a rate
 * limit), or the review ended without naming the check, this script prints
 * `not measured`. It never prints `pass` for a check the review did not pass.
 *
 * It publishes nothing, pushes nothing and needs no token. With no network the
 * checks that read the registry or api.github.com read `not measured`; the
 * others are measured all the same. GH_TOKEN, when the caller has one, is
 * passed through to the review as the release job passes its own.
 *
 * Usage:
 *   node scripts/release-readiness.mjs [--ref <tag name>] [--only <package name>]... [--concurrency <n>] [--details]
 * Needs a built tree (`npm run build`). Exit 0: no check failed and none was
 * left unmeasured. Exit 1: at least one was. Exit 2: usage, or no build.
 */
import { execFile, execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REVIEW = path.join(REPO_ROOT, 'scripts', 'release-artifact-review.mjs');
const GENERATE_MANIFEST = path.join(REPO_ROOT, 'scripts', 'generate-release-manifest.mjs');
const WORKFLOW = path.join(REPO_ROOT, '.github', 'workflows', 'release.yml');

/** The review's checks, in the order its census line names them. */
export const REVIEW_CHECKS = [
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

/** What this script prints for a check the review did not bring to a verdict. */
export const NOT_MEASURED = 'not measured';

/** The workspace directories release.yml's pack step names, in its order. */
export function releaseWorkspaces(workflowText) {
  const found = [];
  for (const m of workflowText.matchAll(/--workspace=(packages\/[A-Za-z0-9._-]+)/g)) {
    if (!found.includes(m[1])) found.push(m[1]);
  }
  return found;
}

/** The census of a review's output: check name to the review's own word. */
export function parseCensus(output) {
  const line = String(output ?? '')
    .split('\n')
    .find((l) => l.startsWith('census: '));
  const census = {};
  for (const pair of (line ?? '').replace('census: ', '').split(' ')) {
    const [name, status] = pair.split('=');
    if (name && status) census[name] = status;
  }
  return census;
}

/**
 * The verdict printed for one check. Only the review's own `pass`, `fail` and
 * `skip` are repeated; anything else, a missing check included, is not measured.
 */
export function verdictOf(census, check) {
  const word = census[check];
  return word === 'pass' || word === 'fail' || word === 'skip' ? word : NOT_MEASURED;
}

/** The one line printed for a workspace. */
export function renderLine({ name, version, served, census }) {
  const npm = served === true ? 'served (publish would skip it)' : served === false ? 'not served (publish would publish it)' : NOT_MEASURED;
  const review = REVIEW_CHECKS.map((c) => `${c}=${verdictOf(census, c)}`).join(' ');
  return `${name}@${version}  npm: ${npm}  review: ${review}`;
}

const tarballName = (name, version) => `${name.replace('@', '').replace('/', '-')}-${version}.tgz`;

function runAsync(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...opts }, (error, stdout, stderr) => {
      resolve({ status: error ? (typeof error.code === 'number' ? error.code : 1) : 0, stdout: stdout ?? '', stderr: stderr ?? '' });
    });
  });
}

/** true: npm serves name@version. false: npm says it does not. null: no answer. */
async function servedByNpm(name, version) {
  const res = await runAsync('npm', ['view', `${name}@${version}`, 'version', '--json'], { timeout: 120_000 });
  if (res.status === 0) {
    if (res.stdout.trim() === '') return false; // a version the packument does not list
    return res.stdout.includes(version) ? true : null;
  }
  return /E404|is not in this registry|404 Not Found/.test(`${res.stdout}${res.stderr}`) ? false : null;
}

function usage(msg) {
  console.error(`release-readiness: ${msg}`);
  console.error('usage: node scripts/release-readiness.mjs [--ref <tag name>] [--only <package name>]... [--concurrency <n>] [--details]');
  process.exit(2);
}

async function main() {
  const argv = process.argv.slice(2);
  let ref;
  let concurrency = 3;
  let details = false;
  const only = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--details') details = true;
    else if (arg === '--ref' || arg === '--only' || arg === '--concurrency') {
      const value = argv[i + 1];
      if (value === undefined) usage(`${arg} needs a value`);
      if (arg === '--ref') ref = value;
      else if (arg === '--only') only.push(value);
      else concurrency = Number(value);
      i += 1;
    } else usage(`unknown argument ${arg}`);
  }
  if (!Number.isInteger(concurrency) || concurrency < 1) usage('--concurrency needs a whole number of 1 or more');

  const dirs = releaseWorkspaces(readFileSync(WORKFLOW, 'utf8'));
  if (dirs.length === 0) usage(`${path.relative(REPO_ROOT, WORKFLOW)} names no --workspace=packages/<name>`);
  const workspaces = dirs.map((dir) => {
    const pj = JSON.parse(readFileSync(path.join(REPO_ROOT, dir, 'package.json'), 'utf8'));
    return { dir, name: pj.name, version: pj.version };
  });
  for (const name of only) {
    if (!workspaces.some((w) => w.name === name)) usage(`--only ${name}: the release packs no workspace of that name`);
  }
  for (const w of workspaces) {
    if (!existsSync(path.join(REPO_ROOT, w.dir, 'dist'))) usage(`${w.dir}/dist is missing; build first (npm run build)`);
  }

  // The build job's two steps, in its order: the manifest, then the pack of
  // every workspace into one directory. The CLI's dist is put back as found.
  const out = mkdtempSync(path.join(tmpdir(), 'release-readiness-'));
  const cli = workspaces.find((w) => w.name === 'opena2a-cli');
  const manifestFile = cli ? path.join(REPO_ROOT, cli.dir, 'dist', 'manifest.json') : null;
  const found = manifestFile && existsSync(manifestFile) ? readFileSync(manifestFile) : null;
  try {
    if (cli) {
      execFileSync(
        process.execPath,
        [GENERATE_MANIFEST, '--version', ref ?? `cli-v${cli.version}`, '--dist', path.join(REPO_ROOT, cli.dir, 'dist'), '--quiet'],
        { encoding: 'utf8' }
      );
    }
    execFileSync('npm', ['pack', '--ignore-scripts', '--pack-destination', out, ...workspaces.map((w) => `--workspace=${w.dir}`)], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 64 * 1024 * 1024,
    });
  } finally {
    if (manifestFile) {
      if (found === null) rmSync(manifestFile, { force: true });
      else writeFileSync(manifestFile, found);
    }
  }

  const subjects = workspaces.filter((w) => only.length === 0 || only.includes(w.name));
  const results = new Array(subjects.length);
  let next = 0;
  const worker = async () => {
    while (next < subjects.length) {
      const index = next;
      next += 1;
      const w = subjects[index];
      const tarball = path.join(out, tarballName(w.name, w.version));
      if (!existsSync(tarball)) {
        results[index] = { ...w, served: null, census: {}, status: null, output: `npm pack produced no ${path.basename(tarball)}` };
        continue;
      }
      const [served, review] = await Promise.all([
        servedByNpm(w.name, w.version),
        runAsync(process.execPath, [REVIEW, '--tarball', tarball, '--advisory-states', 'published'], {
          cwd: REPO_ROOT,
          timeout: 900_000,
          env: { ...process.env },
        }),
      ]);
      const output = `${review.stdout}\n${review.stderr}`;
      results[index] = { ...w, served, census: parseCensus(output), status: review.status, output };
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, subjects.length) }, worker));

  let blocked = 0;
  for (const r of results) {
    console.log(renderLine(r));
    const failed = REVIEW_CHECKS.filter((c) => verdictOf(r.census, c) === 'fail');
    const unmeasured = REVIEW_CHECKS.filter((c) => verdictOf(r.census, c) === NOT_MEASURED);
    if (failed.length > 0 || unmeasured.length > 0 || r.served === null) blocked += 1;
    if (details && (failed.length > 0 || unmeasured.length > 0)) {
      // The review's own text for the checks that did not pass, and no other.
      const sections = r.output.split(/\n(?=\s*check )/);
      for (const check of [...failed, ...unmeasured]) {
        const section = sections.find((s) => s.trimStart().startsWith(`check ${check}:`));
        for (const l of (section ?? `  check ${check}: the review did not name it`).split('\n')) {
          if (l.trim() && !l.startsWith('census: ') && !l.startsWith('release-artifact-review: ')) console.log(`    ${l.trimEnd()}`);
        }
      }
    }
  }
  console.log(
    blocked === 0
      ? `release-readiness: ${results.length} tarball(s), every check passed or does not apply`
      : `release-readiness: ${blocked} of ${results.length} tarball(s) have a check that failed or was not measured; the review job fails on a failed check`
  );
  rmSync(out, { recursive: true, force: true });
  process.exitCode = blocked === 0 ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
