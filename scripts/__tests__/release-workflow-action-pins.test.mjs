/**
 * Actions in the release workflow are pinned by commit.
 *
 * A tag on an action can be moved to other code after it was read. A commit
 * cannot. `.github/workflows/release.yml` has a job that holds the publish
 * identity (`id-token: write`) and a job that can write to the repository
 * (`contents: write`), so an action that runs in either must be named by a
 * 40-character commit SHA, with the tag it was read from in a trailing
 * comment: `uses: owner/name@<sha> # v4`.
 *
 * The first tests hold the reader below to a small workflow written here, so
 * a pass on the real file cannot come from a reader that finds nothing. The
 * rest read release.yml as it is written.
 *
 * A job holds a scope when its own `permissions:` grants it. A job with no
 * block of its own takes the workflow's. A job with no block at either level
 * takes the repository default, which can be write, so it counts as holding
 * one.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const RELEASE_WORKFLOW = path.join(REPO_ROOT, '.github', 'workflows', 'release.yml');

const PINNED = /^[^@\s]+@[0-9a-f]{40}$/;
const TAG_COMMENT = /^# v\d+(\.\d+)*$/;

const indentOf = (line) => line.length - line.trimStart().length;

/** A `permissions:` value written on one line, or null for a block that follows. */
function inlinePermissions(value) {
  if (value === '') return null;
  if (value === '{}') return {};
  if (value === 'write-all' || value === 'read-all') return { '*': value.slice(0, -4) };
  const m = /^\{(.*)\}$/.exec(value);
  assert.ok(m, `a permissions value this reader knows: ${value}`);
  const scopes = {};
  for (const pair of m[1].split(',')) {
    const [k, v] = pair.split(':').map((s) => s.trim());
    scopes[k] = v;
  }
  return scopes;
}

/**
 * The jobs of a workflow: each with its id, its effective permissions (null
 * when none is declared at either level) and every `uses:` it carries, with
 * the line number, the reference and the trailing comment. Comment lines and
 * the bodies of block scalars (`run: |`) are not read.
 */
function readJobs(text) {
  const lines = text.split('\n');
  let workflowPermissions = null;
  const jobs = [];
  let inJobs = false;
  let job = null;
  let scopesInto = null; // { scopes, indent } while a permissions block is read
  let skipDeeperThan = -1; // indentation of the key that opened a block scalar

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (raw.trim() === '') continue;
    const indent = indentOf(raw);
    if (skipDeeperThan >= 0) {
      if (indent > skipDeeperThan) continue;
      skipDeeperThan = -1;
    }
    if (raw.trimStart().startsWith('#')) continue;
    const hash = raw.search(/\s#/);
    const code = (hash >= 0 ? raw.slice(0, hash) : raw).trimEnd();
    const comment = hash >= 0 ? raw.slice(hash).trim() : '';
    if (/:\s*[|>][+-]?\d*$/.test(code)) skipDeeperThan = indent;

    if (scopesInto) {
      const m = /^\s*([\w-]+):\s*(\S+)$/.exec(code);
      if (indent > scopesInto.indent && m) {
        scopesInto.scopes[m[1]] = m[2];
        continue;
      }
      scopesInto = null;
    }

    if (indent === 0) {
      inJobs = /^jobs:$/.test(code);
      job = null;
      const m = /^permissions:\s*(.*)$/.exec(code);
      if (m) {
        workflowPermissions = inlinePermissions(m[1]);
        if (workflowPermissions === null) {
          workflowPermissions = {};
          scopesInto = { scopes: workflowPermissions, indent };
        }
      }
      continue;
    }
    if (!inJobs) continue;

    if (indent === 2) {
      const m = /^ {2}([\w-]+):$/.exec(code);
      assert.ok(m, `line ${i + 1} opens a job: ${raw}`);
      job = { id: m[1], own: undefined, uses: [] };
      jobs.push(job);
      continue;
    }
    if (!job) continue;

    const perm = indent === 4 ? /^ {4}permissions:\s*(.*)$/.exec(code) : null;
    if (perm) {
      job.own = inlinePermissions(perm[1]);
      if (job.own === null) {
        job.own = {};
        scopesInto = { scopes: job.own, indent };
      }
      continue;
    }
    const uses = /^\s*(?:- )?uses:\s*(\S+)$/.exec(code);
    if (uses) job.uses.push({ line: i + 1, ref: uses[1].replace(/^['"]|['"]$/g, ''), comment });
  }

  return jobs.map((j) => ({
    id: j.id,
    permissions: j.own !== undefined ? j.own : workflowPermissions,
    uses: j.uses,
  }));
}

/** Why a job counts as holding `id-token` or a write scope, or null when it holds neither. */
function heldScope(job) {
  if (job.permissions === null) return 'no permissions block, so the repository default';
  const held = Object.entries(job.permissions)
    .filter(([, level]) => level === 'write')
    .map(([scope]) => (scope === '*' ? 'write-all' : `${scope}: write`));
  return held.length ? held.join(', ') : null;
}

/** A reference to an action in this repository carries no ref to pin. */
const isLocal = (ref) => ref.startsWith('./');

/** One line for each `uses:` that is not pinned by a commit, in the jobs given. */
function unpinned(jobs) {
  const out = [];
  for (const job of jobs) {
    for (const u of job.uses) {
      if (isLocal(u.ref) || PINNED.test(u.ref)) continue;
      out.push(`line ${u.line}, job ${job.id}: ${u.ref}`);
    }
  }
  return out;
}

// --- The reader, held to a workflow written here ---------------------------------

const SHA_A = 'a'.repeat(40);

const SAMPLE = `name: Sample
# permissions: write-all   (a comment, not a grant)
permissions:
  contents: read
  pull-requests: write

jobs:
  inherits-write:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Named step
        uses: owner/tool@${SHA_A} # v2
  read-only:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - run: |
          echo "      - uses: owner/printed@v1"
  holds-identity:
    permissions:
      id-token: write   # the publish identity
    steps:
      - uses: actions/setup-node@v4
      - uses: owner/tool@main
      - uses: ./.github/actions/local
      - uses: owner/short@${SHA_A.slice(0, 12)}
  holds-nothing:
    permissions: {}
    steps:
      - uses: owner/tool@v3
  calls-a-workflow:
    permissions:
      contents: write
    uses: owner/repo/.github/workflows/build.yml@v1
`;

test('the reader finds each job, the scopes it holds and the actions it uses', () => {
  const jobs = readJobs(SAMPLE);
  assert.deepEqual(
    jobs.map((j) => [j.id, heldScope(j), j.uses.map((u) => u.ref)]),
    [
      ['inherits-write', 'pull-requests: write', ['actions/checkout@v4', `owner/tool@${SHA_A}`]],
      ['read-only', null, ['actions/checkout@v4']],
      [
        'holds-identity',
        'id-token: write',
        ['actions/setup-node@v4', 'owner/tool@main', './.github/actions/local', `owner/short@${SHA_A.slice(0, 12)}`],
      ],
      ['holds-nothing', null, ['owner/tool@v3']],
      ['calls-a-workflow', 'contents: write', ['owner/repo/.github/workflows/build.yml@v1']],
    ],
  );
  assert.equal(jobs[0].uses[1].comment, '# v2', 'the trailing comment is read');
});

test('a job with no permissions block at either level counts as holding a write scope', () => {
  const jobs = readJobs('jobs:\n  bare:\n    steps:\n      - uses: actions/checkout@v4\n');
  assert.equal(heldScope(jobs[0]), 'no permissions block, so the repository default');
  assert.deepEqual(unpinned(jobs.filter(heldScope)), ['line 4, job bare: actions/checkout@v4']);
  for (const all of ['write-all', '{ contents: write }']) {
    const granted = readJobs(`permissions: ${all}\njobs:\n  bare:\n    steps:\n      - uses: actions/checkout@v4\n`);
    assert.ok(heldScope(granted[0]), `permissions: ${all} is a write scope`);
  }
  const readAll = readJobs('permissions: read-all\njobs:\n  bare:\n    steps:\n      - uses: actions/checkout@v4\n');
  assert.equal(heldScope(readAll[0]), null, 'read-all is no write scope');
});

test('every action used by tag, branch or short SHA in a job that holds id-token or a write scope is named', () => {
  const holders = readJobs(SAMPLE).filter(heldScope);
  assert.deepEqual(unpinned(holders), [
    'line 11, job inherits-write: actions/checkout@v4',
    'line 26, job holds-identity: actions/setup-node@v4',
    'line 27, job holds-identity: owner/tool@main',
    `line 29, job holds-identity: owner/short@${SHA_A.slice(0, 12)}`,
    'line 37, job calls-a-workflow: owner/repo/.github/workflows/build.yml@v1',
  ]);
});

// --- release.yml as it is written ------------------------------------------------

const RELEASE_JOBS = readJobs(readFileSync(RELEASE_WORKFLOW, 'utf8'));

test('release.yml has a job that holds id-token and a job that holds a write scope, and both use actions', () => {
  const holders = RELEASE_JOBS.filter(heldScope);
  assert.ok(
    holders.some((j) => 'id-token' in j.permissions),
    'a job holds id-token: write',
  );
  assert.ok(
    holders.some((j) => j.permissions.contents === 'write'),
    'a job holds contents: write',
  );
  for (const job of holders) {
    assert.ok(job.uses.length > 0, `job ${job.id} (${heldScope(job)}) uses at least one action`);
  }
});

test('release.yml: every uses: in a job that holds id-token or a write scope is pinned by a 40-character commit SHA', () => {
  assert.deepEqual(unpinned(RELEASE_JOBS.filter(heldScope)), [], 'actions not pinned by commit');
});

test('release.yml: no uses: line in any job is pinned by a tag', () => {
  const all = RELEASE_JOBS.flatMap((j) => j.uses);
  assert.ok(all.length > 0, 'the workflow uses actions');
  assert.deepEqual(unpinned(RELEASE_JOBS), [], 'actions not pinned by commit');
});

test('release.yml: every pinned action carries the tag it was read from in a trailing comment', () => {
  const missing = [];
  for (const job of RELEASE_JOBS) {
    for (const u of job.uses) {
      if (isLocal(u.ref) || TAG_COMMENT.test(u.comment)) continue;
      missing.push(`line ${u.line}, job ${job.id}: ${u.ref} ${u.comment}`.trimEnd());
    }
  }
  assert.deepEqual(missing, [], 'uses: lines with no "# vN" comment');
});
