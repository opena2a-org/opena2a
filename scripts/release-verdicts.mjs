#!/usr/bin/env node
/**
 * One verdict per packed tarball, and the set a release run may publish.
 *
 * release.yml packs eleven workspaces in `build`, reviews every tarball in
 * `review` and publishes in `publish`. A failed review used to stop all
 * eleven. With this script it stops the tarball it is about and every tarball
 * that would ship that one inside itself, and nothing else.
 *
 * Two halves, two jobs:
 *
 *   record   (the `review` job) turns "the review of <file> exited <code>"
 *            into the verdict list, `review-verdicts.json`. A tarball is
 *            cleared only when its own review exited 0 AND every first-party
 *            package it pins to a version packed in this run is cleared too,
 *            to the end of the chain. The pins are read from the package.json
 *            inside each tarball, not from the working tree.
 *
 *   plan     (the `publish` job) reads the build job's manifest and the
 *            verdict list and writes the plan: which manifest entries are
 *            published, which are held back and why.
 *
 * The trust anchor does not move. Every file name, package name, version and
 * digest in the plan is an entry of `pack-manifest.json`, which `publish` has
 * already checked against the digest only the build job can state. The
 * verdict list comes from a job that runs dependency code, so it is treated
 * as a list of objections: it can take a manifest entry out of the plan and
 * can never put anything in. Whatever is wrong with it (it is missing, is not
 * JSON, has another shape, is not the list the review job stated the digest
 * of, was made for another manifest, names a file the manifest does not
 * hold, speaks of other bytes than the manifest's, leaves a manifest entry
 * without a verdict, or states a `cleared` that does not follow from its own
 * exit codes and pins), the plan publishes NOTHING. There is no partial
 * trust in a list that is wrong somewhere.
 *
 * This file runs in the job that holds the publish identity, where there is
 * no checkout and no node_modules: `build` copies it into the artifact and
 * states its digest before it runs any dependency code. So it imports
 * nothing but Node's own modules, and a test holds it to that.
 *
 * Usage:
 *   node release-verdicts.mjs record  --manifest <pack-manifest.json> --results <tsv>
 *                                     --tarballs <dir> [--logs <dir>] --out <review-verdicts.json>
 *   node release-verdicts.mjs plan    --manifest <pack-manifest.json> --verdicts <review-verdicts.json>
 *                                     --review-result <needs.review.result>
 *                                     --verdicts-sha256 <needs.review.outputs.verdicts_sha256>
 *                                     --out <publish-plan.json>
 *   node release-verdicts.mjs list    --plan <publish-plan.json> --manifest <pack-manifest.json>
 *   node release-verdicts.mjs summary --plan <publish-plan.json> [--published <tsv>] [--skipped <tsv>]
 *   node release-verdicts.mjs gate    --plan <publish-plan.json>
 *
 * Exit: `record` 0 when the list is written, 1 when it cannot be (then there
 * is no list, and `plan` publishes nothing). `plan` 0 when a plan is written
 * that may publish, 1 when it refuses (the plan is still written, with every
 * entry held back, for the summary). `list` 1 when the plan holds an entry
 * the manifest does not. `gate` 1 when anything is held back. 2: usage.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** The version of the verdict list's shape. */
export const VERDICTS_SCHEMA = 1;

/** The name of the verdict list, as the artifact carries it. */
export const VERDICTS_FILE = 'review-verdicts.json';

/** A tarball name as the build job's manifest step admits it. */
const FILE_RE = /^[a-zA-Z0-9@._-]+\.tgz$/;
const SHA_RE = /^[0-9a-f]{64}$/;
/** One failing check as the review's census line states it: `credential-scan=fail`. */
const FAILING_RE = /^[a-z0-9-]{1,64}=(fail|precondition)$/;
/** An exact version: no range, no tag, no protocol. */
const EXACT_VERSION_RE = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/;
/** The fields npm installs from. devDependencies never ship. */
const DEPENDENCY_FIELDS = ['dependencies', 'optionalDependencies', 'peerDependencies'];
/** `needs.review.result` values of a review job that ran to an end of its own. */
const FINISHED_RESULTS = ['success', 'failure'];

const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * A value from the verdict list, made safe to print in the job that holds the
 * publish identity: a short run of name characters and nothing else, so it
 * cannot carry a workflow command or markup into the log or the summary.
 */
const printable = (v) => String(v).replace(/[^a-zA-Z0-9@._=-]/g, '?').slice(0, 80);

/** A reason to publish nothing. */
class Refusal extends Error {}
const refuse = (reason) => {
  throw new Refusal(reason);
};

/** The entries of the build job's manifest, or a refusal. */
export function readManifest(manifestText) {
  let manifest;
  try {
    manifest = JSON.parse(manifestText);
  } catch {
    refuse('the pack manifest is not JSON');
  }
  if (!isObject(manifest) || !Array.isArray(manifest.entries) || manifest.entries.length === 0) {
    refuse('the pack manifest has no entries');
  }
  const files = new Set();
  const names = new Set();
  return manifest.entries.map((e) => {
    if (!isObject(e) || typeof e.pkg !== 'string' || typeof e.version !== 'string') refuse('a pack manifest entry has no package name or version');
    if (typeof e.file !== 'string' || !FILE_RE.test(e.file)) refuse('a pack manifest entry has a bad file name');
    if (typeof e.sha256 !== 'string' || !SHA_RE.test(e.sha256)) refuse(`the pack manifest has no digest for ${e.file}`);
    if (files.has(e.file) || names.has(e.pkg)) refuse(`the pack manifest lists ${e.file} twice`);
    files.add(e.file);
    names.add(e.pkg);
    return { pkg: e.pkg, version: e.version, file: e.file, sha256: e.sha256 };
  });
}

/**
 * The files that stay cleared: review exit 0, and every tarball it depends on
 * cleared too. A fixed point, so a chain of any length and a cycle both end.
 */
export function clearedFiles(verdicts) {
  const cleared = new Set(verdicts.filter((v) => v.reviewExit === 0).map((v) => v.file));
  for (let changed = true; changed; ) {
    changed = false;
    for (const v of verdicts) {
      if (cleared.has(v.file) && v.dependsOn.some((dep) => !cleared.has(dep))) {
        cleared.delete(v.file);
        changed = true;
      }
    }
  }
  return cleared;
}

/**
 * The first-party tarballs of this run a package.json would install: every
 * dependency that names a package packed in this run, unless it is pinned to
 * an exact version OTHER than the packed one (then npm serves it from an
 * earlier release and the packed tarball is not what ships). A range, a tag
 * or anything else that is not an exact version counts as a pin on the
 * packed version: holding back one tarball too many is the cheap mistake.
 */
export function packedDependencies(packageJson, entries) {
  const byName = new Map(entries.map((e) => [e.pkg, e]));
  const files = new Set();
  for (const field of DEPENDENCY_FIELDS) {
    const deps = packageJson[field];
    if (deps === undefined) continue;
    if (!isObject(deps)) throw new Error(`${field} is not an object`);
    for (const [name, spec] of Object.entries(deps)) {
      const packed = byName.get(name);
      if (!packed || name === packageJson.name) continue;
      if (typeof spec === 'string' && EXACT_VERSION_RE.test(spec) && spec !== packed.version) continue;
      files.add(packed.file);
    }
  }
  return entries.filter((e) => files.has(e.file)).map((e) => e.file);
}

/** The checks a review log's census line states as not passed: `["credential-scan=fail"]`. */
export function failingChecks(log) {
  const census = String(log ?? '')
    .split('\n')
    .filter((line) => line.startsWith('census: '))
    .at(-1);
  if (!census) return [];
  return census
    .slice('census: '.length)
    .trim()
    .split(/\s+/)
    .filter((token) => FAILING_RE.test(token));
}

/**
 * The verdict list (the review job's half). `results` maps a file to the exit
 * code of its review, `packageJsons` to the package.json inside the tarball,
 * `digests` to the SHA-256 of the bytes reviewed, `logs` to the review's
 * output. Throws when a manifest entry has no result: a review that did not
 * reach every tarball states no verdicts at all.
 */
export function recordVerdicts({ manifestText, results, packageJsons, digests, logs = new Map() }) {
  const entries = readManifest(manifestText);
  for (const file of results.keys()) {
    if (!entries.some((e) => e.file === file)) throw new Error(`a review result names ${printable(file)}, which the manifest does not hold`);
  }
  const verdicts = entries.map((e) => {
    const reviewExit = results.get(e.file);
    if (!Number.isInteger(reviewExit) || reviewExit < 0 || reviewExit > 255) throw new Error(`no review result for ${e.file}`);
    const pj = packageJsons.get(e.file);
    if (!isObject(pj)) throw new Error(`no package.json read from ${e.file}`);
    if (pj.name !== e.pkg || pj.version !== e.version) throw new Error(`${e.file} holds ${printable(pj.name)}@${printable(pj.version)}, the manifest says ${e.pkg}@${e.version}`);
    const digest = digests.get(e.file);
    if (typeof digest !== 'string' || !SHA_RE.test(digest)) throw new Error(`no digest for ${e.file}`);
    return {
      file: e.file,
      sha256: digest,
      reviewExit,
      failing: reviewExit === 0 ? [] : failingChecks(logs.get(e.file)),
      dependsOn: packedDependencies(pj, entries),
    };
  });
  const cleared = clearedFiles(verdicts);
  return {
    schema: VERDICTS_SCHEMA,
    manifestSha256: sha256(manifestText),
    verdicts: verdicts.map((v) => ({ ...v, cleared: cleared.has(v.file) })),
  };
}

/** The bytes of the verdict list for a verdict object. */
export const serializeVerdicts = (verdicts) => `${JSON.stringify(verdicts, null, 2)}\n`;

/** The verdicts of a list, by file, or a refusal. Every check here is on the list alone or against the manifest. */
function readVerdicts(verdictsText, manifestText, entries) {
  let list;
  try {
    list = JSON.parse(verdictsText);
  } catch {
    refuse('the verdict list is not JSON');
  }
  if (!isObject(list) || list.schema !== VERDICTS_SCHEMA || !Array.isArray(list.verdicts)) refuse('the verdict list does not have the shape the review job writes');
  if (list.manifestSha256 !== sha256(manifestText)) refuse('the verdict list was made for another pack manifest'); // guard:manifest-binding
  const inManifest = new Map(entries.map((e) => [e.file, e]));
  const byFile = new Map();
  for (const v of list.verdicts) {
    if (!isObject(v) || typeof v.file !== 'string') refuse('a verdict names no file');
    if (!inManifest.has(v.file)) refuse(`the verdict list names ${printable(v.file)}, which the pack manifest does not hold`); // guard:file-in-manifest
    if (byFile.has(v.file)) refuse(`the verdict list has two verdicts for ${v.file}`); // guard:one-verdict-per-file
    if (v.sha256 !== inManifest.get(v.file).sha256) refuse(`the verdict for ${v.file} is about other bytes than the pack manifest lists`); // guard:verdict-digest
    if (!Number.isInteger(v.reviewExit) || v.reviewExit < 0 || v.reviewExit > 255) refuse(`the verdict for ${v.file} has no review exit code`); // guard:verdict-shape-exit
    if (typeof v.cleared !== 'boolean') refuse(`the verdict for ${v.file} does not say whether it is cleared`); // guard:verdict-shape-cleared
    if (!Array.isArray(v.failing) || !v.failing.every((f) => typeof f === 'string' && FAILING_RE.test(f))) refuse(`the verdict for ${v.file} lists failing checks in another form`);
    if (!Array.isArray(v.dependsOn) || !v.dependsOn.every((d) => typeof d === 'string' && inManifest.has(d))) refuse(`the verdict for ${v.file} depends on a file the pack manifest does not hold`);
    byFile.set(v.file, { file: v.file, reviewExit: v.reviewExit, cleared: v.cleared, failing: [...v.failing], dependsOn: [...v.dependsOn] });
  }
  for (const e of entries) {
    if (!byFile.has(e.file)) refuse(`the verdict list has no verdict for ${e.file}`); // guard:every-entry-has-a-verdict
  }
  return byFile;
}

/**
 * The plan (the publish job's half): one line per manifest entry, in manifest
 * order, each `publish` or `held`. `verdictsText` is null when the list could
 * not be read. Never throws: whatever goes wrong is a refusal, and a refused
 * plan holds every entry back.
 */
export function decide({ manifestText, verdictsText, reviewResult, expectVerdictsSha256 }) {
  let entries = [];
  try {
    entries = readManifest(manifestText);
    if (!FINISHED_RESULTS.includes(reviewResult)) refuse(`the review job did not finish (its result is ${printable(reviewResult)})`); // guard:review-finished
    if (typeof verdictsText !== 'string') refuse('there is no verdict list to read'); // guard:verdicts-present
    if (typeof expectVerdictsSha256 !== 'string' || !SHA_RE.test(expectVerdictsSha256)) refuse('the review job stated no digest for its verdict list, so it did not finish'); // guard:review-stated-a-digest
    if (sha256(verdictsText) !== expectVerdictsSha256) refuse('the verdict list is not the one the review job stated the digest of'); // guard:verdicts-digest
    const byFile = readVerdicts(verdictsText, manifestText, entries);
    const verdicts = entries.map((e) => byFile.get(e.file));
    const cleared = clearedFiles(verdicts);
    for (const v of verdicts) {
      if (v.cleared !== cleared.has(v.file)) refuse(`the verdict for ${v.file} says cleared=${v.cleared}, which its exit code and its pins do not give`); // guard:cleared-follows
    }
    const byEntryFile = new Map(entries.map((e) => [e.file, e]));
    const packages = entries.map((e) => {
      const v = byFile.get(e.file);
      if (v.cleared && cleared.has(e.file)) return { ...e, decision: 'publish', reason: null };
      const reasons = [];
      if (v.reviewExit !== 0) {
        reasons.push(v.failing.length > 0 ? `its review failed (${v.failing.join(', ')})` : `its review exited ${v.reviewExit} and named no failing check`);
      }
      for (const dep of v.dependsOn.filter((d) => !cleared.has(d))) {
        const d = byEntryFile.get(dep);
        reasons.push(`it pins ${d.pkg} ${d.version}, which is held back`);
      }
      return { ...e, decision: 'held', reason: reasons.join('; ') };
    });
    return { refused: null, packages };
  } catch (err) {
    const refused = err instanceof Refusal ? err.message : `the plan could not be made (${printable(err?.message ?? err)})`;
    return { refused, packages: entries.map((e) => ({ ...e, decision: 'held', reason: 'nothing is published in this run' })) };
  }
}

/** The manifest entries a plan publishes. */
export const publishSet = (plan) => plan.packages.filter((p) => p.decision === 'publish').map(({ pkg, version, file, sha256: digest }) => ({ pkg, version, file, sha256: digest }));

/**
 * The entries of a plan read back from disk that are published, each checked
 * to be an entry of the manifest, field for field. Throws on one that is not.
 */
export function publishLines(plan, manifestText) {
  const entries = readManifest(manifestText);
  if (!isObject(plan) || !Array.isArray(plan.packages)) throw new Error('the plan has no packages');
  if (plan.refused !== null) return [];
  return plan.packages
    .filter((p) => p.decision === 'publish')
    .map((p) => {
      const e = entries.find((x) => x.file === p.file && x.pkg === p.pkg && x.version === p.version && x.sha256 === p.sha256);
      if (!e) throw new Error(`the plan holds ${printable(p.file)}, which the pack manifest does not`);
      return e;
    });
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

/**
 * The run summary, in Markdown. `published` and `skipped` are the
 * `name@version` strings the publish step wrote as it went, so a step that
 * stopped half way still says how far it came.
 */
export function renderSummary({ plan, published = [], skipped = [] }) {
  const held = plan.packages.filter((p) => p.decision === 'held');
  const total = plan.packages.length;
  const lines = [];
  if (plan.refused !== null) {
    lines.push('## Release: nothing published', '', `Nothing is published in this run: ${plan.refused}.`);
  } else if (held.length === 0) {
    lines.push(`## Release: all ${plural(total, 'package', 'packages')} cleared`);
  } else {
    lines.push(`## Release: ${total - held.length} of ${plural(total, 'package', 'packages')} cleared, ${held.length} held back`);
  }
  lines.push('', '| Package | Version | Outcome |', '| --- | --- | --- |');
  for (const p of plan.packages) {
    const id = `${p.pkg}@${p.version}`;
    let outcome;
    if (p.decision === 'held') outcome = `held back: ${p.reason}`;
    else if (published.includes(id)) outcome = 'published';
    else if (skipped.includes(id)) outcome = 'skipped (npm already serves it)';
    else outcome = 'cleared, not published: the publish step stopped before it';
    lines.push(`| ${p.pkg} | ${p.version} | ${outcome} |`);
  }
  lines.push('');
  if (plan.refused !== null) {
    lines.push('The run ends red. GitHub release: not created, because nothing was published.');
  } else if (held.length === 0) {
    lines.push('GitHub release: the `github-release` job creates it once the provenance check of this job has passed.');
  } else {
    lines.push(
      `The run ends red because ${plural(held.length, 'package was', 'packages were')} held back. The cleared packages are published or skipped as listed.`,
      '',
      `GitHub release: not created. The \`github-release\` job runs only when every package is cleared, and ${held.length} of ${total} ${held.length === 1 ? 'was' : 'were'} held back.`,
    );
  }
  return `${lines.join('\n')}\n`;
}

// ---------------------------------------------------------------------------
// Command line.
// ---------------------------------------------------------------------------

const readOrNull = (file) => {
  try {
    return readFileSync(file, 'utf8');
  } catch {
    return null;
  }
};

/** `name@version` for every `name<TAB>version` line of a file; none when it is absent. */
const idsOf = (file) =>
  (file ? readOrNull(file) ?? '' : '')
    .split('\n')
    .filter((line) => line.includes('\t'))
    .map((line) => line.split('\t').slice(0, 2).join('@'));

function options(argv, known) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i].replace(/^--/, '');
    if (!argv[i].startsWith('--') || !known.includes(name) || argv[i + 1] === undefined) return null;
    out[name] = argv[i + 1];
  }
  return out;
}

function main(argv) {
  const [command, ...rest] = argv;
  const usage = () => {
    console.error('usage: node release-verdicts.mjs record|plan|list|summary|gate ... (see the head of the file)');
    return 2;
  };

  if (command === 'record') {
    const o = options(rest, ['manifest', 'results', 'tarballs', 'logs', 'out']);
    if (!o || !o.manifest || !o.results || !o.tarballs || !o.out) return usage();
    try {
      const manifestText = readFileSync(o.manifest, 'utf8');
      const results = new Map();
      for (const line of readFileSync(o.results, 'utf8').split('\n')) {
        if (line === '') continue;
        const [file, code, ...more] = line.split('\t');
        if (more.length > 0 || !/^\d{1,3}$/.test(code ?? '') || results.has(file)) throw new Error(`a review result line cannot be read: ${printable(line)}`);
        results.set(file, Number(code));
      }
      const packageJsons = new Map();
      const digests = new Map();
      const logs = new Map();
      for (const e of readManifest(manifestText)) {
        const tarball = path.join(o.tarballs, e.file);
        digests.set(e.file, sha256(readFileSync(tarball)));
        packageJsons.set(e.file, JSON.parse(execFileSync('tar', ['-xOzf', tarball, 'package/package.json'], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })));
        if (o.logs) logs.set(e.file, readOrNull(path.join(o.logs, `${e.file}.log`)) ?? '');
      }
      const list = recordVerdicts({ manifestText, results, packageJsons, digests, logs });
      writeFileSync(o.out, serializeVerdicts(list));
      for (const v of list.verdicts) console.log(`${v.cleared ? 'cleared  ' : 'held back'}  ${v.file}  (review exit ${v.reviewExit})`);
      return 0;
    } catch (err) {
      console.error(`release-verdicts: no verdict list written: ${err.message}`);
      return 1;
    }
  }

  if (command === 'plan') {
    const o = options(rest, ['manifest', 'verdicts', 'review-result', 'verdicts-sha256', 'out']);
    if (!o || !o.manifest || !o.verdicts || !o.out) return usage();
    const plan = decide({
      manifestText: readOrNull(o.manifest) ?? '',
      verdictsText: readOrNull(o.verdicts),
      reviewResult: o['review-result'],
      expectVerdictsSha256: o['verdicts-sha256'],
    });
    writeFileSync(o.out, `${JSON.stringify(plan, null, 2)}\n`);
    if (plan.refused !== null) {
      console.log(`::error::Nothing is published: ${plan.refused}.`);
      return 1;
    }
    for (const p of plan.packages) console.log(p.decision === 'publish' ? `publish    ${p.pkg}@${p.version}` : `held back  ${p.pkg}@${p.version}: ${p.reason}`);
    return 0;
  }

  if (command === 'list') {
    const o = options(rest, ['plan', 'manifest']);
    if (!o || !o.plan || !o.manifest) return usage();
    try {
      const lines = publishLines(JSON.parse(readFileSync(o.plan, 'utf8')), readFileSync(o.manifest, 'utf8'));
      for (const e of lines) console.log([e.pkg, e.version, e.file].join('\t'));
      return 0;
    } catch (err) {
      console.error(`release-verdicts: ${err.message}`);
      return 1;
    }
  }

  if (command === 'summary' || command === 'gate') {
    const o = options(rest, command === 'summary' ? ['plan', 'published', 'skipped'] : ['plan']);
    if (!o || !o.plan) return usage();
    let plan;
    try {
      plan = JSON.parse(readFileSync(o.plan, 'utf8'));
      if (!isObject(plan) || !Array.isArray(plan.packages)) throw new Error('no packages');
    } catch {
      console.log('::error::There is no publish plan to read, so nothing was published.');
      return 1;
    }
    if (command === 'summary') {
      process.stdout.write(renderSummary({ plan, published: idsOf(o.published), skipped: idsOf(o.skipped) }));
      return 0;
    }
    const held = plan.packages.filter((p) => p.decision !== 'publish');
    if (plan.refused !== null || plan.packages.length === 0) {
      console.log('::error::Nothing was published in this run.');
      return 1;
    }
    if (held.length > 0) {
      console.log(`::error::${plural(held.length, 'package was', 'packages were')} held back: ${held.map((p) => `${p.pkg}@${p.version}`).join(', ')}. The GitHub release is not created.`);
      return 1;
    }
    console.log(`All ${plural(plan.packages.length, 'package', 'packages')} cleared.`);
    return 0;
  }

  return usage();
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
