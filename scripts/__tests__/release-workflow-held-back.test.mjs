/**
 * release.yml publishes the tarballs whose review cleared them and holds the
 * others back. These tests read the workflow as it is written and hold the
 * properties that keep that safe:
 *
 *  - `publish` needs `build`, and checks the manifest against the digest the
 *    build job stated before it reads anything from it;
 *  - `publish` checks nothing out and installs nothing;
 *  - a file name reaches `npm publish` only from the manifest: through the
 *    plan scripts/release-verdicts.mjs makes from it, and never from the
 *    verdict list, a glob or a directory listing;
 *  - no `continue-on-error` anywhere in the file, and no `if:` but the two
 *    that let a red review hand over its verdicts.
 *
 * The rules are one function over the workflow's text. The last test runs it
 * on copies of the file with one fault planted in each and requires it to
 * name the fault, so a pass on the real file is not a reader that finds
 * nothing.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const WORKFLOW = readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'release.yml'), 'utf8');

const PUBLISH_IF = "if: ${{ !cancelled() && needs.build.result == 'success' && (needs.review.result == 'success' || needs.review.result == 'failure') }}";
const UPLOAD_IF = "if: ${{ !cancelled() && steps.review.outputs.verdicts_sha256 != '' }}";

/** The lines of a workflow that are not comments (YAML's or the shell's). */
const codeLines = (text) => text.split('\n').filter((line) => line.trim() !== '' && !line.trimStart().startsWith('#'));

/** The code lines of one job: from its `  <id>:` line to the next line at that depth. */
function jobLines(text, id) {
  const lines = codeLines(text);
  const start = lines.indexOf(`  ${id}:`);
  if (start === -1) return [];
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((line) => /^ {0,2}\S/.test(line));
  return end === -1 ? rest : rest.slice(0, end);
}

/** The steps of a job, each as its code lines joined. A step opens with `      - `. */
function jobSteps(text, id) {
  const lines = jobLines(text, id);
  const at = lines.indexOf('    steps:');
  const steps = [];
  for (const line of at === -1 ? [] : lines.slice(at + 1)) {
    if (line.startsWith('      - ')) steps.push([line]);
    else if (steps.length > 0) steps.at(-1).push(line);
  }
  return steps.map((s) => s.join('\n'));
}

/** Everything the rules find wrong with a release workflow, one line each. */
function violations(text) {
  const out = [];
  const need = (ok, what) => {
    if (!ok) out.push(what);
  };
  const code = codeLines(text);
  const publish = jobLines(text, 'publish');
  const publishText = publish.join('\n');
  const steps = jobSteps(text, 'publish');
  const stepAt = (re) => steps.findIndex((s) => re.test(s));

  // No continue-on-error, and no conditions but the two that are meant.
  need(!code.some((line) => line.includes('continue-on-error')), 'a line carries continue-on-error');
  need(!code.some((line) => /\balways\(\)|\bfailure\(\)/.test(line)), 'a condition uses always() or failure()');
  const ifs = code.filter((line) => /^\s*(- )?if:/.test(line)).map((line) => line.trim());
  need(JSON.stringify(ifs) === JSON.stringify([UPLOAD_IF, PUBLISH_IF]), `the conditions of the file are not the two expected: ${JSON.stringify(ifs)}`);

  // publish needs build for the digest, and checks the manifest first.
  need(publish.includes('    needs: [build, review]'), 'publish does not need [build, review]');
  need(publish.includes(`    ${PUBLISH_IF}`), 'publish does not carry the condition that keeps a cancelled run, a failed build and a skipped review out');
  need(jobLines(text, 'build').includes('      manifest_sha256: ${{ steps.pack.outputs.manifest_sha256 }}'), 'build does not state manifest_sha256 from its pack step');
  const verifyManifest = stepAt(/EXPECT_MANIFEST_SHA: \$\{\{ needs\.build\.outputs\.manifest_sha256 \}\}[\s\S]*echo "\$\{EXPECT_MANIFEST_SHA\} {2}pack-manifest\.json" \| sha256sum -c -/);
  need(verifyManifest !== -1, 'publish does not check pack-manifest.json against needs.build.outputs.manifest_sha256');
  const verifyScript = stepAt(/EXPECT_VERDICT_SCRIPT_SHA: \$\{\{ needs\.build\.outputs\.verdict_script_sha256 \}\}[\s\S]*echo "\$\{EXPECT_VERDICT_SCRIPT_SHA\} {2}release-verdicts\.mjs" \| sha256sum -c -/);
  need(verifyScript !== -1, 'publish does not check release-verdicts.mjs against needs.build.outputs.verdict_script_sha256');
  need(/needs\.review\.outputs\.manifest_sha256|needs\.review\.outputs\.verdict_script_sha256/.test(publishText) === false, 'publish takes a build digest from review');

  // The order of the steps that matter: both checks, then the plan, then the publish, then the gate last.
  const decide = stepAt(/node release-verdicts\.mjs plan /);
  const publishStep = stepAt(/npm publish /);
  const provenance = stepAt(/dist\.attestations/);
  const gate = stepAt(/node release-verdicts\.mjs gate /);
  const firstRun = stepAt(/node release-verdicts\.mjs/);
  need(verifyManifest !== -1 && verifyScript !== -1 && verifyManifest < firstRun && verifyScript < firstRun, 'release-verdicts.mjs runs in publish before it and the manifest are checked');
  need(decide !== -1 && decide < publishStep && publishStep < provenance && provenance < gate, 'publish does not run plan, publish, provenance check and gate in that order');
  need(gate === steps.length - 1 && gate !== -1, 'the gate that turns the run red is not the last step of publish');
  need(steps.filter((s) => /npm publish /.test(s)).length === 1, 'publish does not have exactly one step that runs npm publish');

  // The plan is made from the manifest and the verdict list, with the review's result and digest.
  const decideText = steps[decide] ?? '';
  for (const piece of [
    'REVIEW_RESULT: ${{ needs.review.result }}',
    'EXPECT_VERDICTS_SHA: ${{ needs.review.outputs.verdicts_sha256 }}',
    '--manifest pack-manifest.json',
    '--verdicts "$RUNNER_TEMP/verdicts/review-verdicts.json"',
    '--review-result "$REVIEW_RESULT"',
    '--verdicts-sha256 "$EXPECT_VERDICTS_SHA"',
    'set -euo pipefail',
    'exit "$rc"',
  ]) {
    need(decideText.includes(piece), `the step that decides what is published lacks: ${piece}`);
  }
  need(jobLines(text, 'review').includes('      verdicts_sha256: ${{ steps.review.outputs.verdicts_sha256 }}'), 'review does not state verdicts_sha256 from its review step');

  // No checkout, no install, no dependency code.
  need(!/actions\/checkout|git clone|git fetch/.test(publishText), 'publish checks the repository out');
  need(!/\bnpm (ci|install|i|exec|run|x|rebuild|test)\b|\bnpx\b|\byarn\b|\bpnpm\b/.test(publishText), 'publish installs or runs package code');
  const uses = publish.filter((line) => /^\s*(- )?uses:/.test(line)).map((line) => line.trim().replace(/^- /, '').replace(/@.*/, ''));
  need(JSON.stringify(uses) === JSON.stringify(['uses: actions/setup-node', 'uses: actions/download-artifact', 'uses: actions/download-artifact']), `publish uses other actions than setup-node and download-artifact: ${JSON.stringify(uses)}`);
  need(/^ {4}permissions:\n {6}id-token: write/m.test(publishText) && !/contents:|actions:|packages:/.test(publishText), 'publish holds another scope than id-token: write');

  // A file name reaches npm publish only from the manifest.
  const publishRun = steps[publishStep] ?? '';
  need(publish.filter((line) => /npm publish /.test(line)).every((line) => /^\s*npm publish "\$file" --provenance --access public \\$/.test(line)), 'npm publish is given something other than "$file"');
  need(
    /node release-verdicts\.mjs list --plan "\$RUNNER_TEMP\/publish-plan\.json" --manifest pack-manifest\.json \\\n\s*\| while IFS=\$'\\t' read -r pkg version file; do/.test(publishRun),
    'the publish loop is not fed by `release-verdicts.mjs list` checked against pack-manifest.json',
  );
  need((publishRun.match(/\bread\b/g) ?? []).length === 1 && !/\bfor \w+ in\b/.test(publishRun), 'the publish step has a second loop or read');
  need(!/\*\.tgz|\bls\b|\bfind\b|\bxargs\b/.test(publishText), 'publish globs or lists files');
  need(
    publish.filter((line) => line.includes('review-verdicts')).every((line) => /^\s*(name: review-verdicts|--verdicts "\$RUNNER_TEMP\/verdicts\/review-verdicts\.json" \\)$/.test(line)),
    'the verdict list is read in publish by something other than the plan',
  );
  need(publish.filter((line) => /RUNNER_TEMP\/verdicts|runner\.temp \}\}\/verdicts/.test(line)).length === 2, 'the verdict folder is named outside the download and the plan');
  const parsed = publish.filter((line) => /readFileSync\(/.test(line));
  need(parsed.length > 0 && parsed.every((line) => line.includes('readFileSync("pack-manifest.json"')), 'inline code in publish reads a file other than pack-manifest.json');

  // The manifest step calls the one script.
  need(code.includes('        run: node scripts/generate-release-manifest.mjs'), 'the build job does not write the release manifest with scripts/generate-release-manifest.mjs');
  return out;
}

test('release.yml: publish needs build for the digest, has no checkout and no npm ci, and takes file names from the manifest only', () => {
  assert.ok(jobSteps(WORKFLOW, 'publish').length >= 9, 'the reader finds the steps of publish');
  assert.deepEqual(violations(WORKFLOW), []);
});

test('release.yml: no continue-on-error anywhere, and the only conditions are the two that hand a red review over', () => {
  const code = codeLines(WORKFLOW);
  assert.ok(code.length > 150);
  assert.deepEqual(code.filter((line) => line.includes('continue-on-error')), []);
  // The word does occur in the file, in comments that say it must not be used.
  assert.match(WORKFLOW, /no `continue-on-error`/);
  assert.deepEqual(
    code.filter((line) => /^\s*(- )?if:/.test(line)).map((line) => line.trim()),
    [UPLOAD_IF, PUBLISH_IF],
  );
});

test('release.yml: review still fails on any failed tarball, states its verdicts first, and github-release waits for a green publish', () => {
  const review = jobSteps(WORKFLOW, 'review');
  const step = review.find((s) => s.includes('scripts/release-artifact-review.mjs --tarball'));
  assert.ok(step);
  assert.match(step, /^ {6}- name: Review every tarball in the manifest\n {8}id: review\n/);
  // Exit code recorded per tarball, then the verdicts and their digest, then the red exit.
  const order = ['|| code=$?', '>> "$work/results.tsv"', 'rc=1', 'node scripts/release-verdicts.mjs record', 'verdicts_sha256=$(sha256sum "$work/review-verdicts.json"', 'exit "$rc"'].map((piece) => step.indexOf(piece));
  assert.ok(order.every((at) => at !== -1), JSON.stringify(order));
  assert.deepEqual([...order].sort((a, b) => a - b), order);
  assert.ok(step.trimEnd().endsWith('exit "$rc"'));
  const upload = review.at(-1);
  assert.match(upload, /name: review-verdicts\n\s+path: \$\{\{ runner\.temp \}\}\/review\/review-verdicts\.json\n\s+if-no-files-found: error/);
  assert.ok(upload.includes(UPLOAD_IF));
  assert.ok(jobLines(WORKFLOW, 'review').join('\n').includes('    permissions:\n      contents: read\n    outputs:'));

  const release = jobLines(WORKFLOW, 'github-release');
  assert.ok(release.includes('    needs: publish'));
  assert.deepEqual(release.filter((line) => /^\s*(- )?if:/.test(line)), []);

  // The build job hands the script over and states its digest before it installs anything.
  const build = jobSteps(WORKFLOW, 'build');
  const digest = build.findIndex((s) => s.includes('verdict_script_sha256=$(sha256sum scripts/release-verdicts.mjs'));
  const install = build.findIndex((s) => /npm ci/.test(s));
  const setupNode = build.findIndex((s) => s.includes('actions/setup-node'));
  assert.ok(digest !== -1 && digest < install && digest < setupNode, 'the digest of the verdict script is stated before setup-node and npm ci');
  assert.ok(build.some((s) => s.includes('cp scripts/release-verdicts.mjs "$out/release-verdicts.mjs"')));
  assert.ok(build.at(-1).includes('${{ runner.temp }}/dist/release-verdicts.mjs'));
});

test('planted faults: the rules name a checkout, an install, a continue-on-error, a second source of file names and a lost digest', () => {
  const plant = (from, to) => {
    assert.ok(WORKFLOW.includes(from), `release.yml still has: ${from}`);
    return WORKFLOW.replace(from, to);
  };
  /** The same, for a text that review carries too: only the copy in publish is changed. */
  const inPublish = (from, to) => {
    const at = WORKFLOW.indexOf('\n  publish:\n');
    assert.ok(at !== -1 && WORKFLOW.indexOf(from, at) !== -1, `publish still has: ${from}`);
    return WORKFLOW.slice(0, at) + WORKFLOW.slice(at).replace(from, to);
  };
  const publishFirstStep = "      - name: npm must be new enough for trusted publishing\n";
  const faults = [
    ['publish checks the repository out', plant(publishFirstStep, `      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4\n${publishFirstStep}`)],
    ['publish installs or runs package code', plant(publishFirstStep, `      - run: npm ci --ignore-scripts\n${publishFirstStep}`)],
    ['a line carries continue-on-error', plant(publishFirstStep, `${publishFirstStep}        continue-on-error: true\n`)],
    ['a condition uses always() or failure()', plant(PUBLISH_IF, 'if: ${{ always() }}')],
    ['publish does not need [build, review]', plant('    needs: [build, review]', '    needs: [review]')],
    ['publish does not check pack-manifest.json against needs.build.outputs.manifest_sha256', inPublish('EXPECT_MANIFEST_SHA: ${{ needs.build.outputs.manifest_sha256 }}', 'EXPECT_MANIFEST_SHA: ${{ needs.review.outputs.manifest_sha256 }}')],
    ['npm publish is given something other than "$file"', plant('npm publish "$file" --provenance', 'npm publish *.tgz --provenance')],
    ['the publish loop is not fed by `release-verdicts.mjs list` checked against pack-manifest.json', plant('node release-verdicts.mjs list --plan "$RUNNER_TEMP/publish-plan.json" --manifest pack-manifest.json \\', 'jq -r \'.verdicts[] | select(.cleared) | .file\' "$RUNNER_TEMP/verdicts/review-verdicts.json" \\')],
    ['the gate that turns the run red is not the last step of publish', plant('          node release-verdicts.mjs gate --plan "$RUNNER_TEMP/publish-plan.json"\n', '          node release-verdicts.mjs gate --plan "$RUNNER_TEMP/publish-plan.json"\n      - run: echo done\n')],
    ['release-verdicts.mjs runs in publish before it and the manifest are checked', plant('          echo "${EXPECT_VERDICT_SCRIPT_SHA}  release-verdicts.mjs" | sha256sum -c -\n', '          node release-verdicts.mjs gate --plan x || true\n          echo "${EXPECT_VERDICT_SCRIPT_SHA}  release-verdicts.mjs" | sha256sum -c -\n')],
    ['the step that decides what is published lacks: --verdicts-sha256 "$EXPECT_VERDICTS_SHA"', plant('            --verdicts-sha256 "$EXPECT_VERDICTS_SHA" \\\n', '')],
    ['the build job does not write the release manifest with scripts/generate-release-manifest.mjs', plant('        run: node scripts/generate-release-manifest.mjs', '        run: node -e "require(\'fs\').writeFileSync(\'packages/cli/dist/manifest.json\', \'{}\')"')],
  ];
  for (const [expected, text] of faults) {
    assert.notEqual(text, WORKFLOW, `the fault was planted: ${expected}`);
    assert.ok(violations(text).includes(expected), `expected "${expected}", got ${JSON.stringify(violations(text))}`);
  }
});

// --- The steps themselves, run here ------------------------------------------------
//
// The shell of the review step and of the publish steps is taken from
// release.yml as written and run under bash in a scratch folder, with three
// things standing in: a review script that exits as the case says, an `npm`
// that only writes down what it was asked to do, and `sha256sum` where the
// machine has none. Nothing reaches a registry: the stand-in `npm` is first
// on PATH and the test checks that it is the one that ran.

/** The `run: |` text of the step with this name. */
function stepRun(name) {
  const lines = WORKFLOW.split('\n');
  const start = lines.findIndex((l) => l.trim() === `- name: ${name}`);
  assert.notEqual(start, -1, `release.yml has a step named "${name}"`);
  const indent = lines[start].indexOf('-');
  const run = lines.findIndex((l, i) => i > start && /^\s*run: \|$/.test(l));
  assert.ok(run !== -1 && lines.slice(start + 1, run).every((l) => l.trim() === '' || l.search(/\S/) > indent), `step "${name}" has a run: | block`);
  const body = [];
  for (let i = run + 1; i < lines.length; i += 1) {
    if (lines[i].trim() !== '' && lines[i].search(/\S/) <= lines[run].search(/\S/)) break;
    body.push(lines[i]);
  }
  const width = Math.min(...body.filter((l) => l.trim() !== '').map((l) => l.search(/\S/)));
  return body.map((l) => l.slice(width)).join('\n');
}

const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const WORKSPACES = ['shared', 'cli-ui', 'contribute', 'ai-classifier', 'aim-core', 'registry-client', 'check-core', 'telemetry', 'credential-patterns', 'atx-verify', 'cli'];

/** A scratch release run: the artifact the build job uploads for this tree's eleven package.json files, and what the jobs need around it. */
function scratchRun() {
  const root = mkdtempSync(path.join(tmpdir(), 'release-held-back-'));
  const rt = path.join(root, 'runner-temp');
  const dist = path.join(rt, 'dist');
  const checkout = path.join(root, 'checkout');
  const bin = path.join(root, 'bin');
  for (const dir of [dist, path.join(checkout, 'scripts'), bin]) mkdirSync(dir, { recursive: true });

  const entries = WORKSPACES.map((ws) => {
    const pj = JSON.parse(readFileSync(path.join(REPO_ROOT, 'packages', ws, 'package.json'), 'utf8'));
    const stage = path.join(root, 'stage', ws, 'package');
    mkdirSync(stage, { recursive: true });
    writeFileSync(path.join(stage, 'package.json'), JSON.stringify(pj));
    const file = `${pj.name.replace('@', '').replace('/', '-')}-${pj.version}.tgz`;
    execFileSync('tar', ['-czf', path.join(dist, file), '-C', path.dirname(stage), 'package']);
    return { pkg: pj.name, version: pj.version, file, sha256: sha256(readFileSync(path.join(dist, file))) };
  });
  writeFileSync(path.join(dist, 'pack-manifest.json'), JSON.stringify({ entries }, null, 2));
  const script = readFileSync(path.join(REPO_ROOT, 'scripts', 'release-verdicts.mjs'));
  writeFileSync(path.join(dist, 'release-verdicts.mjs'), script);
  writeFileSync(path.join(checkout, 'scripts', 'release-verdicts.mjs'), script);
  // The stand-in review: fails the tarballs named in FAIL_REVIEW, with a census line as the real one ends.
  writeFileSync(
    path.join(checkout, 'scripts', 'release-artifact-review.mjs'),
    `const file = process.argv[process.argv.indexOf('--tarball') + 1].split('/').pop();
const bad = (process.env.FAIL_REVIEW ?? '').split(',').includes(file);
console.log('census: entry-allowlist=pass credential-scan=' + (bad ? 'fail' : 'pass') + ' npm-audit=pass');
process.exit(bad ? 1 : 0);
`,
  );
  // The stand-in npm: `view` answers from NPM_SERVES, everything is written to a log, nothing is sent anywhere.
  writeFileSync(
    path.join(bin, 'npm'),
    `#!/bin/sh
echo "$*" >> "$NPM_LOG"
if [ "$1" = view ]; then case ",$NPM_SERVES," in *",$2,"*) echo served; exit 0;; *) exit 1;; esac; fi
exit 0
`,
    { mode: 0o755 },
  );
  if (spawnSync('sha256sum', ['--version']).error) {
    writeFileSync(path.join(bin, 'sha256sum'), '#!/bin/sh\nexec shasum -a 256 "$@"\n', { mode: 0o755 });
  }
  const env = {
    ...process.env,
    PATH: `${bin}${path.delimiter}${process.env.PATH}`,
    RUNNER_TEMP: rt,
    NPM_LOG: path.join(root, 'npm.log'),
    NPM_SERVES: '',
    npm_config_dry_run: 'true',
    GITHUB_OUTPUT: path.join(root, 'github-output'),
    GITHUB_STEP_SUMMARY: path.join(root, 'summary.md'),
  };
  for (const file of [env.NPM_LOG, env.GITHUB_OUTPUT, env.GITHUB_STEP_SUMMARY]) writeFileSync(file, '');
  /** Run one step of release.yml. The two lists the publish step keeps go under the scratch folder, not /tmp. */
  const step = (name, cwd, extra = {}) =>
    spawnSync('bash', ['-c', stepRun(name).replaceAll('/tmp/', `${rt}/`)], { cwd, encoding: 'utf8', env: { ...env, ...extra } });
  const cli = entries.at(-1);
  return { root, rt, dist, checkout, env, entries, cli, step };
}

/** The review job's step, then the artifact handed over; returns what `publish` gets from `needs.review`. */
function reviewJob(s, failing) {
  writeFileSync(s.env.GITHUB_OUTPUT, '');
  const res = s.step('Review every tarball in the manifest', s.checkout, { FAIL_REVIEW: failing.join(',') });
  const stated = /^verdicts_sha256=([0-9a-f]{64})$/m.exec(readFileSync(s.env.GITHUB_OUTPUT, 'utf8'))?.[1] ?? '';
  if (stated) {
    mkdirSync(path.join(s.rt, 'verdicts'), { recursive: true });
    writeFileSync(path.join(s.rt, 'verdicts', 'review-verdicts.json'), readFileSync(path.join(s.rt, 'review', 'review-verdicts.json')));
  }
  return { res, result: res.status === 0 ? 'success' : 'failure', stated };
}

/** The publish job's steps in order, stopping at the first that fails, as a job does. The provenance poll is not run. */
function publishJob(s, review) {
  const needs = {
    EXPECT_MANIFEST_SHA: sha256(readFileSync(path.join(s.dist, 'pack-manifest.json'))),
    EXPECT_VERDICT_SCRIPT_SHA: sha256(readFileSync(path.join(REPO_ROOT, 'scripts', 'release-verdicts.mjs'))),
    REVIEW_RESULT: review.result,
    EXPECT_VERDICTS_SHA: review.stated,
  };
  const ran = [];
  for (const name of [
    'Verify transport integrity (does not attest content)',
    'The verdict script must be the one build stated',
    'Decide what may be published',
    'Publish packages (idempotent — skips versions already on npm)',
    'The run is red when any package was held back',
  ]) {
    const res = s.step(name, s.dist, needs);
    ran.push([name, res.status]);
    if (res.status !== 0) return { ran, failedAt: name, res };
  }
  return { ran, failedAt: null };
}

const npmCalls = (s, verb) => readFileSync(s.env.NPM_LOG, 'utf8').split('\n').filter((l) => l.startsWith(`${verb} `));

test('the steps, run: the CLI held back and ten cleared publishes the ten, then ends red, and the summary names each package', () => {
  const s = scratchRun();
  try {
    const review = reviewJob(s, [s.cli.file]);
    assert.equal(review.res.status, 1, 'the review step is red, as it was before');
    assert.match(review.res.stdout, new RegExp(`::error::release-artifact-review failed for ${s.cli.file.replaceAll('.', '\\.')}`));
    assert.match(review.stated, /^[0-9a-f]{64}$/, 'and has stated the digest of its verdicts first');

    // npm already serves the first two versions.
    s.env.NPM_SERVES = s.entries.slice(0, 2).map((e) => `${e.pkg}@${e.version}`).join(',');
    const job = publishJob(s, review);
    assert.equal(job.failedAt, 'The run is red when any package was held back', JSON.stringify(job.ran));
    assert.deepEqual(
      npmCalls(s, 'publish'),
      s.entries.slice(2, 10).map((e) => `publish ${e.file} --provenance --access public --registry=https://registry.npmjs.org/`),
      'exactly the cleared tarballs npm does not serve, by the file names of the manifest, in its order',
    );
    assert.ok(!readFileSync(s.env.NPM_LOG, 'utf8').includes('opena2a-cli'), 'npm was not asked anything about the CLI');
    assert.match(job.res.stdout, new RegExp(`^::error::1 package was held back: opena2a-cli@${s.cli.version.replaceAll('.', '\\.')}\\.`));

    const summary = readFileSync(s.env.GITHUB_STEP_SUMMARY, 'utf8');
    const row = (e, outcome) => `| ${e.pkg} | ${e.version} | ${outcome} |`;
    assert.equal(
      summary,
      [
        '## Release: 10 of 11 packages cleared, 1 held back',
        '',
        '| Package | Version | Outcome |',
        '| --- | --- | --- |',
        ...s.entries.slice(0, 2).map((e) => row(e, 'skipped (npm already serves it)')),
        ...s.entries.slice(2, 10).map((e) => row(e, 'published')),
        row(s.cli, 'held back: its review failed (credential-scan=fail)'),
        '',
        'The run ends red because 1 package was held back. The cleared packages are published or skipped as listed.',
        '',
        'GitHub release: not created. The `github-release` job runs only when every package is cleared, and 1 of 11 was held back.',
        '',
      ].join('\n'),
    );
    if (process.env.PRINT_RELEASE_SUMMARY) console.log(summary);
  } finally {
    rmSync(s.root, { recursive: true, force: true });
  }
});

test('the steps, run: every tarball cleared publishes all eleven and every step is green', () => {
  const s = scratchRun();
  try {
    const review = reviewJob(s, []);
    assert.equal(review.res.status, 0, review.res.stderr);
    const job = publishJob(s, review);
    assert.equal(job.failedAt, null, JSON.stringify(job.ran));
    assert.deepEqual(npmCalls(s, 'publish').map((l) => l.split(' ')[1]), s.entries.map((e) => e.file));
    assert.match(readFileSync(s.env.GITHUB_STEP_SUMMARY, 'utf8'), /^## Release: all 11 packages cleared\n/);
  } finally {
    rmSync(s.root, { recursive: true, force: true });
  }
});

test('the steps, run: a library the CLI pins is held back together with the CLI', () => {
  const s = scratchRun();
  try {
    const shared = s.entries[0];
    const review = reviewJob(s, [shared.file]);
    const job = publishJob(s, review);
    assert.equal(job.failedAt, 'The run is red when any package was held back');
    assert.deepEqual(npmCalls(s, 'publish').map((l) => l.split(' ')[1]), s.entries.slice(1, 10).map((e) => e.file));
    const summary = readFileSync(s.env.GITHUB_STEP_SUMMARY, 'utf8');
    assert.ok(summary.includes(`| opena2a-cli | ${s.cli.version} | held back: it pins ${shared.pkg} ${shared.version}, which is held back |`), summary);
  } finally {
    rmSync(s.root, { recursive: true, force: true });
  }
});

test('the steps, run: a verdict list changed after review stated its digest, a list with no stated digest, a cancelled review and a changed script publish nothing', () => {
  const cases = {
    'a verdict list that clears the CLI after the digest was stated': (s, review) => {
      const file = path.join(s.rt, 'verdicts', 'review-verdicts.json');
      writeFileSync(file, readFileSync(file, 'utf8').replace('"reviewExit": 1', '"reviewExit": 0').replace('"cleared": false', '"cleared": true'));
      return review;
    },
    'a verdict list with no digest stated by review': (s, review) => ({ ...review, stated: '' }),
    'a review that was cancelled': (s, review) => ({ ...review, result: 'cancelled' }),
    'no verdict list': (s, review) => {
      rmSync(path.join(s.rt, 'verdicts'), { recursive: true });
      return review;
    },
    'a verdict script that is not the one build stated the digest of': (s, review) => {
      writeFileSync(path.join(s.dist, 'release-verdicts.mjs'), `${readFileSync(path.join(s.dist, 'release-verdicts.mjs'), 'utf8')}\n// changed\n`);
      return review;
    },
    'a tarball that is not the one in the manifest': (s, review) => {
      writeFileSync(path.join(s.dist, s.entries[3].file), 'other bytes');
      return review;
    },
  };
  for (const [name, change] of Object.entries(cases)) {
    const s = scratchRun();
    try {
      const job = publishJob(s, change(s, reviewJob(s, [s.cli.file])));
      assert.notEqual(job.failedAt, null, name);
      assert.notEqual(job.failedAt, 'The run is red when any package was held back', `${name}: stopped before the publish step`);
      assert.ok(!job.ran.some(([step]) => step.startsWith('Publish packages')), `${name}: the publish step did not run`);
      assert.equal(readFileSync(s.env.NPM_LOG, 'utf8'), '', `${name}: npm was not called`);
    } finally {
      rmSync(s.root, { recursive: true, force: true });
    }
  }
});

test('the steps, run: a review that stops before the last tarball states no digest', () => {
  const s = scratchRun();
  try {
    // The step ends before it has written its verdicts, here because `record` fails.
    writeFileSync(path.join(s.checkout, 'scripts', 'release-verdicts.mjs'), 'process.exit(1);\n');
    const review = reviewJob(s, []);
    assert.notEqual(review.res.status, 0);
    assert.equal(review.stated, '');
    assert.equal(publishJob(s, review).failedAt, 'Decide what may be published');
    assert.equal(readFileSync(s.env.NPM_LOG, 'utf8'), '');
  } finally {
    rmSync(s.root, { recursive: true, force: true });
  }
});
