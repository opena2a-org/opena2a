#!/usr/bin/env tsx
/**
 * release-smoke-corpus.ts — opena2a-corpus consumer harness for opena2a-cli.
 *
 * Each consumer ships its own harness; this one's
 * particular job is verifying structural parity between `opena2a scan`
 * and `hackmyagent secure` for every fixture. The opena2a-cli delegates
 * to HMA; if structural parity drifts (different score, different finding
 * IDs), the wrapper has diverged and that's a release-blocker.
 *
 * "Structural parity" = same score + same set of distinguishing finding
 * IDs + same severity histogram. Timestamps and "fix" command strings
 * differ legitimately (different binary names) and are normalized out.
 *
 * A fixture whose manifest declares `byte-identical-to-hma` is held to more:
 * the two stdouts must match byte for byte. Only the value of the report's
 * top-level `timestamp` is masked, because it differs between any two runs of
 * one binary. A command string that names a different binary is a difference
 * there; a fixture whose output carries one is `structurally-equivalent`.
 *
 * The parity assertion is only meaningful when BOTH sides run the SAME
 * hackmyagent build: it isolates the opena2a WRAPPER's behavior, holding the
 * HMA scanner constant. Historically the reference was hardcoded to a sibling
 * working-tree build (`../../../../hackmyagent/dist/cli.js`), while `opena2a
 * scan` delegates (via the import adapter's `resolveWorkspaceBin`) to the
 * hackmyagent opena2a-cli PINS. The moment the sibling dev tree advanced past
 * the published pin (a routine event during HMA development — e.g. unreleased
 * content-aware GIT-002/GIT-003), the harness reported false "wrapper drift".
 *
 * Fixed 2026-07-07: the reference is now resolved from opena2a-cli's
 * OWN pinned dependency (`require.resolve('hackmyagent')` → its `cli.js`). That
 * is the same `node_modules/hackmyagent` the wrapper's `resolveWorkspaceBin`
 * hits, so both sides run the identical pinned build BY CONSTRUCTION — no PATH
 * manipulation or version comparison is involved (and none would be reliable:
 * the sibling dev build shares the published semver, so a version-string check
 * cannot see that skew anyway). `HMA_CLI_PATH` overrides the reference for
 * explicit cross-version testing, in which case any divergence surfaces as
 * ordinary drift. Same-version dev-tree divergence is out of scope: rebuild /
 * reinstall so the pin is current, or bump the pin (a deliberate, documented
 * golden re-bake), rather than pointing the reference at a dev tree.
 *
 * OPENA2A_CORPUS_DETERMINISTIC=1 is set.
 *
 * Exit code 0 = green, 1 = drift, 2 = setup error.
 */
import { spawnSync } from 'node:child_process';
import { readFileSync, existsSync, statSync, readdirSync, mkdirSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const require_ = createRequire(import.meta.url);

interface FixtureManifest {
  fixture: string;
  surface: string;
  intent: string;
  expected?: {
    opena2aCli?: {
      delegateTo?: string;
      parity?: 'byte-identical-to-hma' | 'structurally-equivalent' | 'independent';
    };
    hma?: { score?: { min: number; max: number } };
  };
}

interface CorpusManifest {
  corpusName: string;
  corpusVersion: string;
  consumers: { name: string; surfaces: string[] }[];
}

const CORPUS_ROOT =
  process.env.OPENA2A_CORPUS_PATH ?? join(homedir(), '.opena2a', 'corpus');
const OPENA2A_CLI = resolve(__dirname, '..', 'dist', 'index.js');

/**
 * Resolve the hackmyagent CLI that opena2a-cli ACTUALLY delegates to — its own
 * pinned dependency, the same `node_modules/hackmyagent` the wrapper reaches
 * via `resolveWorkspaceBin`. Resolving it here (instead of a hardcoded sibling
 * working-tree build) is the whole fix: both sides then run the identical
 * pinned build by construction. `HMA_CLI_PATH` overrides for explicit
 * cross-version testing. If the pin cannot be resolved, that is a setup error
 * (`npm ci` not run / partial checkout) — fail loudly rather than silently
 * falling back to a sibling dev build, which would reintroduce the version-skew
 * false positive this harness exists to avoid.
 */
function resolvePinnedHmaCli(): string {
  if (process.env.HMA_CLI_PATH) return process.env.HMA_CLI_PATH;
  try {
    const main = require_.resolve('hackmyagent'); // dist/index.js
    return join(dirname(main), 'cli.js');
  } catch {
    fail(
      `cannot resolve opena2a-cli's pinned hackmyagent. run \`npm ci\` so the ` +
        `dependency resolves, or set HMA_CLI_PATH explicitly.`,
    );
  }
}

const HMA_CLI = resolvePinnedHmaCli();
const CONSUMER_NAME = 'opena2a-cli';
const UPDATE_GOLDEN = process.env.OPENA2A_CORPUS_UPDATE_GOLDEN === '1';
const GOLDEN_ROOT = resolve(__dirname, '..', 'golden', 'opena2a-cli');

function fail(msg: string, code = 2): never {
  process.stderr.write(`release-smoke-corpus: ${msg}\n`);
  process.exit(code);
}

function loadCorpusManifest(): CorpusManifest {
  const path = join(CORPUS_ROOT, 'corpus-manifest.yaml');
  if (!existsSync(path)) {
    fail(
      `corpus not found at ${CORPUS_ROOT}\n` +
        `clone it: git clone https://github.com/opena2a-org/opena2a-corpus.git ${CORPUS_ROOT}\n` +
        `or set OPENA2A_CORPUS_PATH to a local checkout.`,
    );
  }
  return yaml.load(readFileSync(path, 'utf8')) as CorpusManifest;
}

function loadFixtureManifest(path: string): FixtureManifest {
  return yaml.load(readFileSync(path, 'utf8')) as FixtureManifest;
}

function consumerSurfaces(corpus: CorpusManifest): string[] {
  const me = corpus.consumers.find((c) => c.name === CONSUMER_NAME);
  if (!me) fail(`consumer '${CONSUMER_NAME}' not in corpus-manifest.yaml`);
  return me.surfaces;
}

interface ScanResult {
  stdout: Buffer;
  score: number;
  findings: string[];
  severities: Record<string, number>;
}

function runScan(cli: 'opena2a' | 'hma', target: string): ScanResult {
  // Both sides of the parity run receive the identical environment by design:
  // this harness measures the opena2a WRAPPER against the reference scanner,
  // so the environment must be a held-constant input, not a variable. The
  // wrapper's own child-environment policy is exercised inside the `opena2a
  // scan` side (it narrows what hackmyagent sees); a narrowing applied here
  // as well would make the two sides differ by construction. Not shipped
  // (npm `files` is dist/ and README.md), and the declared dev-script site.
  const env = { ...process.env, OPENA2A_CORPUS_DETERMINISTIC: '1' };
  const args =
    cli === 'opena2a'
      ? [OPENA2A_CLI, 'scan', target, '--json']
      : [HMA_CLI, 'secure', target, '--json'];
  const r = spawnSync(process.execPath, args, {
    env,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (!r.stdout?.length) {
    return { stdout: Buffer.alloc(0), score: -1, findings: [`__${cli}_exit_${r.status}__`], severities: {} };
  }
  const data = JSON.parse(r.stdout.toString('utf8'));
  const fails = (data.allFindings ?? data.findings ?? []).filter(
    (f: { passed?: boolean }) => f.passed === false,
  ) as { checkId: string; severity: string }[];
  const findings = [...new Set(fails.map((f) => f.checkId))].sort();
  const severities = fails.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});
  return {
    stdout: r.stdout,
    score: typeof data.score === 'number' ? data.score : -1,
    findings,
    severities,
  };
}

function severitiesEqual(a: Record<string, number>, b: Record<string, number>): boolean {
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const k of keys) {
    if ((a[k] ?? 0) !== (b[k] ?? 0)) return false;
  }
  return true;
}

function findingsEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((id, i) => id === b[i]);
}

/**
 * The report's own `timestamp`: the one at the first indent level of the
 * pretty-printed JSON. One nested in a finding is deeper and stays compared.
 */
const RUN_TIMESTAMP = /^( {2}"timestamp": ")[^"\n]*(",?)$/m;

/**
 * Where two stdouts first differ, or null when they are the same bytes once
 * the run timestamp is masked. latin1 maps every byte to one character, so
 * string equality here is byte equality.
 */
function firstByteDifference(opena2a: Buffer, hma: Buffer): string | null {
  const mask = (b: Buffer) => b.toString('latin1').replace(RUN_TIMESTAMP, '$1<run>$2');
  const a = mask(opena2a);
  const b = mask(hma);
  if (a === b) return null;
  const aLines = a.split('\n');
  const bLines = b.split('\n');
  let i = 0;
  while (aLines[i] === bLines[i]) i++;
  const show = (line: string | undefined) =>
    line === undefined
      ? '<end of output>'
      : JSON.stringify(Buffer.from(line, 'latin1').toString('utf8').slice(0, 160));
  return `line ${i + 1}: opena2a=${show(aLines[i])} hma=${show(bLines[i])}`;
}

// The golden records the structural comparison for every parity value; the byte
// comparison is made live and never baked.
function renderGolden(opena2a: ScanResult, hma: ScanResult): string {
  const sevSorted = (s: Record<string, number>) =>
    JSON.stringify(Object.fromEntries(Object.entries(s).sort()));
  return [
    `parity=${opena2a.score === hma.score && findingsEqual(opena2a.findings, hma.findings) && severitiesEqual(opena2a.severities, hma.severities) ? 'green' : 'drift'}`,
    `score.opena2a=${opena2a.score}`,
    `score.hma=${hma.score}`,
    `severities.opena2a=${sevSorted(opena2a.severities)}`,
    `severities.hma=${sevSorted(hma.severities)}`,
    `checkIds.opena2a=${opena2a.findings.join(',')}`,
    `checkIds.hma=${hma.findings.join(',')}`,
    '',
  ].join('\n');
}

function diffFixture(
  fixtureRel: string,
  fixtureDir: string,
  manifest: FixtureManifest,
): { ok: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const expected = manifest.expected?.opena2aCli;
  if (!expected) {
    return {
      ok: true,
      reasons: ['skipped: manifest declares no opena2aCli expectation'],
    };
  }
  const opena2a = runScan('opena2a', fixtureDir);
  const hma = runScan('hma', fixtureDir);
  if (opena2a.score === -1 || hma.score === -1) {
    reasons.push(
      `cli exited non-zero (opena2a=${opena2a.score}, hma=${hma.score})`,
    );
    return { ok: false, reasons };
  }
  // Apply parity contract.
  if (expected.parity === 'byte-identical-to-hma') {
    const difference = firstByteDifference(opena2a.stdout, hma.stdout);
    if (difference) reasons.push(`output bytes differ at ${difference}`);
  } else if (expected.parity === 'structurally-equivalent') {
    // Same score + same finding ID set + same severity histogram (timestamp /
    // fix-string differences are normalized out by ignoring those fields).
    if (opena2a.score !== hma.score) {
      reasons.push(`score mismatch: opena2a=${opena2a.score} hma=${hma.score}`);
    }
    if (!findingsEqual(opena2a.findings, hma.findings)) {
      reasons.push(`finding-ID set mismatch`);
    }
    if (!severitiesEqual(opena2a.severities, hma.severities)) {
      reasons.push(`severity histogram mismatch`);
    }
  }
  // Golden snapshot — captures both sides for future drift inspection.
  const goldenPath = join(GOLDEN_ROOT, fixtureRel, 'parity.txt');
  const rendered = renderGolden(opena2a, hma);
  if (UPDATE_GOLDEN) {
    mkdirSync(dirname(goldenPath), { recursive: true });
    writeFileSync(goldenPath, rendered);
  } else if (existsSync(goldenPath)) {
    if (readFileSync(goldenPath, 'utf8') !== rendered) {
      reasons.push(
        `golden mismatch — re-run with OPENA2A_CORPUS_UPDATE_GOLDEN=1 to update`,
      );
    }
  } else {
    reasons.push(
      `golden missing — run with OPENA2A_CORPUS_UPDATE_GOLDEN=1 to bake`,
    );
  }
  return { ok: reasons.length === 0, reasons };
}

function main(): void {
  if (!existsSync(OPENA2A_CLI)) {
    fail(`opena2a-cli dist/index.js not built. run \`npm run build\` first.`);
  }
  if (!existsSync(HMA_CLI)) {
    fail(
      `hackmyagent CLI not found at ${HMA_CLI}.\n` +
        `install deps (\`npm ci\`) so opena2a-cli's pinned hackmyagent resolves, ` +
        `or set HMA_CLI_PATH.`,
    );
  }
  const corpus = loadCorpusManifest();
  const surfaces = consumerSurfaces(corpus);
  process.stdout.write(
    `release-smoke-corpus: ${corpus.corpusName} ${corpus.corpusVersion}\n` +
      `consumer: ${CONSUMER_NAME}, surfaces: ${surfaces.join(',')}\n` +
      `corpus path: ${CORPUS_ROOT}\n` +
      `hma cli: ${HMA_CLI}` +
      `${process.env.HMA_CLI_PATH ? ' (HMA_CLI_PATH override — cross-version test)' : ' (opena2a-cli pinned dependency)'}\n\n`,
  );

  let pass = 0;
  let fail_ = 0;
  let skip = 0;
  for (const surface of surfaces) {
    const surfaceDir = join(CORPUS_ROOT, surface);
    if (!existsSync(surfaceDir)) {
      process.stdout.write(`  skip ${surface}/* — surface absent (Phase 3?)\n`);
      skip++;
      continue;
    }
    for (const intent of ['benign', 'buggy', 'malicious']) {
      const intentDir = join(surfaceDir, intent);
      if (!existsSync(intentDir)) continue;
      for (const fixtureName of readdirSync(intentDir)) {
        const fixtureDir = join(intentDir, fixtureName);
        if (!statSync(fixtureDir).isDirectory()) continue;
        const manifestPath = join(fixtureDir, 'manifest.yaml');
        if (!existsSync(manifestPath)) continue;
        const manifest = loadFixtureManifest(manifestPath);
        const fixtureRel = `${surface}/${intent}/${fixtureName}`;
        const r = diffFixture(fixtureRel, fixtureDir, manifest);
        if (r.ok) {
          process.stdout.write(`  ok   ${fixtureRel}\n`);
          pass++;
        } else {
          process.stdout.write(`  FAIL ${fixtureRel}\n`);
          for (const reason of r.reasons) {
            process.stdout.write(`         ${reason}\n`);
          }
          fail_++;
        }
      }
    }
  }
  process.stdout.write(`\n${pass} passed, ${fail_} failed, ${skip} skipped\n`);
  process.exit(fail_ === 0 ? 0 : 1);
}

main();
