/**
 * opena2a verify -- Look up installed OpenA2A tools in the registry.
 * Computes the SHA-256 of each package's entry file (one file, not the
 * installed tree) and asks the registry whether that hash matches its record.
 * The default list does not include opena2a-cli itself, so a run without
 * --package does not check the CLI's own installed files.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { bold, green, yellow, red, dim } from '../util/colors.js';
import { Spinner } from '../util/spinner.js';
import { table } from '../util/format.js';
import { validateRegistryUrl } from '../util/validate-registry-url.js';
import { getVersion } from '../util/version.js';
import {
  describeTrustAnswer,
  loadTrustWords,
  paintTrust,
  trustAdviceLine,
  trustNextStep,
  type TrustAnswerView,
  type TrustWords,
} from '../util/trust-answer.js';

function clientUserAgent(): string {
  return `opena2a-cli/${getVersion()}`;
}

// --- Types ---

export interface VerifyOptions {
  packageName?: string;
  registryUrl?: string;
  ci?: boolean;
  format?: 'text' | 'json';
  verbose?: boolean;
}

interface VerifyResult {
  packageName: string;
  version: string;
  localHash: string;
  registryStatus: 'verified' | 'tamper_detected' | 'no_data' | 'error' | 'not_installed';
  trustScore: number | null;
  /** The package version the registry's trust score was computed for, when it says. */
  scannedVersion: string | null;
  /**
   * Whether the trust score belongs to the installed version: false when the
   * registry scored another version, null when it does not say which.
   */
  scoreMatchesInstalled: boolean | null;
  trustVerdict: string | null;
  /**
   * Whether the registry holds a record of the package: false when it answered
   * and holds none, in which case no trust field is filled, since the level of
   * 0 and the verdict "unknown" it sends for such a name are not a verdict on
   * the package. Null when the lookup got no answer.
   */
  trustFound: boolean | null;
  /** The registry's trust level, 0 to 4; null when its answer names none. */
  trustLevel: number | null;
  /** The level's name, as `check` prints it; null with a null level. */
  trustLevelName: string | null;
  /** False when the registry lists the package and never scanned it, so its score measures nothing; null without an answer. */
  trustScanned: boolean | null;
  /** The command that shows why, for a Blocked or Warning level; null for any other. */
  trustNextStep: string | null;
  oracleVerdict: string | null;
  oracleSignatureValid: boolean | null;
  dependencyRiskCount: number | null;
  lastScannedAt: string | null;
  error?: string;
}

export interface ResolvedPackage {
  mainFile: string;
  version: string;
}

// --- Constants ---

/**
 * Checked when no --package is given: the engines opena2a-cli installs with
 * it. Each one is a dependency in package.json (a test checks this), and the
 * verify help names each one.
 */
export const VERIFIABLE_PACKAGES = [
  'hackmyagent', 'secretless-ai', 'ai-trust',
];

const CLI_PACKAGE_NAME = 'opena2a-cli';

/** The version the Registry stores for a package it lists but has not resolved. */
const PLACEHOLDER_VERSION = '0.0.0-discovered';

let cliPackageNames: Set<string> | null = null;

/**
 * opena2a-cli and the packages `npm install -g opena2a-cli` installs with it,
 * read from its own package.json. Only these get an install command when they
 * are not installed; any other name may not exist on npm at all.
 */
function packagesInstalledWithCli(): Set<string> {
  if (cliPackageNames) return cliPackageNames;
  const names = new Set<string>([CLI_PACKAGE_NAME, ...VERIFIABLE_PACKAGES]);
  try {
    // From dist/commands/ or src/commands/, walk up to the package root
    const pkg = JSON.parse(readFileSync(resolve(__dirname, '..', '..', 'package.json'), 'utf-8'));
    for (const name of Object.keys(pkg.dependencies ?? {})) names.add(name);
    for (const name of Object.keys(pkg.optionalDependencies ?? {})) names.add(name);
  } catch {
    // Keep the CLI and its default list, which the test pins to dependencies.
  }
  cliPackageNames = names;
  return names;
}

// --- Testable internals ---

/**
 * Exported for testing. Internal code calls these through the object reference
 * so tests can replace individual functions via vi.spyOn.
 */
export const _internals = {
  resolvePackagePath(packageName: string): ResolvedPackage {
    const resolved = require.resolve(packageName);

    const path = require('node:path');
    const fs = require('node:fs');
    let dir = path.dirname(resolved);
    const root = path.parse(dir).root;

    while (dir !== root) {
      const pkgJsonPath = path.join(dir, 'package.json');
      if (fs.existsSync(pkgJsonPath)) {
        const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf-8'));
        if (pkgJson.name === packageName) {
          return {
            mainFile: resolved,
            version: pkgJson.version ?? 'unknown',
          };
        }
      }
      dir = path.dirname(dir);
    }

    return { mainFile: resolved, version: 'unknown' };
  },
};

// --- Core ---

export async function verify(options: VerifyOptions): Promise<number> {
  const registryUrl = await resolveRegistryUrl(options.registryUrl);
  const packages = options.packageName ? [options.packageName] : VERIFIABLE_PACKAGES;
  const isJson = options.format === 'json';
  const isCi = options.ci ?? false;

  if (!isJson && !isCi) {
    process.stdout.write(bold('Looking up installed OpenA2A package hashes in the registry') + '\n\n');
  }

  const results: VerifyResult[] = [];
  const spinner = new Spinner('');

  for (const pkg of packages) {
    if (!isCi && !isJson) {
      spinner.update(`Verifying ${pkg}...`);
      spinner.start();
    }

    const result = await verifyPackage(pkg, registryUrl, options);
    results.push(result);

    if (!isCi && !isJson) {
      spinner.stop();
    }
  }

  // Output
  if (isJson) {
    const report = {
      registryUrl,
      timestamp: new Date().toISOString(),
      total: results.length,
      verified: results.filter(r => r.registryStatus === 'verified').length,
      tamperDetected: results.filter(r => r.registryStatus === 'tamper_detected').length,
      noData: results.filter(r => r.registryStatus === 'no_data').length,
      notInstalled: results.filter(r => r.registryStatus === 'not_installed').length,
      packages: results.map(r => ({
        ...r,
        trustScore: r.trustScore,
        scannedVersion: r.scannedVersion,
        scoreMatchesInstalled: r.scoreMatchesInstalled,
        trustVerdict: r.trustVerdict,
        trustFound: r.trustFound,
        trustLevel: r.trustLevel,
        trustLevelName: r.trustLevelName,
        trustScanned: r.trustScanned,
        trustNextStep: r.trustNextStep,
        oracleVerdict: r.oracleVerdict,
        oracleSignatureValid: r.oracleSignatureValid,
        dependencyRiskCount: r.dependencyRiskCount,
        lastScannedAt: r.lastScannedAt,
      })),
    };
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    printResults(results, registryUrl, await loadTrustWords());
  }

  const tampered = results.filter(r => r.registryStatus === 'tamper_detected');
  return tampered.length > 0 ? 1 : 0;
}

// --- Trust profile and oracle queries ---

interface TrustProfile {
  trustScore: number;
  /** The level in words, from the answer's `trustLevel` and `verdict`. */
  answer: TrustAnswerView;
  scannedVersion: string | null;
  verdict: string;
  lastScannedAt: string | null;
  dependencyRiskCount: number;
}

interface OracleVerdict {
  verdict: string;
  signatureValid: boolean;
}

/** The registry answered and holds no record of the package. */
const NOT_IN_REGISTRY = 'not-in-registry';

/**
 * The registry's record of a package, NOT_IN_REGISTRY when it answered and
 * holds none, or null when the lookup got no answer.
 */
async function queryTrustProfile(
  registryUrl: string,
  name: string,
  type?: string,
): Promise<TrustProfile | typeof NOT_IN_REGISTRY | null> {
  try {
    const { RegistryClient } = await import('@opena2a/registry-client');
    const client = new RegistryClient({
      baseUrl: registryUrl,
      userAgent: clientUserAgent(),
    });
    const data = await client.checkTrust(name, type);
    // An answer for a name the registry has no record of carries a level of 0
    // and the verdict "unknown". Neither is a finding about the package.
    if (!data.found) return NOT_IN_REGISTRY;
    // The answer carries the version its score was computed for when the
    // registry has one; the client's type does not declare the field.
    const rawVersion = (data as { version?: unknown }).version;
    return {
      trustScore: data.trustScore ?? 0,
      answer: describeTrustAnswer(await loadTrustWords(), data),
      scannedVersion: typeof rawVersion === 'string' && rawVersion !== '' && rawVersion !== PLACEHOLDER_VERSION
        ? rawVersion
        : null,
      verdict: data.verdict ?? 'unknown',
      lastScannedAt: data.lastScannedAt ?? null,
      dependencyRiskCount: data.dependencies?.riskSummary
        ? (data.dependencies.riskSummary.blocked + data.dependencies.riskSummary.warning)
        : 0,
    };
  } catch (err) {
    // A 404 is an answer: the registry holds no record of the package.
    return (err as { code?: unknown } | null)?.code === 'not_found' ? NOT_IN_REGISTRY : null;
  }
}

async function queryOracleVerdict(registryUrl: string, component: string): Promise<OracleVerdict | null> {
  try {
    const url = `${registryUrl}/api/v1/oracle/${encodeURIComponent(component)}`;
    const response = await fetch(url, {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) return null;

    const data = await response.json() as any;
    // Handle both string and nested object forms of verdict
    const rawVerdict = data.verdict;
    const verdictStr = typeof rawVerdict === 'string' ? rawVerdict
      : rawVerdict?.verdict ?? rawVerdict?.trustLevel ?? 'unknown';
    return {
      verdict: String(verdictStr),
      signatureValid: data.signatureValid ?? data.signature?.valid ?? data.verified ?? false,
    };
  } catch {
    return null;
  }
}

// --- Per-package verification ---

async function verifyPackage(
  packageName: string,
  registryUrl: string,
  options: VerifyOptions,
): Promise<VerifyResult> {
  const emptyTrust = {
    trustScore: null,
    scannedVersion: null,
    scoreMatchesInstalled: null,
    trustVerdict: null,
    trustFound: null,
    trustLevel: null,
    trustLevelName: null,
    trustScanned: null,
    trustNextStep: null,
    oracleVerdict: null,
    oracleSignatureValid: null,
    dependencyRiskCount: null,
    lastScannedAt: null,
  };

  // Step 1: Find local installation
  let mainFilePath: string;
  let pkgVersion: string;
  try {
    const resolved = _internals.resolvePackagePath(packageName);
    mainFilePath = resolved.mainFile;
    pkgVersion = resolved.version;
  } catch {
    if (options.verbose) {
      process.stderr.write(dim(`  ${packageName}: not installed locally\n`));
    }
    return {
      packageName,
      version: 'N/A',
      localHash: 'N/A',
      registryStatus: 'not_installed',
      ...emptyTrust,
    };
  }

  // Step 2: Compute SHA-256
  const localHash = computeSha256(mainFilePath);

  // Step 3: Query registry for hash verification
  let registryStatus: VerifyResult['registryStatus'] = 'no_data';
  let error: string | undefined;

  try {
    // Hash-based tamper detection uses a registry-side parameter
    // (`&hash=...`) not exposed by @opena2a/registry-client@0.1.0, so this
    // call remains a direct fetch. Revisit when the client adds a hash option.
    const url = `${registryUrl}/api/v1/trust/query?name=${encodeURIComponent(packageName)}&hash=${localHash}`;
    const response = await fetch(url, {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'User-Agent': clientUserAgent(),
      },
      signal: AbortSignal.timeout(10_000),
    });

    if (response.ok) {
      const data = await response.json() as { contentVerification?: { status?: string } };
      const status = data.contentVerification?.status;
      if (status === 'verified') registryStatus = 'verified';
      else if (status === 'tamper_detected') registryStatus = 'tamper_detected';
    }
  } catch (err) {
    registryStatus = 'error';
    error = err instanceof Error ? err.message : String(err);
  }

  // Step 4: Query trust profile and oracle verdict (parallel, non-blocking)
  // A scope says nothing about what a package is: scoped packages are as often
  // ai_tool as mcp_server, and asking for the wrong type finds no record. Let
  // the registry resolve a scoped name to whatever type it has on record.
  const type = packageName.startsWith('@') ? undefined : 'ai_tool';
  const [trustLookup, oracle] = await Promise.all([
    queryTrustProfile(registryUrl, packageName, type),
    queryOracleVerdict(registryUrl, packageName),
  ]);
  // With no record there is no profile: every trust field stays null.
  const trustProfile = trustLookup === NOT_IN_REGISTRY ? null : trustLookup;

  const trustScore = trustProfile?.trustScore ?? null;
  const scannedVersion = trustProfile?.scannedVersion ?? null;
  return {
    packageName,
    version: pkgVersion,
    localHash,
    registryStatus,
    trustScore,
    scannedVersion,
    scoreMatchesInstalled: trustScore === null || scannedVersion === null || pkgVersion === 'unknown'
      ? null
      : scannedVersion === pkgVersion,
    trustVerdict: trustProfile?.verdict ?? null,
    trustFound: trustLookup === null ? null : trustLookup !== NOT_IN_REGISTRY,
    trustLevel: trustProfile?.answer.level ?? null,
    trustLevelName: trustProfile?.answer.levelName ?? null,
    trustScanned: trustProfile ? trustProfile.answer.scanned : null,
    trustNextStep: trustProfile?.answer.needsAction ? trustNextStep(packageName) : null,
    oracleVerdict: oracle?.verdict ?? null,
    oracleSignatureValid: oracle?.signatureValid ?? null,
    dependencyRiskCount: trustProfile?.dependencyRiskCount ?? null,
    lastScannedAt: trustProfile?.lastScannedAt ?? null,
    error,
  };
}

// --- Helpers ---

function computeSha256(filePath: string): string {
  const content = readFileSync(filePath);
  return createHash('sha256').update(content).digest('hex');
}

async function resolveRegistryUrl(override?: string): Promise<string> {
  if (override) {
    const url = override.replace(/\/$/, '');
    validateRegistryUrl(url);
    return url;
  }
  // One resolver for the whole CLI. Reading `config.registry.url` here directly
  // is what left this command on a different registry than `config show`
  // reported: the pinned `@opena2a/shared` default was a dead host (truthy) and
  // is now the empty string, so a direct read moved this from "wrong host" to
  // "no host at all".
  const { getRegistryUrl } = await import('../util/report-submission.js');
  return getRegistryUrl();
}

// --- Output ---

/**
 * Names the version the trust score belongs to, and says so when that is not
 * the installed version or the registry did not say which version it scored.
 */
export function scoreVersionNote(r: Pick<VerifyResult, 'version' | 'scannedVersion' | 'scoreMatchesInstalled'>): string {
  if (r.scannedVersion === null) {
    return yellow(`(scanned version unknown; may not be ${r.version})`);
  }
  if (r.scoreMatchesInstalled === false) {
    return yellow(`(scanned ${r.scannedVersion}; installed is ${r.version}, so the score may be stale)`);
  }
  return dim(`(scanned ${r.scannedVersion})`);
}

function printResults(results: VerifyResult[], registryUrl: string, words: TrustWords): void {
  // Detailed per-package output
  for (const r of results) {
    if (r.registryStatus === 'not_installed') {
      if (packagesInstalledWithCli().has(r.packageName)) {
        process.stdout.write(yellow(`  ${r.packageName}: not installed`) + dim(` -- Install: npm install -g ${CLI_PACKAGE_NAME}`) + '\n');
      } else {
        process.stdout.write(yellow(`  ${r.packageName}: not installed; not part of ${CLI_PACKAGE_NAME}`) + '\n');
      }
      continue;
    }

    const statusLabel = r.registryStatus === 'verified' ? green('PASS')
      : r.registryStatus === 'tamper_detected' ? red('TAMPER DETECTED')
      : r.registryStatus === 'error' ? red('error')
      : yellow('no data');

    const hashDisplay = r.localHash.slice(0, 16) + '...';

    process.stdout.write('\n');
    process.stdout.write(`  ${dim('Package')}          ${bold(r.packageName)}\n`);
    process.stdout.write(`  ${dim('Version')}          ${r.version}\n`);
    process.stdout.write(`  ${dim('Hash Check')}       ${statusLabel} ${dim('(SHA-256 ' + hashDisplay + ')')}\n`);

    // The level in words, before any number: its name beside its position
    // on the scale, and under a Blocked or Warning one the command to run.
    // A package the registry has no record of reads as that, never as a level.
    const answer = r.trustFound === false
      ? describeTrustAnswer(words, { found: false })
      : r.trustVerdict !== null || r.trustLevel !== null
        ? describeTrustAnswer(words, { trustLevel: r.trustLevel, verdict: r.trustVerdict })
        : null;
    if (answer !== null && (answer.level !== null || !answer.inRegistry)) {
      process.stdout.write(`  ${dim('Trust Level')}      ${paintTrust(answer.tone, answer.label)}\n`);
      const advice = trustAdviceLine(answer, r.packageName);
      if (advice !== null) {
        process.stdout.write(`                   ${paintTrust(answer.tone, advice)}\n`);
      }
    }
    // A package the registry lists and never scanned has no score: its 0 measures nothing.
    if (r.trustScore !== null && answer?.scanned !== false) {
      // API returns 0-1 scale; display as 0-100
      const displayScore = r.trustScore <= 1 ? Math.round(r.trustScore * 100) : Math.round(r.trustScore);
      const scoreColor = displayScore >= 80 ? green : displayScore >= 60 ? yellow : red;
      process.stdout.write(`  ${dim('Trust Score')}      ${scoreColor(`${displayScore} / 100`)} ${scoreVersionNote(r)}\n`);
    }
    if (r.trustVerdict !== null) {
      const verdictColor = r.trustVerdict === 'trusted' ? green
        : r.trustVerdict === 'caution' ? yellow
        : r.trustVerdict === 'untrusted' ? red
        : answer !== null && answer.level !== null ? (text: string) => paintTrust(answer.tone, text)
        : dim;
      process.stdout.write(`  ${dim('Trust Verdict')}    ${verdictColor(r.trustVerdict)}\n`);
    }
    if (r.oracleVerdict !== null) {
      const oracleLabel = r.oracleSignatureValid ? green('verified (Ed25519)') : yellow(r.oracleVerdict);
      process.stdout.write(`  ${dim('Oracle Signed')}    ${oracleLabel}\n`);
    }
    if (r.lastScannedAt) {
      process.stdout.write(`  ${dim('Last Scanned')}     ${dim(r.lastScannedAt)}\n`);
    }
    if (r.dependencyRiskCount !== null) {
      const depLabel = r.dependencyRiskCount === 0
        ? green('0 risks')
        : yellow(`${r.dependencyRiskCount} risk${r.dependencyRiskCount === 1 ? '' : 's'}`);
      process.stdout.write(`  ${dim('Dependencies')}     ${depLabel}\n`);
    }
  }

  process.stdout.write('\n');

  // Summary
  const verified = results.filter(r => r.registryStatus === 'verified').length;
  const tampered = results.filter(r => r.registryStatus === 'tamper_detected').length;
  const noData = results.filter(r => r.registryStatus === 'no_data' || r.registryStatus === 'error').length;
  const notInstalled = results.filter(r => r.registryStatus === 'not_installed').length;

  process.stdout.write(bold('Summary: '));
  const parts: string[] = [];
  if (verified > 0) parts.push(green(`${verified} verified`));
  if (tampered > 0) parts.push(red(`${tampered} tampered`));
  if (noData > 0) parts.push(yellow(`${noData} no data`));
  if (notInstalled > 0) parts.push(dim(`${notInstalled} not installed`));
  process.stdout.write(parts.join(', ') + '\n');

  process.stdout.write(dim(`Registry: ${registryUrl}\n`));

  if (tampered > 0) {
    process.stdout.write('\n' + red(bold('WARNING: Tamper detected in one or more packages.')) + '\n');
    process.stdout.write(red('Reinstall affected packages from a trusted source.\n'));
  }
}
