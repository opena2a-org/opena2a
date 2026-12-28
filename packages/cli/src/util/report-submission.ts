/**
 * Scan report submission -- shares detailed scan findings with the OpenA2A Registry
 * when the user has opted in via `opena2a config contribute on`.
 *
 * One command sends from here: `detect` sends the scan of an installed MCP
 * server package under that package's name. `scan --json` and `check --json`
 * on a directory hand the JSON the delegated scanner printed to
 * submitScanReport, and nothing is queued or published for it: that JSON
 * has no `packageName`, with a `package.json` in the directory or without
 * one. The scanner those two commands start adds one event of its own to a
 * batch while sharing is on, named by the `package.json` of the directory
 * or, where none names it, by the directory's name; that event holds counts
 * and no finding. `review`, `identity` and `scan-soul` send nothing: they
 * describe the user's own project, agent and governance file, none of which
 * is a package another user can look up.
 *
 * This enables the community intelligence loop:
 * 1. User scans a tool with HMA
 * 2. Findings are shared (opt-in) with the registry
 * 3. Registry aggregates data and generates advisories
 * 4. Other users see advisories via `opena2a init` and `opena2a verify`
 *
 * Contribution prompting is delayed until after the user has run 3+ scans,
 * so they see value before being asked to share. The prompt is the consent
 * text of @opena2a/cli-ui, which lists what is sent key by key.
 */

import { readFileSync } from 'node:fs';
import { dim, yellow, cyan } from './colors.js';
import { validateRegistryUrl } from './validate-registry-url.js';
import { describeRegistryFailure } from './registry-failure.js';
import { getVersion } from './version.js';
import { recordSharedScan, recordLookups } from '@opena2a/shared';
import type { ScanSubmission } from '@opena2a/registry-client' with { 'resolution-mode': 'import' };

// --- Types ---

/**
 * A finding as a report carries it. The reports the CLI builds name the check
 * in `findingId`; the scanner's own finding objects, which `detect` passes on,
 * name it in `checkId`. publishedFindings says which fields are sent.
 */
export interface ScanFinding {
  checkId?: string;
  findingId?: string;
  severity: string;
  category: string;
  /** Whether the check passed. The reports the CLI builds hold failed checks only and leave it out. */
  passed?: boolean;
  title?: string;
  description?: string;
  cweId?: number;
  filePath?: string;
  lineNumber?: number;
  autoFixable?: boolean;
  attackClass?: string;
}

export interface ScanReport {
  /** Package name being scanned */
  packageName: string;
  /** Package version */
  packageVersion?: string;
  /**
   * Package type: a Registry package type (`mcp_server`, `a2a_agent`), sent
   * as the published scan's `projectType`; or, for a package the Registry
   * resolves by name alone, its ecosystem (`npm`). A report carrying any
   * other value is not sent.
   */
  packageType?: string;
  /** Ecosystem the package is published in (`npm`, `pypi` or `github`), when `packageType` names a package type. A report carrying any other value is not sent. */
  ecosystem?: string;
  /** Scanner name */
  scannerName: string;
  /** Scanner version */
  scannerVersion: string;
  /** Overall score (0-100) */
  overallScore: number;
  /** Scan duration in ms */
  scanDurationMs: number;
  /** Finding counts by severity */
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  /** Overall verdict */
  verdict: string;
  /** Detailed findings */
  findings: ScanFinding[];
  /** MCP tool names detected */
  mcpTools?: string[];
  /** A2A agent card fields detected */
  a2aCapabilities?: string[];
}

// --- Governance scans ---

/**
 * Whether parsed scanner output is a scan-soul governance result: it carries
 * a `domains` list and a `grade`. Such a result describes the user's own
 * governance file, which is not a package another user can look up, so no
 * command sends it to the Registry.
 */
export function isGovernanceReport(raw: unknown): boolean {
  if (typeof raw !== 'object' || raw === null) return false;
  const { domains, grade } = raw as { domains?: unknown; grade?: unknown };
  return Boolean(domains) && Boolean(grade);
}

// --- Submission ---

/** The ecosystems the Registry keeps a community scan and a queued contribution for. */
const REGISTRY_ECOSYSTEMS = new Set(['npm', 'pypi', 'github']);

/** The package types the Registry keeps a package under. */
const REGISTRY_PACKAGE_TYPES = new Set(['mcp_server', 'a2a_agent', 'skill', 'ai_tool', 'llm', 'library']);

/**
 * The two identity fields the Registry reads from a published scan, or null
 * when the report's package type or ecosystem is not one of the values
 * listed above, and then the report is not sent. The Registry reads the
 * package type from `projectType` and the ecosystem from `ecosystem`, and a
 * report's `packageType` may carry either kind of value: a value that names
 * an ecosystem (`npm`) goes to `ecosystem` with no `projectType`, so that the
 * Registry resolves the package by name alone; a Registry package type
 * (`mcp_server`, as detect sends) goes to `projectType`, with the report's
 * own `ecosystem` beside it. Only the fields that have a value are returned,
 * so the published body carries no empty field. A report typed `governance`
 * or `trust` names no package and is not sent: review, identity and scan-soul
 * build no report at all. The report detect builds carries literals it sets
 * (`mcp_server` and `npm`); a report the CLI parses from a delegated
 * scanner's JSON output carries whatever that scanner printed, so the values
 * of every report are checked here alike.
 */
function registryIdentity(report: ScanReport): { projectType?: string; ecosystem?: string } | null {
  // A report parsed from a scanner's JSON may carry null for a value it lacks.
  const type = report.packageType ?? undefined;
  const ecosystem = report.ecosystem ?? undefined;
  if (ecosystem !== undefined && !REGISTRY_ECOSYSTEMS.has(ecosystem)) return null;
  if (type === undefined) return ecosystem === undefined ? {} : { ecosystem };
  if (REGISTRY_ECOSYSTEMS.has(type)) return { ecosystem: ecosystem ?? type };
  if (!REGISTRY_PACKAGE_TYPES.has(type)) return null;
  return ecosystem === undefined ? { projectType: type } : { projectType: type, ecosystem };
}

/**
 * The findings as both endpoints receive them: the check id (as `checkId` and
 * again as `name`), the severity, whether the check passed, an empty
 * `message`, the category and, when the finding has one, the attack class.
 * The title, the description, the scanner's message and the file path are not
 * among them. A finding with no check id is left out.
 */
function publishedFindings(findings: ScanFinding[]): ScanSubmission['findings'] {
  return findings.flatMap(f => {
    const checkId = f.checkId ?? f.findingId;
    if (typeof checkId !== 'string' || checkId === '') return [];
    return [{
      checkId,
      name: checkId,
      severity: f.severity,
      passed: typeof f.passed === 'boolean' ? f.passed : false,
      message: '',
      category: f.category,
      ...(f.attackClass ? { attackClass: f.attackClass } : {}),
    }];
  });
}

export async function submitScanReport(
  registryUrl: string,
  report: ScanReport,
  verbose?: boolean,
): Promise<boolean> {
  // A report that names no package is neither queued nor published: the JSON
  // that `scan` and `benchmark` print has no `packageName`.
  if (!report.packageName) return false;

  // A report whose package type or ecosystem is not one registryIdentity
  // knows is neither queued nor published.
  const identity = registryIdentity(report);
  if (!identity) return false;

  // The contributor salt is created here and nowhere else: on the first scan
  // contributed while contribution is enabled. `telemetry status`, `on` and
  // `off` only read it.
  if (await isContributeEnabled()) {
    try {
      const { ensureContributorSalt } = await import('./contributor-token.js');
      ensureContributorSalt();
    } catch {
      // A salt that cannot be written is not a reason to fail the scan.
    }
  }

  // Also queue via @opena2a/contribute for buffered submission
  try {
    const { contribute } = await import('@opena2a/contribute');
    await contribute.scanResult({
      tool: report.scannerName ?? 'opena2a-cli',
      toolVersion: report.scannerVersion || getVersion(),
      packageName: report.packageName,
      packageVersion: report.packageVersion,
      // The ecosystem as the report names it; the Registry keeps the event
      // only for npm, pypi or github and skips any other value.
      ecosystem: report.ecosystem ?? report.packageType,
      totalChecks: (report.criticalCount + report.highCount + report.mediumCount + report.lowCount + report.infoCount) || 0,
      passed: 0, // not available from ScanReport shape
      critical: report.criticalCount,
      high: report.highCount,
      medium: report.mediumCount,
      low: report.lowCount,
      score: report.overallScore,
      verdict: report.verdict,
      durationMs: report.scanDurationMs,
      registryUrl,
      verbose,
    });
  } catch {
    // @opena2a/contribute not available or errored -- non-critical
  }

  // Publish via unified /api/v1/trust/publish endpoint
  try {
    validateRegistryUrl(registryUrl);

    const { RegistryClient, RegistryApiError, firstPartySignerFromEnv } =
      await import('@opena2a/registry-client');
    const client = new RegistryClient({
      baseUrl: registryUrl,
      userAgent: `opena2a-cli/${getVersion()}`,
      cache: false,
    });

    // First-party provenance: only when run in our own CI with the signing key in the
    // environment. End-user CLI runs (no key) publish as community — the safe default,
    // since those scans genuinely ARE community. opena2a-cli is NOT first_party_scanner;
    // its first-party context is `ci`.
    const signer = firstPartySignerFromEnv({
      keyEnv: 'OPENA2A_CLI_SIGNING_KEY',
      source: 'ci',
    });

    const submission: ScanSubmission = {
      name: report.packageName,
      version: report.packageVersion,
      ...identity,
      score: report.overallScore,
      maxScore: 100,
      tool: report.scannerName || 'opena2a-cli',
      toolVersion: report.scannerVersion || getVersion(),
      findings: publishedFindings(report.findings),
      scanTimestamp: new Date().toISOString(),
      verdict: report.verdict === 'fail' ? 'fail' : report.verdict === 'warnings' ? 'warn' : 'pass',
    };

    try {
      const result = await client.publishScan(submission, signer);
      // The client checks only that the answer is a JSON object, so an answer
      // that did not throw is not yet an accepted share: the share is noted
      // only when the answer says `accepted: true`.
      if (result.accepted === true) {
        recordAcceptedShare(submission, `${registryUrl}/api/v1/trust/publish`);
      }

      if (verbose && result.publishId) {
        process.stderr.write(dim(`Published to registry (${result.publishId.slice(0, 8)})\n`));
      } else if (verbose) {
        process.stderr.write(dim('Scan report shared with OpenA2A community.\n'));
      }
      return true;
    } catch (err) {
      // Fall back to legacy endpoint if unified endpoint returned 404
      if (err instanceof RegistryApiError && err.statusCode === 404) {
        return submitLegacyScanReport(registryUrl, submission, verbose);
      }
      throw err;
    }
  } catch (err) {
    // A share that fails does not fail the scan. With --verbose the reason is
    // printed: the registry client's message names the cause of a network
    // failure, and the wait the registry asked for is added when it named one.
    if (verbose) {
      const reason = describeRegistryFailure(err);
      process.stderr.write(dim(`Scan report not shared${reason ? `: ${reason}` : '.'}\n`));
    }
    return false;
  }
}

// --- Config helpers (dynamic import to avoid circular deps) ---

async function loadShared(): Promise<any> {
  const shared = await import('@opena2a/shared') as any;
  return 'default' in shared ? shared.default : shared;
}

// --- Local record of what was shared ---

/**
 * Note a share the Registry accepted in the history file on this machine
 * (`~/.opena2a/history.json`): the time, the package name, the package
 * version, the tool and the URL that accepted it. The record is read by
 * `opena2a config contribute` and is not sent anywhere; nothing is printed
 * here. A record that cannot be written does not change the outcome of the
 * share, and an installed shared package without the function keeps none.
 */
function recordAcceptedShare(submission: ScanSubmission, endpoint: string): void {
  try {
    if (typeof recordSharedScan !== 'function') return;
    recordSharedScan({
      timestamp: submission.scanTimestamp,
      packageName: submission.name,
      packageVersion: submission.version,
      tool: submission.tool,
      endpoint,
    });
  } catch {
    // The share was accepted whether or not it could be noted here.
  }
}

/**
 * Count Registry lookups in the same file: `answered` lookups the Registry
 * answered, `withSharedScans` of which counted at least one shared scan.
 * Two totals are kept, not the names looked up, and they are not sent
 * anywhere.
 */
export function recordRegistryLookups(answered: number, withSharedScans: number): void {
  if (answered <= 0) return;
  try {
    if (typeof recordLookups !== 'function') return;
    recordLookups(answered, withSharedScans);
  } catch {
    // A count that cannot be written is not a reason to fail the lookup.
  }
}

export async function isContributeEnabled(): Promise<boolean> {
  try {
    const mod = await loadShared();
    return mod.isContributeEnabled();
  } catch {
    return false;
  }
}

/**
 * The saved contribution choice, as the user config file holds it: `true`
 * when `contribute.enabled` is on, `false` when it is saved as off, and
 * `undefined` when the file or the key is missing, which shares nothing.
 * Reads the file and writes nothing, so `opena2a --help` can call it.
 */
export async function readContributeChoice(): Promise<boolean | undefined> {
  try {
    const mod = await loadShared();
    const saved = JSON.parse(readFileSync(mod.getUserConfigPath(), 'utf-8'))?.contribute?.enabled;
    if (saved === false) return false;
    // Any other value counts the way isContributeEnabled counts it.
    return saved ? true : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The registry every command should talk to.
 *
 * Canonical host, defined once. Each command used to carry its own
 * `DEFAULT_REGISTRY_URL` constant, which is how the CLI ended up advertising
 * `https://api.oa2a.org` in `scan --help` while `config show` reported
 * `https://registry.opena2a.org` — a host that deliberately has no DNS,
 * because it names the unreleased Registry FRONTEND, not the API. Do not
 * "fix" a failure against that host by creating the record.
 */
export const CANONICAL_REGISTRY_URL = 'https://api.oa2a.org';

/**
 * Hosts a config may still be pinned to from an older install. Superset of the
 * list in `@opena2a/shared`, so a CLI running against an older pinned shared
 * package still resolves them — the miss this closes was exactly that: the CLI
 * pinned `@opena2a/shared@0.1.0`, whose DEFAULT_CONFIG shipped
 * `registry.opena2a.org` and which had no migration at all, so every fresh
 * install failed `opena2a trust <pkg>` with "fetch failed" until the user ran
 * some other command that happened to rewrite the config.
 */
const STALE_REGISTRY_HOSTS = [
  'https://registry.opena2a.org',
  'http://registry.opena2a.org',
  'https://api.opena2a.org',
  'http://api.opena2a.org',
];

/** Hostnames — not URL prefixes — that no longer resolve. */
const STALE_REGISTRY_HOSTNAMES = new Set([
  'registry.opena2a.org',
  'api.opena2a.org',
]);

export function isStaleRegistryUrl(url: string): boolean {
  const trimmed = url.trim();
  if (!trimmed) return false;
  // Compare the parsed HOSTNAME, not a string prefix. Prefix matching missed
  // every DNS-equivalent spelling — `:443`, a `user@` prefix, a trailing dot,
  // `?query` and `#fragment` all reached the dead host unchanged — while a
  // parsed hostname is exactly the thing DNS resolves. A trailing dot is the
  // fully-qualified form of the same name, so it is stripped before comparison.
  try {
    const host = new URL(trimmed).hostname.toLowerCase().replace(/\.$/, '');
    return STALE_REGISTRY_HOSTNAMES.has(host);
  } catch {
    // Unparseable: not something we can claim is stale. It is handled by the
    // validator in `getRegistryUrl`, which fails rather than redirecting.
    return false;
  }
}

/**
 * Resolve the registry URL a command should use.
 *
 * Always returns a usable URL. Unset and known-stale both resolve to the
 * canonical host, so no caller needs its own `|| 'https://...'` fallback — and
 * a caller that forgets one cannot silently inherit a dead hostname.
 */
export async function getRegistryUrl(): Promise<string> {
  let url: string;
  try {
    const mod = await loadShared();
    url = ((mod.loadUserConfig().registry?.url ?? '') as string).trim();
  } catch {
    // The config could not be read at all. There is no configured destination
    // to honour, so this is the same situation as a fresh install.
    return CANONICAL_REGISTRY_URL;
  }

  // Unset, or a host we know is dead: the canonical API is the intended answer.
  if (!url || isStaleRegistryUrl(url)) return CANONICAL_REGISTRY_URL;

  // A URL IS configured. From here the only safe outcomes are "use it" or
  // "fail" — never "silently use ours instead".
  //
  // Wrapping this in a catch that fell back to the canonical host made the
  // resolver fail-OPEN on the egress destination: a user who deliberately set
  // `http://registry.internal.corp` (rejected — the validator requires https)
  // or whose config held a typo would have had scan reports, finding titles and
  // verdicts POSTed to api.oa2a.org instead of nowhere. Consent covers whether
  // to share, not with whom.
  validateRegistryUrl(url);
  return url;
}

/**
 * Record that a scan was completed and conditionally show the contribute prompt.
 * Only prompts after 3+ scans, and not if the user already opted in or recently
 * dismissed the prompt. This lets us demonstrate value first.
 */
export async function recordScanAndMaybePrompt(
  opts: { machineReadable?: boolean } = {},
): Promise<void> {
  try {
    const mod = await loadShared();
    mod.incrementScanCount();

    // The contribute prompt is interactive guidance written to stderr. Never emit
    // it in machine-readable mode (--json / --format json|sarif / --ci) or when
    // stdout is not a TTY — otherwise a `check --json 2>&1 | jq` merges the banner
    // into the parsed stream and breaks it (issue: 0.10.8 release-test P2). The
    // scan count is still recorded so the prompt fires on a later interactive run.
    const machineReadable = opts.machineReadable === true || !process.stdout.isTTY;
    if (!machineReadable && mod.shouldPromptContribute()) {
      await printContributePrompt();
      // Mark as shown so it doesn't repeat every scan
      mod.dismissContributePrompt();
    }
  } catch {
    // Non-critical
  }
}

/**
 * Legacy fallback: POST to /api/v1/trust/scan-report when unified endpoint returns 404.
 * The body is the one the unified endpoint was given, not the report it was made from.
 */
async function submitLegacyScanReport(
  registryUrl: string,
  submission: ScanSubmission,
  verbose?: boolean,
): Promise<boolean> {
  try {
    const url = `${registryUrl}/api/v1/trust/scan-report`;
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      },
      body: JSON.stringify(submission),
      signal: AbortSignal.timeout(10_000),
    });

    if (response.ok) {
      recordAcceptedShare(submission, url);
      if (verbose) {
        process.stderr.write(dim('Scan report shared with OpenA2A community (legacy).\n'));
      }
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Print the consent text of @opena2a/cli-ui to stderr: what sharing sends,
 * what it does not, the token, the tools the choice covers, what comes back
 * and the two commands that change the choice. The text is the one
 * `docs/commands.md` shows under "Sharing scan results". It asks nothing, so
 * the scan that prints it does not wait.
 */
async function printContributePrompt(): Promise<void> {
  // cli-ui is an ES module and this package is CommonJS, so it is imported here.
  const { contributionConsentLines } = await import('@opena2a/cli-ui');
  const lines = contributionConsentLines({ command: 'opena2a' });
  const firstBreak = lines.indexOf('');
  const out = lines.map((line, i) => {
    if (line === '') return '';
    // The question the text opens with, then the rest of it.
    if (i < firstBreak) return `  ${cyan(line)}`;
    const step = /^(Turn on: {2}|Turn off: )(.*)$/.exec(line);
    return step ? `  ${dim(step[1])}${yellow(step[2])}` : `  ${dim(line)}`;
  });
  process.stderr.write(`\n${out.join('\n')}\n\n`);
}
