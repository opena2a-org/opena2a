/**
 * opena2a protect — Detect credentials and migrate to Secretless vault.
 *
 * Flow:
 * 1. Run HMA CRED + DRIFT checks on the target directory
 * 2. For each detected credential with a raw value:
 *    a. Store in Secretless SecretStore
 *    b. Replace in source file with environment variable reference
 *    c. Register broker policy (default: deny-all, must be explicitly allowed)
 *    d. Add to .env.example
 * 3. Re-run scan to verify clean
 * 4. Output migration report
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { bold, green, yellow, red, cyan, dim, gray, white } from '../util/colors.js';
import { Spinner } from '../util/spinner.js';
import { severityLabel, formatDuration, table } from '../util/format.js';
import { ensurePythonOsImport } from '../util/python-os-import.js';

// --- Types ---

/**
 * A credential as a report names it: what it is and where it was found, never
 * its value. A report is printed, written to files and read by other programs.
 */
type ReportedCredential = Omit<CredentialMatch, 'value'>;

export interface MigrationResult {
  /** Credential that was migrated, without its value */
  credential: ReportedCredential;
  /** Whether the value was stored in Secretless vault */
  stored: boolean;
  /** Where the credential was actually stored */
  storageLocation?: 'vault' | 'none';
  /** Whether the source file was updated */
  replaced: boolean;
  /** Whether a broker policy was created */
  policyCreated: boolean;
  /** Error message if migration failed */
  error?: string;
}

interface KeyFileFinding {
  /** Absolute path to the key/cert file */
  filePath: string;
  /** Path relative to the scan target (for display) */
  relativePath: string;
  /** CRED-KEYFILE (private-key-bearing) or CRED-CERTFILE (X.509 cert) */
  findingId: 'CRED-KEYFILE' | 'CRED-CERTFILE';
  /** Severity per crypto-key-files.ts: critical for .key/.pem/.p12/.pfx, medium for .crt/.cer */
  severity: 'critical' | 'medium';
  /** Human-readable title (e.g. "Private key file") */
  title: string;
  /** Why this is a credential surface */
  explanation: string;
  /** The command that stops git tracking the file; never a shell chain */
  remediation: string;
  /** The sentence printed with it: revoke at the issuer first, then .gitignore */
  remediationNote: string;
}

interface ProtectReport {
  /** Target directory */
  targetDir: string;
  /** Total credentials found */
  totalFound: number;
  /** Successfully migrated */
  migrated: number;
  /** Failed migrations */
  failed: number;
  /** Skipped (already using env vars, etc.) */
  skipped: number;
  /** Individual results */
  results: MigrationResult[];
  /**
   * True only when no credential protect found is left in the source, the
   * re-scan (unless skipped) finds none, and there is no key or cert file.
   */
  verificationPassed: boolean;
  /** Duration in milliseconds */
  durationMs: number;
  /** Liveness verification results for DRIFT findings (the finding's envVar -> result) */
  livenessResults?: Record<string, LivenessResult>;
  /** AI tool config files updated with secretless instructions */
  aiToolsUpdated?: string[];
  /** Additional fixes applied beyond credential migration */
  additionalFixes?: AdditionalFixes;
  /** Security score before fixes */
  scoreBefore?: number;
  /** Security score after fixes; a credential left in the source still counts */
  scoreAfter?: number;
  /**
   * Cryptographic key / cert files in source (CRED-KEYFILE / CRED-CERTFILE).
   * Surface only — protect does NOT revoke or re-encrypt binary key material;
   * the key is revoked with the CA or service that issued it, then the file is
   * untracked and its extension added to .gitignore. Closes #126.
   */
  keyFiles?: KeyFileFinding[];
}

interface AdditionalFixes {
  gitignoreFixed?: boolean;
  gitExclusionsAdded?: string[];
  configsSigned?: number;
  configsSignedFiles?: string[];
}

export interface ProtectOptions {
  /** Target directory to scan and protect */
  targetDir: string;
  /** Dry run mode (show what would change, don't modify) */
  dryRun?: boolean;
  /** Verbose output */
  verbose?: boolean;
  /** CI mode (no interactive prompts) */
  ci?: boolean;
  /** Output format */
  format?: 'text' | 'json';
  /** Skip verification re-scan */
  skipVerify?: boolean;
  /**
   * Ask the issuer whether a found Google API key or AWS key pair is live.
   * Sends the key, or a request signed with it, to that issuer. Off unless set.
   */
  checkLiveness?: boolean;
  /** Accepted for older scripts. With it there is no check, whatever checkLiveness says. */
  skipLiveness?: boolean;
  /** Path to write interactive HTML report */
  report?: string;
  /** Skip config signing phase */
  skipSign?: boolean;
  /** Skip git hygiene fixes (.gitignore, .git/info/exclude) */
  skipGit?: boolean;
  /**
   * AAP grant reference (e.g. grant://opena2a-protect). When set, protect calls the
   * local Secretless broker before any scan; the broker is the policy decision point
   * and a 403 hard-fails this command. AAP §6.6 (uniform opaque denial).
   */
  grant?: string;
  /** Path to a JSON file containing the agent's ATX. Required when `grant` is set. */
  atxPath?: string;
  /** Override the broker socket path (defaults to ~/.secretless-ai/broker.sock). */
  brokerSocket?: string;
  /** Override the broker token path (defaults to ~/.secretless-ai/broker.token). */
  brokerTokenPath?: string;
  /** Override the agent ID sent to the broker. Defaults to "opena2a_protect_cli". */
  grantAgentId?: string;
}

// --- Credential patterns (shared module) ---

import {
  CREDENTIAL_PATTERNS,
  SKIP_DIRS,
  SKIP_EXTENSIONS,
  walkFiles,
  isSuppressedCredentialValue,
  loadKnownExampleKeys,
  refineCredentialLabel,
  loadCanonicalPatterns,
  loadCanonicalAllowlist,
  collectCatalogMatches, credentialTypeCount, describeMigrationOutcome,
  type CanonicalCredentialPattern,
  type CredentialMatch,
} from '../util/credential-patterns.js';
import {
  verifyDriftFindings,
  applyLivenessResults,
  type LivenessResult,
} from '../util/drift-verification.js';
import { scanMcpCredentials, scanAiConfigFiles, loadMcpScanCatalog } from '../util/ai-config.js';
import { addReferencedNames, addProjectFileNames } from '../util/protect-names.js';
import { keyFileRemediation, scanCryptoKeyFiles } from '../util/crypto-key-files.js';
import { calculateSecurityScore } from '../util/scoring.js';
import { runScoringChecks } from '../util/hygiene.js';
import { BrokerClient, GrantDeniedError, BrokerGrantError, BrokerUnexpectedStatusError, DEFAULT_SOCKET_PATH } from '../aap/index.js';

/**
 * Strip ANSI / C0 control characters from a string before writing to stderr.
 * The grant reference and broker-supplied error text are user-controlled and
 * could otherwise inject terminal escape sequences (clear-screen, cursor-home,
 * fake error text) into the user's session.
 */
function sanitizeForTty(s: string): string {
  return s.replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '?');
}

/**
 * Defensive structural check on the user-supplied ATX before forwarding to the
 * broker. The broker also validates, but the broker's 400 carries response
 * text we don't want to surface (per AAP §6.6); a same-process check returns
 * a clear actionable message instead.
 */
function isStructurallyValidAtx(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  return typeof v.atcVersion === 'string' && typeof v.agentId === 'string';
}

const MAX_ATX_FILE_BYTES = 256 * 1024; // 256 KiB

// --- What a report may carry ---

/** The fields of a match that a report carries: all of them but the value. */
function reportedCredential(match: CredentialMatch): ReportedCredential {
  const { value: _value, ...reported } = match;
  return reported;
}

const REDACTED = '[REDACTED]';

/**
 * Text from a store or the file system, with a credential's value taken out.
 * A failed store can repeat what it was given in its error message, and that
 * message is printed and written into the report.
 */
function withoutValue(text: string, value: string): string {
  return value ? text.split(value).join(REDACTED) : text;
}

/**
 * The liveness results as a report carries them. The check keys its results
 * by credential value; a report names each one by the envVar of the finding
 * it belongs to, the same name that finding has in `results`. Two findings
 * that share a name keep both results: the later one adds its location.
 */
function reportedLivenessResults(
  targetDir: string,
  matches: CredentialMatch[],
  livenessResults: Map<string, LivenessResult> | undefined,
): Record<string, LivenessResult> | undefined {
  if (!livenessResults || livenessResults.size === 0) return undefined;
  const reported: Record<string, LivenessResult> = {};
  for (const match of matches) {
    const result = livenessResults.get(match.value);
    if (!result) continue;
    const key = Object.prototype.hasOwnProperty.call(reported, match.envVar)
      ? `${match.envVar}@${path.relative(targetDir, match.filePath)}:${match.line}`
      : match.envVar;
    // A failed request can name the URL it was sent to, which holds the key.
    reported[key] = result.error === undefined
      ? result
      : { ...result, error: withoutValue(result.error, match.value) };
  }
  return reported;
}

/**
 * The base a scan numbered a match's name from, where the walk recorded none:
 * the prefix of the local pattern or of the catalog entry its findingId names.
 * The name itself, less a number at its end, for a finding neither list holds.
 */
function envVarBaseOf(match: CredentialMatch, catalog: CanonicalCredentialPattern[]): string {
  const local = CREDENTIAL_PATTERNS.find(p => p.id === match.findingId);
  if (local) return local.envVarPrefix;
  const entry = catalog.find(cp => `CRED-CAT-${cp.id}` === match.findingId);
  return entry ? entry.envPrefix : match.envVar.replace(/_\d+$/, '');
}

/** The first of BASE, BASE_2, BASE_3, ... that `taken` does not hold. */
function nextFreeEnvVarName(base: string, taken: ReadonlySet<string>): string {
  if (!taken.has(base)) return base;
  let n = 2;
  while (taken.has(`${base}_${n}`)) n++;
  return `${base}_${n}`;
}

// --- Core logic ---

/**
 * Main protect command. Scans for credentials, migrates to vault, verifies clean.
 */
export async function protect(options: ProtectOptions): Promise<number> {
  const startTime = Date.now();
  const targetDir = path.resolve(options.targetDir);

  if (!fs.existsSync(targetDir)) {
    process.stderr.write(red(`Target directory not found: ${targetDir}\n`));
    return 1;
  }

  if (options.grant) {
    const gateResult = await aapGate(options, targetDir);
    if (gateResult !== 0) return gateResult;
  }

  if (options.dryRun) {
    process.stderr.write(yellow('[DRY RUN] No files will be modified.\n\n'));
  }

  // Phase 1: Scan for credentials (source files + MCP configs)
  const spinner = new Spinner('Scanning for credentials...');
  spinner.start();

  // The walk also collects the names its files already refer to, and the base
  // each match was numbered from.
  const namesInUse = new Set<string>();
  const sourceBases = new Map<CredentialMatch, string>();
  let matches = await scanForCredentials(targetDir, { referenced: namesInUse, bases: sourceBases });
  addProjectFileNames(targetDir, namesInUse);

  // Also scan MCP config files (skipped by walkFiles due to dot-file/JSON
  // filtering), with the local patterns and then the catalog, loaded once here
  // as the source walk loads it for itself; the two scores below use it too.
  const mcpCatalog = await loadMcpScanCatalog();
  const mcpCreds = scanMcpCredentials(targetDir, mcpCatalog);
  // A value appears once, and no name is shared by two different values: each
  // match is stored under its name, so a shared one would keep the later value
  // only. That holds across runs too: a name the project's files refer to
  // stands for a value an earlier run stored, so it is taken before any name
  // is given, and both numberings start from that set. The walk and the MCP
  // scan each numbered their names on their own, so a match whose name is
  // taken goes to the next free name of its base, source matches first.
  const seenValues = new Set(matches.map(m => m.value));
  const takenNames = new Set(namesInUse);
  for (const m of matches) {
    if (takenNames.has(m.envVar)) {
      m.envVar = nextFreeEnvVarName(sourceBases.get(m) ?? envVarBaseOf(m, mcpCatalog.catalog), takenNames);
    }
    takenNames.add(m.envVar);
  }
  for (const mc of mcpCreds) {
    if (seenValues.has(mc.value)) continue;
    if (takenNames.has(mc.envVar)) {
      mc.envVar = nextFreeEnvVarName(envVarBaseOf(mc, mcpCatalog.catalog), takenNames);
    }
    matches.push(mc);
    seenValues.add(mc.value);
    takenNames.add(mc.envVar);
  }

  // Detect cryptographic key/cert files by extension (.key/.pem/.p12/.pfx + .crt/.cer).
  // protect cannot migrate these to a vault — they're binary key material that
  // requires CA-side rotation — but surfacing them tells the user the file is
  // a credential and what to do about it. Closes #126.
  const keyFiles: KeyFileFinding[] = scanCryptoKeyFiles(targetDir).map(m => ({
    filePath: m.filePath,
    relativePath: path.relative(targetDir, m.filePath),
    findingId: m.findingId as 'CRED-KEYFILE' | 'CRED-CERTFILE',
    severity: m.severity as 'critical' | 'medium',
    title: m.title,
    explanation: m.explanation ?? '',
    ...keyFileRemediation(m.findingId, path.relative(targetDir, m.filePath)),
  }));

  spinner.stop();

  const isJson = options.format === 'json';

  // Snapshot the "before" score now, before any filesystem changes.
  // This ensures the score reflects the state init would have seen.
  let scoreBefore: number | undefined;
  try {
    const credsBySeverityBefore: Record<string, number> = {};
    for (const m of matches) {
      credsBySeverityBefore[m.severity] = (credsBySeverityBefore[m.severity] || 0) + 1;
    }
    const checksBefore = runScoringChecks(targetDir, matches.length, mcpCatalog);
    scoreBefore = calculateSecurityScore(credsBySeverityBefore, checksBefore).score;
  } catch {
    // best-effort
  }

  if (matches.length === 0) {
    if (!isJson) {
      if (keyFiles.length === 0) {
        process.stdout.write(green('No hardcoded credentials detected.\n'));
        process.stdout.write(dim('protect also applies git hygiene and config signing.\n'));
      } else {
        process.stdout.write(green('No hardcoded text credentials detected.\n'));
      }
      printKeyFileWarnings(keyFiles);
    }

    // Even without credentials, apply git hygiene and config signing fixes
    const noCredFixes: AdditionalFixes = {};
    let anyFix = false;

    if (!options.skipGit && !options.dryRun) {
      const gitignoreFixed = fixGitignore(targetDir, false);
      if (gitignoreFixed) {
        noCredFixes.gitignoreFixed = true;
        anyFix = true;
        if (!isJson) process.stdout.write(dim('Added .env exclusion to .gitignore\n'));
      }
      const exclusionsAdded = fixAiConfigExclusion(targetDir, false);
      if (exclusionsAdded.length > 0) {
        noCredFixes.gitExclusionsAdded = exclusionsAdded;
        anyFix = true;
        if (!isJson) process.stdout.write(dim(`Added ${exclusionsAdded.length} AI config file${exclusionsAdded.length === 1 ? '' : 's'} to .git/info/exclude\n`));
      }
    }

    if (!options.skipSign && !options.dryRun) {
      try {
        const { signConfigFilesSilent } = await import('./guard.js');
        const signResult = await signConfigFilesSilent(targetDir, { report: isJson ? 'stderr' : 'stdout' });
        if (signResult.signed > 0) {
          noCredFixes.configsSigned = signResult.signed;
          noCredFixes.configsSignedFiles = signResult.files;
          anyFix = true;
          if (!isJson) {
            process.stdout.write(green(`Signed ${signResult.signed} config file${signResult.signed === 1 ? '' : 's'}:\n`));
            for (const f of signResult.files) {
              process.stdout.write(`  ${dim(f)}\n`);
            }
            process.stdout.write(dim('After editing signed files: ') + 'opena2a guard resign\n');
            process.stdout.write(dim('To undo signing:           ') + 'rm .opena2a/guard/signatures.json\n');
          }
        }
      } catch {
        // best-effort
      }
    }

    if (isJson) {
      const report: ProtectReport = {
        targetDir,
        totalFound: 0,
        migrated: 0,
        failed: 0,
        skipped: 0,
        results: [],
        // Verification passes only when nothing was left for the user to do.
        // Key files are unmigrated surface — flag them as failed verification
        // so CI consumers (--ci callers) get a non-clean signal. Closes #126.
        verificationPassed: keyFiles.length === 0,
        durationMs: Date.now() - startTime,
        ...(anyFix ? { additionalFixes: noCredFixes } : {}),
        ...(keyFiles.length > 0 ? { keyFiles } : {}),
      };
      process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    } else if (anyFix) {
      process.stdout.write(dim(`Completed in ${formatDuration(Date.now() - startTime)}\n`));
    }
    // Exit non-zero when key files were detected but not remediated — they
    // are a credential surface protect could not handle automatically.
    return keyFiles.length > 0 ? 1 : 0;
  }

  // Phase 1.5: Liveness verification for DRIFT findings. It sends a found
  // Google API key, or a request signed with a found AWS secret, to the key's
  // issuer, so it runs only when --check-liveness asks for it.
  let livenessResults: Map<string, LivenessResult> | undefined;
  const hasDriftFindings = matches.some(m => m.findingId.startsWith('DRIFT-'));
  const checkLiveness = options.checkLiveness === true && !options.skipLiveness;

  if (hasDriftFindings && checkLiveness) {
    if (!isJson) {
      spinner.update('Verifying credential drift (liveness check)...');
      spinner.start();
    }

    livenessResults = await verifyDriftFindings(matches);
    matches = applyLivenessResults(matches, livenessResults);

    if (!isJson) {
      spinner.stop();
      process.stdout.write('\n' + bold('Drift Verification Results') + '\n');
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      for (const [_key, result] of livenessResults) {
        if (result.live) {
          process.stdout.write(
            red(`${result.findingId}: DRIFT CONFIRMED`) +
            ' -- ' + white(result.detail) + '\n'
          );
          process.stdout.write(
            '  Severity escalated: ' + severityLabel('high') + ' -> ' + severityLabel('critical') + '\n\n'
          );
        } else if (result.checked && !result.error) {
          process.stdout.write(
            yellow(`${result.findingId}: `) + white(result.detail) + '\n\n'
          );
        } else if (result.error) {
          process.stdout.write(
            yellow(`${result.findingId}: `) + white(result.detail) + '\n\n'
          );
        }
      }
    }
  } else if (matches.some(m => m.findingId === 'DRIFT-001' || m.findingId === 'DRIFT-002') && !isJson) {
    process.stdout.write(yellow('Liveness not checked. --check-liveness asks the issuer and sends it the found key.') + '\n\n');
  }

  if (!isJson) {
    process.stdout.write(bold(`Found ${matches.length} credential(s) in ${targetDir}\n\n`));

    // Show findings table
    const findingsRows = matches.map(m => [
      severityLabel(m.severity),
      m.findingId,
      m.title,
      path.relative(targetDir, m.filePath) + ':' + m.line,
      m.envVar,
    ]);
    process.stdout.write(table(findingsRows, ['Severity', 'ID', 'Type', 'Location', 'Env Var']) + '\n\n');

    // Show detailed explanations (non-CI only), deduplicated by finding type
    if (!options.ci) {
      const seenTypes = new Set<string>();
      for (const m of matches) {
        const key = m.findingId + ':' + m.title;
        if (seenTypes.has(key)) continue;
        seenTypes.add(key);
        const count = matches.filter(x => x.findingId === m.findingId && x.title === m.title).length;
        process.stdout.write(bold(`${m.findingId}: ${m.title}`) + (count > 1 ? dim(` (${count} instances)`) : '') + '\n');
        if (m.explanation) {
          process.stdout.write(dim('  Why: ') + m.explanation + '\n');
        }
        if (m.businessImpact) {
          process.stdout.write(dim('  Impact: ') + m.businessImpact + '\n');
        }
        process.stdout.write('\n');
      }
    }
  }

  if (options.dryRun) {
    if (isJson) {
      const report: ProtectReport = {
        targetDir,
        totalFound: matches.length,
        migrated: 0,
        failed: 0,
        skipped: matches.length,
        results: matches.map(m => ({
          credential: reportedCredential(m),
          stored: false,
          replaced: false,
          policyCreated: false,
        })),
        verificationPassed: false,
        durationMs: Date.now() - startTime,
        ...(livenessResults ? { livenessResults: reportedLivenessResults(targetDir, matches, livenessResults) ?? {} } : {}),
        ...(keyFiles.length > 0 ? { keyFiles } : {}),
      };
      process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    } else {
      process.stdout.write(yellow('[DRY RUN] Would migrate the above credentials.\n'));
      process.stdout.write(dim('Run without --dry-run to apply changes.\n'));
      printKeyFileWarnings(keyFiles);
    }

    // Generate HTML report even in dry-run mode
    if (options.report) {
      await writeHtmlReport(options.report, targetDir, matches, isJson);
    }

    return 0;
  }

  // Consent gate. Deliberately ABOVE the isJson branch: `--format json` is an
  // output-format flag and must not double as a consent bypass. Before this,
  // `opena2a --format json protect` with stdin closed rewrote source files,
  // moved secrets into a vault, edited .gitignore and signed configs without
  // ever asking, while text mode asked. `--ci` declares that intent; a format
  // flag does not. Mirrors the `self-register` --yes gate.
  //
  // A pipeline with stdin closed cannot answer the prompt. Returning 0 here
  // told CI "credentials migrated" when nothing had run (#256) -- exit 0 is
  // an affirmative claim, and this is the one place protect skips its stated
  // work without the user deciding to.
  if (!options.ci && !process.stdin.isTTY) {
    if (isJson) {
      process.stdout.write(JSON.stringify({
        error: 'Confirmation required',
        code: 'CONFIRMATION_REQUIRED',
        detail: 'stdin is not a terminal; no credentials were migrated.',
        remediation: ['opena2a protect --ci', 'opena2a protect --dry-run'],
        migrated: 0,
      }, null, 2) + '\n');
    } else {
      process.stderr.write(
        '\n' + yellow('Cannot prompt: stdin is not a terminal, and no credentials were migrated.') + '\n' +
        dim('  Migrate without prompting:  ') + cyan('opena2a protect --ci') + '\n' +
        dim('  Preview without changes:    ') + cyan('opena2a protect --dry-run') + '\n\n'
      );
    }
    return 2;
  }

  // Confirm before making any changes (interactive mode only)
  if (!isJson && !options.ci) {
    let confirmed = false;
    try {
      const { confirm } = await import('@inquirer/prompts');
      confirmed = await confirm({
        message: `Migrate ${matches.length} credential${matches.length === 1 ? '' : 's'} to Secretless AI vault?`,
        default: true,
      });
    } catch {
      // The prompt could not complete (Ctrl+C, or stdin closed under us). No
      // decision was made and the work was skipped, so this is not a success.
      process.stdout.write('\n');
      process.stderr.write(
        dim('Aborted before any changes. Non-interactive? Use ') + cyan('opena2a protect --ci') + dim('.') + '\n'
      );
      return 2;
    }
    if (!confirmed) {
      // A deliberate decline IS a successful outcome -- the user was asked and
      // said no. Exit 0 is correct here, unlike the two paths above.
      process.stdout.write(dim('No changes made. Run with --dry-run to preview.\n'));
      return 0;
    }
  }

  // Phase 2: Migrate credentials
  if (!isJson) {
    spinner.update('Migrating credentials to Secretless vault...');
    spinner.start();
  }

  const results = await migrateCredentials(matches, targetDir, options);
  if (!isJson) spinner.stop();

  const migrated = results.filter(r => r.stored && r.replaced).length;
  const failed = results.filter(r => r.error).length;
  const skipped = results.filter(r => !r.stored && !r.replaced && !r.error).length;

  // Phase 3: Update .env.example
  updateEnvExample(targetDir, results.filter(r => r.stored), isJson);

  // Phase 3.5: Update AI tool config files with secretless instructions
  let aiToolsUpdated: string[] | undefined;
  if (migrated > 0) {
    try {
      const { configureSecretlessForAiTools, buildConfigItem } = await import('../util/secretless-config.js');
      const configItems = results
        .filter(r => r.stored && r.replaced)
        .map(r => buildConfigItem(r.credential.envVar));
      if (configItems.length > 0) {
        const configResult = configureSecretlessForAiTools(targetDir, configItems);
        aiToolsUpdated = configResult.toolsUpdated;
        if (!isJson && configResult.toolsUpdated.length > 0) {
          process.stdout.write(green(`Updated AI tool configs: ${configResult.toolsUpdated.join(', ')}\n`));
        }
      }
    } catch {
      // AI config injection is best-effort -- don't block migration
    }
  }

  // Phase 4: Fix .gitignore (ENV-DOTENV finding)
  const additionalFixes: AdditionalFixes = {};
  if (!options.skipGit) {
    const gitignoreFixed = fixGitignore(targetDir, options.dryRun);
    if (gitignoreFixed) {
      additionalFixes.gitignoreFixed = true;
      if (!isJson) {
        process.stdout.write(dim('Added .env exclusion to .gitignore\n'));
      }
    }
  }

  // Phase 5: Fix AI config git exclusion (AI-CONFIG finding)
  if (!options.skipGit) {
    const exclusionsAdded = fixAiConfigExclusion(targetDir, options.dryRun);
    if (exclusionsAdded.length > 0) {
      additionalFixes.gitExclusionsAdded = exclusionsAdded;
      if (!isJson) {
        process.stdout.write(dim(`Added ${exclusionsAdded.length} AI config file${exclusionsAdded.length === 1 ? '' : 's'} to .git/info/exclude\n`));
      }
    }
  }

  // Phase 6: Config signing
  if (!options.skipSign && !options.dryRun) {
    try {
      const { signConfigFilesSilent } = await import('./guard.js');
      const signResult = await signConfigFilesSilent(targetDir, { report: isJson ? 'stderr' : 'stdout' });
      if (signResult.signed > 0) {
        additionalFixes.configsSigned = signResult.signed;
        additionalFixes.configsSignedFiles = signResult.files;
        if (!isJson) {
          process.stdout.write(green(`Signed ${signResult.signed} config file${signResult.signed === 1 ? '' : 's'}:\n`));
          for (const f of signResult.files) {
            process.stdout.write(`  ${dim(f)}\n`);
          }
          process.stdout.write(dim('After editing signed files: ') + 'opena2a guard resign\n');
          process.stdout.write(dim('To undo signing:           ') + 'rm .opena2a/guard/signatures.json\n');
        }
      }
    } catch {
      // Config signing is best-effort
    }
  }

  // What the run left in the source. The after score and the verification
  // result are both read from this list and from nothing else, so neither can
  // report a credential as gone that protect did not take out (#427).
  const left = leftInSource(results);

  // Phase 7: After security score (before score was captured pre-migration)
  let scoreAfter: number | undefined;
  try {
    // After: every credential still in the source counts, re-check hygiene
    const afterCredsBySeverity: Record<string, number> = {};
    for (const r of left) {
      const sev = r.credential.severity;
      afterCredsBySeverity[sev] = (afterCredsBySeverity[sev] || 0) + 1;
    }
    const checksAfter = runScoringChecks(targetDir, left.length, mcpCatalog);
    scoreAfter = calculateSecurityScore(afterCredsBySeverity, checksAfter).score;
  } catch {
    // Score calculation is best-effort
  }

  // Verification: nothing protect found is left in the source, and the
  // re-scan, when it runs, finds nothing either. The re-scan is skipped when
  // nothing was migrated: every credential is then in `left` already.
  let verificationPassed = left.length === 0;
  if (!options.skipVerify && migrated > 0) {
    if (!isJson) {
      spinner.update('Verifying migration...');
      spinner.start();
    }

    const remainingMatches = (await scanForCredentials(targetDir))
      .filter(m => {
        // Exclude .env files from verification -- credentials are supposed to be there
        const basename = path.basename(m.filePath);
        return !basename.startsWith('.env');
      });
    verificationPassed = verificationPassed && remainingMatches.length === 0;

    if (!isJson) {
      spinner.stop();
      if (verificationPassed) {
        process.stdout.write(green(describeMigrationOutcome(migrated, matches.length, credentialTypeCount(await loadCanonicalPatterns())) + '\n\n'));
      } else {
        process.stdout.write(yellow(
          `Verification: ${Math.max(remainingMatches.length, left.length)} credential(s) still detected.\n` +
          'Some credentials may require manual migration.\n\n'
        ));
      }
    }
  }

  // Report
  const durationMs = Date.now() - startTime;
  // The liveness results as a plain object for JSON serialization, each named
  // by its finding's envVar and not by the credential value the check keys on.
  const livenessRecord = reportedLivenessResults(targetDir, matches, livenessResults);

  const hasAdditionalFixes = additionalFixes.gitignoreFixed ||
    (additionalFixes.gitExclusionsAdded && additionalFixes.gitExclusionsAdded.length > 0) ||
    (additionalFixes.configsSigned && additionalFixes.configsSigned > 0);

  const report: ProtectReport = {
    targetDir,
    totalFound: matches.length,
    migrated,
    failed,
    skipped,
    results,
    // Verification fails when key/cert files are present — protect cannot
    // remediate them automatically (binary key material requires CA-side
    // rotation). See #126.
    verificationPassed: verificationPassed && keyFiles.length === 0,
    durationMs,
    livenessResults: livenessRecord,
    aiToolsUpdated,
    ...(hasAdditionalFixes ? { additionalFixes } : {}),
    ...(scoreBefore !== undefined ? { scoreBefore } : {}),
    ...(scoreAfter !== undefined ? { scoreAfter } : {}),
    ...(keyFiles.length > 0 ? { keyFiles } : {}),
  };

  if (options.format === 'json') {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    printReport(report);
    printKeyFileWarnings(keyFiles);

    // Offer backend upgrade only if currently on local/keychain vault
    if (report.migrated > 0 && !options.ci) {
      try {
        // Read current backend -- skip upgrade offer if already on a team vault
        let currentBackend = 'local';
        try {
          const secretless = await import('secretless-ai') as any;
          const mod = 'default' in secretless ? secretless.default : secretless;
          currentBackend = mod.readBackendConfig?.() ?? mod.getBackend?.() ?? 'local';
        } catch {
          // secretless not available -- assume local
        }

        if (currentBackend === '1password' || currentBackend === 'vault' || currentBackend === 'gcp-sm') {
          // Already on a team vault -- skip the upgrade offer silently
        } else {
          const { select } = await import('@inquirer/prompts');
          process.stdout.write('\n' + bold('Where should credentials be stored?') + '\n');
          process.stdout.write(dim('Credentials are currently in the local Secretless vault (~/.secretless-ai/).') + '\n');
          process.stdout.write(dim('A vault backend keeps secrets encrypted and out of AI tool context.') + '\n\n');
          const backendChoice = await select({
            message: 'Choose a vault backend:',
            choices: [
              {
                name: 'OS Keychain            Encrypted by macOS/Windows, no extra tools needed',
                value: 'keychain',
                description: 'Best for solo developers. Uses macOS Keychain or Windows Credential Manager.',
              },
              {
                name: '1Password              Team sharing, Touch ID unlock, audit trails',
                value: '1password',
                description: 'Best for teams. Requires 1Password CLI (op). Setup: brew install 1password-cli',
              },
              {
                name: 'HashiCorp Vault         Self-hosted, fine-grained policies, dynamic secrets',
                value: 'vault',
                description: 'Best for enterprises. Requires a running Vault server. Setup: brew install vault',
              },
              {
                name: 'GCP Secret Manager      Cloud-native, IAM-integrated, auto-versioned',
                value: 'gcp-sm',
                description: 'Best for GCP users. Requires gcloud CLI or service account key.',
              },
              {
                name: 'Keep local vault        File-based, works offline, no setup required',
                value: 'local',
              },
            ],
          }).catch(() => 'local');

          if (backendChoice === 'keychain') {
            try {
              const secretless = await import('secretless-ai') as any;
              const mod = 'default' in secretless ? secretless.default : secretless;
              if (typeof mod.setBackend === 'function') {
                mod.setBackend('keychain');
                process.stdout.write(green('Vault backend set to OS Keychain.\n'));
                process.stdout.write(dim('Credentials will be encrypted by your OS. No extra setup needed.\n'));
              }
            } catch {
              process.stdout.write(yellow('To set up keychain backend: npx secretless-ai backend set keychain\n'));
            }
          }

          if (backendChoice === '1password') {
            const { offer1PasswordMigration } = await import('./onepassword-migration.js');
            await offer1PasswordMigration({ credentialCount: report.migrated, ci: options.ci });
          } else if (backendChoice === 'vault') {
            const { offerVaultMigration } = await import('./vault-migration.js');
            await offerVaultMigration({ credentialCount: report.migrated, ci: options.ci });
          } else if (backendChoice === 'gcp-sm') {
            const { offerGCPSMMigration } = await import('./gcp-sm-migration.js');
            await offerGCPSMMigration({ credentialCount: report.migrated, ci: options.ci });
          }
        }
      } catch {
        // Backend upgrade is optional -- skip silently on any error
      }
    }
  }

  // Generate interactive HTML report if --report path provided
  if (options.report) {
    await writeHtmlReport(options.report, targetDir, matches, isJson);
  }

  // A credential no store accepted is still in the source: the run did not do
  // what it was asked, with or without --ci (#427).
  return failed > 0 || skipped > 0 ? 1 : 0;
}

/**
 * The results whose credential is still in the source after the run: every one
 * protect did not replace there. That is a store error, a credential no store
 * accepted, and one that was stored while its value stayed in the file. Only a
 * replaced credential is out of the source, and a credential is replaced only
 * after a store accepted it.
 */
export function leftInSource(results: MigrationResult[]): MigrationResult[] {
  return results.filter(r => !r.replaced);
}

// --- Scanning ---

async function scanForCredentials(
  targetDir: string,
  /** Filled by the walk: the names its files refer to, and each local match's base. */
  found?: { referenced: Set<string>; bases: Map<CredentialMatch, string> },
): Promise<CredentialMatch[]> {
  const matches: CredentialMatch[] = [];
  const seen = new Set<string>(); // dedup by value+file
  // Loaded once before the walk so per-value label refinement + catalog
  // detection stay synchronous inside the walkFiles callback.
  const catalog = await loadCanonicalPatterns();
  const isKnownExample = await loadCanonicalAllowlist();
  const knownExampleKeys = await loadKnownExampleKeys();

  walkFiles(targetDir, (filePath) => {
    let content: string;
    try {
      content = fs.readFileSync(filePath, 'utf-8');
    } catch {
      return; // skip unreadable files
    }
    if (found) addReferencedNames(content, found.referenced);

    const lines = content.split('\n');

    for (const pattern of CREDENTIAL_PATTERNS) {
      // Reset regex lastIndex for global patterns
      pattern.pattern.lastIndex = 0;

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        let match: RegExpExecArray | null;

        // Clone regex to avoid shared state issues
        const re = new RegExp(pattern.pattern.source, pattern.pattern.flags);
        while ((match = re.exec(line)) !== null) {
          // For capture group patterns, use group 1; otherwise full match
          const value = match[1] ?? match[0];
          // Same single placeholder rule the quickCredentialScan path uses --
          // the two loops must not drift, or protect and init disagree about
          // what counts as a credential.
          if (isSuppressedCredentialValue(value, pattern, knownExampleKeys)) continue;
          const dedupKey = `${value}:${filePath}`;

          if (seen.has(dedupKey)) continue;
          seen.add(dedupKey);

          // Skip if it looks like an env var reference already
          if (isEnvVarReference(line, match.index)) continue;

          // Refine the catch-all label (CRED-002/CRED-004) against the canonical
          // `@opena2a/credential-patterns` catalog so OpenRouter (`sk-or-v1-…`) and
          // Stripe (`sk_live_…`) aren't surfaced as "OpenAI API Key". Specific
          // patterns (Anthropic, GitHub, AWS/Google drift) keep their local label.
          const refined = refineCredentialLabel(pattern.id, value, {
            title: pattern.title,
            envVarPrefix: pattern.envVarPrefix,
            severity: pattern.severity,
          }, catalog);
          const envVar = deriveEnvVarName(refined.envVarPrefix, matches);

          const credential: CredentialMatch = {
            value,
            filePath,
            line: i + 1,
            findingId: pattern.id,
            envVar,
            // The catalog severity when the breadth pass would have reported this
            // same value and the dedup then dropped it (see refineCredentialLabel).
            severity: refined.severity ?? pattern.severity,
            title: refined.title,
            // Refined prose is present only when the title changed; otherwise
            // keep the local pattern's richer provider-specific copy.
            explanation: refined.explanation ?? pattern.explanation,
            businessImpact: refined.businessImpact ?? pattern.businessImpact,
          };
          matches.push(credential);
          // The label refinement can change the base, so the pattern's own is not it.
          found?.bases.set(credential, refined.envVarPrefix);
        }
      }
    }

    // Breadth pass: catch the catalog credential types the local patterns miss
    // (Slack, Stripe, Groq, GitLab, …), deduped against the local matches above
    // so overlapping providers keep their richer local label (#130).
    collectCatalogMatches(lines, filePath, catalog, isKnownExample, seen, matches);
  });

  return matches;
}

function isEnvVarReference(line: string, matchIndex: number): boolean {
  // Check if the match is inside process.env.X, ${X}, $X, os.environ, etc.
  const before = line.slice(0, matchIndex);
  return /process\.env\.\w*$/.test(before) ||
    /\$\{?\w*$/.test(before) ||
    /os\.environ\[['"]?\w*$/.test(before) ||
    /getenv\(['"]?\w*$/.test(before);
}

function deriveEnvVarName(
  base: string,
  existingMatches: CredentialMatch[]
): string {
  const existing = existingMatches.filter(m => m.envVar.startsWith(base));

  if (existing.length === 0) return base;
  // If the same prefix already exists, append a number
  return `${base}_${existing.length + 1}`;
}

// --- Migration ---

async function migrateCredentials(
  matches: CredentialMatch[],
  targetDir: string,
  options: ProtectOptions
): Promise<MigrationResult[]> {
  const results: MigrationResult[] = [];

  for (const credential of matches) {
    try {
      // Step 1: Store in Secretless vault
      const vaultResult = await storeInVault(credential);

      // Step 2: Replace in source file (only if stored somewhere)
      const replaced = vaultResult.stored ? replaceInSource(credential) : false;

      // Step 3: Create broker policy
      const policyCreated = vaultResult.stored ? createBrokerPolicy(credential, targetDir) : false;

      results.push({
        credential: reportedCredential(credential),
        stored: vaultResult.stored,
        storageLocation: vaultResult.location,
        replaced,
        policyCreated,
      });

      if (options.verbose) {
        const status = vaultResult.stored && replaced ? green('[OK]') : yellow('[PARTIAL]');
        process.stdout.write(`${status} ${credential.envVar} <- ${path.relative(targetDir, credential.filePath)}:${credential.line}\n`);
      }
    } catch (err) {
      const error = withoutValue(err instanceof Error ? err.message : String(err), credential.value);
      results.push({
        credential: reportedCredential(credential),
        stored: false,
        replaced: false,
        policyCreated: false,
        error,
      });

      if (options.verbose) {
        process.stderr.write(red(`[FAIL] ${credential.envVar}: ${error}\n`));
      }
    }
  }

  return results;
}

/**
 * Store a credential value in the Secretless SecretStore.
 * Uses dynamic import to avoid hard dependency on secretless-ai.
 *
 * IMPORTANT: There is no fallback store. A .env file is read by AI coding
 * tools, and a shell profile is a plaintext file that every program started
 * from the shell inherits (#427). When the SecretStore is unavailable the
 * credential is not stored: the caller leaves the source file as it is, the
 * message names the backend command that fixes it, and the run exits non-zero.
 */
async function storeInVault(credential: CredentialMatch): Promise<{ stored: boolean; location: 'vault' | 'none' }> {
  try {
    // Dynamic import -- secretless-ai may not be installed
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const secretless = await import('secretless-ai') as any;
    const mod = 'default' in secretless ? secretless.default : secretless;

    // Pre-flight check: if backend is 1password, verify `op` CLI is installed
    const backend = mod.readBackendConfig?.() ?? 'local';
    if (backend === '1password') {
      try {
        const { execFileSync } = await import('node:child_process');
        execFileSync('op', ['--version'], { stdio: 'pipe' });
      } catch {
        process.stderr.write(yellow(
          `\nVault backend is set to 1Password, but the 1Password CLI (op) is not installed.\n` +
          `Credentials cannot be stored until this is resolved.\n\n` +
          `To install the 1Password CLI:\n` +
          `  brew install 1password-cli\n\n` +
          `Or switch to a backend that works now:\n` +
          `  npx secretless-ai backend set keychain    Uses macOS Keychain (no extra tools)\n` +
          `  npx secretless-ai backend set local        File-based vault (~/.secretless-ai/)\n\n`
        ));
        return { stored: false, location: 'none' };
      }
    }

    const { SecretStore } = mod;
    const store = new SecretStore();
    await store.setSecret(credential.envVar, credential.value);
    return { stored: true, location: 'vault' };
  } catch (err) {
    const message = withoutValue(err instanceof Error ? err.message : String(err), credential.value);

    // Surface the actual error so users know WHY it failed, and say in every
    // case that the credential was written nowhere.
    const notStored = `${credential.envVar} was not stored and stays in the source file.\n`;
    if (message.includes('ENOENT')) {
      // Missing CLI binary (op, vault, etc.)
      process.stderr.write(yellow(
        `\nFailed to store ${credential.envVar}: vault CLI tool not found.\n` +
        notStored +
        `Check your vault backend: npx secretless-ai backend\n` +
        `Switch to keychain:       npx secretless-ai backend set keychain\n\n`
      ));
    } else if (message.includes('Cannot find module') || message.includes('ERR_MODULE_NOT_FOUND')) {
      process.stderr.write(yellow(
        `\nSecretless AI is not installed, so there is no vault to store ${credential.envVar} in.\n` +
        notStored +
        `Install it and pick a backend, then run protect again:\n` +
        `  npm install -g secretless-ai && npx secretless-ai init\n` +
        `  npx secretless-ai backend set keychain\n\n`
      ));
    } else {
      process.stderr.write(yellow(
        `\nFailed to store ${credential.envVar} in vault: ${message}\n` +
        notStored +
        `Check backend status:               npx secretless-ai backend\n` +
        `Switch to a backend that works now: npx secretless-ai backend set keychain\n\n`
      ));
    }

    return { stored: false, location: 'none' };
  }
}

/**
 * Replace the hardcoded credential in the source file with an environment variable reference.
 *
 * For programming languages (JS, Python, Go, etc.), the credential is typically
 * inside quotes: `apiKey: "sk-ant-..."`. We must strip those quotes so the result
 * is `apiKey: process.env.ANTHROPIC_API_KEY` (code expression) rather than
 * `apiKey: "process.env.ANTHROPIC_API_KEY"` (string literal, broken at runtime).
 */
function replaceInSource(credential: CredentialMatch): boolean {
  const content = fs.readFileSync(credential.filePath, 'utf-8');
  const ext = path.extname(credential.filePath).toLowerCase();

  // Build the replacement string based on file type
  const replacement = getEnvVarReplacement(credential.envVar, ext, content, credential.value);

  if (!replacement) return false;

  let newContent: string;

  if (shouldStripQuotes(ext)) {
    // For programming languages, replace the entire quoted expression
    // (including surrounding quotes) with the bare env var reference,
    // also when the string holds more than the credential.
    const escVal = credential.value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const dblQuoteRegex = new RegExp(`"[^"]*${escVal}[^"]*"`);
    const sglQuoteRegex = new RegExp(`'[^']*${escVal}[^']*'`);

    const dblMatch = content.match(dblQuoteRegex);
    const sglMatch = content.match(sglQuoteRegex);

    if (dblMatch) {
      newContent = content.replace(dblMatch[0], replacement);
    } else if (sglMatch) {
      newContent = content.replace(sglMatch[0], replacement);
    } else {
      // No enclosing quotes found (e.g., template literal or unquoted)
      newContent = content.replace(credential.value, replacement);
    }
    // JavaScript alone keeps the text its string holds around the credential.
    if (isJavaScriptFamily(ext)) newContent = keepSurroundingText(content, dblMatch ?? sglMatch, credential.value, replacement, newContent);
  } else {
    // For config files (YAML, JSON, .env, etc.), replace value inside quotes
    newContent = content.replace(credential.value, replacement);
  }

  if (newContent === content) return false; // nothing changed

  if (ext === '.py') {
    // The rewritten line calls os.environ.get: without `import os` it stops
    // the program with NameError. A file too broken to place the import in
    // with certainty is left as it was.
    const withImport = ensurePythonOsImport(newContent);
    if (withImport === null) return false;
    newContent = withImport;
  }

  fs.writeFileSync(credential.filePath, newContent, 'utf-8');
  return true;
}

/**
 * Programming languages where env var references must NOT be inside string quotes.
 */
function shouldStripQuotes(ext: string): boolean {
  return ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rb', '.java', '.kt', '.rs'].includes(ext);
}

/**
 * Generate the appropriate env var reference for the file type.
 */
function getEnvVarReplacement(envVar: string, ext: string, content: string, _original: string): string | null {
  // Detect language/framework from file extension and content
  switch (ext) {
    case '.ts':
    case '.tsx':
    case '.js':
    case '.jsx':
    case '.mjs':
    case '.cjs':
      return `process.env.${envVar}`;

    case '.py':
      return `os.environ.get('${envVar}')`;

    case '.go':
      return `os.Getenv("${envVar}")`;

    case '.rb':
      return `ENV['${envVar}']`;

    case '.java':
    case '.kt':
      return `System.getenv("${envVar}")`;

    case '.rs':
      return `std::env::var("${envVar}").unwrap_or_default()`;

    case '.yaml':
    case '.yml':
      return `\${${envVar}}`;

    case '.toml':
    case '.ini':
    case '.cfg':
    case '.conf':
      return `\${${envVar}}`;

    case '.env':
    case '.sh':
    case '.bash':
    case '.zsh':
      return `$${envVar}`;

    case '.json':
      // JSON doesn't support env var references natively.
      // Replace with a placeholder that frameworks commonly understand.
      return `\${${envVar}}`;

    case '.dockerfile':
      return `$${envVar}`;

    default:
      // For Dockerfiles without extension
      if (content.includes('FROM ') || content.includes('RUN ')) {
        return `$${envVar}`;
      }
      // Default to shell-style
      return `\${${envVar}}`;
  }
}

/**
 * Create a deny-all broker policy for this credential.
 * The user must explicitly add allow rules.
 */
function createBrokerPolicy(credential: CredentialMatch, targetDir: string): boolean {
  const policyDir = path.join(
    process.env.HOME ?? process.env.USERPROFILE ?? '.',
    '.secretless-ai'
  );

  try {
    if (!fs.existsSync(policyDir)) {
      fs.mkdirSync(policyDir, { recursive: true, mode: 0o700 });
    }

    const policyFile = path.join(policyDir, 'broker-policies.json');
    let policies: any[] = [];

    if (fs.existsSync(policyFile)) {
      try {
        const raw = fs.readFileSync(policyFile, 'utf-8');
        const parsed = JSON.parse(raw);
        policies = Array.isArray(parsed) ? parsed : parsed.rules ?? [];
      } catch {
        // Corrupted file, start fresh
        policies = [];
      }
    }

    // Check if policy for this credential already exists
    const existingPolicy = policies.find(
      (p: any) => p.credentialSelector === credential.envVar
    );
    if (existingPolicy) return true;

    // Add deny-all policy for this credential
    const projectName = path.basename(targetDir);
    policies.push({
      id: `protect-${credential.envVar.toLowerCase()}-${Date.now()}`,
      agentSelector: '*',
      credentialSelector: credential.envVar,
      constraints: {},
      effect: 'deny' as const,
      comment: `Auto-generated by opena2a protect from ${projectName}. Add allow rules for authorized agents.`,
    });

    fs.writeFileSync(policyFile, JSON.stringify({ rules: policies }, null, 2) + '\n', { encoding: 'utf-8', mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

/**
 * Update .env.example with the migrated variable names.
 */
function updateEnvExample(
  targetDir: string,
  migratedResults: MigrationResult[],
  quiet = false
): void {
  if (migratedResults.length === 0) return;

  const envExamplePath = path.join(targetDir, '.env.example');
  let content = '';

  if (fs.existsSync(envExamplePath)) {
    content = fs.readFileSync(envExamplePath, 'utf-8');
    if (!content.endsWith('\n')) content += '\n';
  }

  let added = 0;
  for (const result of migratedResults) {
    const envVar = result.credential.envVar;
    if (!content.includes(`${envVar}=`)) {
      content += `${envVar}=\n`;
      added++;
    }
  }

  if (added > 0) {
    fs.writeFileSync(envExamplePath, content, 'utf-8');
    if (!quiet) {
      process.stdout.write(green(`Updated .env.example with ${added} variable(s).\n`));
    }
  }
}

// --- Git hygiene fixes ---

/**
 * Ensure .gitignore contains .env exclusion.
 * Creates .gitignore if missing, appends if .env not already excluded.
 * Returns true if a change was made.
 */
function fixGitignore(targetDir: string, dryRun?: boolean): boolean {
  const gitignorePath = path.join(targetDir, '.gitignore');

  if (fs.existsSync(gitignorePath)) {
    const content = fs.readFileSync(gitignorePath, 'utf-8');
    if (content.includes('.env')) return false; // already present

    if (!dryRun) {
      const suffix = content.endsWith('\n') ? '' : '\n';
      fs.appendFileSync(gitignorePath, `${suffix}.env\n.env.*\n`);
    }
    return true;
  }

  // No .gitignore -- create one
  if (!dryRun) {
    fs.writeFileSync(gitignorePath, '.env\n.env.*\n', 'utf-8');
  }
  return true;
}

/**
 * Add unexcluded AI config files to .git/info/exclude.
 * Returns list of files added.
 */
function fixAiConfigExclusion(targetDir: string, dryRun?: boolean): string[] {
  const gitDir = path.join(targetDir, '.git');
  if (!fs.existsSync(gitDir)) return [];

  const finding = scanAiConfigFiles(targetDir);
  if (!finding || !finding.items || finding.items.length === 0) return [];

  if (dryRun) return finding.items;

  const excludeDir = path.join(gitDir, 'info');
  const excludePath = path.join(excludeDir, 'exclude');

  // Read existing content
  let content = '';
  if (fs.existsSync(excludePath)) {
    content = fs.readFileSync(excludePath, 'utf-8');
    if (!content.endsWith('\n')) content += '\n';
  } else {
    fs.mkdirSync(excludeDir, { recursive: true });
  }

  // Append missing entries
  const added: string[] = [];
  for (const file of finding.items) {
    if (!content.includes(file)) {
      content += `${file}\n`;
      added.push(file);
    }
  }

  if (added.length > 0) {
    fs.writeFileSync(excludePath, content, 'utf-8');
  }

  return added;
}

// --- Reporting ---

/**
 * Print a warning block for cryptographic key / cert files detected by
 * `scanCryptoKeyFiles`. protect does not revoke or re-encrypt binary key
 * material; the note leads with revoking it at the CA or service that issued
 * it, and the Fix only stops git tracking the file. Closes #126.
 */
function printKeyFileWarnings(keyFiles: KeyFileFinding[]): void {
  if (keyFiles.length === 0) return;
  process.stdout.write('\n' + bold(red('Cryptographic key / cert files detected')) + '\n');
  process.stdout.write(dim('protect cannot rotate binary key material automatically. Surface only:\n'));
  process.stdout.write(gray('-'.repeat(50)) + '\n');
  for (const k of keyFiles) {
    const sevLabel = k.severity === 'critical' ? red('CRITICAL') : yellow('MEDIUM  ');
    process.stdout.write(`  ${sevLabel}  ${k.findingId}  ${k.relativePath}\n`);
    process.stdout.write(dim(`    ${k.title} -- ${k.explanation}\n`));
    process.stdout.write(dim(`    ${k.remediationNote}\n    Fix: ${k.remediation}\n\n`));
  }
}

function printReport(report: ProtectReport): void {
  process.stdout.write('\n' + bold('Migration Report') + '\n');
  process.stdout.write(gray('-'.repeat(50)) + '\n');

  const rows: string[][] = [];

  for (const result of report.results) {
    let status: string;
    if (result.error) {
      status = red('FAILED');
    } else if (result.stored && result.replaced && result.storageLocation === 'vault') {
      status = green('VAULT');
    } else if (result.stored && result.replaced) {
      status = green('MIGRATED');
    } else {
      status = yellow('PARTIAL');
    }

    rows.push([
      status,
      result.credential.findingId,
      result.credential.envVar,
      path.relative(report.targetDir, result.credential.filePath) + ':' + result.credential.line,
    ]);

    if (result.error) {
      process.stdout.write(dim(`  Error: ${result.error}\n`));
    }
  }

  process.stdout.write(table(rows, ['Stored In', 'Finding', 'Env Var', 'Source']) + '\n\n');

  // A credential no store accepted was written nowhere: say so, and name the
  // backend command that lets the next run store it.
  const notStored = report.results.filter(r => !r.stored && !r.error);
  if (notStored.length > 0) {
    process.stdout.write(yellow(
      `${notStored.length} credential(s) not stored: no vault backend accepted them, so they stay in the source.\n` +
      `Set a vault backend that works and re-run protect:\n` +
      `  npx secretless-ai backend set keychain\n` +
      `  npx opena2a-cli protect\n\n`
    ));
  }

  // Summary
  process.stdout.write(bold('Summary: '));
  const parts: string[] = [];
  if (report.migrated > 0) parts.push(green(`${report.migrated} migrated`));
  if (report.skipped > 0) parts.push(yellow(`${report.skipped} skipped`));
  if (report.failed > 0) parts.push(red(`${report.failed} failed`));
  process.stdout.write(parts.join(', ') + '\n');

  process.stdout.write(dim(`Completed in ${formatDuration(report.durationMs)}\n`));

  // Additional fixes
  const af = report.additionalFixes;
  if (af && (af.gitignoreFixed || af.gitExclusionsAdded?.length || af.configsSigned)) {
    process.stdout.write('\n' + bold('Additional fixes applied:') + '\n');
    if (af.gitignoreFixed) {
      process.stdout.write(`  ${dim('.gitignore')}       ${green('Added .env exclusion')}\n`);
    }
    if (af.gitExclusionsAdded && af.gitExclusionsAdded.length > 0) {
      process.stdout.write(`  ${dim('Git exclusions')}   ${green(`Added ${af.gitExclusionsAdded.join(', ')} to .git/info/exclude`)}\n`);
    }
    if (report.aiToolsUpdated && report.aiToolsUpdated.length > 0) {
      process.stdout.write(`  ${dim('AI tool configs')}  ${green(`Updated ${report.aiToolsUpdated.join(', ')}`)}\n`);
    }
    if (af.configsSigned && af.configsSigned > 0) {
      const fileList = af.configsSignedFiles?.join(', ') ?? `${af.configsSigned} file${af.configsSigned === 1 ? '' : 's'}`;
      process.stdout.write(`  ${dim('Config signing')}   ${green(`Signed: ${fileList}`)}\n`);
      process.stdout.write(`  ${dim('                 After editing: ')}opena2a guard resign\n`);
      process.stdout.write(`  ${dim('                 To undo:       ')}rm .opena2a/guard/signatures.json\n`);
    }
  }

  // Before/after score
  if (report.scoreBefore !== undefined && report.scoreAfter !== undefined && report.scoreAfter !== report.scoreBefore) {
    const delta = report.scoreAfter - report.scoreBefore;
    const scoreColor = report.scoreAfter >= 80 ? green
      : report.scoreAfter >= 60 ? yellow
      : red;
    process.stdout.write('\n' + bold('Security Score: ') + `${report.scoreBefore} ${dim('->')} ${scoreColor(String(report.scoreAfter))}  ${green(`(+${delta})`)}\n`);
  } else if (report.scoreAfter !== undefined) {
    const scoreColor = report.scoreAfter >= 80 ? green
      : report.scoreAfter >= 60 ? yellow
      : red;
    process.stdout.write('\n' + bold('Security Score: ') + scoreColor(String(report.scoreAfter)) + dim(' / 100') + '\n');
  }

  if (report.migrated > 0 || (af && (af.gitignoreFixed || af.gitExclusionsAdded?.length || af.configsSigned))) {
    process.stdout.write('\n' + cyan('Next steps:') + '\n');
    process.stdout.write('  1. Review changes: ' + dim('git diff') + '\n');
    process.stdout.write('  2. Configure broker allow rules: ' + dim('~/.secretless-ai/broker-policies.json') + '\n');
    process.stdout.write('  3. Re-assess posture: ' + dim('opena2a init') + '\n');
    process.stdout.write('\n' + dim('Rollback:') + '\n');
    for (const line of renderRollbackLines(report.targetDir, report, af)) {
      process.stdout.write(line + '\n');
    }
    process.stdout.write('\n' + dim('Continue hardening:') + '\n');
    process.stdout.write(dim('  opena2a runtime start     Enable runtime monitoring') + '\n');
  }
}

/**
 * True when `dir` sits inside a git work tree.
 *
 * Asks git rather than testing for a `.git` entry: protect is routinely
 * pointed at a SUBDIRECTORY of a repository, where `git checkout` still works
 * but `.git` is several levels up. Also handles worktrees and submodules,
 * where `.git` is a file rather than a directory.
 */
function isInsideGitWorkTree(dir: string): 'yes' | 'no' | 'unknown' {
  // Resolve and confirm the target is a real directory before handing it to
  // git as a cwd. Without this, a symlink pointing outside the scanned tree
  // would have git answer about a DIFFERENT repository, and the rollback
  // advice would describe somewhere the user never touched.
  try {
    if (!fs.statSync(dir).isDirectory()) return 'unknown';
  } catch {
    return 'unknown';
  }

  let out: string;
  try {
    out = execFileSync('git', ['rev-parse', '--is-inside-work-tree'], {
      cwd: dir,
      // stderr is CAPTURED, not discarded: it is the only way to tell git's
      // "not a git repository" (a real no) from every other failure.
      stdio: ['ignore', 'pipe', 'pipe'],
      encoding: 'utf-8',
      timeout: 5000,
    });
  } catch (err) {
    // Tri-state, not a boolean. git answers "no" by exiting 128 with
    // "not a git repository" -- but it ALSO exits non-zero when it is not
    // installed, when the directory is unreadable (EACCES), when spawn fails
    // (EMFILE/ENOMEM), and on "detected dubious ownership" (routine in
    // containers, CI runners and shared checkouts). Collapsing all of those
    // to `false` made protect tell a user inside a perfectly good repo that
    // their source edit was unrecoverable, when `git checkout` would have
    // worked. Withholding the git advice is safe; asserting its absence is not.
    const e = err as { stderr?: string | Buffer; message?: string };
    const stderr = e.stderr ? String(e.stderr) : (e.message ?? '');
    return /not a git repository/i.test(stderr) ? 'no' : 'unknown';
  }
  return out.trim() === 'true' ? 'yes' : 'no';
}

/** The JavaScript family, where a template literal can hold the reference. */
function isJavaScriptFamily(ext: string): boolean {
  return ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].includes(ext);
}

/**
 * What a JavaScript file becomes, given the quoted string the rewrite above
 * matched and `whole`, the file that rewrite made by replacing all of it.
 *
 * No match, or one that is exactly the credential in its quotes, gives
 * `whole`. Any other match holds text besides the credential, as in
 * "Bearer <key>", and `whole` would drop it. A rewrite that cannot keep it is not made:
 * `content` comes back unchanged, and the caller leaves the file as it was,
 * when the string around the credential cannot be told with certainty, and
 * when its text holds a backtick, a backslash or `${`, which inside backticks
 * can mean something else than between quotes. Otherwise that string becomes a
 * template literal with its text byte for byte around `${reference}`, or the
 * bare reference when it turns out to be the credential alone, the match
 * having run from the quote of one string to the quote of another.
 */
function keepSurroundingText(content: string, match: RegExpMatchArray | null, value: string, reference: string, whole: string): string {
  if (!match || match[0].length === value.length + 2) return whole;
  const at = content.indexOf(value, match.index);
  const quotes = enclosingString(content, at, at + value.length);
  if (!quotes) return content;
  const text = content.slice(quotes.open + 1, quotes.close);
  const kept = text.split(value);
  if (kept.some((part) => /[`\\]|\$\{/.test(part))) return content;
  const rewritten = text === value ? reference : `\`${kept.join(`\${${reference}}`)}\``;
  return content.slice(0, quotes.open) + rewritten + content.slice(quotes.close + 1);
}

/**
 * The '...' or "..." string that holds content[at, end), as the indexes of
 * its two quotes; null when no such string can be told with certainty. It
 * cannot when the line starts inside a template literal or a comment, when a
 * quote on the line has no partner on it, and when the line holds a backtick,
 * a comment with a quote in it, or a `/` that divides or opens a regular
 * expression: each can make a quote mean something else than it seems.
 */
function enclosingString(content: string, at: number, end: number): { open: number; close: number } | null {
  const lineStart = content.lastIndexOf('\n', at - 1) + 1;
  const newline = content.indexOf('\n', end);
  const lineEnd = newline === -1 ? content.length : newline;
  if (!startsInCode(content, lineStart)) return null;

  let found: { open: number; close: number } | null = null;
  let i = lineStart;
  while (i < lineEnd) {
    const c = content[i];
    if (c === '`') return null;
    if (c === '"' || c === "'") {
      let close = i + 1;
      while (close < lineEnd && content[close] !== c) close += content[close] === '\\' ? 2 : 1;
      if (close >= lineEnd) return null;
      if (i < at && close >= end) found = { open: i, close };
      i = close + 1;
    } else if (c === '/' && content[i + 1] === '/') {
      // The rest of the line is a comment: the string has to come before it.
      return found && !/["'`]/.test(content.slice(i, lineEnd)) ? found : null;
    } else if (c === '/' && content[i + 1] === '*') {
      const close = content.indexOf('*/', i + 2);
      if (close === -1 || close >= lineEnd || /["'`]/.test(content.slice(i, close))) return null;
      i = close + 2;
    } else if (c === '/') {
      return null;
    } else {
      i++;
    }
  }
  return found;
}

/**
 * Whether the JavaScript in `content` is, at the line start `upTo`, plain
 * code: in no string, no comment, no template literal and no `${...}` of one.
 * False as well when the text before it cannot be read with certainty.
 */
function startsInCode(content: string, upTo: number): boolean {
  const braces: number[] = []; // open `{` inside each `${` being read, outermost first
  let inTemplate = false;
  let i = 0;
  while (i < upTo) {
    const c = content[i];
    if (inTemplate) {
      if (c === '\\') {
        i += 2;
      } else if (c === '$' && content[i + 1] === '{') {
        braces.push(0);
        inTemplate = false;
        i += 2;
      } else {
        if (c === '`') inTemplate = false;
        i++;
      }
    } else if (c === '`') {
      inTemplate = true;
      i++;
    } else if (c === '{' && braces.length > 0) {
      braces[braces.length - 1]++;
      i++;
    } else if (c === '}' && braces.length > 0) {
      if (braces[braces.length - 1] === 0) {
        braces.pop();
        inTemplate = true;
      } else {
        braces[braces.length - 1]--;
      }
      i++;
    } else if (c === '"' || c === "'") {
      let close = i + 1;
      while (close < upTo && content[close] !== c && content[close] !== '\n') close += content[close] === '\\' ? 2 : 1;
      if (close >= upTo || content[close] !== c) return false;
      i = close + 1;
    } else if (c === '/' && content[i + 1] === '/') {
      const newline = content.indexOf('\n', i);
      i = newline === -1 ? content.length : newline + 1;
    } else if (c === '/' && content[i + 1] === '*') {
      const close = content.indexOf('*/', i + 2);
      if (close === -1) return false;
      i = close + 2;
    } else if (c === '/') {
      i = afterSlash(content, i);
    } else {
      i++;
    }
  }
  return i === upTo && !inTemplate && braces.length === 0;
}

/**
 * Where reading goes on after the `/` at `at`: past the regular expression it
 * opens, so that a quote inside one opens no string, or past the `/` alone
 * when it divides. It opens a regular expression after an operator or an
 * opening bracket, and when one closes on the same line.
 */
function afterSlash(content: string, at: number): number {
  let prev = at - 1;
  while (prev >= 0 && (content[prev] === ' ' || content[prev] === '\t')) prev--;
  if (prev >= 0 && !'(,=:[!&|?{};+-*%~^\n'.includes(content[prev])) return at + 1;
  let inClass = false;
  for (let j = at + 1; j < content.length && content[j] !== '\n'; j++) {
    const c = content[j];
    if (c === '\\') j++;
    else if (c === '[') inClass = true;
    else if (c === ']') inClass = false;
    else if (c === '/' && !inClass) return j + 1;
  }
  return at + 1;
}

// The file and the vault entry are the reader's to name, so each is a shell
// parameter that refuses when unset: pasted before it is set, the shell
// prints the message and runs nothing. FILES holds one path, so a name with
// spaces stays one operand, and the line above it says to run it once per file.
const RESTORE_FILES_COMMAND =
  'git checkout -- "${FILES:?set FILES to a file protect changed, and run the line once per file}"';
const VAULT_GET_COMMAND =
  'npx secretless-ai secret get "${SECRET_NAME:?set SECRET_NAME to a name that secret list printed}"';

/**
 * Build the Rollback block.
 *
 * protect rewrites source files in place. Its only advertised undo used to be
 * `git checkout -- <files>`, printed unconditionally -- including in the
 * `mktemp -d` case where there is no repository and the command cannot run
 * (#257). A recovery instruction that fails where it is printed is a dead
 * end.
 *
 * Deliberately NOT solved by writing a backup of the original file: that file
 * still contains the plaintext credential, so a rollback manifest on disk
 * would re-create the exposure protect just removed. Outside a repo the honest
 * answer is that the edit is not reversible from disk, plus the vault command
 * that reads the value back so the user can restore it by hand.
 */
function renderRollbackLines(
  targetDir: string,
  report: { migrated: number },
  af?: { configsSigned?: number; gitignoreFixed?: boolean } | null,
): string[] {
  const lines: string[] = [];
  const gitState = isInsideGitWorkTree(targetDir);

  if (report.migrated > 0) {
    if (gitState === 'yes') {
      lines.push(dim('  Restore original files (credentials re-appear in source), once per file:'));
      lines.push(dim(`    ${RESTORE_FILES_COMMAND}`));
    } else if (gitState === 'no') {
      lines.push(dim('  Source edits are not reversible from disk here: this is not a git'));
      lines.push(dim('  repository, and no plaintext backup is kept by design.'));
      lines.push(dim('  The value is in the vault. Read it back and restore it by hand:'));
      lines.push(dim('    ') + cyan('npx secretless-ai secret list'));
      lines.push(dim('    ') + cyan(VAULT_GET_COMMAND));
    } else {
      // Could not determine. Offer BOTH rather than assert either -- claiming
      // "not reversible" to someone who is in a repo is the worse error.
      lines.push(dim('  Could not determine whether this directory is a git repository.'));
      lines.push(dim('  If it is, restore each file protect changed, once per file:'));
      lines.push(dim('    ') + cyan(RESTORE_FILES_COMMAND));
      lines.push(dim('  If it is not, the value is in the vault:'));
      lines.push(dim('    ') + cyan('npx secretless-ai secret list'));
      lines.push(dim('    ') + cyan(VAULT_GET_COMMAND));
    }
  }
  if (af?.configsSigned) {
    lines.push(dim('  rm .opena2a/guard/signatures.json   Remove config signatures'));
  }
  if (af?.gitignoreFixed) {
    // protect edits .gitignore with no repo check, so this must be reported
    // whatever the git state. Previously it was printed only inside a repo,
    // which meant a file protect had just modified went unmentioned.
    if (gitState === 'yes') {
      lines.push(dim('  git checkout -- .gitignore          Restore original .gitignore'));
    } else {
      lines.push(dim('  .gitignore was modified (credential-file exclusions appended).'));
      lines.push(dim('  Remove those lines by hand to restore it.'));
    }
  }

  return lines;
}

/** Test-only surface. Not part of the public API. */
export const _protectInternals = {
  renderRollbackLines,
  isInsideGitWorkTree,
};

// --- Utilities ---

async function writeHtmlReport(
  reportPath: string,
  targetDir: string,
  matches: CredentialMatch[],
  quiet: boolean
): Promise<void> {
  try {
    const { generateInteractiveHtml } = await import('../report/interactive-html.js');
    const reportData = {
      metadata: {
        generatedAt: new Date().toISOString(),
        toolVersion: '0.1.0',
        targetName: path.basename(targetDir),
        scanType: 'protect',
      },
      summary: {
        totalFindings: matches.length,
        bySeverity: countBySeverity(matches),
        score: calculateScore(matches),
      },
      findings: matches.map(m => ({
        id: m.findingId,
        severity: m.severity as 'critical' | 'high' | 'medium' | 'low' | 'info',
        title: m.title,
        description: `Hardcoded ${m.title} found in source code.`,
        explanation: m.explanation,
        businessImpact: m.businessImpact,
        category: m.findingId.startsWith('DRIFT') ? 'Scope Drift' : 'Credential Exposure',
        file: path.relative(targetDir, m.filePath),
        line: m.line,
        fix: `Replace with environment variable: ${m.envVar}`,
        passed: false,
      })),
    };
    const html = generateInteractiveHtml(reportData);
    fs.writeFileSync(reportPath, html, 'utf-8');
    if (!quiet) {
      process.stdout.write(green(`\nHTML report written to ${reportPath}\n`));
    }
  } catch (err) {
    process.stderr.write(red(`Failed to generate HTML report: ${err instanceof Error ? err.message : String(err)}\n`));
  }
}

function countBySeverity(matches: CredentialMatch[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const m of matches) {
    counts[m.severity] = (counts[m.severity] || 0) + 1;
  }
  return counts;
}

function calculateScore(matches: CredentialMatch[]): number {
  if (matches.length === 0) return 100;
  const weights: Record<string, number> = { critical: 25, high: 15, medium: 8, low: 3, info: 1 };
  let penalty = 0;
  for (const m of matches) {
    penalty += weights[m.severity] || 5;
  }
  return Math.max(0, 100 - penalty);
}

function findProjectRoot(startPath: string): string | null {
  let dir = path.dirname(startPath);
  const root = path.parse(dir).root;

  while (dir !== root) {
    if (
      fs.existsSync(path.join(dir, 'package.json')) ||
      fs.existsSync(path.join(dir, 'go.mod')) ||
      fs.existsSync(path.join(dir, 'Cargo.toml')) ||
      fs.existsSync(path.join(dir, 'pyproject.toml')) ||
      fs.existsSync(path.join(dir, 'setup.py')) ||
      fs.existsSync(path.join(dir, '.git'))
    ) {
      return dir;
    }
    dir = path.dirname(dir);
  }

  return null;
}

/**
 * AAP gate. Calls the local Secretless broker before any scan. The broker is the
 * policy decision point; protect proceeds only if the broker authorizes the
 * `protect.scan` operation. AAP §6.6: a 403 is a uniform opaque denial and this
 * command hard-fails with an actionable next step.
 *
 * Returns 0 on success (proceed with scan) or a non-zero exit code on failure.
 */
async function aapGate(options: ProtectOptions, targetDir: string): Promise<number> {
  const grant = sanitizeForTty(options.grant!);
  const isJson = options.format === 'json';

  if (!options.atxPath) {
    process.stderr.write(red('--grant requires --atx <path-to-atx.json>\n'));
    process.stderr.write(dim('  Issue an ATX from your AIM identity and pass its JSON file path.\n'));
    return 2;
  }

  // Size cap before read: a misconfigured path could otherwise slurp /var/log/syslog into memory.
  try {
    const stat = fs.statSync(options.atxPath);
    if (stat.size > MAX_ATX_FILE_BYTES) {
      process.stderr.write(red(`ATX file at ${options.atxPath} is ${stat.size} bytes; expected <= ${MAX_ATX_FILE_BYTES}\n`));
      return 2;
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      process.stderr.write(red(`ATX file not found: ${options.atxPath}\n`));
      process.stderr.write(dim('  Pass --atx <path> pointing to a JSON ATX issued by your AIM identity.\n'));
    } else if (code === 'EACCES') {
      process.stderr.write(red(`Permission denied reading ATX file: ${options.atxPath}\n`));
    } else {
      process.stderr.write(red(`Could not read ATX file at ${options.atxPath}\n`));
    }
    return 2;
  }

  let atx: unknown;
  try {
    const raw = fs.readFileSync(options.atxPath, 'utf-8');
    atx = JSON.parse(raw);
  } catch (err) {
    process.stderr.write(red(`Could not read ATX file at ${options.atxPath}: ${(err as Error).message}\n`));
    return 2;
  }
  if (!isStructurallyValidAtx(atx)) {
    process.stderr.write(red(`ATX file at ${options.atxPath} is not a valid ATX object (missing atcVersion or agentId)\n`));
    return 2;
  }

  // Defense-in-depth: if the broker socket exists, refuse to talk to one not owned
  // by the current user. Same-uid attacker is already trusted on this box; a stale
  // 0777 dir from a prior install (or a multi-user shared box) is the realistic
  // concern. Skip when the user explicitly overrode the socket path: they opted in.
  const socketPath = options.brokerSocket ?? DEFAULT_SOCKET_PATH;
  if (!options.brokerSocket) {
    try {
      const stat = fs.statSync(socketPath);
      const myUid = typeof process.getuid === 'function' ? process.getuid() : -1;
      if (myUid !== -1 && stat.uid !== myUid) {
        process.stderr.write(red(`Refusing to connect to broker socket ${socketPath}: owned by uid ${stat.uid}, expected ${myUid}\n`));
        process.stderr.write(dim('  This protects against impostor brokers on multi-user systems.\n'));
        return 4;
      }
    } catch {
      // Socket missing is handled later as a connection failure with a clearer message.
    }
  }

  const client = new BrokerClient({
    socketPath: options.brokerSocket,
    tokenPath: options.brokerTokenPath,
  });

  try {
    await client.grant({
      agentId: options.grantAgentId ?? 'opena2a_protect_cli',
      atx,
      grant: options.grant!,
      operation: { method: 'POST', path: '/protect/scan', query: { target: targetDir } },
    });
    if (!isJson && options.verbose) {
      process.stdout.write(dim(`AAP broker authorized ${grant} for ${targetDir}\n`));
    }
    return 0;
  } catch (err) {
    if (err instanceof GrantDeniedError) {
      if (isJson) {
        process.stdout.write(JSON.stringify({
          status: 'aap-denied',
          grant: options.grant,
          targetDir,
          remediation: `Verify your broker policy binds ${options.grant} to your agent's trust class.`,
        }) + '\n');
      } else {
        process.stderr.write(red(`AAP broker denied ${grant}\n`));
        process.stderr.write('\n');
        process.stderr.write(`The Secretless broker is the policy decision point for this operation.\n`);
        process.stderr.write(`The broker returned an opaque denial; reasons live only in the broker's signed audit log (AAP §6.6).\n`);
        process.stderr.write('\n');
        process.stderr.write(`${bold('Next step:')} review the broker's grant policy for ${cyan(grant)}.\n`);
        process.stderr.write(`  Default policy dir:  ~/.secretless-ai/policies/\n`);
        process.stderr.write(`  Audit log:           ~/.secretless-ai/broker-audit.log\n`);
      }
      return 3;
    }
    if (err instanceof BrokerUnexpectedStatusError) {
      // Generic: never echo the broker's body. The status code triages this for the user;
      // the broker operator can read the matching audit-log entry for the real reason.
      process.stderr.write(red(`AAP broker returned status ${err.status}; refusing to proceed.\n`));
      process.stderr.write(dim('  Reasons live only in the broker audit log (~/.secretless-ai/broker-audit.log).\n'));
      return 6;
    }
    if (err instanceof BrokerGrantError) {
      process.stderr.write(red(`AAP broker unreachable: ${sanitizeForTty(err.message)}\n`));
      process.stderr.write(dim('  Start the broker:  npx secretless-ai broker start\n'));
      return 4;
    }
    process.stderr.write(red(`AAP gate failed unexpectedly: ${sanitizeForTty((err as Error).message)}\n`));
    return 5;
  }
}
