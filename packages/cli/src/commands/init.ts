/**
 * opena2a init -- Initialize security posture assessment for a project.
 *
 * Findings-first design: shows what was found, explains why it matters,
 * calculates a unified security score, and generates prioritized actions.
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { bold, green, yellow, red, cyan, dim, gray } from '../util/colors.js';
import { detectProject, formatProjectType, type ProjectType } from '../util/detect.js';
import { scanCredentialsWithCoverage, scanTemplateEnvLeaksWithCoverage, type CredentialMatch, type TemplateEnvLeak } from '../util/credential-patterns.js';
import { embeddedKeyCommand, ignoreCommand, isEmbeddedKeySource, moveOutCommand, scanCryptoKeyFiles, untrackCommand } from '../util/crypto-key-files.js';
import { pathFrom, shellPath, shellWord } from '../util/shell-word.js';
import { printAdvisoryWarnings, readAdvisories } from '../util/advisories.js';
import { printable } from '../util/printable.js';
import { getRegistryUrl } from '../util/report-submission.js';
import { wordWrap, severityLabel, severityColor } from '../util/format.js';
import { getVersion } from '../util/version.js';
import { Spinner } from '../util/spinner.js';
import { printFooter } from '../util/footer.js';
import { writeEvent } from '../shield/events.js';
import { getShieldStatus } from '../shield/status.js';
import type { EventSeverity, RiskLevel } from '../shield/types.js';
import { scanMcpConfig, scanMcpCredentialsWithCoverage, loadMcpScanCatalog, scanAiConfigFiles, scanSkillFiles, scanSoulFile } from '../util/ai-config.js';
import {
  calculateSecurityScore as calculateSecurityScoreShared,
  scoreToRiskLevel as scoreToRiskLevelShared,
  formatCredCount,
  countMcpHighRiskServers,
  type HygieneCheck as HygieneCheckShared,
  type ScoreBreakdown as ScoreBreakdownShared,
} from '../util/scoring.js';
import { hmaCheckCount, hmaChecksPhrase } from '../util/hma-checks.js';
import { leftOut, loadProjectPolicy, projectPolicyNotice, type PathSkip, type ProjectPolicy } from '../util/project-policy.js';

/**
 * The rerun this command suggests for another directory. The directory is a
 * shell parameter that refuses when unset: pasted before PROJECT_DIR is set,
 * the shell prints the message and runs nothing.
 */
const INIT_PROJECT_DIR_COMMAND =
  'opena2a init "${PROJECT_DIR:?set PROJECT_DIR to the folder that holds your code}"';

/**
 * The checks `init` runs, by the names a project file's `scan.checks` selects
 * them with. A list there limits the run to the checks it names.
 */
export const INIT_CHECKS = [
  'credentials',   // credentials in source files and MCP config files; the "Credential scan" row
  'key-files',     // private key and certificate files, keys embedded in source
  'env-templates', // credential-shaped values in .env.example-class files
  'gitignore',     // .gitignore present, .env ignored
  'lockfile',      // a dependency lock file
  'mcp',           // MCP config: servers with filesystem or shell access, or a key in their settings
  'ai-config',     // AI instruction files exposed to git
  'skills',        // unsigned skill files
  'soul',          // override patterns in SOUL.md
  'llm-server',    // a local LLM server answering without authentication
  'advisories',    // Registry advisories for the project's dependencies
  'shell',         // credentials in the shell environment and history
] as const;

type InitCheck = typeof INIT_CHECKS[number];

/**
 * The checks behind each category of the score. A category whose checks were
 * left out by the project file says so in its detail, where it would read
 * `none` or `clean` as if they had run.
 */
const SCORE_CATEGORY_CHECKS: Record<keyof ScoreBreakdown, readonly InitCheck[]> = {
  credentials: ['credentials', 'key-files', 'env-templates'],
  environment: ['gitignore', 'mcp', 'ai-config', 'skills', 'soul', 'llm-server', 'shell'],
  configuration: ['lockfile'],
};

// --- Types ---

/** Output formats init produces; any other --format exits 2. */
export const INIT_FORMATS = ['text', 'json'] as const;

export interface InitOptions {
  targetDir?: string;
  ci?: boolean;
  format?: string;
  verbose?: boolean;
  /** False skips the Registry advisory request (--no-advisories). */
  advisories?: boolean;
}

// HygieneCheck and ScoreBreakdown imported from util/scoring.ts
type HygieneCheck = HygieneCheckShared;
type ScoreBreakdown = ScoreBreakdownShared;

interface GroupedFinding {
  findingId: string;
  title: string;
  severity: string;
  count: number;
  explanation: string;
  businessImpact: string;
  locations: { file: string; line: number }[];
  attackClass?: string;
  // Populated from getVerificationCommand() / getToolRecommendation() so
  // JSON consumers (CI gates, IDE plugins) get the same per-finding
  // verify/fix mapping the text view prints. Undefined when no command
  // is appropriate.
  verify?: string;
  fix?: string;
}

interface ActionItem {
  description: string;
  command: string;
  why: string;
  approach?: string;
  detail?: string;
}

interface NextStep {
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  command: string;
}

interface InitReport {
  version: 2;
  projectName: string | null;
  projectVersion: string | null;
  projectType: string;
  directory: string;
  credentialFindings: number;
  /** Files the credential checks opened and read. Zero findings over zero
   *  files is "nothing examined", not "clean". */
  credentialFilesScanned: number;
  credentialsBySeverity: Record<string, number>;
  hygieneChecks: HygieneCheck[];
  securityScore: number;
  securityGrade: string;
  scoreBreakdown: ScoreBreakdown;
  findings: GroupedFinding[];
  actions: ActionItem[];
  nextSteps: NextStep[];
  /** `checked` is false when no advisory list was read from the Registry:
   *  `count` is then 0 because nothing was compared. */
  advisories: { checked: boolean; count: number; matchedPackages: string[] };
  hmaAvailable: boolean;
  /** Present only when the directory's project file was read and applied:
   *  its name, how many paths the scans left out because of it, and the
   *  checks it removed from the run. */
  projectFile?: { name: string; pathsRemoved: number; checksRemoved: number; checksSkipped: string[] };
  // Backward compat aliases (v1 consumers)
  trustScore: number;
  grade: string;
  postureScore: number;
  riskLevel: RiskLevel;
  activeTools: number;
  totalTools: number;
}

// --- Core ---

/**
 * Why init cannot scan a target, or null when it can: the path is not there,
 * or it is there and is not a directory (a link to a directory is one). A
 * path that cannot be looked at reads as not found, as it did before.
 */
function unscannableTarget(targetDir: string): { error: string; title: string; detail?: string } | null {
  let stat: fs.Stats | undefined;
  try {
    stat = fs.statSync(targetDir, { throwIfNoEntry: false });
  } catch {
    stat = undefined;
  }
  if (!stat) return { error: 'directory-not-found', title: 'Directory not found' };
  if (!stat.isDirectory()) {
    return {
      error: 'not-a-directory',
      title: 'Not a directory',
      detail: 'opena2a init expects a folder to scan, and this path is not one.',
    };
  }
  return null;
}

export async function init(options: InitOptions): Promise<number> {
  // Refuse an output format init cannot produce before scanning anything.
  // The global `--format` advertises `sarif`, and it used to fall through to
  // the text assessment, so a consumer got neither that format nor an error.
  // Exit 2 is the command-error code, as `detect` and `review` use for it.
  const format = options.format ?? 'text';
  if (!(INIT_FORMATS as readonly string[]).includes(format)) {
    const shown = format.replace(/[\x00-\x1f\x7f-\x9f]/g, '');
    process.stderr.write(red(`opena2a init does not support --format ${shown}.\n`));
    process.stderr.write(dim('  Supported: --format text (assessment summary) or --format json (report on stdout).\n'));
    return 2;
  }

  const targetDir = path.resolve(options.targetDir ?? process.cwd());

  // A target init cannot scan ends the command before any scan: a path that
  // is not there, and a path that is there and is not a directory. Only the
  // first was checked, so a regular file was assessed as an empty project,
  // with a score and exit 0 for a tree that was never read.
  const refusal = unscannableTarget(targetDir);
  if (refusal) {
    if (options.format === 'json') {
      process.stdout.write(JSON.stringify({
        error: refusal.error,
        directory: targetDir,
        message: `${refusal.title}: ${targetDir}`,
      }) + '\n');
    } else {
      process.stderr.write(red(`${refusal.title}: ${targetDir}\n`));
      if (refusal.detail) process.stderr.write(`  ${refusal.detail}\n`);
      process.stderr.write('\n');
      process.stderr.write(dim('  Next steps:\n'));
      process.stderr.write(dim('    Scan the current directory:  opena2a init\n'));
      process.stderr.write(dim(`    Scan a specific path:        ${INIT_PROJECT_DIR_COMMAND}\n`));
      process.stderr.write(dim('    Show all options:            opena2a init --help\n'));
    }
    return 1;
  }

  // The repository's own policy file, read once and applied to every scan
  // below. A file that is there and cannot be used ends the command: scanning
  // without it would report on paths and checks the repository left out.
  const policyLoad = await loadProjectPolicy(targetDir, INIT_CHECKS);
  if (!policyLoad.ok) {
    const member = printable(policyLoad.member);
    const message = printable(policyLoad.message);
    if (options.format === 'json') {
      process.stdout.write(JSON.stringify({
        error: 'project-file-invalid',
        directory: targetDir,
        file: policyLoad.file,
        member,
        message: `Project file ${policyLoad.file} is not valid: ${member ? `${member}: ` : ''}${message}`,
      }) + '\n');
    } else {
      process.stderr.write(red(`Project file ${policyLoad.file} is not valid: ${member ? `${member}: ` : ''}${message}\n`));
      process.stderr.write(dim(`  Nothing was scanned. Correct ${policyLoad.file} in ${targetDir}, or remove it to scan without a project policy.\n`));
    }
    return 2;
  }
  const policy = policyLoad.policy;
  const scope = { skip: policy.skip };

  const startTime = Date.now();
  const isTTY = process.stderr.isTTY && options.format !== 'json';
  const spinner = new Spinner('Scanning project...');
  if (isTTY) spinner.start();

  // 1. Detect project type
  const project = detectProject(targetDir, { leftOut: rel => leftOut(policy.skip, targetDir, rel) });

  // 2. Quick credential scan (source files + MCP configs)
  if (isTTY) spinner.update('Scanning for credentials...');
  const scansCredentials = policy.runs('credentials');
  const sourceScan = scansCredentials
    ? await scanCredentialsWithCoverage(targetDir, scope)
    : { matches: [] as CredentialMatch[], filesScanned: 0 };
  const credentialMatches = sourceScan.matches;

  // Scan MCP config files for credentials. The source walk skips the
  // dot-named ones (`.mcp.json`, `.cursor/mcp.json`, ...) but also opens
  // `mcp.json`, so only the dot-named configs are added to the files-scanned
  // count; `mcp.json` is counted once, by the walk. A config that could not
  // be read (a directory, mode 000) is not counted.
  // Each env value is matched with the local patterns and then with the
  // catalog, loaded once here as the source walk loads it for itself.
  const mcpScan = scansCredentials
    ? scanMcpCredentialsWithCoverage(targetDir, { ...scope, ...await loadMcpScanCatalog() })
    : { matches: [] as CredentialMatch[], filesRead: 0 };
  const mcpCreds = mcpScan.matches;
  const mcpConfigsRead = mcpScan.filesRead;
  const seenCredValues = new Set(credentialMatches.map(m => m.value));
  for (const mc of mcpCreds) {
    if (!seenCredValues.has(mc.value)) {
      credentialMatches.push(mc);
      seenCredValues.add(mc.value);
    }
  }

  // Cryptographic key/cert files (private keys, PKCS#12 stores, certs) are
  // credentials by file type, not by string content (#116). Without this
  // pass, kitchen-sink fixtures with `.key` / `.pem` files in source score
  // artificially high.
  for (const km of policy.runs('key-files') ? scanCryptoKeyFiles(targetDir, scope) : []) {
    if (!credentialMatches.some(m => m.filePath === km.filePath && m.findingId === km.findingId)) {
      credentialMatches.push(km);
    }
  }

  const credsBySeverity: Record<string, number> = {};
  for (const m of credentialMatches) {
    credsBySeverity[m.severity] = (credsBySeverity[m.severity] || 0) + 1;
  }

  // Template env leak (posture only): credential-shaped values committed inside
  // `.env.example`-class files. The migration scanner skips these on purpose
  // (they are not `protect` targets), which used to blind the posture score to
  // a real exposure that `secure` (HMA CONFIG-004) flags — the `init` buggy
  // corpus tier scored identically to benign. Kept out of `credentialMatches`
  // so protect actions / shield credential events stay migration-only.
  const templateScan = policy.runs('env-templates')
    ? scanTemplateEnvLeaksWithCoverage(targetDir, scope)
    : { leaks: [] as TemplateEnvLeak[], filesScanned: 0 };
  const templateEnvLeaks = templateScan.leaks;
  const hasTemplateEnvLeak = templateEnvLeaks.length > 0;

  const credentialFilesScanned = sourceScan.filesScanned + mcpConfigsRead + templateScan.filesScanned;

  // 3. Security hygiene checks
  if (isTTY) spinner.update('Checking environment...');
  const checks = await runHygieneChecks(targetDir, project, credentialMatches.length, credentialFilesScanned, policy);

  // 4. Check advisories (non-blocking). A configured Registry URL that fails
  // validation leaves the advisories not checked, with the refusal as the
  // reason.
  let advisoryCheck = await readAdvisories(
    targetDir,
    getRegistryUrl,
    options.advisories === false || !policy.runs('advisories'),
    rel => leftOut(policy.skip, targetDir, rel),
  );
  if (!policy.runs('advisories') && options.advisories !== false) {
    advisoryCheck = { ...advisoryCheck, reason: `the project file ${policy.file} leaves the advisories check out` };
  }

  // 5. HMA integration (optional dynamic import)
  if (isTTY) spinner.update('Scanning shell environment...');
  let hmaAvailable = false;
  const hmaFindings: { severity: string; checkId: string; message: string; attackClass?: string }[] = [];
  try {
    const hma = await import('hackmyagent');
    hmaAvailable = true;
    if (!policy.runs('shell')) {
      // The project file leaves the shell check out.
    } else if (typeof hma.checkShellEnvironment === 'function') {
      const shellEnv = await hma.checkShellEnvironment();
      if (Array.isArray(shellEnv)) hmaFindings.push(...shellEnv);
    }
    if (policy.runs('shell') && typeof hma.checkShellHistory === 'function') {
      const shellHistory = await hma.checkShellHistory();
      if (Array.isArray(shellHistory)) hmaFindings.push(...shellHistory);
    }
  } catch {
    // HMA not installed -- skip silently
  }

  // 6. Group findings
  const groupedFindings = groupFindings(credentialMatches, checks, hmaFindings, targetDir, templateEnvLeaks, policy.skip);

  // 7. Calculate unified security score
  if (isTTY) spinner.update('Assessing security posture...');
  const hmaBySeverity: Record<string, number> = {};
  for (const f of hmaFindings) {
    hmaBySeverity[f.severity] = (hmaBySeverity[f.severity] || 0) + 1;
  }
  // A check the project file removed, or whose only lock file it leaves out,
  // takes no points: the score reads a missing "Lock file" row as a missing
  // lock file, so it is given a passed row of its own here. The report's
  // hygieneChecks do not carry that row.
  const scoredChecks: HygieneCheck[] = checks.some(c => c.label === 'Lock file')
    ? checks
    : [...checks, { label: 'Lock file', status: 'pass', detail: 'not checked' }];
  const { score, grade, breakdown } = calculateSecurityScore(credsBySeverity, scoredChecks, hmaBySeverity, { templateEnvLeak: hasTemplateEnvLeak });
  // A category reads `none` or `clean` when nothing was deducted. Where the
  // project file left one of its checks out, the detail names it instead.
  for (const category of Object.keys(SCORE_CATEGORY_CHECKS) as (keyof ScoreBreakdown)[]) {
    const notRun = SCORE_CATEGORY_CHECKS[category].filter(check => !policy.runs(check));
    if (notRun.length === 0) continue;
    const found = breakdown[category].detail;
    const notChecked = `not checked: ${notRun.join(', ')}`;
    breakdown[category].detail = found === 'none' || found === 'clean' ? notChecked : `${found}; ${notChecked}`;
  }

  // 8. Generate actions
  const actions = generateActions(credentialMatches, credsBySeverity, checks, groupedFindings, templateEnvLeaks, targetDir);

  // 9. Generate legacy next steps (backward compat)
  const nextSteps = generateNextSteps(credentialMatches.length, credsBySeverity, checks, project.type);

  // 10. Shield tool status (for backward compat and tip line)
  const shieldStatus = getShieldStatus(targetDir);
  const activeTools = shieldStatus.tools.filter(p => p.active).length;
  const totalTools = shieldStatus.tools.length;

  // 11. Write shield events to the home log; `target` scopes them to this
  // project. Nothing is written into the project tree.
  try {
    const riskLevel = scoreToRiskLevel(score);
    writeEvent({
      source: 'shield',
      category: 'shield.posture',
      severity: (riskLevel === 'CRITICAL' ? 'critical' : riskLevel === 'HIGH' ? 'high' : riskLevel === 'MEDIUM' ? 'medium' : 'info') as EventSeverity,
      agent: null,
      sessionId: null,
      action: 'posture-assessment',
      target: targetDir,
      outcome: 'monitored',
      detail: { score, grade, breakdown, activeTools, totalTools },
      orgId: null,
      managed: false,
      agentId: null,
    });
    for (const cred of credentialMatches) {
      writeEvent({
        source: 'shield',
        category: 'shield.credential',
        severity: (cred.severity === 'critical' ? 'critical' : cred.severity === 'high' ? 'high' : 'medium') as EventSeverity,
        agent: null,
        sessionId: null,
        action: 'credential-finding',
        target: cred.filePath,
        outcome: 'monitored',
        detail: { findingId: cred.findingId, title: cred.title, line: cred.line },
        orgId: null,
        managed: false,
        agentId: null,
      });
    }
  } catch {
    // Shield event writing is best-effort
  }

  if (isTTY) spinner.stop();

  const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);

  // 11.5 Enrich findings with verify/fix so JSON consumers see the same
  // per-finding command mapping the text view prints (#119).
  for (const f of groupedFindings) {
    const verify = getVerificationCommand(f, targetDir);
    if (verify) f.verify = verify;
    const tool = getToolRecommendation(f, targetDir);
    if (tool) f.fix = tool.command;
  }

  // 12. Build report
  const riskLevel = scoreToRiskLevel(score);
  const report: InitReport = {
    version: 2,
    projectName: project.name,
    projectVersion: project.version,
    projectType: formatProjectType(project),
    directory: targetDir,
    credentialFindings: credentialMatches.length,
    credentialFilesScanned,
    credentialsBySeverity: credsBySeverity,
    hygieneChecks: checks,
    securityScore: score,
    securityGrade: grade,
    scoreBreakdown: breakdown,
    findings: groupedFindings,
    actions,
    nextSteps,
    advisories: {
      checked: advisoryCheck.checked,
      count: advisoryCheck.advisories.length,
      matchedPackages: advisoryCheck.matchedPackages,
    },
    hmaAvailable,
    ...(policy.file ? {
      projectFile: {
        name: policy.file,
        pathsRemoved: policy.pathsRemoved(),
        checksRemoved: policy.checksRemoved.length,
        checksSkipped: policy.checksRemoved,
      },
    } : {}),
    // Backward compat aliases
    trustScore: score,
    grade,
    postureScore: score,
    riskLevel,
    activeTools,
    totalTools,
  };

  // 13. Output
  if (options.format === 'json') {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    printReport(report, elapsed, options.verbose);

    // Drift detection callout (always shown when drift findings exist)
    const driftFindings = credentialMatches.filter(m => m.findingId.startsWith('DRIFT'));
    if (driftFindings.length > 0) {
      process.stdout.write(yellow(bold('  Scope Drift Detected')) + '\n');
      process.stdout.write(gray('  ' + '-'.repeat(47)) + '\n');

      // Group by drift type and show once per type with count
      const driftByType = new Map<string, typeof driftFindings>();
      for (const d of driftFindings) {
        const existing = driftByType.get(d.findingId) ?? [];
        existing.push(d);
        driftByType.set(d.findingId, existing);
      }

      // protect acts on the directory it is given, else on the one it is run
      // in, so both commands name the scanned directory. The Fix comes from
      // getToolRecommendation, as in the findings list.
      const protectDryRun = inReportDir('opena2a protect --dry-run', targetDir);
      for (const [findingId, items] of driftByType) {
        const first = items[0];
        const relPath = path.relative(targetDir, first.filePath);
        const extra = items.length > 1 ? ` (+${items.length - 1} more)` : '';
        const protectFix = (groupedFindings.find(g => g.findingId === findingId)
          ? getToolRecommendation(groupedFindings.find(g => g.findingId === findingId)!, targetDir)
          : null)?.command ?? inReportDir('opena2a protect', targetDir);

        if (findingId === 'DRIFT-001') {
          process.stdout.write(`  ${yellow(findingId)}  Google Maps key may access Gemini AI  (${items.length} location${items.length === 1 ? '' : 's'})\n`);
          process.stdout.write(`  ${dim('  ' + relPath + ':' + first.line + extra)}\n`);
          process.stdout.write(`  ${dim('  Keys provisioned for Maps silently authenticate to Gemini if the')}\n`);
          process.stdout.write(`  ${dim('  Generative Language API is enabled in the same GCP project.')}\n`);
          process.stdout.write(`  ${dim(`  Verify:  ${protectDryRun}`)}\n`);
          process.stdout.write(`  ${dim('           (live Gemini API access check; reports drift, changes no file)')}\n`);
          process.stdout.write(`  ${dim(`  Fix:     ${protectFix}`)}\n`);
          process.stdout.write(`  ${dim('           (runs live Gemini API access check and applies fixes)')}\n`);
        } else if (findingId === 'DRIFT-002') {
          process.stdout.write(`  ${yellow(findingId)}  AWS key may access Bedrock AI  (${items.length} location${items.length === 1 ? '' : 's'})\n`);
          process.stdout.write(`  ${dim('  ' + relPath + ':' + first.line + extra)}\n`);
          process.stdout.write(`  ${dim('  IAM policies frequently over-provision. A key scoped for S3/EC2')}\n`);
          process.stdout.write(`  ${dim('  may also pass STS auth and call Bedrock LLM endpoints.')}\n`);
          process.stdout.write(`  ${dim(`  Verify:  ${protectDryRun}`)}\n`);
          process.stdout.write(`  ${dim('           (live STS + Bedrock access check; reports drift, changes no file)')}\n`);
          process.stdout.write(`  ${dim(`  Fix:     ${protectFix}`)}\n`);
          process.stdout.write(`  ${dim('           (runs live STS + Bedrock access check and applies fixes)')}\n`);
        } else {
          process.stdout.write(`  ${yellow(findingId)}  Credential scope drift  (${items.length} location${items.length === 1 ? '' : 's'})\n`);
          process.stdout.write(`  ${dim('  ' + relPath + ':' + first.line + extra)}\n`);
          process.stdout.write(`  ${dim(`  Verify:  ${protectDryRun}`)}\n`);
          process.stdout.write(`  ${dim('           (live access check; reports drift, changes no file)')}\n`);
          process.stdout.write(`  ${dim(`  Fix:     ${protectFix}`)}\n`);
          process.stdout.write(`  ${dim('           (runs live access check and applies fixes)')}\n`);
        }
        process.stdout.write('\n');
      }
    }

    // Show advisory warnings after main report
    if (advisoryCheck.advisories.length > 0) {
      printAdvisoryWarnings(advisoryCheck);
    } else if (options.verbose && !advisoryCheck.checked && advisoryCheck.reason) {
      process.stdout.write(dim(`  Advisories not checked: ${printable(advisoryCheck.reason)}`) + '\n\n');
    }

    // Contextual tip
    const tip = getContextualTip(report, targetDir);
    if (tip) {
      process.stdout.write(dim(`  Tip: ${tip.command}`) + '\n');
      const wrappedTipText = wordWrap(tip.text, 68, 7);
      process.stdout.write(dim(wrappedTipText) + '\n');
      process.stdout.write('\n');
    }

    // Shield init hint
    process.stdout.write(dim('  To set up full Shield protection (11-step orchestration): opena2a shield init') + '\n');

    // Deeper analysis hint
    process.stdout.write(dim(`  For deeper analysis${hmaCheckCount() === null ? '' : ` (${hmaCheckCount()} checks)`}: opena2a scan --deep`) + '\n');

    // Global install hint (only when running via npx)
    if (isRunningViaNpx()) {
      process.stdout.write(dim('  Tip: Install globally for easier access: npm install -g opena2a-cli') + '\n');
    }

    process.stdout.write('\n');

    // OpenA2A footer (shared)
    printFooter({ ci: options.ci });
  }

  const hasCritical = nextSteps.some(s => s.severity === 'critical');
  return hasCritical ? 1 : 0;
}

// --- Hygiene checks ---

async function runHygieneChecks(
  dir: string,
  project: ReturnType<typeof detectProject>,
  credCount: number,
  credFilesScanned: number,
  policy: ProjectPolicy,
): Promise<HygieneCheck[]> {
  const checks: HygieneCheck[] = [];
  // The one way a row enters the result: each names the check of INIT_CHECKS
  // it belongs to, and a row of a check the project file leaves out is never
  // reported, whatever computed it. `null` is the Security config row, which
  // is about the project file itself and is no check a file can leave out.
  const add = (check: InitCheck | null, row: HygieneCheck): void => {
    if (check === null || policy.runs(check)) checks.push(row);
  };

  // Credential scan result. With no file read, the detail says so; the status
  // stays `pass` so the score does not move. The row is the `credentials`
  // check's: when that check did not run there is no result to give, and a
  // finding of the key file check is reported as a finding, without this row.
  if (credCount === 0) {
    add('credentials', {
      label: 'Credential scan',
      status: 'pass',
      detail: credFilesScanned === 0 ? 'no files scanned' : 'no findings',
    });
  } else {
    add('credentials', {
      label: 'Credential scan',
      status: 'fail',
      detail: `${credCount} finding${credCount === 1 ? '' : 's'}`,
    });
  }

  // .gitignore
  const gitignorePath = path.join(dir, '.gitignore');
  if (!policy.runs('gitignore') || (fs.existsSync(gitignorePath) && leftOut(policy.skip, dir, '.gitignore'))) {
    // The project file leaves this check, or the .gitignore itself, out: no
    // row is printed from a file the scan was told not to read.
  } else if (fs.existsSync(gitignorePath)) {
    add('gitignore', { label: '.gitignore', status: 'pass', detail: 'present' });

    // .env protection
    const gitignoreContent = fs.readFileSync(gitignorePath, 'utf-8');
    if (gitignoreContent.includes('.env')) {
      add('gitignore', { label: '.env protection', status: 'pass', detail: 'in .gitignore' });
    } else {
      add('gitignore', { label: '.env protection', status: 'warn', detail: 'NOT in .gitignore' });
    }
  } else {
    add('gitignore', { label: '.gitignore', status: 'warn', detail: 'missing' });
    add('gitignore', { label: '.env protection', status: 'warn', detail: 'no .gitignore' });
  }

  // Lock file
  const lockFiles = [
    { file: 'package-lock.json', label: 'package-lock.json' },
    { file: 'yarn.lock', label: 'yarn.lock' },
    { file: 'pnpm-lock.yaml', label: 'pnpm-lock.yaml' },
    { file: 'bun.lockb', label: 'bun.lockb' },
    { file: 'go.sum', label: 'go.sum' },
    { file: 'poetry.lock', label: 'poetry.lock' },
    { file: 'Pipfile.lock', label: 'Pipfile.lock' },
  ];
  // A lock file the project file leaves out is not reported; when it is the
  // only one, the row is absent rather than "none found".
  const presentLocks = policy.runs('lockfile') ? lockFiles.filter(lf => fs.existsSync(path.join(dir, lf.file))) : [];
  const foundLock = presentLocks.find(lf => !leftOut(policy.skip, dir, lf.file));
  if (!policy.runs('lockfile') || (!foundLock && presentLocks.length > 0)) {
    // The project file leaves this check, or every lock file, out.
  } else if (foundLock) {
    add('lockfile', { label: 'Lock file', status: 'pass', detail: foundLock.label });
  } else {
    add('lockfile', { label: 'Lock file', status: 'warn', detail: 'none found' });
  }

  // Security config: the project file this run read and applied, or the
  // signature store `guard sign` writes. A file that merely has a project
  // file's name does not pass: one that cannot be applied ends the command
  // before this point.
  const signatureStore = '.opena2a/guard/signatures.json';
  const foundConfig = policy.file ?? (fs.existsSync(path.join(dir, signatureStore)) ? signatureStore : undefined);
  if (foundConfig) {
    add(null, { label: 'Security config', status: 'pass', detail: foundConfig });
  } else {
    add(null, { label: 'Security config', status: 'info', detail: 'none' });
  }

  // MCP config
  if (project.hasMcp) {
    add('mcp', { label: 'MCP config', status: 'info', detail: 'found' });
  }

  // LLM server exposure (lightweight probe of common ports)
  const llmCheck = policy.runs('llm-server') ? await checkLLMServerExposure() : null;
  if (llmCheck) {
    add('llm-server', llmCheck);
  }

  // AI-specific configuration scans. `items` is propagated to feed the
  // structured-count path in scoring.ts (closes #125).
  const scope = { skip: policy.skip };
  const mcpScope = policy.runs('mcp') ? { ...scope, ...await loadMcpScanCatalog() } : scope;
  for (const f of policy.runs('mcp') ? scanMcpConfig(dir, mcpScope) : []) {
    add('mcp', { label: f.label, status: f.status, detail: f.detail, ...(f.items ? { items: f.items } : {}) });
  }
  const aiCfg = policy.runs('ai-config') ? scanAiConfigFiles(dir, scope) : null;
  if (aiCfg) add('ai-config', { label: aiCfg.label, status: aiCfg.status, detail: aiCfg.detail });
  const skills = policy.runs('skills') ? scanSkillFiles(dir, scope) : null;
  if (skills) add('skills', { label: skills.label, status: skills.status, detail: skills.detail });
  const soul = policy.runs('soul') ? scanSoulFile(dir, scope) : null;
  if (soul) add('soul', { label: soul.label, status: soul.status, detail: soul.detail });

  return checks;
}

// --- LLM server exposure check ---

const LLM_PROBE_PORTS = [
  { name: 'Ollama', port: 11434, path: '/api/tags' },
  { name: 'LM Studio', port: 1234, path: '/v1/models' },
];

async function checkLLMServerExposure(): Promise<HygieneCheck | null> {
  for (const server of LLM_PROBE_PORTS) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2000);
    try {
      const resp = await fetch(`http://127.0.0.1:${server.port}${server.path}`, {
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (resp.ok || resp.status < 500) {
        // Check if no auth required
        const noAuth = resp.status !== 401 && resp.status !== 403;
        if (noAuth) {
          return {
            label: 'LLM server exposure',
            status: 'warn',
            detail: `${server.name} on :${server.port} (no auth)`,
          };
        }
        return {
          label: 'LLM server exposure',
          status: 'info',
          detail: `${server.name} on :${server.port}`,
        };
      }
    } catch {
      clearTimeout(timer);
      // Server not running on this port, continue
    }
  }
  return null;
}

// --- Finding grouping ---

// File probes for hygiene-derived findings. Each entry returns the FIRST
// existing file in the project, or null if none. Keeps `locations[]`
// aligned with what `getVerificationCommand` would resolve.
const HYGIENE_FILE_PROBES: Record<string, string[]> = {
  'MCP-TOOLS': ['mcp.json', '.mcp.json', '.mcp/config.json', '.claude/settings.json', '.cursor/mcp.json'],
  'MCP-CRED': ['mcp.json', '.mcp.json', '.mcp/config.json', '.claude/settings.json', '.cursor/mcp.json'],
  'ENV-DOTENV': ['.gitignore'],
  'AI-CONFIG': ['.gitignore', '.git/info/exclude'],
  'AI-SKILLS': ['SKILL.md'],
  'AI-SOUL': ['SOUL.md', 'soul.md'],
};

function probeHygieneLocation(findingId: string, dir: string, skip?: PathSkip): { file: string; line: number }[] {
  const candidates = HYGIENE_FILE_PROBES[findingId];
  if (!candidates) return [];
  for (const rel of candidates) {
    const full = path.join(dir, rel);
    if (!fs.existsSync(full)) continue;
    // A file the project file leaves out was not read, so the finding did not
    // come from it and is not placed there. `.git/info/exclude` is inside
    // git's own store, which no scan enters or counts: the AI config check
    // reads it as the setting of git it is, and its finding may be placed there.
    if (rel !== '.git/info/exclude' && leftOut(skip, dir, rel)) continue;
    return [{ file: full, line: 1 }];
  }
  return [];
}

function groupFindings(
  creds: CredentialMatch[],
  checks: HygieneCheck[],
  hmaFindings: { severity: string; checkId: string; message: string; attackClass?: string }[],
  targetDir: string,
  templateLeaks: TemplateEnvLeak[] = [],
  skip?: PathSkip,
): GroupedFinding[] {
  const groups = new Map<string, GroupedFinding>();

  // Template env leak: one grouped finding, all leaked locations attached. A
  // committed `.env.example` carrying real-credential-shaped values is a real
  // exposure (onboarding "rename to .env" activates it), so it renders CRITICAL
  // to match HMA's CONFIG-004 and the shared corpus manifest. It is deliberately
  // NOT a `protect` target — the fix is to sanitize the template + rotate, not
  // migrate — so it carries its own finding id (no CRED-/DRIFT- protect coupling).
  if (templateLeaks.length > 0) {
    const kinds = Array.from(new Set(templateLeaks.map(l => l.title)));
    const files = Array.from(new Set(templateLeaks.map(l => path.basename(l.filePath))));
    groups.set('ENV-EXAMPLE-LEAK', {
      findingId: 'ENV-EXAMPLE-LEAK',
      title: `Credential-shaped values in ${files.join(', ')}`,
      severity: 'critical',
      count: templateLeaks.length,
      explanation: `${files.join(', ')} contains values shaped like real credentials (${kinds.join(', ')}). Template env files are committed to the repo and onboarding often says to rename them to a live .env, so anyone with repo access can read and use whatever is here. Templates should carry placeholders like NAME=your-key-here, never real-shaped values.`,
      businessImpact: 'Replace each value with an obvious placeholder. If any value was ever a live key, rotate it at the issuer and treat the committed history as leaked.',
      locations: templateLeaks.map(l => ({ file: l.filePath, line: l.line })),
    });
  }

  // Group credential findings by findingId. Key and cert files also split on
  // their explanation, which states whether git tracks the file and whether
  // it is the vault store key, so each group reads true for every file in it
  // and takes one Fix (`git rm --cached` or a .gitignore rule).
  for (const cred of creds) {
    const groupKey = cred.findingId === 'CRED-KEYFILE' || cred.findingId === 'CRED-CERTFILE'
      ? `${cred.findingId}\0${cred.explanation ?? ''}`
      : cred.findingId;
    const existing = groups.get(groupKey);
    if (existing) {
      existing.count++;
      existing.locations.push({
        file: cred.filePath,
        line: cred.line,
      });
    } else {
      groups.set(groupKey, {
        findingId: cred.findingId,
        title: cred.title,
        severity: cred.severity,
        count: 1,
        explanation: cred.explanation ?? '',
        businessImpact: cred.businessImpact ?? '',
        locations: [{ file: cred.filePath, line: cred.line }],
      });
    }
  }

  // Add hygiene findings as grouped findings
  const llmCheck = checks.find(c => c.label === 'LLM server exposure' && c.status === 'warn');
  if (llmCheck) {
    groups.set('ENV-LLM', {
      findingId: 'ENV-LLM',
      title: llmCheck.detail,
      severity: 'high',
      count: 1,
      explanation: 'Local LLM server is responding without authentication. Adding auth limits access to authorized users.',
      businessImpact: 'Unauthenticated model access. Adding auth ensures only intended users can query.',
      locations: [],
    });
  }

  const envCheck = checks.find(c => c.label === '.env protection' && c.status === 'warn');
  if (envCheck) {
    groups.set('ENV-DOTENV', {
      findingId: 'ENV-DOTENV',
      title: '.env not in .gitignore',
      severity: 'medium',
      count: 1,
      explanation: 'Environment files may be committed to version control.',
      businessImpact: 'Adding .env to .gitignore keeps secrets out of version control.',
      locations: probeHygieneLocation('ENV-DOTENV', targetDir, skip),
    });
  }

  // Add AI config findings
  // One warn exists per MCP config file; count every file's servers so this
  // title and the score breakdown print the same number.
  const mcpToolsChecks = checks.filter(c => c.label === 'MCP high-risk tools' && c.status === 'warn');
  if (mcpToolsChecks.length > 0) {
    const mcpServerCount = countMcpHighRiskServers(checks);
    const mcpFiles = mcpToolsChecks
      .map(c => c.detail.match(/ in (.+)$/)?.[1])
      .filter((f): f is string => !!f);
    groups.set('MCP-TOOLS', {
      findingId: 'MCP-TOOLS',
      title: `${mcpServerCount} server${mcpServerCount === 1 ? '' : 's'} with filesystem/shell access`
        + (mcpFiles.length > 0 ? ` in ${mcpFiles.join(', ')}` : ''),
      severity: 'high',
      count: 1,
      explanation: 'MCP servers with filesystem or shell access can read, modify, or delete files on your system when invoked by an AI assistant.',
      businessImpact: 'Review server permissions to ensure each server has only the access it needs.',
      locations: probeHygieneLocation('MCP-TOOLS', targetDir, skip),
    });
  }

  const mcpCredCheck = checks.find(c => c.label === 'MCP credentials' && c.status === 'warn');
  if (mcpCredCheck) {
    groups.set('MCP-CRED', {
      findingId: 'MCP-CRED',
      title: mcpCredCheck.detail,
      severity: 'high',
      count: 1,
      explanation: 'API keys hardcoded in MCP config files are readable by anyone with access to the project directory.',
      businessImpact: 'Move credentials to environment variables so they are not stored in plaintext.',
      locations: probeHygieneLocation('MCP-CRED', targetDir, skip),
    });
  }

  const aiConfigCheck = checks.find(c => c.label === 'AI config exposure' && c.status === 'warn');
  if (aiConfigCheck) {
    groups.set('AI-CONFIG', {
      findingId: 'AI-CONFIG',
      title: aiConfigCheck.detail,
      severity: 'medium',
      count: 1,
      explanation: 'AI instruction files (CLAUDE.md, .cursorrules, etc.) reveal tooling choices and system prompts when committed to a public repository.',
      businessImpact: 'Add these files to .git/info/exclude to keep them local without modifying .gitignore.',
      locations: probeHygieneLocation('AI-CONFIG', targetDir, skip),
    });
  }

  // Surface unsigned skill files as a discrete finding so the user sees
  // it in the text view and the JSON `findings[]` array, not just buried
  // in `hygieneChecks`. Pre-#116 this warn was emitted but never shown
  // as a finding, which made `init` look quieter than the project was.
  const skillCheck = checks.find(c => c.label === 'Skill files' && c.status === 'warn');
  if (skillCheck) {
    groups.set('AI-SKILLS', {
      findingId: 'AI-SKILLS',
      title: skillCheck.detail,
      severity: 'medium',
      count: 1,
      explanation: 'Skill files declare AI-agent capabilities. Without an opena2a-guard signature block, modifications are not detectable and the agent has no integrity baseline.',
      businessImpact: 'Sign each skill file so future tampering is visible and the agent\'s capability surface is anchored to a known-good baseline.',
      locations: probeHygieneLocation('AI-SKILLS', targetDir, skip),
    });
  }

  // Surface SOUL.md prompt-injection / override patterns the same way.
  const soulCheck = checks.find(c => c.label === 'Soul file' && c.status === 'warn');
  if (soulCheck) {
    groups.set('AI-SOUL', {
      findingId: 'AI-SOUL',
      title: soulCheck.detail,
      severity: 'high',
      count: 1,
      explanation: 'SOUL.md is the agent\'s governance document. Override / injection patterns here can defeat trust hierarchies and broaden the agent\'s authority beyond what the operator intended.',
      businessImpact: 'Review the patterns and either remove them or document why they are required. Re-sign the file once corrections land.',
      locations: probeHygieneLocation('AI-SOUL', targetDir, skip),
    });
  }

  // Add HMA findings
  for (const f of hmaFindings) {
    const key = `HMA-${f.checkId}`;
    const existing = groups.get(key);
    if (existing) {
      existing.count++;
    } else {
      groups.set(key, {
        findingId: key,
        title: f.message,
        severity: f.severity,
        count: 1,
        explanation: '',
        businessImpact: '',
        locations: [],
        attackClass: f.attackClass,
      });
    }
  }

  // Sort by severity order: critical > high > medium > low
  const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  return Array.from(groups.values()).sort((a, b) => {
    const sa = severityOrder[a.severity] ?? 4;
    const sb = severityOrder[b.severity] ?? 4;
    if (sa !== sb) return sa - sb;
    return b.count - a.count;
  });
}

// --- Unified Security Score ---

/**
 * Re-export from shared module for backward compatibility.
 * Tests (security-score.test.ts) import this from init.ts.
 */
export const calculateSecurityScore = calculateSecurityScoreShared;

const scoreToRiskLevel = scoreToRiskLevelShared;

// --- Actions ---

function generateActions(
  creds: CredentialMatch[],
  credsBySeverity: Record<string, number>,
  checks: HygieneCheck[],
  findings: GroupedFinding[],
  templateLeaks: TemplateEnvLeak[] = [],
  targetDir?: string,
): ActionItem[] {
  const actions: ActionItem[] = [];
  // protect and shield init act on the directory they are given, else on the
  // one they are run in, so each command names the scanned directory the way
  // a Fix does (see inReportDir).
  const scoped = (command: string): string => targetDir ? inReportDir(command, targetDir) : command;

  // Template env leak first — it is critical and, unlike source credentials,
  // has no `opena2a protect` migration path (protect must not rewrite a
  // template). The command reveals every offending line so the user can
  // sanitize it; no dead end at `protect` (which reports "nothing to migrate").
  if (templateLeaks.length > 0) {
    const leakFiles = Array.from(new Set(templateLeaks.map(l => l.filePath)));
    const files = leakFiles.map(f => targetDir ? path.relative(targetDir, f) : path.basename(f));
    // The description names the files as the report does; the command names
    // them from the directory `init` was run in, where it is pasted.
    const quoted = leakFiles.map(f => shellPath(f)).join(' ');
    actions.push({
      description: `Sanitize ${files.join(', ')} — replace credential-shaped values with placeholders`,
      command: `grep -nE 'AKIA|gh[psu]_|AIza|sk-ant-api|sk-proj-|sk-[A-Za-z0-9]{40}|sk_live_' ${quoted}`,
      why: 'Template env files are committed to the repo and onboarding often says to rename them to a live .env, so anyone with repo access can read whatever is here. Replace each value with a placeholder like NAME=your-key-here. If any value was ever a live key, rotate it at the issuer and treat the commit history as leaked — opena2a protect does not migrate template files by design.',
    });
  }

  // Split key/cert files from text-pattern credentials. `opena2a protect`
  // can migrate text patterns to a vault but cannot rotate or untrack
  // binary key files — surfacing both under a single protect-action would
  // be a dead end on the keyfile side.
  const keyfileCreds = creds.filter(c => c.findingId === 'CRED-KEYFILE' || c.findingId === 'CRED-CERTFILE');
  const textCreds = creds.filter(c => c.findingId !== 'CRED-KEYFILE' && c.findingId !== 'CRED-CERTFILE');

  if (textCreds.length > 0) {
    const byTitle = new Map<string, number>();
    for (const c of textCreds) {
      byTitle.set(c.title, (byTitle.get(c.title) || 0) + 1);
    }
    const breakdownParts = Array.from(byTitle.entries())
      .map(([title, count]) => `${count} ${title.replace(/ \(.*\)/, '')}`)
      .join(', ');

    actions.push({
      description: `Migrate ${textCreds.length} hardcoded credential${textCreds.length === 1 ? '' : 's'} to a vault`,
      command: scoped('opena2a protect'),
      why: 'Credentials in source files are readable by anyone with repo access. A vault stores them encrypted, rotates them automatically, and provides an audit trail.',
      approach: 'Moves keys to environment variables backed by an encrypted vault. Keys rotate without code changes, and access is auditable.',
      detail: `Keys found: ${breakdownParts}`,
    });
  }

  // Key files (CRED-KEYFILE) only; a certificate is in neither action. Tracked
  // keys get `git rm --cached`, keys git does not track get the .gitignore
  // rules, as each finding's Fix does. Each command names every file it
  // covers, never a placeholder and never truncated; revoking the key is a
  // step in words, never part of the command.
  // A key embedded in a source file is in neither: the file is source, so
  // it is not untracked or ignored. It gets its own action below.
  const keyfilePaths = keyfileCreds
    .filter(c => c.findingId === 'CRED-KEYFILE' && !isEmbeddedKeySource(c.filePath))
    .map(c => path.relative(targetDir ?? '', c.filePath));
  const keyfileUntrack = targetDir ? untrackCommand(targetDir, keyfilePaths) : null;
  const keyfileIgnore = targetDir ? ignoreCommand(targetDir, keyfilePaths) : null;
  if (keyfileUntrack) {
    const n = keyfileUntrack.paths.length;
    const them = n === 1 ? 'it' : 'them';
    const fileExamples = keyfileUntrack.paths.slice(0, 3).map(p => path.basename(p)).join(', ');
    actions.push({
      description: `Revoke ${n} tracked private key${n === 1 ? '' : 's'} with the CA or service that issued ${them}, then stop git tracking ${them}`,
      command: keyfileUntrack.command,
      why: 'A key file committed to git is readable by anyone with repository access, in every clone and in the history, even after the file is untracked. Only the CA or service that issued the key can revoke it; no opena2a command can, and opena2a protect does not handle key files.',
      approach: 'Revoke or replace each key with the CA or service that issued it first. Then run the command: it stops git tracking each file and leaves it on disk. Add the extensions to .gitignore so the files are not committed again, and treat the committed history as leaked.',
      detail: `Files: ${fileExamples}${n > 3 ? ` (+${n - 3} more)` : ''}`,
    });
  }
  if (keyfileIgnore) {
    const n = keyfileIgnore.paths.length;
    const fileExamples = keyfileIgnore.paths.slice(0, 3).map(p => path.basename(p)).join(', ');
    actions.push({
      description: `Keep ${n} private key${n === 1 ? '' : 's'} that git does not track out of the next commit with a .gitignore rule`,
      command: keyfileIgnore.command,
      why: 'A key file in the working tree is readable by anyone who can read the directory, and a commit that adds the directory includes it unless an ignore rule excludes it. If a key was ever committed or shared, only the CA or service that issued it can revoke it; no opena2a command can, and opena2a protect does not handle key files.',
      approach: 'Run the command: it appends one rule per file to the .gitignore of the scanned directory, anchored to that directory, and leaves the files on disk. Its empty first line keeps the rules on their own lines when .gitignore does not end with a newline. Moving the keys outside the repository also keeps them out of commits.',
      detail: `Files: ${fileExamples}${n > 3 ? ` (+${n - 3} more)` : ''}`,
    });
  }

  // Private keys embedded in source files. No command takes a key out of a
  // file and `opena2a protect` only reports it, so the command prints every
  // header with its line number, named from the directory `init` was run in.
  const embeddedKeyFiles = Array.from(new Set(
    keyfileCreds
      .filter(c => c.findingId === 'CRED-KEYFILE' && isEmbeddedKeySource(c.filePath))
      .map(c => c.filePath),
  )).sort();
  if (embeddedKeyFiles.length > 0) {
    const n = embeddedKeyFiles.length;
    const fileExamples = embeddedKeyFiles.slice(0, 3).map(f => path.basename(f)).join(', ');
    actions.push({
      description: `Take the private key out of ${n} source file${n === 1 ? '' : 's'} and revoke it with the CA or service that issued it`,
      command: embeddedKeyCommand(embeddedKeyFiles.map(f => pathFrom(f))),
      why: 'A private key written into a source file is readable by anyone who can read the file, and by anyone with repository access once the file is committed. Only the CA or service that issued the key can revoke it; no opena2a command can, and opena2a protect reports the key without rewriting the file.',
      approach: 'Run the command: it changes nothing and prints each private key header with its line number. Delete each key block, load the key from outside the repository (env var, vault, KMS), and revoke or replace a key that was ever committed or shared.',
      detail: `Files: ${fileExamples}${n > 3 ? ` (+${n - 3} more)` : ''}`,
    });
  }

  // .env protection
  const envCheck = checks.find(c => c.label === '.env protection');
  if (envCheck?.status === 'warn') {
    actions.push({
      description: 'Add .env to .gitignore',
      command: scoped('opena2a protect'),
      why: 'Adding .env to .gitignore prevents secrets from entering version control. Existing tracked .env files also need `git rm --cached .env`.',
    });
  }

  // .gitignore
  const gitignoreCheck = checks.find(c => c.label === '.gitignore');
  if (gitignoreCheck && gitignoreCheck.status !== 'pass') {
    actions.push({
      description: 'Create .gitignore with .env exclusion',
      command: scoped('opena2a protect'),
      why: 'Without a .gitignore, build artifacts and sensitive files can be committed accidentally. Protect creates one with .env exclusion to prevent secret leaks.',
    });
  }

  // Shell environment findings (from HMA)
  const hmaFindings = findings.filter(f => f.findingId.startsWith('HMA-'));
  if (hmaFindings.length > 0) {
    const totalHma = hmaFindings.reduce((n, f) => n + f.count, 0);
    actions.push({
      description: `Clean ${totalHma} shell environment finding${totalHma === 1 ? '' : 's'}`,
      command: 'opena2a scan --deep',
      why: 'Shell config files and history can contain API keys in plaintext. Rotating exposed keys and clearing history entries removes persistent exposure.',
    });
  }

  // LLM server exposure
  const llmCheck = checks.find(c => c.label === 'LLM server exposure' && c.status === 'warn');
  if (llmCheck) {
    actions.push({
      description: 'Secure LLM server',
      command: scoped('opena2a shield init'),
      why: 'A local LLM server without authentication accepts requests from any process on the network. shield init runs the 11-step setup that includes runtime guard binding and access policy.',
    });
  }

  // MCP high-risk tools
  const mcpToolsFinding = findings.find(f => f.findingId === 'MCP-TOOLS');
  if (mcpToolsFinding) {
    actions.push({
      description: 'Review and lock down MCP server permissions',
      command: scoped('opena2a shield init'),
      why: 'MCP servers with filesystem or shell access can read, modify, or delete files when invoked by an AI assistant. shield init walks each server, captures a signed baseline, and applies the recommended permission policy.',
    });
  }

  // MCP credentials
  const mcpCredFinding = findings.find(f => f.findingId === 'MCP-CRED');
  if (mcpCredFinding) {
    actions.push({
      description: 'Move MCP config credentials to environment variables',
      command: scoped('opena2a protect'),
      why: 'API keys hardcoded in MCP config files are stored in plaintext. Environment variables keep credentials out of the project directory and version control.',
    });
  }

  // AI config exposure
  const aiConfigFinding = findings.find(f => f.findingId === 'AI-CONFIG');
  if (aiConfigFinding) {
    actions.push({
      description: 'Exclude AI instruction files from git',
      command: scoped('opena2a protect'),
      why: 'AI instruction files reveal tooling choices and system prompts when committed to a public repository. Adding them to .git/info/exclude keeps them local without modifying .gitignore.',
    });
  }

  // Config signing (only suggest if fewer than 5 actions already -- lower priority)
  const secConfig = checks.find(c => c.label === 'Security config');
  if (actions.length < 5 && secConfig?.status !== 'pass') {
    actions.push({
      description: 'Sign config files for integrity monitoring',
      command: scoped('opena2a protect'),
      why: 'Signed baselines let you detect unintended config changes before they affect runtime behavior.',
    });
  }

  // Cap at 5 actions
  return actions.slice(0, 5);
}

// --- Legacy next steps (backward compat) ---

function generateNextSteps(
  credCount: number,
  credsBySeverity: Record<string, number>,
  checks: HygieneCheck[],
  projectType?: ProjectType | string,
): NextStep[] {
  const steps: NextStep[] = [];

  if (credCount > 0) {
    steps.push({
      severity: 'critical',
      description: `Migrate ${credCount} hardcoded credential${credCount === 1 ? '' : 's'}`,
      command: 'opena2a protect',
    });
  }

  const envCheck = checks.find(c => c.label === '.env protection');
  if (envCheck?.status === 'warn') {
    steps.push({
      severity: 'high',
      description: 'Add .env to .gitignore',
      command: 'opena2a protect',
    });
  }

  const gitignoreCheck = checks.find(c => c.label === '.gitignore');
  if (gitignoreCheck && gitignoreCheck.status !== 'pass') {
    steps.push({
      severity: 'high',
      description: 'Create .gitignore with .env exclusion',
      command: 'opena2a protect',
    });
  }

  steps.push({
    severity: 'medium',
    description: 'Sign config files for integrity',
    command: 'opena2a protect',
  });

  steps.push({
    severity: 'low',
    description: 'Start runtime protection',
    command: 'opena2a runtime start',
  });

  return steps;
}

// --- Verification & Recommendation helpers ---

// Exported for regression testing of the per-finding Verify command strings
// (e.g. the ENV-DOTENV command must not error on a project with no .gitignore).
//
// Every path in a Verify is named from the directory `init` was run in, which
// is where the user pastes it and is not `reportDir` when a directory was
// given (`shellPath`: relative under the current directory, else absolute).
export function getVerificationCommand(
  finding: GroupedFinding,
  reportDir: string,
): string | null {
  // Credential/drift findings with file locations
  if (
    (finding.findingId.startsWith('CRED-') || finding.findingId.startsWith('DRIFT-')) &&
    finding.locations.length > 0
  ) {
    const loc = finding.locations[0];
    const rel = shellPath(loc.file);
    // Keyfile/certfile findings target binary or PEM-armored files. `sed -n
    // '1p'` on a `.p12`/`.pfx` dumps raw binary to the terminal — a
    // verification dead-end. For PEM-armored `.pem`/`.key`/`.crt`/`.cer` the
    // first line `-----BEGIN ...-----` tells the user what the file actually
    // is (private key vs public cert). For PKCS#12 we use `openssl pkcs12`.
    // A key embedded in a source file is text, and the rest of its header
    // line can be the key itself (a JSON value), so the Verify prints the
    // header and its line number, not the line.
    if (finding.findingId === 'CRED-KEYFILE' && isEmbeddedKeySource(loc.file)) {
      return embeddedKeyCommand([pathFrom(loc.file)]);
    }
    if (finding.findingId === 'CRED-KEYFILE' || finding.findingId === 'CRED-CERTFILE') {
      const ext = path.extname(loc.file).toLowerCase();
      if (ext === '.p12' || ext === '.pfx') {
        return `openssl pkcs12 -in ${rel} -info -nokeys -passin pass: 2>/dev/null | head -20 || file ${rel}`;
      }
      return `head -1 ${rel}`;
    }
    return `sed -n '${loc.line}p' ${rel}`;
  }

  // Template env leak -- reveal the offending line so the user can sanitize it.
  // No `opena2a protect` Fix (getToolRecommendation returns null): protect does
  // not migrate template files, so pointing there would be a dead end. The
  // remediation (placeholder + rotate) lives in the finding + the action.
  if (finding.findingId === 'ENV-EXAMPLE-LEAK' && finding.locations.length > 0) {
    const loc = finding.locations[0];
    return `sed -n '${loc.line}p' ${shellPath(loc.file)}`;
  }

  // HMA findings -- title contains "~/.zshrc:132 contains ..." pattern. A
  // quoted word does not expand `~`, so it is expanded here.
  if (finding.findingId.startsWith('HMA-')) {
    const match = finding.title.match(/^(.+?):(\d+)\s+contains\s+/);
    if (match) {
      const file = match[1].startsWith('~/') ? path.join(os.homedir(), match[1].slice(2)) : match[1];
      return `sed -n '${match[2]}p' ${shellPath(file)}`;
    }
  }

  if (finding.findingId === 'ENV-LLM') {
    return 'curl -s http://127.0.0.1:11434/api/tags | head -c 200';
  }
  if (finding.findingId === 'ENV-DOTENV') {
    // Robust to a missing .gitignore: grep on an absent file exits non-zero and
    // writes to stderr ("No such file"), so a bare `cat .gitignore | grep` errors
    // on an empty/new project (issue: 0.10.8 release-test P3). Suppress the error
    // and print 0 — which correctly reads as ".env is not ignored".
    return `grep -c '\\.env' ${shellPath(path.join(reportDir, '.gitignore'))} 2>/dev/null || echo 0`;
  }
  if (finding.findingId === 'MCP-TOOLS' || finding.findingId === 'MCP-CRED') {
    // Show the MCP config the finding is placed at, else the first one found
    if (finding.locations[0]) return `cat ${shellPath(finding.locations[0].file)}`;
    for (const f of HYGIENE_FILE_PROBES[finding.findingId]) {
      if (fs.existsSync(path.join(reportDir, f))) {
        return `cat ${shellPath(path.join(reportDir, f))}`;
      }
    }
    return `cat ${shellPath(path.join(reportDir, 'mcp.json'))}`;
  }
  if (finding.findingId === 'AI-CONFIG') {
    return `cat ${shellPath(path.join(reportDir, '.gitignore'))}`;
  }
  if (finding.findingId === 'AI-SKILLS') {
    // The globs stay outside the quotes so the shell expands them.
    const dir = pathFrom(reportDir);
    const prefix = dir === '.' ? '' : `${shellWord(dir)}/`;
    return `ls ${prefix}*.skill.md ${prefix}SKILL.md 2>/dev/null`;
  }
  if (finding.findingId === 'AI-SOUL') {
    const soul = finding.locations[0]?.file ?? path.join(reportDir, 'soul.md');
    return `head -20 ${shellPath(soul)}`;
  }
  return null;
}

// Exported for the regression test that runs every printed Fix in a scratch
// repository.
export function getToolRecommendation(
  finding: GroupedFinding,
  reportDir: string,
): { command: string; label: string } | null {
  const findingId = finding.findingId;
  // Cryptographic key/cert files are credentials by file type, not text
  // content, and `opena2a protect` neither revokes nor untracks them. The Fix
  // is the `git rm --cached` command over the finding's files that git
  // tracks; revoking the key happens at the CA or service that issued it and
  // is stated in words, never as a command. When git tracks none of them
  // (no commit yet, ignored, or no repository), the Fix appends a .gitignore
  // rule per file, anchored to `reportDir`, to `reportDir`/.gitignore named
  // from the directory `init` was run in, so the next commit leaves them out.
  // init groups key files by tracked state, so one finding takes one of the two.
  //
  // A key embedded in a source file has no Fix: untracking, ignoring or
  // moving the file would take source out of the repository, and `opena2a
  // protect` reports the key without rewriting the file. Its finding says
  // what to do, and its action prints the header lines.
  if (findingId === 'CRED-KEYFILE' || findingId === 'CRED-CERTFILE') {
    if (findingId === 'CRED-KEYFILE' && finding.locations.length > 0 && finding.locations.every(l => isEmbeddedKeySource(l.file))) {
      return null;
    }
    const relativePaths = finding.locations.map(l => path.relative(reportDir, l.file));
    const untrack = untrackCommand(reportDir, relativePaths);
    if (untrack) return { command: untrack.command, label: 'git rm --cached' };
    const ignore = ignoreCommand(reportDir, relativePaths);
    if (ignore) return { command: ignore.command, label: '.gitignore' };
    // Already ignored: another rule would change nothing, so move the key out.
    const moveOut = moveOutCommand(reportDir, relativePaths);
    return moveOut ? { command: moveOut.command, label: 'move key outside repository' } : null;
  }
  // The opena2a commands below act on the directory they are given, else on
  // the one they are run in, so each names `reportDir` the way a Verify names
  // a path (see inReportDir).
  if (findingId.startsWith('CRED-') || findingId.startsWith('DRIFT-')) {
    return { command: inReportDir('opena2a protect', reportDir), label: 'opena2a protect' };
  }
  if (findingId === 'ENV-LLM') {
    return { command: inReportDir('opena2a shield init', reportDir), label: 'opena2a shield init' };
  }
  if (findingId === 'ENV-DOTENV') {
    return { command: inReportDir('opena2a protect', reportDir), label: 'opena2a protect' };
  }
  if (findingId.startsWith('HMA-')) {
    return { command: 'opena2a scan --deep', label: 'opena2a scan --deep' };
  }
  if (findingId === 'MCP-TOOLS') {
    return { command: inReportDir('opena2a shield init', reportDir), label: 'opena2a shield init' };
  }
  if (findingId === 'MCP-CRED') {
    return { command: inReportDir('opena2a protect', reportDir), label: 'opena2a protect' };
  }
  if (findingId === 'AI-CONFIG') {
    return { command: inReportDir('opena2a protect', reportDir), label: 'opena2a protect' };
  }
  if (findingId === 'AI-SKILLS') {
    return { command: inReportDir('opena2a guard sign --skills', reportDir), label: 'opena2a guard sign --skills' };
  }
  if (findingId === 'AI-SOUL') {
    return { command: inReportDir('opena2a guard sign', reportDir), label: 'opena2a guard sign' };
  }
  return null;
}

/**
 * `command` with `reportDir` appended as one shell word, named from the
 * directory `init` was run in (`shellPath`), where the user pastes it; with
 * nothing appended when init was run in `reportDir`, so the command reads as
 * it always has there.
 */
function inReportDir(command: string, reportDir: string): string {
  return pathFrom(reportDir) === '.' ? command : `${command} ${shellPath(reportDir)}`;
}

/** True when the project file left the `credentials` check out of this run. */
function credentialCheckLeftOut(report: InitReport): boolean {
  const credentials: InitCheck = 'credentials';
  return report.projectFile?.checksSkipped.includes(credentials) ?? false;
}

function getContextualTip(
  report: InitReport,
  reportDir: string,
): { text: string; command: string } | null {
  const credCount = report.credentialFindings;
  const criticalCount = report.credentialsBySeverity['critical'] ?? 0;
  const driftFindings = report.findings.filter(f => f.findingId.startsWith('DRIFT-'));
  const hasDrift = driftFindings.length > 0;
  const hasAwsDrift = report.findings.some(f => f.findingId === 'DRIFT-002');
  const hasGcpDrift = report.findings.some(f => f.findingId === 'DRIFT-001');

  if (credCount > 0) {
    if (hasDrift && hasAwsDrift) {
      return {
        text: `${credCount} credential${credCount === 1 ? '' : 's'} in source files, including AWS keys with potential Bedrock access. opena2a protect moves them to Secretless AI (encrypted local vault) and runs a live STS + Bedrock check to confirm actual exposure.`,
        command: inReportDir('opena2a protect', reportDir),
      };
    }
    if (hasDrift && hasGcpDrift) {
      return {
        text: `${credCount} credential${credCount === 1 ? '' : 's'} in source files, including Google keys with potential Gemini access. opena2a protect moves them to Secretless AI (local vault, OS keychain, 1Password, Vault, or GCP Secret Manager) and verifies live Generative Language API access.`,
        command: inReportDir('opena2a protect', reportDir),
      };
    }
    if (criticalCount > 0) {
      return {
        text: `${criticalCount} critical credential${criticalCount === 1 ? '' : 's'} in source files — anyone with repo access can use them now. opena2a protect moves them to Secretless AI (local vault, OS keychain, 1Password, Vault, or GCP Secret Manager) and rewrites the source files to reference env vars.`,
        command: inReportDir('opena2a protect', reportDir),
      };
    }
    return {
      text: `${credCount} credential${credCount === 1 ? '' : 's'} in source files. opena2a protect moves them to Secretless AI, rewrites the source to use env var references, and updates .gitignore.`,
      command: inReportDir('opena2a protect', reportDir),
    };
  }

  const hasMcpCred = report.findings.some(f => f.findingId === 'MCP-CRED');
  if (hasMcpCred) {
    return {
      text: 'Credentials in MCP config files are read by every AI tool that loads the config. opena2a protect moves them to Secretless AI (1Password, GCP Secret Manager, Vault, or local vault) and injects them as env vars at runtime — no more plaintext in config files.',
      command: inReportDir('opena2a protect', reportDir),
    };
  }

  const hasAiConfig = report.findings.some(f => f.findingId === 'AI-CONFIG');
  if (hasAiConfig) {
    return {
      text: 'AI tool config files (Claude, Cursor, Copilot) have fixable issues. opena2a protect applies all auto-fixable changes in one pass and signs the files so Guard can detect future unauthorized changes.',
      command: inReportDir('opena2a protect', reportDir),
    };
  }

  const hasLLM = report.findings.some(f => f.findingId === 'ENV-LLM');
  if (hasLLM) {
    return {
      text: 'An unauthenticated LLM server is running locally. opena2a shield init runs the 11-step setup that binds runtime guard, captures a signed baseline, and applies an access policy.',
      command: inReportDir('opena2a shield init', reportDir),
    };
  }

  // A high score here measures configuration only: no file was read for
  // credentials, so neither "Strong baseline" nor "Good posture" holds. The
  // no-files-scanned paragraph above the score already names the command to
  // run, so there is no tip to add. The same holds when the project file
  // left the credential check out: a file the env template check read does
  // not make the baseline one that was examined for credentials.
  if (report.credentialFilesScanned === 0 || credentialCheckLeftOut(report)) {
    return null;
  }

  if (report.securityScore >= 90) {
    return {
      text: `Strong baseline. HackMyAgent runs ${hmaChecksPhrase('checks')} including agent-layer attacks, MCP exploitation, and OASB-1 + OASB-2 compliance scoring.`,
      command: inReportDir('opena2a secure', reportDir),
    };
  }
  if (report.securityScore >= 70) {
    return {
      text: 'Good posture. opena2a guard sign creates signed baselines for your config files — Guard will alert if anything changes without a new signature.',
      command: inReportDir('opena2a guard sign', reportDir),
    };
  }

  return {
    text: 'opena2a shield init runs the 11-step orchestration: ARP runtime monitoring, Guard config integrity baseline, Secretless credential migration, and HackMyAgent scan coverage.',
    command: inReportDir('opena2a shield init', reportDir),
  };
}

// --- Output ---

function printReport(report: InitReport, elapsed: string, verbose?: boolean): void {
  const VERSION = getVersion();

  process.stdout.write('\n');
  process.stdout.write(bold('  OpenA2A Security Assessment') + dim(`  v${VERSION}`) + dim(`         ${elapsed}s`) + '\n\n');

  // Project info
  const projectDisplay = report.projectName
    ? `${report.projectName}${report.projectVersion ? ' v' + report.projectVersion : ''}`
    : path.basename(report.directory);

  process.stdout.write(`  ${dim('Project')}      ${projectDisplay}\n`);
  process.stdout.write(`  ${dim('Stack')}        ${report.projectType}\n`);
  process.stdout.write(`  ${dim('Directory')}    ${report.directory}\n`);
  if (report.projectFile) {
    const { name, pathsRemoved, checksRemoved } = report.projectFile;
    process.stdout.write(`  ${dim('Project file')} ${projectPolicyNotice(name, pathsRemoved, checksRemoved)}\n`);
  }
  process.stdout.write('\n');

  // --- Findings section ---
  if (report.findings.length > 0) {
    process.stdout.write(bold('  Findings') + '\n');
    process.stdout.write(gray('  ' + '-'.repeat(47)) + '\n');

    // Always show all critical + high; truncate medium/low at 2 (unless verbose)
    const important = report.findings.filter(f => f.severity === 'critical' || f.severity === 'high');
    const minor     = report.findings.filter(f => f.severity !== 'critical' && f.severity !== 'high');
    const maxMinor  = verbose ? minor.length : 2;
    const displayFindings = [...important, ...minor.slice(0, maxMinor)];
    const hiddenCount = verbose ? 0 : minor.length - maxMinor;

    for (const finding of displayFindings) {
      const sevPad = finding.severity === 'critical' ? ''
        : finding.severity === 'high' ? '    '
        : finding.severity === 'medium' ? '  '
        : '     ';
      const sevTag = severityColor(finding.severity)(finding.severity.toUpperCase()) + sevPad;

      const countPrefix = finding.count > 1 ? `${finding.count} ` : '';
      process.stdout.write(`  ${sevTag}  ${countPrefix}${bold(finding.title)}\n`);

      if (finding.attackClass) {
        process.stdout.write(`            ${dim('Attack Class:')} ${cyan(finding.attackClass)}\n`);
      }

      if (finding.explanation) {
        const wrapped = wordWrap(finding.explanation, 70, 12);
        process.stdout.write(dim(wrapped) + '\n');
      }

      // Show file locations (max 3 unless verbose)
      if (finding.locations.length > 0) {
        const maxLocs = verbose ? finding.locations.length : 3;
        const locs = finding.locations.slice(0, maxLocs);
        const locStrings = locs.map(l => {
          const rel = path.relative(report.directory, l.file);
          return `${rel}:${l.line}`;
        });
        process.stdout.write(dim('            ' + locStrings.join('  ')) + '\n');
        if (finding.locations.length > maxLocs) {
          process.stdout.write(dim(`            +${finding.locations.length - maxLocs} more`) + '\n');
        }
      }

      // Verification command
      const verifyCmd = getVerificationCommand(finding, report.directory);
      if (verifyCmd) {
        process.stdout.write(`            ${dim('Verify:')} ${cyan(verifyCmd)}\n`);
      }

      // Tool recommendation (resolved once, when the report was built)
      if (finding.fix) {
        process.stdout.write(`            ${dim('Fix:')}    ${cyan(finding.fix)}\n`);
      }

      process.stdout.write('\n');
    }

    if (hiddenCount > 0) {
      process.stdout.write(dim(`  [+${hiddenCount} lower-severity finding${hiddenCount === 1 ? '' : 's'} -- run with --verbose to see all]`) + '\n');
      process.stdout.write('\n');
    }
  } else if (report.credentialFilesScanned > 0 && !credentialCheckLeftOut(report)) {
    process.stdout.write(green('  No security findings detected.') + '\n\n');
  }

  // Zero findings over zero files read is "nothing examined", not "clean".
  // A key file is found by its name, without being opened, so a credential
  // finding can stand over zero files scanned; the result is then not clean
  // for that reason, and saying nothing was scanned would contradict it.
  // The reason given is the one that holds: the project file left the check
  // out, it left paths out, or the directory holds nothing the check opens.
  const skippedTypes = 'images, archives, lockfiles, dependency and test folders, and dotfiles other than .env';
  if (credentialCheckLeftOut(report) && report.credentialFindings === 0) {
    process.stdout.write(yellow('  The credential check did not run, so this is not a clean result for credentials.') + '\n');
    process.stdout.write(dim(wordWrap(
      `${report.projectFile?.name} leaves credentials out of scan.checks, so no source file and no MCP config was read for credentials. Add credentials to that list to run the check.`,
      72, 2,
    )) + '\n\n');
  } else if (report.credentialFilesScanned === 0 && report.credentialFindings === 0 && report.projectFile && report.projectFile.pathsRemoved > 0) {
    const { name, pathsRemoved } = report.projectFile;
    process.stdout.write(yellow('  No files were scanned for credentials, so this is not a clean result.') + '\n');
    process.stdout.write(dim(wordWrap(
      `The credential check opens source and config files. ${name} leaves ${pathsRemoved} path${pathsRemoved === 1 ? '' : 's'} out of this scan, and nothing in the rest of this directory is a file the check opens (it skips, for example, ${skippedTypes}). Check scan.include and scan.exclude in ${name}.`,
      72, 2,
    )) + '\n\n');
  } else if (report.credentialFilesScanned === 0 && report.credentialFindings === 0) {
    process.stdout.write(yellow('  No files were scanned for credentials, so this is not a clean result.') + '\n');
    process.stdout.write(dim(wordWrap(
      `The credential check opens source and config files, and everything in this directory is a file type or folder it skips (for example ${skippedTypes}). Run it on the folder that holds your code:`,
      72, 2,
    )) + '\n');
    process.stdout.write(`    ${cyan(INIT_PROJECT_DIR_COMMAND)}\n\n`);
  }

  // --- Security Score ---
  const scoreColor = report.securityScore >= 80 ? green
    : report.securityScore >= 60 ? yellow
    : red;

  const breakdown = report.scoreBreakdown;

  // Scope label (#252). `init`, `scan`, `review` and `benchmark` legitimately
  // measure different things, and four bare numbers for one directory read as a
  // contradiction rather than as four scopes. Each score says what it covers.
  // A score over a run the project file took checks out of says so beside
  // the number: it measures the checks that ran.
  const checksLeftOut = report.projectFile?.checksRemoved ?? 0;
  const scoreScope = 'project posture: credentials, config, environment'
    + (checksLeftOut > 0 ? `; ${checksLeftOut} check${checksLeftOut === 1 ? '' : 's'} left out by ${report.projectFile?.name}` : '');
  process.stdout.write(
    `  ${bold('Security Score:')} ${scoreColor(`${report.securityScore}`)} ${dim('/ 100')}` +
    `  ${dim(`(${scoreScope})`)}\n`,
  );
  process.stdout.write('\n');

  // Breakdown. Credentials are framed as points to win back (#500): every
  // credential deduction maps to a finding that `opena2a protect` resolves.
  if (breakdown.credentials.deduction > 0) {
    process.stdout.write(`  ${dim('Credentials')}    ${green(`+${breakdown.credentials.deduction} recoverable`)}  ${dim(breakdown.credentials.detail)}\n`);
  }
  if (breakdown.environment.deduction > 0) {
    process.stdout.write(`  ${dim('Environment')}    ${red(`-${breakdown.environment.deduction}`)}  ${dim(breakdown.environment.detail)}\n`);
  }
  if (breakdown.configuration.deduction > 0) {
    process.stdout.write(`  ${dim('Configuration')}  ${red(`-${breakdown.configuration.deduction}`)}  ${dim(breakdown.configuration.detail)}\n`);
  } else if (breakdown.configuration.deduction < 0) {
    process.stdout.write(`  ${dim('Configuration')}  ${green(`+${Math.abs(breakdown.configuration.deduction)}`)}  ${dim(breakdown.configuration.detail)}\n`);
  }

  // "After fixes" line when improvements are possible
  const totalRecoverable = breakdown.credentials.deduction
    + breakdown.environment.deduction
    + Math.max(0, breakdown.configuration.deduction);
  const potentialScore = Math.min(100, report.securityScore + totalRecoverable);

  if (totalRecoverable > 0 && potentialScore > report.securityScore) {
    process.stdout.write('\n');
    process.stdout.write(`  ${dim('After fixes:')}   ${report.securityScore} ${dim('->')} ${green(String(potentialScore))}\n`);
  }
  process.stdout.write('\n');

  // --- Recommendations section ---
  if (report.actions.length > 0) {
    process.stdout.write(bold('  Recommendations') + '\n');
    process.stdout.write(gray('  ' + '-'.repeat(47)) + '\n');

    for (let i = 0; i < report.actions.length; i++) {
      const action = report.actions[i];
      process.stdout.write(`  ${bold(`${i + 1}.`)} ${action.description}\n`);
      // Prose explanation as a paragraph (word-wrapped)
      const wrapped = wordWrap(action.why, 70, 5);
      process.stdout.write(dim(wrapped) + '\n');
      // Command at bottom with $ prefix
      process.stdout.write(`     ${cyan('$ ' + action.command)}\n`);
      process.stdout.write('\n');
    }

    process.stdout.write(gray('  ' + '-'.repeat(47)) + '\n');
  }

  process.stdout.write('\n');
}

/**
 * Detect if the CLI is running via npx (not globally installed).
 * Checks if process.argv[1] is within an _npx cache directory.
 */
function isRunningViaNpx(): boolean {
  const execPath = process.argv[1] ?? '';
  return execPath.includes('_npx') || execPath.includes('.npm/_npx');
}
