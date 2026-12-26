/**
 * Security score calculation — shared between init and protect.
 *
 * Extracted from init.ts to allow protect to compute before/after scores
 * without duplicating the scoring algorithm.
 */

import type { RiskLevel } from '../shield/types.js';

// --- Types ---

export interface HygieneCheck {
  label: string;
  status: 'pass' | 'warn' | 'fail' | 'info';
  detail: string;
  /**
   * Structured items associated with the check (e.g. risky server names for
   * the 'MCP high-risk tools' label). Scoring code should prefer
   * `items.length` over parsing `detail` (the user-facing copy). Closes #125.
   */
  items?: string[];
  /** True when the project file's `scan.checks` leaves the check out. Nothing
   *  was looked at, so it neither passes nor costs points nor gets advice. */
  notRun?: true;
}

export interface ScoreBreakdown {
  credentials: { deduction: number; detail: string };
  environment: { deduction: number; detail: string };
  configuration: { deduction: number; detail: string };
}

/**
 * Count the MCP servers flagged high-risk across every MCP config file (one
 * 'MCP high-risk tools' warn per file). The score and the init finding both
 * read this so they print the same number.
 */
export function countMcpHighRiskServers(checks: HygieneCheck[]): number {
  let count = 0;
  for (const c of checks) {
    if (c.label !== 'MCP high-risk tools' || c.status !== 'warn') continue;
    // Prefer the structured `items` count — `detail` is user-facing copy
    // and changing its wording must not silently break the score model.
    // Closes #125. Fall back to the legacy regex for back-compat with
    // any producer that hasn't migrated to populating `items` yet.
    if (c.items && c.items.length > 0) {
      count += c.items.length;
      continue;
    }
    const m = c.detail.match(/(\d+)\s+server/);
    count += m ? parseInt(m[1], 10) : 1;
  }
  return count;
}

// --- Score calculation ---

export interface ScoreExtras {
  /**
   * True when a template env file (`.env.example`, …) carries a value shaped
   * like a real credential. It is NOT a migration target (so it never appears
   * in `credsBySeverity`, which drives `opena2a protect`), but it IS a real
   * posture exposure — onboarding that says "rename to .env" activates it and
   * anyone with repo access can read it. Scored as one critical-equivalent in
   * the credentials category, mirroring HMA's CONFIG-004 severity and the
   * shared corpus manifest. Kept out of `credsBySeverity` so the protect-facing
   * contextual tip and finding counts stay honest.
   */
  templateEnvLeak?: boolean;
}

export function calculateSecurityScore(
  credsBySeverity: Record<string, number>,
  checks: HygieneCheck[],
  hmaBySeverity?: Record<string, number>,
  extras?: ScoreExtras,
): { score: number; grade: string; breakdown: ScoreBreakdown } {
  // --- Credentials category (cap at -60) ---
  let credDeduction = 0;
  const critCount = (credsBySeverity['critical'] || 0);
  const highCount = (credsBySeverity['high'] || 0);
  const medCount = (credsBySeverity['medium'] || 0);
  const lowCount = (credsBySeverity['low'] || 0);

  // Diminishing returns: first finding costs more, subsequent cost less
  if (critCount > 0) {
    credDeduction += 20; // first critical
    credDeduction += Math.min((critCount - 1) * 8, 24); // subsequent critical, cap additional at 24
  }
  if (highCount > 0) {
    credDeduction += 12; // first high
    credDeduction += Math.min((highCount - 1) * 5, 15); // subsequent high, cap additional at 15
  }
  credDeduction += Math.min(medCount * 4, 20); // medium, cap at 20
  credDeduction += Math.min(lowCount * 2, 8); // low, cap at 8

  // Template env leak: one critical-equivalent, added before the category cap.
  // A single flag regardless of how many patterns/files matched, so the score
  // is stable against minor fixture-value churn.
  if (extras?.templateEnvLeak) credDeduction += 20;

  credDeduction = Math.min(credDeduction, 60); // category cap

  const credDetailParts: string[] = [];
  const credCountDetail = formatCredCount(critCount, highCount, medCount, lowCount);
  if (credCountDetail !== 'none') credDetailParts.push(credCountDetail);
  if (extras?.templateEnvLeak) credDetailParts.push('credential-shaped values in template env file');
  const credDetail = credDetailParts.length > 0 ? credDetailParts.join('; ') : 'none';

  // --- Environment category (cap at -30, was -25 pre-#116) ---
  // Bumped 5 points so the high-impact surfaces (LLM exposed + multi-MCP
  // + unsigned skills + SOUL overrides) can all contribute on a kitchen-
  // sink fixture without saturating the cap before they're all counted.
  let envDeduction = 0;
  const llmCheck = checks.find(c => c.label === 'LLM server exposure');
  if (llmCheck?.status === 'warn') envDeduction += 10;

  const envProtection = checks.find(c => c.label === '.env protection');
  if (envProtection?.status === 'warn') envDeduction += 8;

  // MCP config findings — scale by server count and count ALL warns
  // (one per MCP config file). Pre-#116 this only counted the first
  // matching warn at a flat -5, so a kitchen-sink fixture with five
  // filesystem/shell servers across two configs deducted the same as
  // a single low-risk server.
  const mcpServerCount = countMcpHighRiskServers(checks);
  if (mcpServerCount > 0) {
    // -3 per server, sub-cap -15 so other findings can still contribute.
    envDeduction += Math.min(mcpServerCount * 3, 15);
  }

  const mcpCredCheck = checks.find(c => c.label === 'MCP credentials' && c.status === 'warn');
  if (mcpCredCheck) envDeduction += 5;

  // AI config exposure
  const aiConfigCheck = checks.find(c => c.label === 'AI config exposure' && c.status === 'warn');
  if (aiConfigCheck) envDeduction += 3;

  // Skill files — unsigned skills indicate ungoverned capability surface.
  // Pre-#116 this warn was emitted by `scanSkillFiles` but never scored.
  const skillCheck = checks.find(c => c.label === 'Skill files' && c.status === 'warn');
  if (skillCheck) envDeduction += 3;

  // SOUL.md prompt-injection / override patterns flagged by `scanSoulFile`.
  const soulCheck = checks.find(c => c.label === 'Soul file' && c.status === 'warn');
  if (soulCheck) envDeduction += 5;

  // HMA shell findings
  if (hmaBySeverity) {
    envDeduction += Math.min((hmaBySeverity['critical'] || 0) * 10, 10);
    envDeduction += Math.min((hmaBySeverity['high'] || 0) * 6, 12);
    envDeduction += Math.min((hmaBySeverity['medium'] || 0) * 3, 9);
  }

  envDeduction = Math.min(envDeduction, 30); // category cap

  const envDetails: string[] = [];
  if (llmCheck?.status === 'warn') envDetails.push('LLM server exposed');
  if (envProtection?.status === 'warn') envDetails.push('.env unprotected');
  if (mcpServerCount > 0) envDetails.push(`MCP high-risk tools (${mcpServerCount} server${mcpServerCount === 1 ? '' : 's'})`);
  if (mcpCredCheck) envDetails.push('MCP credentials');
  if (aiConfigCheck) envDetails.push('AI config exposed');
  if (skillCheck) envDetails.push('unsigned skills');
  if (soulCheck) envDetails.push('SOUL override patterns');
  if (hmaBySeverity && Object.keys(hmaBySeverity).length > 0) envDetails.push('shell findings');
  const envDetail = envDetails.length > 0 ? envDetails.join(', ') : 'clean';

  // --- Configuration category (cap at -15, bonus up to +5) ---
  // .gitignore deduction removed in 0.8.24: HMA already covers this at LOW
  // severity. Double-counting caused opena2a scan to disagree with hackmyagent
  // secure (98 LOW vs 95 MEDIUM) on the same target.
  let configDeduction = 0;

  const lockCheck = checks.find(c => c.label === 'Lock file');
  const noLockFile = lockCheck?.status !== 'pass' && !lockCheck?.notRun;
  if (noLockFile) configDeduction += 4;

  const secConfig = checks.find(c => c.label === 'Security config');
  if (secConfig?.status !== 'pass') configDeduction += 3;

  // Bonus for having security config — but only when the project is
  // otherwise clean. A signed `.opena2a/guard/signatures.json` does not
  // compensate for a private key in source or a bench of filesystem-shell
  // MCP servers, and pre-#116 the +5 bonus was the difference between a
  // 96/100 "strong" verdict and a fixture that scored ≤30.
  // Bonus must also suppress on MEDIUM findings (e.g. `.crt` cert files
  // emit MEDIUM CRED-CERTFILE). Without medCount, a project with a single
  // MEDIUM finding visible to the user still rendered 100/100, a
  // misleading verdict surfaced in review of #116.
  const hmaFindingCount = hmaBySeverity
    ? (hmaBySeverity['critical'] || 0) + (hmaBySeverity['high'] || 0) + (hmaBySeverity['medium'] || 0)
    : 0;
  const hasHighImpact =
    critCount > 0 ||
    highCount > 0 ||
    medCount > 0 ||
    !!extras?.templateEnvLeak ||
    mcpServerCount > 0 ||
    !!skillCheck ||
    !!soulCheck ||
    (!!llmCheck && llmCheck.status === 'warn') ||
    !!mcpCredCheck ||
    (!!envProtection && envProtection.status === 'warn') ||
    !!aiConfigCheck ||
    hmaFindingCount > 0;
  let configBonus = 0;
  if (secConfig?.status === 'pass' && !hasHighImpact) configBonus = 5;

  configDeduction = Math.min(configDeduction, 15); // category cap

  const configDetails: string[] = [];
  if (noLockFile) configDetails.push('no lock file');
  if (secConfig?.status !== 'pass') configDetails.push('no security config');
  if (configBonus > 0) configDetails.push('security config present');
  else if (secConfig?.status === 'pass' && hasHighImpact) configDetails.push('security config present (bonus suppressed by active findings)');
  const configDetail = configDetails.length > 0 ? configDetails.join(', ') : 'clean';

  const score = Math.max(0, Math.min(100, 100 - credDeduction - envDeduction - configDeduction + configBonus));

  let grade: string;
  if (score >= 90) grade = 'strong';
  else if (score >= 80) grade = 'good';
  else if (score >= 70) grade = 'moderate';
  else if (score >= 60) grade = 'improving';
  else grade = 'needs-attention';

  return {
    score,
    grade,
    breakdown: {
      credentials: { deduction: credDeduction, detail: credDetail },
      environment: { deduction: envDeduction, detail: envDetail },
      configuration: { deduction: configDeduction - configBonus, detail: configDetail },
    },
  };
}

export function formatCredCount(crit: number, high: number, med: number, low: number): string {
  const parts: string[] = [];
  if (crit > 0) parts.push(`${crit} critical`);
  if (high > 0) parts.push(`${high} high`);
  if (med > 0) parts.push(`${med} medium`);
  if (low > 0) parts.push(`${low} low`);
  return parts.length > 0 ? parts.join(', ') : 'none';
}

export function scoreToRiskLevel(score: number): RiskLevel {
  if (score >= 90) return 'SECURE';
  if (score >= 70) return 'LOW';
  if (score >= 50) return 'MEDIUM';
  if (score >= 30) return 'HIGH';
  return 'CRITICAL';
}
