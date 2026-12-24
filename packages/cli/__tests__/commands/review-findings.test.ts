import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { CRITICAL_BAND, hmaCriticalCredentialCount, scoreReview, type DetectPhaseData, type HmaFinding, type InitPhaseData } from '../../src/commands/review.js';
import { buildReviewFindings, maskEvidenceLine } from '../../src/commands/review-findings.js';
import type { EnvFileFact } from '../../src/commands/review-facts.js';
import type { CredentialMatch } from '../../src/util/credential-patterns.js';

const CLI_PATH = resolve(__dirname, '../../dist/index.js');
const SECRET = 'q7Zr2Lw9Kx4Vb8Nm3Tc6'; // synthetic; must never reach the output
const MASK = '••••'; // what the report prints in place of a value

const hma = (checkId: string, severity: string, category: string, file?: string, extra: Partial<HmaFinding> = {}): HmaFinding => ({
  checkId, name: checkId, description: '', category, severity, passed: false, message: '', file,
  fixable: true, fix: 'opena2a secure --fix', guidance: '', count: 1, sampleFiles: [], ...extra,
});

const checks = (warn: string[]): InitPhaseData['hygieneChecks'] => ['.gitignore', '.env protection', 'Lock file', 'Security config']
  .map(label => ({ label, status: warn.includes(label) ? 'warn' : label === 'Security config' ? 'info' : 'pass', detail: '' }));

/** Built-in credential scan matches in src/config.ts, one per line, none of them reported by HMA. */
const credentialMatches = (severity: string, count: number): CredentialMatch[] => Array.from({ length: count }, (_, i) => ({
  value: MASK, filePath: '/tmp/x/src/config.ts', line: i + 1, findingId: 'CRED-010', envVar: `SERVICE_KEY_${i + 1}`, severity, title: 'Service key',
}));

function build(o: { warn: string[]; envFiles?: EnvFileFact[]; hmaScore: number; hmaFindings: HmaFinding[]; guard: 'unsigned' | 'valid' | 'tampered'; detect?: Partial<DetectPhaseData>; credentials?: CredentialMatch[]; deduped?: boolean; tampered?: string[] }) {
  const hygieneChecks = checks(o.warn);
  const guardData = { filesMonitored: 0, tamperedFiles: o.tampered ?? [], signatureStatus: o.guard, candidates: ['package.json'] };
  const matches = o.credentials ?? [];
  const bySeverity: Record<string, number> = {};
  for (const m of matches) bySeverity[m.severity] = (bySeverity[m.severity] ?? 0) + 1;
  const credentialData = { matches, totalFindings: matches.length, bySeverity } as never;
  const shieldData = { classifiedFindings: [], policyLoaded: false, eventCount: 0 } as never;
  const detectData = { mcpServers: [], aiConfigs: [], ...o.detect } as DetectPhaseData;
  return buildReviewFindings({
    targetDir: '/tmp/x',
    initData: { projectType: 'Node.js', hygieneChecks, envFiles: o.envFiles ?? [], advisories: [], matchedPackages: [] } as never,
    credentialData, guardData, shieldData, detectData,
    findings: o.deduped ? [] : matches.map(m => ({ id: m.findingId, title: m.title, severity: m.severity, source: 'credential-scan', detail: `src/config.ts:${m.line}`, remediation: '' })),
    hmaData: { available: true, score: o.hmaScore, allFailedFindings: o.hmaFindings } as never,
    state: { hygieneChecks, credentials: credentialData, guard: guardData, shield: shieldData, hma: { available: true, score: o.hmaScore, critical: o.hmaFindings.filter(f => f.severity === 'critical').length, criticalCredentials: hmaCriticalCredentialCount({ available: true, allFailedFindings: o.hmaFindings }) }, detect: detectData },
    score: scoreReview,
    floorBand: CRITICAL_BAND,
  });
}

// The measured envcase tree (weighted average 88): a small clean Node.js package
// with no lock file, a .gitignore without a rule for .env, a .env setting three
// values, and HMA 0.30.0's results on it. HMA rates GIT-003 critical, which caps the composite at 69; `gitSeverity`
// rates it lower to measure the recovery arithmetic without the cap.
const envcase = (gitSeverity = 'critical') => build({
  warn: ['.env protection', 'Lock file'],
  envFiles: [{ path: '.env', assignments: 3, gitIgnored: false, gitTracked: false, stagedByAddAll: true, mode: '-rw-r--r--' }],
  hmaScore: 61,
  guard: 'unsigned',
  hmaFindings: [
    hma('PERM-001', 'high', 'permissions', '.env'),
    hma('GIT-002', 'low', 'git', '.gitignore'),
    hma('GIT-003', gitSeverity, 'git', '.env'),
    hma('SEM-CRED-001', 'high', 'Credential Protection', '.env', {
      line: 1, fix: 'opena2a protect .  — migrates hardcoded secrets into the vault',
      evidence: { kind: 'positive', lines: [{ n: 1, content: `DATABASE_URL=postgres://app:${SECRET}@localhost:5432/app` }] },
    }),
    hma('SEM-CRED-002', 'medium', 'Credential Protection', '.env', { line: 2, fix: 'Add .env to .gitignore' }),
    hma('SEM-CRED-002', 'medium', 'Credential Protection', '.env', { line: 3, fix: 'Add .env to .gitignore' }),
  ],
});

// A tree HMA scores 0/100 (findings in a skill, a governance file, an env file and
// a gateway config) whose own mcp.json and .cursorrules are critical signals too.
const hmaFixture = () => build({
  warn: ['Lock file'],
  hmaScore: 0,
  guard: 'valid',
  detect: {
    mcpServers: [{ name: 'shell', transport: 'stdio', source: 'mcp.json (project)', verified: false, capabilities: ['shell:execute'], risk: 'critical' }],
    aiConfigs: [{ file: '.cursorrules', tool: 'Cursor', risk: 'critical', details: 'Cursor config contains credential references' }],
  },
  hmaFindings: [
    hma('SKILL-001', 'critical', 'skill', 'SKILL.md', { fix: 'hackmyagent check SKILL.md' }),
    hma('SOUL-001', 'high', 'soul-governance', 'SOUL.md', { fix: 'hackmyagent harden-soul .  — adds SOUL.md' }),
    hma('AIM-001', 'medium', 'identity-spoofing', undefined, { fix: 'hackmyagent fix-all --with-aim  — signs each skill' }),
    hma('CRED-001', 'high', 'credentials', '.env', { fix: 'npx secretless-ai init' }),
    hma('HMA-000', 'low', 'scan', undefined, { fix: 'npm install -g hackmyagent' }),
    hma('GW-001', 'high', 'gateway', 'gateway.json', { fix: 'hackmyagent secure --fix' }),
  ],
});

const commandsOf = (r: ReturnType<typeof build>) => [
  ...r.reportFindings.flatMap(f => [f.fix, f.then, f.verify]), ...r.optionalHardening.map(h => h.fix),
].filter((c): c is NonNullable<typeof c> => c !== null);

describe('review findings on the envcase tree', () => {
  it('merges the .env exposure into one first finding listing every check that found it', () => {
    const r = envcase();
    expect(r.scoreModel).toMatchObject({ weightSet: 'withHma', weightedScore: 88, floorHeldBy: [], criticalCap: 69, capHeldBy: ['HMA Scan'] });
    const [env, second, third] = r.reportFindings;
    expect(env).toMatchObject({
      title: '.env is not ignored by git and sets 3 values', severity: 'critical', confidence: 'confirmed',
      fix: { command: "printf '\\n.env\\n' >> .gitignore", tool: 'shell' },
      verify: { command: 'git check-ignore -v -- .env', tool: 'git' },
      // The fix also clears HMA's critical GIT-003, which holds the cap: measured on the next run.
      recovery: { kind: 'nextRun', points: null, from: 69, to: null },
    });
    expect(env.foundBy.map(b => [b.checkId, b.lines])).toEqual([['.env protection', []], ['GIT-003', []], ['SEM-CRED-002', [2, 3]]]);
    expect([second.foundBy[0].checkId, third.foundBy[0].checkId]).toEqual(['SEM-CRED-001', 'PERM-001']);
    expect(third).toMatchObject({ fix: { command: 'chmod 600 -- .env' }, verify: { command: 'ls -l -- .env' } });
    expect(r.fixFirst).toEqual([env, second, third].map(f => f.fingerprint));
  });

  it('holds the score at the critical-finding cap and names HMA as what moves it', () => {
    const r = envcase();
    expect(r.optionalHardening.map(h => [h.id, h.recovery])).toEqual([
      ['guard-sign', { kind: 'floorPinned', points: 0, from: 69, to: 69, holder: ['HMA Scan'] }],
      ['shield-policy', { kind: 'none', points: 0, from: 69, to: 69 }],
    ]);
    expect(r.recoverySummary).toEqual({
      currentScore: 69, potentialScore: null, totalRecoverable: null,
      opportunities: [{ dimension: 'HMA Scan', pointsRecoverable: null, action: 'address the 1 critical finding under HMA Scan', kind: 'nextRun' }],
    });
  });

  it('without a critical HMA finding, re-scores the .env fix at least +3, signing at +3 and a Shield policy at 0', () => {
    const r = envcase('high');
    expect(r.scoreModel).toMatchObject({ weightedScore: 88, floorHeldBy: [], criticalCap: null, capHeldBy: [] });
    expect(r.reportFindings[0].recovery).toEqual({ kind: 'atLeast', points: 3, from: 88, to: 91 });
    expect(r.optionalHardening.map(h => [h.id, h.recovery.kind, h.recovery.points])).toEqual([['guard-sign', 'computed', 3], ['shield-policy', 'none', 0]]);
    expect(r.recoverySummary).toEqual({
      currentScore: 88, potentialScore: 91, totalRecoverable: 3,
      opportunities: [{ dimension: 'Config integrity', pointsRecoverable: 3, action: 'opena2a guard sign' }],
    });
  });

  it('masks the secret in evidence and fingerprints are unique and stable', () => {
    const r = envcase();
    expect(JSON.stringify(r)).not.toContain(SECRET);
    expect(r.reportFindings[1].evidence[0].text).toBe(`DATABASE_URL=postgres://app:${MASK}@localhost:5432/app`);
    const fps = r.reportFindings.map(f => f.fingerprint);
    expect(new Set(fps).size).toBe(fps.length);
    expect(fps.every(fp => /^[0-9a-f]{8}$/.test(fp))).toBe(true);
    expect(envcase().reportFindings.map(f => f.fingerprint)).toEqual(fps);
  });
});

describe('maskEvidenceLine on one long line', () => {
  /** A line of `size` characters built from `unit`, then a secret. */
  const lineOf = (unit: string, size: number) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size) + ' api_key=' + SECRET;

  /** The processor time of one masking of `line`, in milliseconds; the output is checked on every run. */
  const cpuMs = (line: string) => {
    const before = process.cpuUsage();
    const out = maskEvidenceLine(line, true);
    const used = process.cpuUsage(before);
    expect(out).not.toContain(SECRET);
    expect(out.length).toBeLessThanOrEqual(160);
    return (used.user + used.system) / 1000;
  };
  const fastestMs = (line: string) => Math.min(cpuMs(line), cpuMs(line), cpuMs(line));
  const median = (values: number[]) => [...values].sort((a, b) => a - b)[values.length >> 1];

  // Processor time, not elapsed time, so time the process spends waiting for a CPU is not
  // counted. The line is doubled from 1 KB until the fastest of three maskings takes at least
  // 0.25 ms (or the line is 512 KB); then that line and one 8 times as long are masked in turn,
  // nine times each. Linear work grows 8 times and quadratic work 64 times, so the median of
  // the nine ratios must be under 24; a few ratios that another thread or a slower core
  // distorts do not carry the median. The bound guards against a super-linear regression, not
  // against a larger constant.
  it.each(['a', '-', 'key', 'a-', 'key=', 'http://u:FAKE@h/', '"key":"v",', 'http://u:p/', 'x://y:'])(
    'masks a line of repeated %s in time linear in its length', unit => {
      let size = 1_000;
      while (size < 512_000 && fastestMs(lineOf(unit, size)) < 0.25) size *= 2;
      const lineN = lineOf(unit, size), line8N = lineOf(unit, size * 8);
      const msN: number[] = [], ms8N: number[] = [];
      for (let pair = 0; pair < 9; pair++) {
        msN.push(cpuMs(lineN));
        ms8N.push(cpuMs(line8N));
      }
      const ratio = median(ms8N.map((ms, i) => ms / msN[i]));
      const times = `${JSON.stringify(unit)}: ${median(msN).toFixed(2)} ms at ${size / 1000} KB, ${median(ms8N).toFixed(2)} ms at ${(size * 8) / 1000} KB`;
      expect(ratio, `${times}, median ratio ${ratio.toFixed(1)}`).toBeLessThan(24);
    }, 60_000);
});

describe('review findings while HMA holds the floor', () => {
  it('names HMA as holding the score and gives every other finding 0', () => {
    const r = hmaFixture();
    expect(r.scoreModel.floorHeldBy).toContain('HMA Scan');
    // No re-scored gain exists, so the total is not reported as 0; the holders are named instead.
    expect(r.recoverySummary.totalRecoverable).toBeNull();
    expect(r.recoverySummary.opportunities.map(o => o.dimension)).toEqual(r.scoreModel.floorHeldBy);
    const others = r.reportFindings.filter(f => !f.foundBy.some(b => b.source === 'hma'));
    expect(others.length).toBe(3);
    for (const f of others) expect(f.recovery.points).toBe(0);
  });

  it('rewrites bundled-tool citations and drops those with no opena2a command', () => {
    const r = hmaFixture();
    for (const c of commandsOf(r)) expect(c.command).not.toMatch(/hackmyagent|npx secretless-ai|npm install -g/);
    for (const f of r.reportFindings) expect(f.advice ?? '').not.toMatch(/hackmyagent|secretless-ai|npm install -g/);
    const fixOf = (id: string) => r.reportFindings.find(f => f.foundBy[0].checkId === id)?.fix?.command ?? null;
    expect(['SKILL-001', 'AIM-001', 'GW-001', 'CRED-001', 'SOUL-001', 'HMA-000'].map(fixOf)).toEqual([
      'opena2a check SKILL.md', 'opena2a fix-all --with-aim', 'opena2a secure --fix', 'opena2a secrets init', null, null,
    ]);
  });
});

describe('recovery while a floor holder pins the score', () => {
  // HMA at 0 holds the floor. Five critical credentials keep the credential
  // dimension at 0 after any one of them is moved, so it holds the floor too.
  const heldTree = () => build({
    warn: ['Lock file'],
    hmaScore: 0,
    guard: 'valid',
    credentials: credentialMatches('critical', 5),
    hmaFindings: [
      hma('SKILL-001', 'critical', 'skill', 'SKILL.md', { fix: 'hackmyagent check SKILL.md' }),
      hma('SOUL-001', 'high', 'soul-governance', 'SOUL.md'),
    ],
  });
  // HMA at 0 alone; one high credential sits below the critical band but above 0.
  const hmaOnly = () => build({
    warn: ['Lock file'],
    hmaScore: 0,
    guard: 'valid',
    credentials: credentialMatches('high', 1),
    hmaFindings: [
      hma('SKILL-001', 'critical', 'skill', 'SKILL.md', { fix: 'hackmyagent check SKILL.md' }),
      hma('GW-001', 'critical', 'gateway', 'gateway.json', { fix: 'hackmyagent secure --fix' }),
    ],
  });

  it('names each floor holder and what moves it, and computes no potential score', () => {
    const r = heldTree();
    expect(r.scoreModel.floorHeldBy).toEqual(['Credentials', 'HMA Scan']);
    expect(r.recoverySummary).toEqual({
      currentScore: 0, potentialScore: null, totalRecoverable: null,
      opportunities: [
        { dimension: 'Credentials', pointsRecoverable: null, action: 'opena2a protect', kind: 'nextRun' },
        { dimension: 'HMA Scan', pointsRecoverable: null, action: 'address the 1 critical finding under HMA Scan', kind: 'nextRun' },
      ],
    });
  });

  it('gives HMA as the one holder when no other dimension is at the floor', () => {
    const r = hmaOnly();
    expect(r.scoreModel.floorHeldBy).toEqual(['HMA Scan']);
    expect(r.recoverySummary).toEqual({
      currentScore: 0, potentialScore: null, totalRecoverable: null,
      opportunities: [{ dimension: 'HMA Scan', pointsRecoverable: null, action: 'address the 2 critical findings under HMA Scan', kind: 'nextRun' }],
    });
  });

  it('marks a fix that moves its own dimension but not the composite as floorPinned, naming the holder', () => {
    const r = heldTree();
    const credential = r.reportFindings.find(f => f.foundBy[0].source === 'credential-scan')!;
    expect(credential.recovery).toEqual({ kind: 'floorPinned', points: 0, from: 0, to: 0, holder: ['Credentials', 'HMA Scan'] });
    const lockFile = r.reportFindings.find(f => f.foundBy[0].checkId === 'Lock file')!;
    expect(lockFile.recovery).toEqual({ kind: 'floorPinned', points: 0, from: 0, to: 0, holder: ['Credentials', 'HMA Scan'] });
    const only = hmaOnly();
    expect(only.reportFindings.find(f => f.foundBy[0].checkId === 'Lock file')!.recovery)
      .toEqual({ kind: 'floorPinned', points: 0, from: 0, to: 0, holder: ['HMA Scan'] });
    // HMA reported nothing in the credential's file, so the fix cannot move the one holder.
    expect(only.reportFindings.find(f => f.foundBy[0].source === 'credential-scan')!.recovery)
      .toEqual({ kind: 'floorPinned', points: 0, from: 0, to: 0, holder: ['HMA Scan'] });
  });

  it('keeps none for a fix that changes no score input', () => {
    const r = heldTree();
    expect(r.optionalHardening.map(h => [h.id, h.recovery])).toEqual([['shield-policy', { kind: 'none', points: 0, from: 0, to: 0 }]]);
  });

  it('keeps a computed opportunity numeric when the floor holder is the dimension the action moves', () => {
    // One critical credential holds the floor at 20; opena2a protect lifts it.
    const r = build({ warn: [], hmaScore: 90, guard: 'valid', credentials: credentialMatches('critical', 1), hmaFindings: [] });
    expect(r.scoreModel.floorHeldBy).toEqual(['Credentials']);
    expect(r.recoverySummary.potentialScore).toBeGreaterThan(r.recoverySummary.currentScore);
    expect(r.recoverySummary.totalRecoverable).toBe(r.recoverySummary.potentialScore! - r.recoverySummary.currentScore);
    expect(r.recoverySummary.opportunities).toEqual([
      { dimension: 'Credentials', pointsRecoverable: r.recoverySummary.totalRecoverable, action: 'opena2a protect' },
    ]);
  });
});

describe('recovery of a credential finding (#408)', () => {
  const tree = (hmaFindings: HmaFinding[], severity = 'critical', count = 1, hmaScore = 90) =>
    build({ warn: [], hmaScore, guard: 'valid', credentials: credentialMatches(severity, count), hmaFindings });
  const local = (r: ReturnType<typeof build>) => r.reportFindings.find(f => f.foundBy[0].source === 'credential-scan')!;

  it('is computed when HMA reported nothing in the file, since its share cannot move', () => {
    const r = tree([hma('GIT-002', 'low', 'git', '.gitignore')]);
    expect(local(r).recovery.kind).toBe('computed');
    expect(local(r).recovery.points).toBe(r.recoverySummary.totalRecoverable);
  });

  it('stays atLeast when HMA reported something else in the file, or a credential with no file', () => {
    expect(local(tree([hma('X-001', 'low', 'misc', 'src/config.ts')])).recovery.kind).toBe('atLeast');
    expect(local(tree([hma('CRED-002', 'low', 'credentials')])).recovery.kind).toBe('atLeast');
  });

  // HMA's credential finding at the same line, so the local match joins it.
  const joined = (r: ReturnType<typeof build>) => r.reportFindings.filter(f => f.foundBy.some(b => b.source === 'credential-scan'));
  /** The same matches, left out of aggregateFindings' list as it does for a file HMA reports a credential in. */
  const both = (count: number, hmaFindings: HmaFinding[]) =>
    build({ warn: [], hmaScore: 90, guard: 'valid', credentials: credentialMatches('critical', count), hmaFindings, deduped: true });

  it('credits a credential both scans report with what the summary credits', () => {
    const r = both(1, [hma('CRED-001', 'high', 'credentials', 'src/config.ts', { line: 1 })]);
    const [finding, ...others] = joined(r);
    expect(others).toEqual([]);
    expect(r.recoverySummary.totalRecoverable).toBeGreaterThan(0);
    expect(finding.recovery).toEqual({
      kind: 'atLeast', points: r.recoverySummary.totalRecoverable, from: r.recoverySummary.currentScore, to: r.recoverySummary.potentialScore,
    });
  });

  it('credits every match that joined one finding, and holds the score while another finding keeps one', () => {
    const oneFinding = both(2, [hma('CRED-001', 'high', 'credentials', 'src/config.ts')]);
    expect(joined(oneFinding)[0].recovery).toMatchObject({ kind: 'atLeast', points: oneFinding.recoverySummary.totalRecoverable });
    const two = both(2, [1, 2].map(line => hma('CRED-001', 'high', 'credentials', 'src/config.ts', { line })));
    expect(joined(two).map(f => f.recovery)).toEqual([1, 2].map(() => ({ kind: 'floorPinned', points: 0, from: 20, to: 20, holder: ['Credentials'] })));
  });

  it('credits each HMA finding at the line of the credential, and lists the local match under one', () => {
    const r = both(1, ['AST-CRED-001', 'AST-CRED-003'].map(id => hma(id, 'high', 'Credential Security', 'src/config.ts', { line: 1 })));
    expect(joined(r).map(f => f.foundBy[0].checkId)).toEqual(['AST-CRED-001']);
    const credited = { kind: 'atLeast', points: r.recoverySummary.totalRecoverable };
    expect(r.reportFindings).toHaveLength(2);
    for (const f of r.reportFindings) expect(f.recovery).toMatchObject(credited);
  });

  it('joins the finding that reports a credential, not another one at the same line', () => {
    const r = both(1, [hma('X-001', 'high', 'misc', 'src/config.ts', { line: 1 }), hma('ENVLEAK-001', 'high', 'env-leak', 'src/config.ts')]);
    expect(joined(r).map(f => f.foundBy[0].checkId)).toEqual(['ENVLEAK-001']);
    expect(joined(r)[0].recovery.kind).toBe('atLeast');
  });
});

describe('a critical credential only HMA reports holds the score where the local check\'s does (#415)', () => {
  // AWS-shaped credentials in .env.example: the local credential check does not
  // read that file, HMA rates the key critical and scores the tree 69.
  const scannerKey = hma('CRED-001', 'critical', 'credentials', '.env.example', { line: 1, fix: 'npx secretless-ai init' });
  const scannerOnly = () => build({ warn: ['Lock file'], hmaScore: 69, guard: 'valid', hmaFindings: [scannerKey] });
  // The same tree with a second key in a file the local check reads.
  const both = () => build({ warn: ['Lock file'], hmaScore: 69, guard: 'valid', credentials: credentialMatches('critical', 1), hmaFindings: [scannerKey] });

  it('caps the composite at 20 and names HMA as what moves it', () => {
    const r = scannerOnly();
    expect(r.scoreModel).toMatchObject({ floorHeldBy: [], criticalCap: 20, capHeldBy: ['HMA Scan'] });
    expect(r.scoreModel.weightedScore).toBeGreaterThan(69);
    expect(r.recoverySummary).toEqual({
      currentScore: 20, potentialScore: null, totalRecoverable: null,
      opportunities: [{ dimension: 'HMA Scan', pointsRecoverable: null, action: 'address the 1 critical finding under HMA Scan', kind: 'nextRun' }],
    });
    // The finding that holds the cap is re-scored by HMA on the next run; a fix elsewhere is pinned by it.
    expect(r.reportFindings.find(f => f.foundBy[0].checkId === 'CRED-001')!.recovery).toEqual({ kind: 'nextRun', points: null, from: 20, to: null });
    expect(r.reportFindings.find(f => f.foundBy[0].checkId === 'Lock file')!.recovery)
      .toEqual({ kind: 'floorPinned', points: 0, from: 20, to: 20, holder: ['HMA Scan'] });
  });

  it('scores the same as a critical credential the local check reads', () => {
    const local = build({ warn: ['Lock file'], hmaScore: 93, guard: 'valid', credentials: credentialMatches('critical', 1), hmaFindings: [] });
    expect(local.scoreModel).toMatchObject({ floorHeldBy: ['Credentials'], criticalCap: null, capHeldBy: [] });
    expect(scannerOnly().recoverySummary.currentScore).toBe(local.recoverySummary.currentScore);
  });

  it('names both analyzers when each reports a critical credential, since clearing one leaves the score at 20', () => {
    const r = both();
    expect(r.scoreModel).toMatchObject({ floorHeldBy: ['Credentials'], criticalCap: 20, capHeldBy: ['HMA Scan'] });
    expect(r.recoverySummary).toEqual({
      currentScore: 20, potentialScore: null, totalRecoverable: null,
      opportunities: [
        { dimension: 'Credentials', pointsRecoverable: null, action: 'opena2a protect', kind: 'nextRun' },
        { dimension: 'HMA Scan', pointsRecoverable: null, action: 'address the 1 critical finding under HMA Scan', kind: 'nextRun' },
      ],
    });
    expect(r.reportFindings.find(f => f.foundBy[0].checkId === 'Lock file')!.recovery)
      .toEqual({ kind: 'floorPinned', points: 0, from: 20, to: 20, holder: ['Credentials', 'HMA Scan'] });
  });

  it('leaves a critical HMA finding outside the credential checks at the 69 cap', () => {
    const r = build({ warn: ['Lock file'], hmaScore: 69, guard: 'valid', hmaFindings: [hma('GIT-003', 'critical', 'git', '.env')] });
    expect(r.scoreModel).toMatchObject({ floorHeldBy: [], criticalCap: 69, capHeldBy: ['HMA Scan'] });
    expect(r.recoverySummary.currentScore).toBe(69);
  });
});

describe('every cited opena2a command parses in the built CLI', () => {
  const cited = [...new Set([envcase(), hmaFixture()].flatMap(commandsOf).map(c => c.command))].filter(c => c.startsWith('opena2a '));
  // An unregistered verb falls back to the root usage; an unknown subcommand exits 1.
  it.each(cited)('%s', command => {
    const args = command.split(' ').slice(1);
    const res = spawnSync(process.execPath, [CLI_PATH, ...args, '--help'], { encoding: 'utf8', timeout: 60_000 });
    expect(res.status).toBe(0);
    expect(res.stdout).not.toContain('Usage: opena2a [options] [command]');
    if (['guard', 'shield', 'mcp'].includes(args[0])) expect(res.stdout).toContain(`Usage: opena2a ${args[0]} ${args[1]}`);
  });
});

it.each([
  ['"apiToken": "abc123", run --auth-token abc123', false, '"apiToken": ••••, run --auth-token ••••'],
  [`curl -H ${SECRET}`, true, 'curl -H ••••'],
])('maskEvidenceLine(%s)', (line, secret, masked) => {
  expect(maskEvidenceLine(line, secret)).toBe(masked);
});

describe('maskEvidenceLine inputs', () => {
  it('masks each part of a line broken by CR, LF or CRLF', () => {
    expect(maskEvidenceLine(`A=1\rAPI_KEY=${SECRET}\r\n`, true)).toBe(`A=${MASK} API_KEY=${MASK}`);
    expect(maskEvidenceLine(`password=${SECRET}\nnote`, false)).toBe(`password=${MASK} note`);
  });

  it('masks a value that follows an authorization scheme', () => {
    expect(maskEvidenceLine(`Authorization: Bearer ${SECRET}`, false)).toBe(`Authorization: ${MASK}`);
    expect(maskEvidenceLine(`curl --token Bearer ${SECRET}`, false)).toBe(`curl --token ${MASK}`);
  });

  it('masks a URL password of any length, also when the window cuts it off', () => {
    // Joined at run time so no line here reads as a URL with a password; the passwords are FAKE.
    const head = ['postgres', '://', 'app', ':'].join('');
    const fake = (n: number) => 'p'.repeat(n);
    expect(maskEvidenceLine(head + fake(300) + '@db/app', false)).toBe(`${head}${MASK}@db/app`);
    expect(maskEvidenceLine(head + fake(5000) + '@db/app', false)).toBe(`${head}${MASK}…`);
    expect(maskEvidenceLine('u=' + head + fake(5000), false)).toBe(`u=${head}${MASK}…`);
  });
});

describe('the rest of a partly masked value in a secret finding', () => {
  const LONG = SECRET + SECRET;

  it.each([
    [`password: abc ${LONG}`, `password: ${MASK} ${MASK}`],
    [`API_KEY=one,${LONG}`, `API_KEY=${MASK},${MASK}`],
    [`Authorization: ApiKey ${LONG}`, `Authorization: ${MASK} ${MASK}`],
  ])('masks the long token in %s', (line, masked) => {
    expect(maskEvidenceLine(line, true)).toBe(masked);
  });
});

describe('the wording of a finding', () => {
  const env = (o: { tracked: boolean; assignments: number; warn?: string[]; hmaFindings?: HmaFinding[] }) => build({
    warn: o.warn ?? ['.env protection'], hmaScore: 90, guard: 'valid', hmaFindings: o.hmaFindings ?? [],
    envFiles: [{ path: '.env', assignments: o.assignments, gitIgnored: false, gitTracked: o.tracked, stagedByAddAll: true, mode: '-rw-------' }],
  }).reportFindings[0];
  const RULE = 'Appends one ignore rule to .gitignore, creating the file if needed.';

  it('says one line assigns and two lines assign', () => {
    expect(env({ tracked: false, assignments: 1 }).evidence[1].text).toBe('1 line assigns a value (values are not read)');
    expect(env({ tracked: false, assignments: 2 }).evidence[1].text).toBe('2 lines assign a value (values are not read)');
  });

  it('says the ignore rule, the second step for a tracked env file, earns the points', () => {
    const f = env({ tracked: true, assignments: 1 });
    expect(f.recovery.kind).toBe('computed');
    expect(f.recovery.points).toBeGreaterThan(0);
    expect(f.fix!.command).toBe('git rm --cached -- .env');
    expect(f.then!.changes).toBe(`${RULE} The re-scored +${f.recovery.points} comes from this step, not from the command before it.`);
  });

  it('names no step when no points are re-scored, or when the rule is the first step', () => {
    expect(env({ tracked: true, assignments: 1, warn: [] }).then!.changes).toBe(RULE);
    expect(env({ tracked: false, assignments: 1 }).fix!.changes).toBe(RULE);
  });

  it('says guard resign needs a terminal or --ci', () => {
    const r = build({ warn: [], hmaScore: 90, guard: 'tampered', tampered: ['package.json'], hmaFindings: [] });
    const resign = r.reportFindings.find(f => f.foundBy[0].source === 'guard')!.then!;
    expect(resign.command).toBe('opena2a guard resign');
    expect(resign.changes).toContain('asks for confirmation at a terminal; without one it refuses unless --ci is passed');
  });
});

describe('commands that need a POSIX shell', () => {
  const env = (name: string) => build({
    warn: ['.env protection', 'Lock file'], hmaScore: 90, guard: 'valid', hmaFindings: [hma('PERM-001', 'high', 'permissions', name)],
    envFiles: [{ path: name, assignments: 1, gitIgnored: false, gitTracked: true, stagedByAddAll: true, mode: '-rw-r--r--' }],
  });

  it('name it, whether the tool is a shell or a quoted path is passed to git', () => {
    for (const c of [...commandsOf(env('.env')), ...commandsOf(env('a b/.env'))]) {
      const needsPosix = c.tool === 'shell' || c.command.includes("'");
      expect([c.command, c.shell]).toEqual([c.command, needsPosix ? 'posix' : undefined]);
    }
    expect(commandsOf(env('a b/.env')).filter(c => c.tool === 'git').map(c => c.shell)).toEqual(['posix', 'posix']);
    expect(commandsOf(env('.env')).filter(c => c.tool === 'git').map(c => c.shell)).toEqual([undefined, undefined]);
  });
});

describe('fix commands for unusual file names', () => {
  const ruleFor = (name: string, tracked = false) => build({
    warn: ['.env protection'], hmaScore: 90, guard: 'valid', hmaFindings: [],
    envFiles: [{ path: name, assignments: 0, gitIgnored: false, gitTracked: tracked, stagedByAddAll: true, mode: '-rw-r--r--' }],
  }).reportFindings[0].fix!.command;

  it.each([
    ['!keep', "printf '\\n%s\\n' '\\!keep' >> .gitignore"],
    ['#note', "printf '\\n%s\\n' '\\#note' >> .gitignore"],
    ['a[1]*?\\b', "printf '\\n%s\\n' 'a\\[1]\\*\\?\\\\b' >> .gitignore"],
    ['a b ', "printf '\\n%s\\n' 'a b\\ ' >> .gitignore"],
  ])('escapes the ignore rule for %s', (name, command) => {
    expect(ruleFor(name)).toBe(command);
  });

  it('puts -- before a file name that starts with a dash', () => {
    const r = build({
      warn: [], hmaScore: 90, guard: 'valid', hmaFindings: [hma('PERM-001', 'high', 'permissions', '-x.env')],
      envFiles: [{ path: '-x.env', assignments: 0, gitIgnored: true, gitTracked: false, stagedByAddAll: false, mode: '-rw-r--r--' }],
    });
    expect(r.reportFindings[0]).toMatchObject({ fix: { command: "chmod 600 -- '-x.env'" }, verify: { command: "ls -l -- '-x.env'" } });
  });

  it('keeps a file name with a line break on one line', () => {
    expect(ruleFor('a\nb', true)).toBe("git rm --cached -- $'a\\x0ab'");
  });
});

describe('evidence from the scanner JSON', () => {
  it('keeps three lines of an unbounded list', () => {
    const lines = Array.from({ length: 50_000 }, (_, i) => ({ n: i + 1, content: `line ${i}` }));
    const r = build({
      warn: [], hmaScore: 90, guard: 'valid',
      hmaFindings: [hma('X-001', 'low', 'misc', 'x.js', { evidence: { kind: 'positive', lines } })],
    });
    expect(r.reportFindings[0].evidence.map(e => e.line)).toEqual([1, 2, 3]);
  });

  /** A list of `length` entries whose elements past the third throw when read. */
  const readOnlyThree = <T>(length: number, make: (i: number) => T): T[] =>
    new Proxy(Array.from({ length }, (_, i) => make(i)), {
      get(target, key, receiver) {
        if (typeof key === 'string' && /^\d+$/.test(key) && Number(key) >= 3) throw new Error(`entry ${key} was read`);
        return Reflect.get(target, key, receiver);
      },
    });
  const evidenceOf = (evidence: HmaFinding['evidence']) => build({
    warn: [], hmaScore: 90, guard: 'valid',
    hmaFindings: [hma('X-001', 'low', 'misc', 'x.js', { evidence })],
  }).reportFindings[0].evidence;

  it('reads no entry past the third of any list', () => {
    const lines = readOnlyThree(10, i => ({ n: i + 1, content: `line ${i + 1}` }));
    const expected = readOnlyThree(10, i => ({ constraint: `rule ${i + 1}`, rationale: '' }));
    expect(evidenceOf({ kind: 'positive', lines }).map(e => e.line)).toEqual([1, 2, 3]);
    expect(evidenceOf({ kind: 'absence', observed: { lines, summary: '' }, expected }).map(e => e.line)).toEqual([1, 2, 3]);
    expect(evidenceOf({ kind: 'absence', observed: { lines: [], summary: '' }, expected }).map(e => e.text))
      .toEqual(['missing: rule 1', 'missing: rule 2', 'missing: rule 3']);
  });

  it('keeps three lines in all across the lists, positive lines first, and masks only those', () => {
    const unread = (n: number) => ({ n, get content(): string { throw new Error(`line ${n} was masked`); } });
    const ev = evidenceOf({
      kind: 'mixed',
      positive: { lines: [{ n: 1, content: 'a' }, { n: 2, content: 'b' }] },
      absence: { observed: { lines: [{ n: 7, content: 'c' }, unread(8), unread(9)], summary: '' }, expected: [{ constraint: 'rule', rationale: '' }] },
    });
    expect(ev.map(e => [e.line, e.text])).toEqual([[1, 'a'], [2, 'b'], [7, 'c']]);
  });

  it('keeps the observed lines before the missing constraints', () => {
    const ev = evidenceOf({
      kind: 'absence',
      observed: { lines: [{ n: 4, content: 'seen' }], summary: '' },
      expected: [{ constraint: 'one', rationale: '' }, { constraint: 'two', rationale: '' }, { constraint: 'three', rationale: '' }],
    });
    expect(ev.map(e => e.text)).toEqual(['seen', 'missing: one', 'missing: two']);
  });

  it('keeps three lines on the .env finding when a merged check brings its own evidence', () => {
    const lines = Array.from({ length: 5 }, (_, i) => ({ n: i + 1, content: `KEY_${i + 1}=x` }));
    const r = build({
      warn: ['.env protection'],
      envFiles: [{ path: '.env', assignments: 5, gitIgnored: false, gitTracked: false, stagedByAddAll: true, mode: '-rw-------' }],
      hmaScore: 90, guard: 'valid',
      hmaFindings: [hma('GIT-003', 'critical', 'git', '.env', { evidence: { kind: 'positive', lines } })],
    });
    const env = r.reportFindings.find(f => f.foundBy.some(b => b.checkId === 'GIT-003'))!;
    expect(env.evidence.map(e => e.text)).toEqual(['no rule matches .env', '5 lines assign a value (values are not read)', `KEY_1=${MASK}`]);
  });
});
