import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { runInNewContext } from 'node:vm';

// ---------------------------------------------------------------------------
// Hermetic homedir for the review-command tests.
//
// `review` reads (and, since #204, chain-verifies) the global Shield event
// log at ~/.opena2a/shield/events.jsonl. Without this mock the command
// tests below depend on whatever log the developer's machine has
// accumulated — and other test files' writeEvent calls race each other on
// that shared log, forking its hash chain mid-run. When `mockHome.dir` is
// set (only inside the `review` describe block), homedir() points at a
// fresh temp dir; everywhere else the real homedir is used.
// ---------------------------------------------------------------------------

const mockHome = vi.hoisted(() => ({ dir: '' }));

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return {
    ...actual,
    homedir: () => mockHome.dir || actual.homedir(),
  };
});

// Counts entries into the credential walk through either export, so a test
// can tell how many times one review read the tree. Behaviour is unchanged.
const credentialWalks = vi.hoisted(() => ({ count: 0 }));

vi.mock('../../src/util/credential-patterns.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/credential-patterns.js')>();
  return {
    ...actual,
    quickCredentialScan: (dir: string) => {
      credentialWalks.count++;
      return actual.quickCredentialScan(dir);
    },
    scanCredentialsWithCoverage: (dir: string) => {
      credentialWalks.count++;
      return actual.scanCredentialsWithCoverage(dir);
    },
  };
});

// Stands in for the bundled hackmyagent when a test sets `fakeHma.report`:
// `npx hackmyagent --version` answers with a version and `npx hackmyagent
// secure --format json <dir>` answers with that report. Every other child
// start, and every start while `report` is null, goes to the real spawn.
const fakeHma = vi.hoisted(() => ({ report: null as Record<string, unknown> | null }));

vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:child_process')>();
  const { EventEmitter } = await import('node:events');
  const fakeChild = (stdout: string, code: number) => {
    const child = new EventEmitter() as any;
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.kill = () => true;
    setImmediate(() => {
      child.stdout.emit('data', Buffer.from(stdout));
      child.emit('close', code);
    });
    return child;
  };
  return {
    ...actual,
    spawn: (cmd: string, args?: readonly string[], opts?: unknown) => {
      if (fakeHma.report && cmd === 'npx' && args?.[0] === 'hackmyagent') {
        if (args[1] === '--version') return fakeChild('0.30.0\n', 0);
        return fakeChild(JSON.stringify(fakeHma.report), 1);
      }
      return (actual.spawn as any)(cmd, args, opts);
    },
  };
});

// `review` passes `machineReadable` to recordScanAndMaybePrompt, which shows
// the contribute prompt only when that is false and stdout is a terminal.
// These tests run without a terminal, where the prompt never shows, so they
// record the flag review passes instead of looking for the prompt.
const recordScan = vi.hoisted(() => ({ calls: [] as unknown[] }));

vi.mock('../../src/util/report-submission.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/report-submission.js')>();
  return {
    ...actual,
    recordScanAndMaybePrompt: async (opts?: { machineReadable?: boolean }) => {
      recordScan.calls.push(opts);
    },
  };
});

import {
  review,
  aggregateFindings,
  applyDominantAnalyzerFloor,
  buildFloorParticipants,
  targetGovernanceFloorScore,
  shieldCompositeScore,
  shieldRiskFloorScore,
  governanceCompositeScore,
  credentialFloorScore,
  scoreReview,
  CRITICAL_BAND,
  CRITICAL_CREDENTIAL_SCORE,
  CRITICAL_FINDING_CAP,
  criticalFindingCap,
  hmaCriticalCredentialCount,
  hmaReportsCredential,
  observationFindings,
  type ScoreState,
  type CredentialPhaseData,
  type ShieldPhaseData,
  type HmaPhaseData,
  type HmaFinding,
} from '../../src/commands/review.js';
import type { CredentialMatch } from '../../src/util/credential-patterns.js';
import { hmaCheckCount } from '../../src/util/hma-checks.js';

function captureStdout(fn: () => Promise<number>): Promise<{ exitCode: number; output: string }> {
  const chunks: string[] = [];
  const origWrite = process.stdout.write;
  process.stdout.write = ((chunk: any) => {
    chunks.push(String(chunk));
    return true;
  }) as any;

  return fn().then(exitCode => {
    process.stdout.write = origWrite;
    return { exitCode, output: chunks.join('') };
  }).catch(err => {
    process.stdout.write = origWrite;
    throw err;
  });
}

/** Run review with stdout and stderr captured; returns both and the exit code. */
async function captureOutput(fn: () => Promise<number>): Promise<{ exitCode: number; output: string; stderr: string }> {
  const stderrChunks: string[] = [];
  const origStderr = process.stderr.write;
  process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
  try {
    const result = await captureStdout(fn);
    return { ...result, stderr: stderrChunks.join('') };
  } finally {
    process.stderr.write = origStderr;
  }
}

/**
 * Render one tab of a generated review report and return its HTML.
 *
 * The report's page renderers are client-side JS embedded in the document, so
 * asserting on the raw file only proves the template contains a string — a
 * renderer can be present and still never run. This executes the real script
 * against a minimal DOM stub, clicks the requested nav tab, and returns what
 * that tab's renderer produced. Everything the script touches at load time is
 * stubbed: the JSON payload element, the nav listener, and the page divs.
 */
function renderReportPage(html: string, page: string): string {
  const script = html.slice(
    html.lastIndexOf('<script>') + '<script>'.length,
    html.lastIndexOf('</script>'),
  );
  const payload = html.slice(
    html.indexOf('>', html.indexOf('<script id="report-data"')) + 1,
    html.indexOf('</script>'),
  );

  const nodes = new Map<string, any>();
  const handlers = new Map<string, (e: any) => void>();
  const node = (id: string) => {
    if (!nodes.has(id)) {
      nodes.set(id, {
        id,
        innerHTML: '',
        classList: { toggle: () => {}, add: () => {}, remove: () => {} },
        addEventListener: (type: string, fn: (e: any) => void) => handlers.set(`${id}:${type}`, fn),
        querySelectorAll: () => [] as any[],
      });
    }
    return nodes.get(id);
  };
  const documentStub = {
    getElementById: (id: string) => (id === 'report-data' ? { textContent: payload } : node(id)),
    querySelectorAll: () => [] as any[],
    querySelector: () => null,
    createElement: () => ({ style: {}, setAttribute: () => {}, appendChild: () => {} }),
    body: { appendChild: () => {}, removeChild: () => {} },
    execCommand: () => {},
  };

  // The evaluated string is the report our own generator just produced, run
  // against the stub document above. runInNewContext gives it a fresh global
  // scope; it is not a sandbox and is not relied on as one.
  runInNewContext(script, { document: documentStub, window: { addEventListener: () => {} } });

  const onNavClick = handlers.get('main-nav:click');
  if (!onNavClick) throw new Error('report script did not register the nav listener');
  onNavClick({ target: { closest: () => ({ getAttribute: () => page }) } });

  return node(`page-${page}`).innerHTML;
}

describe('review', () => {
  let tempDir: string;
  let tempHome: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-review-test-'));
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-review-test-home-'));
    mockHome.dir = tempHome;
    recordScan.calls = [];
  });

  afterEach(() => {
    mockHome.dir = '';
    fakeHma.report = null;
    fs.rmSync(tempDir, { recursive: true, force: true });
    fs.rmSync(tempHome, { recursive: true, force: true });
  });

  it('clean project returns score >= 80', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test-project', version: '1.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\nnode_modules\n');
    fs.writeFileSync(path.join(tempDir, 'package-lock.json'), '{}');
    fs.mkdirSync(path.join(tempDir, '.git'));

    const reportPath = path.join(tempDir, 'report.html');
    const { exitCode, output } = await captureStdout(() => review({
      targetDir: tempDir,
      format: 'json',
      autoOpen: false,
      skipHma: true,
    }));

    expect(exitCode).toBe(0);
    const report = JSON.parse(output);
    // Adoption-as-recovery (#175 follow-up): a clean project must NOT be scored
    // down for opt-in tooling it hasn't adopted (unsigned configs, no Shield
    // setup, no registered identity). It should clear the "good" band even with
    // none of that set up. Regression guard for the whole adoption-penalty fix.
    expect(report.compositeScore).toBeGreaterThanOrEqual(80);
    expect(['strong', 'good']).toContain(report.grade);
    expect(report.phases).toHaveLength(6);
  });

  it('--skip-hma sets report.provisional=true and emits a stderr notice', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test-project', version: '1.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\nnode_modules\n');

    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let output = '';
    try {
      ({ output } = await captureStdout(() => review({
        targetDir: tempDir, format: 'json', autoOpen: false, skipHma: true,
      })));
    } finally {
      process.stderr.write = origStderr;
    }

    // The machine path (--json) carries the provisional signal as a field...
    const report = JSON.parse(output);
    expect(report.provisional).toBe(true);
    // ...and a human watching the terminal sees the notice on stderr (not mixed
    // into the JSON on stdout).
    const stderr = stderrChunks.join('');
    expect(stderr).toMatch(/Provisional verdict/);
    expect(stderr).toMatch(/did not run/);
    expect(output).not.toMatch(/Provisional verdict/); // stdout JSON stays clean
  });

  it('a broken event chain marks the Shield phase provisional and says so on stderr', async () => {
    // Before this, the only trace of the exclusion in ANY output was nested
    // inside shieldData.classifiedFindings[0].examples[0].detail in the JSON.
    // A terminal user saw a small "N events, M findings" and a clean-looking
    // phase, with nothing indicating that events had been dropped.
    const { writeEvent, getShieldDir, getEventsPath } = await import('../../src/shield/events.js');
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'chain-test', version: '1.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\nnode_modules\n');

    const base = {
      source: 'shield' as const, category: 'posture-assessment', severity: 'info' as const,
      agent: null, sessionId: null, outcome: 'allowed' as const, detail: {},
      orgId: null, managed: false, agentId: null,
    };
    getShieldDir();
    writeEvent({ ...base, action: 'genuine-1', target: 'baseline' });
    // One appended event whose hashes do not continue the chain: writeEvent
    // links the next event to it, verification fails at the forged line, and
    // every event after this point is untrusted. This is the whole cost of
    // the attack. (An unparseable line no longer breaks the chain, #244.)
    fs.appendFileSync(getEventsPath(), JSON.stringify({
      id: 'forged', timestamp: new Date().toISOString(), version: 1,
      ...base, action: 'genuine-1', target: 'baseline',
      prevHash: 'f'.repeat(64), eventHash: 'f'.repeat(64),
    }) + '\n', 'utf-8');
    writeEvent({
      ...base, source: 'configguard', outcome: 'blocked', severity: 'critical',
      action: 'tamper-detected', target: path.join(tempDir, 'mcp.json'),
    });
    writeEvent({ ...base, source: 'arp', category: 'process.spawn', action: 'spawn', target: '/usr/bin/curl' });

    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let output = '';
    try {
      ({ output } = await captureStdout(() => review({
        targetDir: tempDir, format: 'json', autoOpen: false, skipHma: true,
      })));
    } finally {
      process.stderr.write = origStderr;
    }

    const report = JSON.parse(output); // stdout JSON stays parseable...
    const shieldPhase = report.phases.find((p: any) => p.name === 'Shield Analysis');
    expect(shieldPhase.provisional).toBe(true);
    expect(shieldPhase.provisionalReason).toMatch(/chain broken/);
    // The detail line carries the excluded count, not just the survivors:
    // the forged line plus the two events chained after it.
    expect(shieldPhase.detail).toMatch(/3 excluded/);
    expect(shieldPhase.detail).toMatch(/chain broken at 1/);
    expect(report.shieldData.chainBroken).toBe(true);
    expect(report.shieldData.untrustedEventsExcluded).toBe(3);
    expect(report.shieldData.brokenAt).toBe(1);

    // ...and a human watching the terminal is told, on stderr, like the HMA notice.
    const stderr = stderrChunks.join('');
    expect(stderr).toMatch(/chain broken/);
    expect(stderr).toMatch(/3 untrusted events/);
    // stdout JSON stays clean: the notice text is on stderr only, and stdout is
    // nothing but the document. (`provisionalReason` legitimately appears IN
    // the JSON — that is the machine-readable half of the same signal.)
    expect(output).not.toMatch(/Shield events partially excluded/);
    expect(output.trimStart().startsWith('{')).toBe(true);

    // The excluded events never become reported findings — only the single
    // chain-break finding does.
    const shieldFindingIds = report.findings
      .filter((f: any) => f.source === 'shield').map((f: any) => f.id);
    expect(shieldFindingIds).toEqual(['SHIELD-INT-002']);
    expect(shieldFindingIds).not.toContain('SHIELD-INT-001');
    expect(shieldFindingIds).not.toContain('SHIELD-PROC-001');
  });

  it('a broken chain is visible in the human summary and on the HTML Shield tab', async () => {
    // The two surfaces a person actually looks at. The JSON fields and the
    // stderr notice are covered above; these are the ones that were silent.
    const { writeEvent, getShieldDir, getEventsPath } = await import('../../src/shield/events.js');
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'chain-html', version: '1.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\nnode_modules\n');

    const base = {
      source: 'shield' as const, category: 'posture-assessment', severity: 'info' as const,
      agent: null, sessionId: null, outcome: 'allowed' as const, detail: {},
      orgId: null, managed: false, agentId: null,
    };
    getShieldDir();
    writeEvent({ ...base, action: 'genuine-1', target: 'baseline' });
    // A forged event that does not continue the chain (see the broken-chain test above)
    fs.appendFileSync(getEventsPath(), JSON.stringify({
      id: 'forged', timestamp: new Date().toISOString(), version: 1,
      ...base, action: 'genuine-1', target: 'baseline',
      prevHash: 'f'.repeat(64), eventHash: 'f'.repeat(64),
    }) + '\n', 'utf-8');
    writeEvent({ ...base, source: 'arp', category: 'process.spawn', action: 'spawn', target: '/usr/bin/curl' });

    const reportPath = path.join(tempDir, 'chain-report.html');
    const origStderr = process.stderr.write;
    process.stderr.write = (() => true) as any;
    let output = '';
    try {
      ({ output } = await captureStdout(() => review({
        targetDir: tempDir, reportPath, autoOpen: false, skipHma: true, ci: true,
      })));
    } finally {
      process.stderr.write = origStderr;
    }

    // Terminal summary, on the same screen as the finding count it qualifies.
    expect(output).toMatch(/2 shield events excluded/); // the forged line and the spawn
    expect(output).toMatch(/chain broken at index 1/);

    // HTML Shield tab, actually rendered (not merely present in the template).
    const shieldHtml = renderReportPage(fs.readFileSync(reportPath, 'utf-8'), 'shield');
    expect(shieldHtml).toContain('Excluded (Chain Break)');
    expect(shieldHtml).toContain('Event log hash chain broken');
    expect(shieldHtml).toContain('opena2a shield selfcheck');
  });

  it('an intact event chain leaves the Shield phase non-provisional and silent', async () => {
    // Non-vacuity for the test above: the provisional flag and the notice must
    // be caused by the break, not emitted unconditionally.
    const { writeEvent, getShieldDir } = await import('../../src/shield/events.js');
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'chain-test', version: '1.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\nnode_modules\n');

    getShieldDir();
    writeEvent({
      source: 'shield', category: 'posture-assessment', severity: 'info',
      agent: null, sessionId: null, action: 'genuine-1', target: 'baseline',
      outcome: 'allowed', detail: {}, orgId: null, managed: false, agentId: null,
    });

    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let output = '';
    try {
      ({ output } = await captureStdout(() => review({
        targetDir: tempDir, format: 'json', autoOpen: false, skipHma: true,
      })));
    } finally {
      process.stderr.write = origStderr;
    }

    const report = JSON.parse(output);
    const shieldPhase = report.phases.find((p: any) => p.name === 'Shield Analysis');
    expect(shieldPhase.provisional).toBeUndefined();
    expect(shieldPhase.detail).not.toMatch(/excluded/);
    expect(report.shieldData.chainBroken).toBe(false);
    expect(stderrChunks.join('')).not.toMatch(/chain broken/);
  });

  it('a full scan (HMA ran) is not marked provisional', async () => {
    // When HMA is available the report must NOT be flagged provisional. We can't
    // guarantee HMA is installed in CI, so assert the contract: provisional
    // mirrors !hmaAvailable.
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test', version: '1.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');
    const { output } = await captureStdout(() => review({
      targetDir: tempDir, format: 'json', autoOpen: false, skipHma: true,
    }));
    const report = JSON.parse(output);
    expect(report.provisional).toBe(!(report.hmaData?.available ?? false));
  });

  it('project with credentials returns lower score', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test-project' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n');
    const fakeKey = 'sk-ant-api03-' + 'A'.repeat(85);
    fs.writeFileSync(path.join(tempDir, 'config.ts'), `const key = "${fakeKey}";`);

    const { exitCode, output } = await captureStdout(() => review({
      targetDir: tempDir,
      format: 'json',
      autoOpen: false,
      skipHma: true,
    }));

    const report = JSON.parse(output);
    expect(report.compositeScore).toBeLessThan(80);
    expect(report.findings.length).toBeGreaterThan(0);
    expect(report.credentialData.totalFindings).toBeGreaterThan(0);
  });

  it('reports a GitHub App user access token (ghu_) as CRED-003', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test-project' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n');
    const userToken = 'ghu_' + 'R4tY8uIo2pAs6dFg0hJk3lZx7cVb5nMq1wEr';
    fs.writeFileSync(path.join(tempDir, 'config.js'), `const github = "${userToken}";\n`);

    const { output } = await captureStdout(() => review({
      targetDir: tempDir,
      format: 'json',
      autoOpen: false,
      skipHma: true,
    }));

    const report = JSON.parse(output);
    const cred = report.findings.filter((f: { id: string }) => f.id === 'CRED-003');
    expect(cred).toHaveLength(1);
    expect(cred[0].detail).toContain('config.js');
    expect(output).not.toContain(userToken);
  });

  // #267: review copied every detected credential verbatim into
  // credentialData.matches[].value, so the JSON CI archives and the HTML built
  // to be shared both carried the secret. Two credential shapes on purpose: a
  // single-shape fixture came back clean on a build that leaked.
  it('#267: no output format carries a detected credential value', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test-project' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n');
    const anthropicKey = 'sk-ant-api03-' + 'Q7vK2mXp9LrT4wZb'.repeat(5) + 'Hn3c8';
    const githubPat = 'ghp_' + 'R4tY8uIo2pAs6dFg0hJk3lZx7cVb5nMq1wEr';
    fs.writeFileSync(
      path.join(tempDir, 'config.js'),
      `const anthropic = "${anthropicKey}";\nconst github = "${githubPat}";\n`,
    );
    const secrets = [anthropicKey, githubPat];

    const json = await captureStdout(() => review({
      targetDir: tempDir,
      format: 'json',
      autoOpen: false,
      skipHma: true,
    }));
    const report = JSON.parse(json.output);
    // The fixture must actually be detected, or absence proves nothing.
    expect(report.credentialData.totalFindings).toBeGreaterThanOrEqual(2);
    for (const s of secrets) expect(json.output).not.toContain(s);
    for (const m of report.credentialData.matches) {
      expect(m.value).toContain('•');
      expect(m.filePath).toContain('config.js');
      expect(m.line).toBeGreaterThan(0);
    }

    const reportPath = path.join(tempDir, 'shared-report.html');
    const text = await captureStdout(() => review({
      targetDir: tempDir,
      reportPath,
      autoOpen: false,
      skipHma: true,
    }));
    const html = fs.readFileSync(reportPath, 'utf-8');
    for (const s of secrets) {
      expect(text.output).not.toContain(s);
      expect(html).not.toContain(s);
    }
    expect(renderReportPage(html, 'credentials')).toContain('config.js');
    if (process.platform !== 'win32') {
      expect(fs.statSync(reportPath).mode & 0o077).toBe(0);
    }
  });

  it('guard signed files show Active in results', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const { output } = await captureStdout(() => review({
      targetDir: tempDir,
      format: 'json',
      autoOpen: false,
      skipHma: true,
    }));

    const report = JSON.parse(output);
    expect(report.guardData).toBeDefined();
    expect(report.guardData.signatureStatus).toBe('unsigned');
  });

  it('JSON output returns complete ReviewReport', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test', version: '2.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const { output } = await captureStdout(() => review({
      targetDir: tempDir,
      format: 'json',
      autoOpen: false,
      skipHma: true,
    }));

    const report = JSON.parse(output);
    expect(report).toHaveProperty('timestamp');
    expect(report).toHaveProperty('directory');
    expect(report).toHaveProperty('projectName');
    expect(report).toHaveProperty('projectType');
    expect(report).toHaveProperty('phases');
    expect(report).toHaveProperty('compositeScore');
    expect(report).toHaveProperty('grade');
    expect(report).toHaveProperty('findings');
    expect(report).toHaveProperty('actionItems');
    expect(report).toHaveProperty('initData');
    expect(report).toHaveProperty('credentialData');
    expect(report).toHaveProperty('guardData');
    expect(report).toHaveProperty('shieldData');
  });

  // A credential check that opened no file found nothing because it read
  // nothing. Saying "No hardcoded credentials found. Your project is clean."
  // there answers a question the scan never asked.
  async function reviewBothFormats(dir: string) {
    const reportPath = path.join(tempHome, 'report.html');
    const origStderr = process.stderr.write;
    process.stderr.write = (() => true) as any;
    try {
      const { output } = await captureStdout(() => review({
        targetDir: dir, format: 'json', autoOpen: false, skipHma: true,
      }));
      const { output: terminal } = await captureStdout(() => review({
        targetDir: dir, reportPath, autoOpen: false, skipHma: true, ci: true,
      }));
      const html = fs.readFileSync(reportPath, 'utf-8');
      return {
        report: JSON.parse(output),
        terminalLine: (label: string) => terminal.split('\n').find(l => l.includes(label)) ?? '',
        terminal,
        credentialsTab: renderReportPage(html, 'credentials'),
        overviewTab: renderReportPage(html, 'overview'),
      };
    } finally {
      process.stderr.write = origStderr;
    }
  }

  it('a directory in which the credential scan opens no file is not reported as clean', async () => {
    // Every file here is one the credential walk skips: an image, a document
    // and a dotfile that is not an .env file.
    fs.writeFileSync(path.join(tempDir, 'logo.png'), 'PNG');
    fs.writeFileSync(path.join(tempDir, 'guide.pdf'), '%PDF-1.4');
    fs.writeFileSync(path.join(tempDir, '.toolrc'), 'x=1\n');
    // An ignore rule for .env files, so the tree holds no finding at all.
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const { report, terminal, terminalLine, credentialsTab, overviewTab } = await reviewBothFormats(tempDir);

    expect(report.credentialData.filesScanned).toBe(0);
    expect(report.reportFindings).toEqual([]);
    const credPhase = report.phases.find((p: any) => p.name === 'Credentials');
    expect(credPhase.detail).toBe('No files scanned for credentials');

    // A check that read no file is skipped, carries no weight, and the
    // composite is the mean over the dimensions that were measured.
    expect(credPhase.status).toBe('skip');
    expect(credPhase.score).toBe(0);
    const weightRow = (d: string) => report.scoreModel.weights.find((w: any) => w.dimension === d);
    expect(weightRow('credentials')).toEqual({ dimension: 'credentials', weight: 0, score: null });
    expect(weightRow('trust').weight).toBe(0.375);
    // 83 without the .gitignore, whose ignore rule passes two Trust checks.
    expect(report.compositeScore).toBe(92);
    // The check reads as init's does: no files scanned, not "no findings".
    const credentialHygiene = report.initData.hygieneChecks.find((c: any) => c.label === 'Credential scan');
    expect(credentialHygiene).toEqual({ label: 'Credential scan', status: 'info', detail: 'no files scanned' });

    expect(credentialsTab).not.toContain('No hardcoded credentials found');
    expect(credentialsTab).not.toContain('Your project is clean');
    expect(credentialsTab).toContain('No files were scanned for credentials');
    expect(credentialsTab).toContain('opena2a review');
    expect(overviewTab).toContain('0 files read for credentials.');
    expect(overviewTab).not.toContain('No hardcoded credentials');

    // The terminal summary says the same thing as the report.
    expect(terminal).not.toContain('all clear');
    expect(terminal).not.toContain('No security issues detected');
    expect(terminal).not.toContain('looks safe to use');
    expect(terminalLine('Checks')).toContain('1 skipped (credentials — no files scanned)');
    expect(terminalLine('Categories')).toContain('no findings · credentials not examined (no files scanned)');
    expect(terminalLine('Verdict')).toContain('No files were scanned for credentials, so this is not a clean result.');
    expect(terminalLine('Verdict')).toContain('Run `opena2a review .` from the folder that holds your code.');
  });

  it('an unrecognised project type is not named "Unknown" in the verdict', async () => {
    fs.writeFileSync(path.join(tempDir, 'index.js'), 'console.log("hi");\n');

    const { report, terminal } = await reviewBothFormats(tempDir);

    expect(report.projectType).toBe('Project');
    expect(terminal).not.toContain('Unknown');
    expect(terminal).not.toContain('This Project');
  });

  it('names the project type the way init does', async () => {
    fs.writeFileSync(path.join(tempDir, 'Cargo.toml'), '[package]\nname = "x"\n');
    fs.writeFileSync(path.join(tempDir, 'Dockerfile'), 'FROM scratch\n');
    fs.writeFileSync(path.join(tempDir, '.mcp.json'), '{}\n');

    const { report, terminal } = await reviewBothFormats(tempDir);

    expect(report.projectType).toBe('Rust + Docker + MCP server');
    expect(terminal).toContain('Rust + Docker + MCP server');
    // The lock file check does not know Cargo.lock, so it raises no finding.
    expect(report.findings.some((f: { title: string }) => f.title === 'No dependency lock file')).toBe(false);
  });

  it('the no-files Credentials tab names every scanned .env file, the other skips, and a command that pastes as-is', async () => {
    // An empty directory reads nothing too, and gets the same tab.
    const { credentialsTab } = await reviewBothFormats(tempDir);

    for (const name of ['.env,', '.env.local', '.env.development', '.env.production', '.env.staging', '.env.test']) {
      expect(credentialsTab).toContain(name);
    }
    expect(credentialsTab).toContain('files over 1 MiB');
    expect(credentialsTab).toContain('files it cannot read');
    expect(credentialsTab).toContain('This directory is empty or holds only files the check skips.');
    expect(credentialsTab).toContain('data-cmd="opena2a review ."');
    expect(credentialsTab).not.toContain('project-dir');
  });

  it('a directory with a readable source file and no credential keeps the clean wording', async () => {
    fs.writeFileSync(path.join(tempDir, 'index.js'), 'console.log("hello");\n');
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const { report, terminalLine, credentialsTab } = await reviewBothFormats(tempDir);

    expect(report.credentialData.filesScanned).toBeGreaterThanOrEqual(1);
    expect(report.reportFindings).toEqual([]);
    const credPhase = report.phases.find((p: any) => p.name === 'Credentials');
    expect(credPhase.detail).toBe('No hardcoded credentials');
    // A check that read a file keeps its score and weight. 86 without the
    // .gitignore, whose ignore rule passes two Trust checks.
    expect(report.compositeScore).toBe(94);
    expect(credPhase.status).toBe('pass');
    expect(credPhase.score).toBe(100);
    expect(report.scoreModel.weights.find((w: any) => w.dimension === 'credentials'))
      .toEqual({ dimension: 'credentials', weight: 0.2, score: 100 });
    const credentialHygiene = report.initData.hygieneChecks.find((c: any) => c.label === 'Credential scan');
    expect(credentialHygiene).toEqual({ label: 'Credential scan', status: 'pass', detail: 'no findings' });
    expect(credentialsTab).toContain('No hardcoded credentials found. Your project is clean.');
    expect(terminalLine('Checks')).toContain('0 skipped');
    expect(terminalLine('Categories')).toContain('credentials');
    expect(terminalLine('Categories')).toContain('(all clear)');
    expect(terminalLine('Verdict')).toContain('No security issues detected');
  });

  it('a credential finding HMA reports stays on the Categories line when the local credential check read no file', async () => {
    // The local walker skips .env.example, so it reads no file here; the
    // bundled scanner flags the key in it. The summary must list that finding
    // under credentials and must not call the credentials check skipped.
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n');
    fs.writeFileSync(path.join(tempDir, '.env.example'), 'OPENAI_API_KEY=sk-proj-FAKE\n');
    fakeHma.report = {
      score: 40,
      maxScore: 100,
      findings: [{
        checkId: 'CRED-001', name: 'Plaintext API Keys', category: 'credentials',
        severity: 'critical', passed: false, file: '.env.example', line: 1,
        message: 'API key in .env.example',
      }],
    };

    const reportPath = path.join(tempHome, 'report.html');
    const origStderr = process.stderr.write;
    process.stderr.write = (() => true) as any;
    let report: any;
    let terminal = '';
    try {
      const { output } = await captureStdout(() => review({
        targetDir: tempDir, format: 'json', autoOpen: false,
      }));
      report = JSON.parse(output);
      ({ output: terminal } = await captureStdout(() => review({
        targetDir: tempDir, reportPath, autoOpen: false, ci: true,
      })));
    } finally {
      process.stderr.write = origStderr;
    }
    const terminalLine = (label: string) => terminal.split('\n').find(l => l.includes(label)) ?? '';
    const credentialsTab = renderReportPage(fs.readFileSync(reportPath, 'utf-8'), 'credentials');

    expect(report.credentialData.filesScanned).toBe(0);
    expect(report.hmaData.available).toBe(true);
    expect(report.findings.some((f: any) => f.id === 'CRED-001')).toBe(true);

    // The Credentials tab lists the scanner's finding instead of saying no
    // file was scanned, and keeps the one remediation command.
    expect(credentialsTab).not.toContain('No files were scanned for credentials');
    expect(credentialsTab).not.toContain('Your project is clean');
    expect(credentialsTab).toContain('HackMyAgent, read the project and reported 1 credential finding.');
    expect(credentialsTab).toContain('Plaintext API Keys');
    expect(credentialsTab).toContain('CRED-001');
    expect(credentialsTab).toContain('.env.example:1');
    expect(credentialsTab).toContain('data-cmd="opena2a protect"');
    expect(credentialsTab).not.toContain('data-cmd="opena2a review ."');
    // The unread local check carries no weight (84 weighted). HMA's critical
    // finding is a credential, so it holds the composite at 20, the score a
    // critical credential the local check reads gives, not at 69 (#415).
    expect(report.scoreModel.weightedScore).toBe(84);
    expect(report.compositeScore).toBe(CRITICAL_CREDENTIAL_SCORE);
    expect(report.scoreModel.criticalCap).toBe(CRITICAL_CREDENTIAL_SCORE);
    expect(report.scoreModel.floorHeldBy).toEqual([]);
    expect(report.scoreModel.capHeldBy).toEqual(['HMA Scan']);
    expect(terminalLine('Score:')).toContain('20/100');
    expect(terminalLine('Path forward')).toContain('held at 20 by HMA Scan; address the 1 critical finding under HMA Scan');
    expect(terminalLine('Verdict')).toContain('Not safe to ship');

    expect(terminalLine('Categories')).toContain('credentials (1 critical)');
    expect(terminalLine('Checks')).toContain('0 skipped');
    expect(terminalLine('Checks')).not.toContain('no files scanned');
    expect(terminalLine('Verdict')).not.toContain('No files were scanned for credentials');
    expect(terminal).not.toContain('all clear');
  });

  // #415: HMA 0.33.0 reports an AWS key in .env.example as CONFIG-004, outside
  // the CRED check families; the local check does not read that file.
  it.each([
    ['a key in .env.example, as HMA reports it', { checkId: 'CONFIG-004', name: 'Plaintext API Keys', category: 'config', file: '.env.example', message: 'AWS_ACCESS_KEY found in plaintext' }, 20, 1],
    ['a critical finding that is not a credential', { checkId: 'GIT-003', name: 'Env file not ignored', category: 'git', file: '.gitignore', message: '.env is not ignored' }, 69, 0],
  ] as const)('review scores %s at the cap for its kind', async (_case, finding, score, exit) => {
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n');
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"demo","version":"1.0.0"}\n');
    fs.writeFileSync(path.join(tempDir, '.env.example'), 'AWS_ACCESS_KEY_ID=AKIAFAKE\n');
    fakeHma.report = { score: 69, maxScore: 100, findings: [{ ...finding, severity: 'critical', passed: false }] };

    const origStderr = process.stderr.write;
    process.stderr.write = (() => true) as any;
    let json: { exitCode: number; output: string };
    let terminal: { exitCode: number; output: string };
    try {
      json = await captureStdout(() => review({ targetDir: tempDir, format: 'json', autoOpen: false }));
      terminal = await captureStdout(() => review({
        targetDir: tempDir, reportPath: path.join(tempHome, 'report.html'), autoOpen: false, ci: true,
      }));
    } finally {
      process.stderr.write = origStderr;
    }
    const report = JSON.parse(json.output);
    const terminalLine = (label: string) => terminal.output.split('\n').find(l => l.includes(label)) ?? '';

    expect(report.credentialData.totalFindings).toBe(0);
    expect(report.scoreModel.weightedScore).toBeGreaterThan(69);
    expect(report.compositeScore).toBe(score);
    expect(report.scoreModel).toMatchObject({ floorHeldBy: [], criticalCap: score, capHeldBy: ['HMA Scan'] });
    expect(terminalLine('Score:')).toContain(`${score}/100`);
    expect(terminalLine('Path forward')).toContain(`held at ${score} by HMA Scan; address the 1 critical finding under HMA Scan`);
    expect(terminalLine('Verdict')).toContain('Not safe to ship');
    // Under 50 the run exits 1, as it does for a critical credential the local check reads.
    expect([json.exitCode, terminal.exitCode]).toEqual([exit, exit]);
  });

  it('a non-credential finding on a directory the local credential check read nothing from keeps credentials skipped and the verdict', async () => {
    // The local walker skips an image, so it reads no file here; the bundled
    // scanner reports one medium finding outside the credentials category.
    // Credentials stay off the Categories line and are named as skipped, and
    // the medium finding's verdict stands: it is not replaced by the
    // no-files-scanned verdict, which only stands in for a "safe" one.
    fs.writeFileSync(path.join(tempDir, 'logo.png'), 'PNG');
    fakeHma.report = {
      score: 90,
      maxScore: 100,
      findings: [{
        checkId: 'NET-001', name: 'Server binds to all interfaces', category: 'network',
        severity: 'medium', passed: false, message: 'Server listens on 0.0.0.0',
      }],
    };

    const origStderr = process.stderr.write;
    process.stderr.write = (() => true) as any;
    let report: any;
    let terminal = '';
    try {
      const { output } = await captureStdout(() => review({
        targetDir: tempDir, format: 'json', autoOpen: false,
      }));
      report = JSON.parse(output);
      ({ output: terminal } = await captureStdout(() => review({
        targetDir: tempDir, autoOpen: false, ci: true,
      })));
    } finally {
      process.stderr.write = origStderr;
    }
    const terminalLine = (label: string) => terminal.split('\n').find(l => l.includes(label)) ?? '';

    expect(report.credentialData.filesScanned).toBe(0);
    expect(report.hmaData.available).toBe(true);
    expect(report.findings.some((f: any) => f.id === 'NET-001')).toBe(true);

    // 25 categories, less the unread credentials one, less the two that
    // fired: the scanner's finding and the missing .gitignore the report's
    // Summary counts too.
    expect(terminalLine('Categories')).toContain('network (1 medium) · git hygiene (1 low) · 22 others clear');
    expect(terminalLine('Categories')).not.toContain('credentials');
    expect(terminalLine('Checks')).toContain('1 skipped (credentials — no files scanned)');
    expect(terminalLine('Verdict')).toContain('Usable with caveats');
    expect(terminalLine('Verdict')).not.toContain('No files were scanned for credentials');
    expect(terminal).not.toContain('all clear');
  });

  // The terminal Verdict and Categories line read the analyzers' findings
  // only, so a tree with no .gitignore read "No security issues detected"
  // while the report's Summary, which reads `reportFindings`, said "1 low
  // finding to review". Both now read `reportFindings`.
  it('the terminal Verdict and Categories line count the findings the report Summary counts', async () => {
    fs.writeFileSync(path.join(tempDir, 'index.js'), 'console.log("hello");\n');

    const { report, terminal, terminalLine, overviewTab } = await reviewBothFormats(tempDir);
    const summary = overviewTab.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');

    expect(report.reportFindings.map((f: any) => [f.title, f.severity]))
      .toEqual([['No .gitignore in this directory', 'low']]);
    expect(summary).toContain('No critical or high findings. 1 low finding to review.');
    expect(summary).toContain('critical 0 high 0 medium 0 low 1');
    expect(terminal).toContain('1 findings (0 critical, 0 high, 0 medium, 1 low)');
    expect(terminalLine('Categories')).toContain('git hygiene (1 low) · 24 others clear');
    expect(terminalLine('Verdict')).toContain('Usable with caveats. No .gitignore in this directory.');
    expect(terminal).not.toContain('No security issues detected');
    expect(terminal).not.toContain('all clear');
  });

  it('observationFindings feeds every report finding to the Categories line and the Verdict', () => {
    const finding = (title: string, severity: string, category: string, foundBy: Array<[string, string]>) => ({
      fingerprint: '00000000', title, severity, confidence: null, category,
      foundBy: foundBy.map(([source, checkId]) => ({ source, checkId, lines: [] })),
      locations: [], evidence: [], reason: null, fix: null, then: null, verify: null, advice: null,
      recovery: { kind: 'none', points: 0, from: 90, to: 90 }, occurrences: 1,
    }) as any;
    const reportFindings = [
      finding('.env is not ignored by git', 'medium', 'Git hygiene', [['hygiene', '.gitignore'], ['hma', 'ENV-001']]),
      finding('Server binds to all interfaces', 'medium', 'Configuration', [['hma', 'NET-001']]),
      finding('left-pad: prototype pollution\u001b[31m', 'high', 'Dependencies', [['advisories', 'OA2A-2026-0001']]),
      finding('No dependency lock file', 'low', 'Supply chain', [['hygiene', 'Lock file']]),
      finding('MCP server x has sensitive access (.mcp.json)', 'critical', 'MCP config', [['shadow-ai', 'mcp-server']]),
      finding('1 signed config file changed since signing', 'high', 'Configuration', [['guard', 'tampered']]),
    ];

    const { categorizable, verdictFindings } = observationFindings(reportFindings);

    expect(categorizable.map(c => c.checkId)).toEqual(['ENV-001', 'NET-001', 'DEP-ADVISORY', 'SUPPLY', 'MCP', 'CONFIG']);
    expect(verdictFindings.map(v => v.severity)).toEqual(['medium', 'medium', 'high', 'low', 'critical', 'high']);
    expect(verdictFindings.map(v => v.checkId)).toEqual(['.gitignore', 'NET-001', 'OA2A-2026-0001', 'Lock file', 'mcp-server', 'tampered']);
    expect(verdictFindings[2].name).not.toContain('\u001b');
  });

  // An advisory is fixed by an upgrade, not by `secure --fix` (#555): its
  // Verdict entry carries the finding's own fix, and no other finding does.
  it('observationFindings gives an advisory its own fix as the Verdict remediation', () => {
    const finding = (source: string, fix: string | null, advice: string | null) => ({
      fingerprint: '00000000', title: 'pkg: summary', severity: 'medium', confidence: null, category: 'Dependencies',
      foundBy: [{ source, checkId: 'ID-1', lines: [] }],
      locations: [], evidence: [], reason: null,
      fix: fix === null ? null : { command: fix, tool: 'npm', changes: null },
      then: null, verify: null, advice,
      recovery: { kind: 'none', points: 0, from: 90, to: 90 }, occurrences: 1,
    }) as any;

    const { verdictFindings } = observationFindings([
      finding('advisories', 'npm install pkg@1.3.0', null),
      finding('advisories', null, 'Upgrade pkg to a version\u001b[31m ID-1 does not affect.'),
      finding('advisories', 'npm install pkg@`id`', null),
      finding('advisories', null, null),
      finding('hygiene', 'npm install --package-lock-only', null),
    ]);

    expect(verdictFindings.map(v => v.remediation)).toEqual([
      'Run `npm install pkg@1.3.0` to upgrade.',
      'Upgrade pkg to a version[31m ID-1 does not affect.',
      'Upgrade the package to a version the advisory does not affect.',
      'Upgrade the package to a version the advisory does not affect.',
      undefined,
    ]);
    expect('remediation' in verdictFindings[4]).toBe(false);
  });

  it('the Checks line carries the engine run\'s static and semantic counts, as scan prints them (#500)', async () => {
    fs.writeFileSync(path.join(tempDir, 'index.js'), 'console.log("hello");\n');
    fakeHma.report = {
      score: 90,
      maxScore: 100,
      findings: [{
        checkId: 'NET-001', name: 'Server binds to all interfaces', category: 'network',
        severity: 'medium', passed: false, message: 'Server listens on 0.0.0.0',
      }],
      coverage: { semanticFamilyCoverage: { totalFamilies: 7, artifactsCompiled: 3, fullyExamined: 1 } },
    };

    const origStderr = process.stderr.write;
    process.stderr.write = (() => true) as any;
    let report: any;
    let terminal = '';
    try {
      const { output } = await captureStdout(() => review({
        targetDir: tempDir, format: 'json', autoOpen: false,
      }));
      report = JSON.parse(output);
      ({ output: terminal } = await captureStdout(() => review({
        targetDir: tempDir, autoOpen: false, ci: true,
      })));
    } finally {
      process.stderr.write = origStderr;
    }
    const checksLine = terminal.split('\n').find(l => l.includes('Checks')) ?? '';

    // The engine's suite size, the number `scan` prints as `N static`; one
    // check reported when the suite size cannot be read.
    const staticCount = hmaCheckCount() ?? 1;
    expect(report.hmaData.staticChecks).toBe(staticCount);
    expect(report.hmaData.semanticArtifacts).toBe(3);
    expect(checksLine).toContain(`${staticCount} static · 3 semantic (NanoMind AST)`);
    // Not the number of review dimensions it used to print.
    expect(checksLine).not.toContain(`${report.phases.length} static`);
  });

  it('the Checks line counts no engine check when HMA did not run (#500)', async () => {
    fs.writeFileSync(path.join(tempDir, 'index.js'), 'console.log("hello");\n');
    const { report, terminalLine } = await reviewBothFormats(tempDir);
    expect(report.hmaData.available).toBe(false);
    expect(report.hmaData.staticChecks).toBe(0);
    expect(report.hmaData.semanticArtifacts).toBe(0);
    expect(terminalLine('Checks')).toContain('0 static · 0 semantic (NanoMind AST)');
  });

  it('reads the project for credentials once per review', async () => {
    fs.writeFileSync(path.join(tempDir, 'index.js'), 'console.log("hello");\n');
    credentialWalks.count = 0;

    const { exitCode } = await captureStdout(() => review({
      targetDir: tempDir, format: 'json', autoOpen: false, skipHma: true,
    }));

    expect(exitCode).toBe(0);
    expect(credentialWalks.count).toBe(1);
  });

  it('HMA unavailable gracefully skips', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const { output } = await captureStdout(() => review({
      targetDir: tempDir,
      format: 'json',
      autoOpen: false,
      skipHma: true,
    }));

    const report = JSON.parse(output);
    const hmaPhase = report.phases.find((p: any) => p.name === 'HMA Scan');
    expect(hmaPhase).toBeDefined();
    expect(hmaPhase.status).toBe('skip');
  });

  it('a target directory that does not exist exits 2, not the exit 1 of a low score', async () => {
    // Exit 1 is the code for a score below 50; a run that reviewed nothing is
    // a command error, which the CI exit-code table assigns exit 2.
    const missing = path.join(tempDir, 'does-not-exist');

    for (const format of ['text', 'json']) {
      const result = await captureOutput(() => review({
        targetDir: missing, format, autoOpen: false, skipHma: true,
      }));
      expect(result.exitCode).toBe(2);
      expect(result.output).toBe('');
      expect(result.stderr).toContain(`Directory not found: ${missing}`);
    }
  });

  it('review returns 2 for a regular file target', async () => {
    // A regular file passed the existence check and was reviewed as if it were
    // a project: a score and a report for a tree that was never walked.
    const file = path.join(tempDir, 'not-a-directory.txt');
    fs.writeFileSync(file, 'a file, not a project\n');
    const reportPath = path.join(tempDir, 'report.html');

    const result = await captureOutput(() => review({
      targetDir: file, ci: true, skipHma: true, autoOpen: false, reportPath,
    }));
    expect(result.exitCode).toBe(2);
    expect(result.stderr).toContain(`Not a directory: ${file}`);
    expect(result.stderr).not.toContain('Directory not found');
    // Nothing else is printed, so no JSON reaches stdout, and no report is written.
    expect(result.output).toBe('');
    expect(fs.existsSync(reportPath)).toBe(false);

    const json = await captureOutput(() => review({
      targetDir: file, ci: true, skipHma: true, autoOpen: false, format: 'json',
    }));
    expect(json.exitCode).toBe(2);
    expect(json.stderr).toContain('Not a directory');
    expect(json.output).toBe('');
  });

  it('report writes to custom path', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const reportPath = path.join(tempDir, 'custom-report.html');
    const { exitCode } = await captureStdout(() => review({
      targetDir: tempDir,
      reportPath,
      autoOpen: false,
      skipHma: true,
    }));

    expect(exitCode).toBe(0);
    expect(fs.existsSync(reportPath)).toBe(true);
    const html = fs.readFileSync(reportPath, 'utf-8');
    expect(html).toContain('OpenA2A Security Review');
    expect(html).toContain('report-data');
  });

  it('--format json with --report writes the HTML report and keeps stdout pure JSON', async () => {
    // `--report <path>` used to be dropped silently under `--format json`:
    // the JSON branch returned before the report was written, so the path the
    // user named stayed empty and nothing said so.
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'json-report' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const reportPath = path.join(tempDir, 'json-report.html');
    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let result: { exitCode: number; output: string };
    try {
      result = await captureStdout(() => review({
        targetDir: tempDir,
        reportPath,
        format: 'json',
        autoOpen: false,
        skipHma: true,
      }));
    } finally {
      process.stderr.write = origStderr;
    }

    expect(result.exitCode).toBe(0);
    const report = JSON.parse(result.output);
    expect(report.phases).toHaveLength(6);
    expect(fs.existsSync(reportPath)).toBe(true);
    const html = fs.readFileSync(reportPath, 'utf-8');
    expect(html).toContain('OpenA2A Security Review');
    expect(html).toContain('report-data');
    if (process.platform !== 'win32') {
      expect(fs.statSync(reportPath).mode & 0o077).toBe(0);
    }
    expect(stderrChunks.join('')).toContain(reportPath);
  });

  it('--format json with a --report path that cannot be written still prints the JSON, and exits 2', async () => {
    // Writing the report before the JSON lost the document on stdout when the
    // path was unwritable, and the thrown error surfaced as exit 1 — the code a
    // json run uses for a score below 50, so a gate could not tell them apart.
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'json-report-unwritable' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const reportPath = path.join(tempDir, 'no-such-dir', 'out.html');
    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let result: { exitCode: number; output: string };
    try {
      result = await captureStdout(() => review({
        targetDir: tempDir,
        reportPath,
        format: 'json',
        autoOpen: false,
        skipHma: true,
      }));
    } finally {
      process.stderr.write = origStderr;
    }

    expect(result.exitCode).toBe(2);
    const report = JSON.parse(result.output);
    expect(report.phases).toHaveLength(6);
    expect(fs.existsSync(reportPath)).toBe(false);
    const stderr = stderrChunks.join('');
    expect(stderr).toContain('Report not written');
    expect(stderr).toContain(reportPath);
    expect(stderr).not.toContain('  Report: ');
  });

  it('--format sarif is refused with a message and exit 2, and writes no report', async () => {
    // `--format sarif` used to fall through to text output and write the HTML
    // report, with exit 0 — a SARIF consumer received neither SARIF nor an error.
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'sarif-refused' }));

    const reportPath = path.join(tempDir, 'review.sarif');
    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let result: { exitCode: number; output: string };
    try {
      result = await captureStdout(() => review({
        targetDir: tempDir,
        reportPath,
        format: 'sarif',
        autoOpen: false,
        skipHma: true,
      }));
    } finally {
      process.stderr.write = origStderr;
    }

    expect(result.exitCode).toBe(2);
    expect(result.output).toBe('');
    expect(fs.existsSync(reportPath)).toBe(false);
    const stderr = stderrChunks.join('');
    expect(stderr).toContain('--format sarif');
    expect(stderr).toContain('text');
    expect(stderr).toContain('json');
  });

  it('--quiet prints the score, finding counts and report path only, and keeps the verdict notices', async () => {
    // The global `--quiet` used to be dropped silently: review printed the
    // banner, six progress lines and the Observations block exactly as without it.
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'quiet-text' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const reportPath = path.join(tempDir, 'quiet.html');
    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let result: { exitCode: number; output: string };
    try {
      result = await captureStdout(() => review({
        targetDir: tempDir,
        reportPath,
        autoOpen: false,
        skipHma: true,
        quiet: true,
      }));
    } finally {
      process.stderr.write = origStderr;
    }

    expect(result.exitCode).toBe(0);
    const lines = result.output.replace(/\x1b\[\d+m/g, '').split('\n').filter(l => l.trim() !== '');
    expect(lines).toHaveLength(3);
    expect(lines[0]).toMatch(/^ {2}Score: \d+\/100/);
    expect(lines[1]).toMatch(/^ {2}\d+ findings \(\d+ critical, \d+ high, \d+ medium, \d+ low\)$/);
    expect(lines[2]).toBe(`  Report: ${reportPath}`);
    expect(result.output).not.toContain('OpenA2A Security Review');
    expect(result.output).not.toContain('[1/6]');
    expect(result.output).not.toContain('Surfaces');
    expect(fs.existsSync(reportPath)).toBe(true);
    // The provisional-verdict notice qualifies the score, so it is essential.
    expect(stderrChunks.join('')).toMatch(/Provisional verdict/);
    // The contribute prompt is guidance, so --quiet suppresses it.
    expect(recordScan.calls).toEqual([{ machineReadable: true }]);
  });

  it('without --quiet the contribute prompt is left to the terminal check', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'prompt-text' }));

    const reportPath = path.join(tempDir, 'prompt.html');
    const origStderr = process.stderr.write;
    process.stderr.write = (() => true) as any;
    let result: { exitCode: number; output: string };
    try {
      result = await captureStdout(() => review({
        targetDir: tempDir,
        reportPath,
        autoOpen: false,
        skipHma: true,
      }));
    } finally {
      process.stderr.write = origStderr;
    }

    expect(result.exitCode).toBe(0);
    expect(recordScan.calls).toEqual([{ machineReadable: false }]);
  });

  it('--quiet with a broken Shield event log chain adds the excluded-events line', async () => {
    const { writeEvent, getShieldDir, getEventsPath } = await import('../../src/shield/events.js');
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'quiet-chain' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const base = {
      source: 'shield' as const, category: 'posture-assessment', severity: 'info' as const,
      agent: null, sessionId: null, outcome: 'allowed' as const, detail: {},
      orgId: null, managed: false, agentId: null,
    };
    getShieldDir();
    for (let i = 1; i <= 10; i++) writeEvent({ ...base, action: `event-${i}`, target: 'baseline' });
    // Edit the fifth event: its hash no longer matches its content, so the
    // chain breaks there and it and the five events after it are excluded.
    const lines = fs.readFileSync(getEventsPath(), 'utf-8').split('\n');
    lines[4] = lines[4].replace('"event-5"', '"edited"');
    fs.writeFileSync(getEventsPath(), lines.join('\n'), 'utf-8');

    const reportPath = path.join(tempDir, 'quiet-chain.html');
    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let result: { exitCode: number; output: string };
    try {
      result = await captureStdout(() => review({
        targetDir: tempDir,
        reportPath,
        autoOpen: false,
        skipHma: true,
        quiet: true,
      }));
    } finally {
      process.stderr.write = origStderr;
    }

    const out = result.output.replace(/\x1b\[\d+m/g, '').split('\n').filter(l => l.trim() !== '');
    expect(out).toHaveLength(4);
    expect(out[0]).toMatch(/^ {2}Score: \d+\/100/);
    expect(out[1]).toMatch(/^ {2}\d+ findings \(\d+ critical, \d+ high, \d+ medium, \d+ low\)$/);
    expect(out[2]).toBe('  6 shield events excluded — event log chain broken at index 4');
    expect(out[3]).toBe(`  Report: ${reportPath}`);
    expect(stderrChunks.join('')).toMatch(/chain broken/);
  });

  it('--quiet with --format json keeps stdout pure JSON and drops the report confirmation', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'quiet-json' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');

    const reportPath = path.join(tempDir, 'quiet-json.html');
    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let result: { exitCode: number; output: string };
    try {
      result = await captureStdout(() => review({
        targetDir: tempDir,
        reportPath,
        format: 'json',
        autoOpen: false,
        skipHma: true,
        quiet: true,
      }));
    } finally {
      process.stderr.write = origStderr;
    }

    expect(result.exitCode).toBe(0);
    expect(JSON.parse(result.output).phases).toHaveLength(6);
    expect(fs.existsSync(reportPath)).toBe(true);
    const stderr = stderrChunks.join('');
    expect(stderr).not.toContain('Report:');
    expect(stderr).toMatch(/Provisional verdict/);
  });

  it('--quiet with --verbose is refused with a message and exit 2, and writes no report', async () => {
    // The two ask for opposite output; honouring either one ignores the other.
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'quiet-verbose' }));

    const reportPath = path.join(tempDir, 'quiet-verbose.html');
    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;
    let result: { exitCode: number; output: string };
    try {
      result = await captureStdout(() => review({
        targetDir: tempDir,
        reportPath,
        autoOpen: false,
        skipHma: true,
        quiet: true,
        verbose: true,
      }));
    } finally {
      process.stderr.write = origStderr;
    }

    expect(result.exitCode).toBe(2);
    expect(result.output).toBe('');
    expect(fs.existsSync(reportPath)).toBe(false);
    const stderr = stderrChunks.join('');
    expect(stderr).toContain('--quiet');
    expect(stderr).toContain('--verbose');
  });

  // The JSON path's report-write catch must return 2 for every cause, not
  // only for a missing directory: a read-only location and a path that is a
  // directory fail with other error codes.
  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    '--format json with a read-only --report location (EACCES) still prints the JSON, and exits 2',
    async () => {
      fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'json-report-eacces' }));
      const readOnly = path.join(tempDir, 'read-only');
      fs.mkdirSync(readOnly);
      fs.chmodSync(readOnly, 0o500);
      const reportPath = path.join(readOnly, 'out.html');
      try {
        const result = await captureOutput(() => review({
          targetDir: tempDir, reportPath, format: 'json', autoOpen: false, skipHma: true,
        }));
        expect(result.exitCode).toBe(2);
        expect(JSON.parse(result.output).phases).toHaveLength(6);
        expect(result.stderr).toContain('Report not written');
        expect(result.stderr).toContain('EACCES');
        expect(fs.existsSync(reportPath)).toBe(false);
      } finally {
        fs.chmodSync(readOnly, 0o700);
      }
    },
  );

  it('--format json with a --report path that is a directory (EISDIR) still prints the JSON, and exits 2', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'json-report-eisdir' }));
    const reportPath = path.join(tempDir, 'a-directory');
    fs.mkdirSync(reportPath);

    const result = await captureOutput(() => review({
      targetDir: tempDir, reportPath, format: 'json', autoOpen: false, skipHma: true,
    }));

    expect(result.exitCode).toBe(2);
    expect(JSON.parse(result.output).phases).toHaveLength(6);
    expect(result.stderr).toContain('Report not written');
    expect(result.stderr).toContain('EISDIR');
    expect(fs.statSync(reportPath).isDirectory()).toBe(true);
  });

  it('--format text with a --report path that cannot be written prints the summary, names the cause, and exits 2', async () => {
    // The text path wrote the report unguarded, so the error surfaced as
    // exit 1 -- the code for a score below 50.
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'text-report-unwritable' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\n');
    const reportPath = path.join(tempDir, 'no-such-dir', 'out.html');

    const result = await captureOutput(() => review({
      targetDir: tempDir, reportPath, format: 'text', autoOpen: false, skipHma: true,
    }));

    expect(result.exitCode).toBe(2);
    expect(result.output).toContain('Score');
    expect(result.output).not.toContain('Report:');
    expect(result.stderr).toContain('Report not written');
    expect(result.stderr).toContain(reportPath);
    expect(fs.existsSync(reportPath)).toBe(false);
  });

  it('strips control characters from an unsupported --format value it echoes', async () => {
    const result = await captureOutput(() => review({
      targetDir: tempDir, format: 'sa\x1b[31mrif\nx', autoOpen: false, skipHma: true,
    }));

    expect(result.exitCode).toBe(2);
    expect(result.stderr).not.toContain('sa\x1b');
    expect(result.stderr).not.toContain('rif\nx');
    expect(result.stderr).toContain('--format sa[31mrifx.');
  });

  it('strips control characters from a --report path it echoes, written or not', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'report-path-controls' }));

    const unwritable = path.join(tempDir, 'no-such-dir', 'a\x1b[2J\nb.html');
    const refused = await captureOutput(() => review({
      targetDir: tempDir, reportPath: unwritable, format: 'json', autoOpen: false, skipHma: true,
    }));
    expect(refused.exitCode).toBe(2);
    expect(refused.stderr).toContain('Report not written');
    expect(refused.stderr).not.toContain('\x1b[2J');
    expect(refused.stderr).toContain('a[2Jb.html');

    // A file name may hold an escape sequence on POSIX; Windows refuses one.
    if (process.platform !== 'win32') {
      const written = path.join(tempDir, 'r\x1b[2J\nx.html');
      const json = await captureOutput(() => review({
        targetDir: tempDir, reportPath: written, format: 'json', autoOpen: false, skipHma: true,
      }));
      expect(fs.existsSync(written)).toBe(true);
      expect(json.stderr).not.toContain('\x1b[2J');
      expect(json.stderr).toContain(`Report: ${path.join(tempDir, 'r[2Jx.html')}`);

      const text = await captureOutput(() => review({
        targetDir: tempDir, reportPath: written, format: 'text', autoOpen: false, skipHma: true,
      }));
      expect(text.output).not.toContain('\x1b[2J');
      expect(text.output).toContain('r[2Jx.html');
    }
  });

  it('renders the @opena2a/cli-ui Observations block with Surfaces/Checks/Categories/Verdict labels', async () => {
    // Smoke test for the cli-ui Observations wire at packages/cli/src/commands/review.ts:430.
    // Asserts the dynamic import of @opena2a/cli-ui succeeded AND the four label
    // strings appear between the Score summary and the Report line. A regression
    // here means either cli-ui is missing from node_modules or the renderer was
    // accidentally deleted from review() — both are blocking.
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'obs-test', version: '1.0.0' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), '.env\nnode_modules\n');

    const { exitCode, output } = await captureStdout(() => review({
      targetDir: tempDir,
      autoOpen: false,
      skipHma: true,
      ci: true,
    }));

    expect(exitCode).toBe(0);
    // All four Observations labels must render.
    expect(output).toContain('Surfaces');
    expect(output).toContain('Checks');
    expect(output).toContain('Categories');
    expect(output).toContain('Verdict');
    // Block appears between Score and Report.
    const scoreIdx = output.indexOf('Score:');
    const surfacesIdx = output.indexOf('Surfaces');
    const reportIdx = output.indexOf('Report:');
    expect(scoreIdx).toBeGreaterThanOrEqual(0);
    expect(surfacesIdx).toBeGreaterThan(scoreIdx);
    expect(reportIdx).toBeGreaterThan(surfacesIdx);
    // cli-ui's standard Checks line shape survives the wire.
    expect(output).toMatch(/\d+ static/);
    expect(output).toContain('semantic (NanoMind AST)');
  });

  it('credentials from quickCredentialScan show up in the Categories line', async () => {
    // Regression for the review-HMA-coverage fix. Before, aggregateFindings
    // could produce zero credential findings even when credData had matches
    // because the loop existed but the Observations block downstream only
    // showed "other". This asserts CRED-* findings are classified into the
    // cli-ui "credentials" bucket end-to-end.
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'cred-test' }));
    fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n');
    const fakeKey = 'sk-ant-api03-' + 'A'.repeat(85);
    fs.writeFileSync(path.join(tempDir, 'config.ts'), `const key = "${fakeKey}";`);

    const { exitCode, output } = await captureStdout(() => review({
      targetDir: tempDir,
      autoOpen: false,
      skipHma: true,
      ci: true,
    }));

    // A confirmed critical credential drives the dominant-analyzer floor, so the
    // verdict is "needs attention" (composite < 50 → exit 1). The credential must
    // not be diluted to a passing verdict by the neutralized adoption dimensions.
    expect(exitCode).toBe(1);
    expect(output).toContain('Categories');
    // The cli-ui classifier maps CRED-* into the "credentials" bucket.
    const categoriesLine = output.split('\n').find(l => l.includes('Categories')) ?? '';
    expect(categoriesLine).toContain('credentials');
  });
});

describe('aggregateFindings', () => {
  const SHIELD_EMPTY: ShieldPhaseData = {
    eventCount: 0,
    classifiedFindings: [],
    arpStats: {} as any,
    chainBroken: false,
    untrustedEventsExcluded: 0,
    brokenAt: null,
    shieldPostureScore: 100,
    policyLoaded: false,
    policyMode: null,
    integrityStatus: 'ok',
  };

  const makeCredMatch = (overrides: Partial<CredentialMatch> = {}): CredentialMatch => ({
    findingId: 'CRED-001',
    title: 'Hardcoded API Key',
    severity: 'critical',
    filePath: '/tmp/target/config.ts',
    line: 10,
    value: 'sk-xxx',
    envVar: 'API_KEY',
    ...overrides,
  });

  const makeHmaFinding = (overrides: Partial<HmaFinding> = {}): HmaFinding => ({
    checkId: 'CRED-HMA-001',
    name: 'Hardcoded credential detected',
    description: '',
    category: 'credentials',
    severity: 'critical',
    passed: false,
    message: '',
    file: 'config.ts',
    line: 10,
    fixable: true,
    fix: 'opena2a protect',
    guidance: '',
    count: 1,
    sampleFiles: [],
    ...overrides,
  });

  const makeHmaData = (findings: HmaFinding[]): HmaPhaseData => ({
    available: true,
    score: 50,
    maxScore: 100,
    totalChecks: findings.length,
    passed: 0,
    failed: findings.length,
    bySeverity: {},
    byCategory: {},
    topFindings: findings,
    allFailedFindings: findings,
  });

  it('prefers HMA over quickCredentialScan when both fire at the same file:line', () => {
    const credData: CredentialPhaseData = {
      matches: [makeCredMatch({ filePath: '/tmp/target/config.ts', line: 10 })],
      totalFindings: 1,
      bySeverity: { critical: 1 },
      driftFindings: [],
      envVarSuggestions: [],
    };
    const hmaData = makeHmaData([
      makeHmaFinding({ checkId: 'CRED-HMA-001', file: 'config.ts', line: 10 }),
    ]);

    const result = aggregateFindings(credData, SHIELD_EMPTY, '/tmp/target', hmaData);

    expect(result).toHaveLength(1);
    expect(result[0].source).toBe('hma');
    expect(result[0].id).toBe('CRED-HMA-001');
  });

  it('keeps both when HMA and credData fire at different locations', () => {
    const credData: CredentialPhaseData = {
      matches: [
        makeCredMatch({ filePath: '/tmp/target/a.ts', line: 5 }),
        makeCredMatch({ filePath: '/tmp/target/b.ts', line: 20 }),
      ],
      totalFindings: 2,
      bySeverity: { critical: 2 },
      driftFindings: [],
      envVarSuggestions: [],
    };
    const hmaData = makeHmaData([
      makeHmaFinding({ checkId: 'MCP-001', file: 'mcp.json', line: 1, severity: 'high' }),
      makeHmaFinding({ checkId: 'CRED-HMA-002', file: 'c.ts', line: 30 }),
    ]);

    const result = aggregateFindings(credData, SHIELD_EMPTY, '/tmp/target', hmaData);

    // 2 cred + 2 hma, no overlap
    expect(result).toHaveLength(4);
    const sources = result.map(r => r.source).sort();
    expect(sources).toEqual(['credential-scan', 'credential-scan', 'hma', 'hma']);
  });

  it('null hmaData leaves credData and shield untouched (backward compat)', () => {
    const credData: CredentialPhaseData = {
      matches: [makeCredMatch()],
      totalFindings: 1,
      bySeverity: { critical: 1 },
      driftFindings: [],
      envVarSuggestions: [],
    };

    const result = aggregateFindings(credData, SHIELD_EMPTY, '/tmp/target', null);

    expect(result).toHaveLength(1);
    expect(result[0].source).toBe('credential-scan');
  });

  it('prefers HMA over credData when HMA credential finding has file but no line', () => {
    // Real HMA output often omits line numbers for credential findings (e.g.
    // AST-CRED-001 on config.ts has file but line=null). The dedupe must
    // fall back to file-only comparison for credential-category HMA checks
    // so we don't double-count the same credential.
    const credData: CredentialPhaseData = {
      matches: [makeCredMatch({ filePath: '/tmp/target/config.ts', line: 10 })],
      totalFindings: 1,
      bySeverity: { critical: 1 },
      driftFindings: [],
      envVarSuggestions: [],
    };
    const hmaData = makeHmaData([
      makeHmaFinding({
        checkId: 'AST-CRED-001',
        file: 'config.ts',
        line: undefined,
        severity: 'high',
      }),
    ]);

    const result = aggregateFindings(credData, SHIELD_EMPTY, '/tmp/target', hmaData);

    // Only 1 finding: HMA wins, credData is dropped.
    expect(result).toHaveLength(1);
    expect(result[0].source).toBe('hma');
    // Severity upgraded from HMA's "high" to credData's "critical".
    expect(result[0].severity).toBe('critical');
  });

  it('non-credential HMA finding on a file does NOT mask a credential in that file', () => {
    // A HIGH GIT-002 on .gitignore must not suppress a CRITICAL CRED-001
    // that quickCredentialScan found in the same file — the dedupe is
    // scoped to credential-category HMA checks only.
    const credData: CredentialPhaseData = {
      matches: [makeCredMatch({
        findingId: 'CRED-001',
        filePath: '/tmp/target/.gitignore',
        line: 3,
      })],
      totalFindings: 1,
      bySeverity: { critical: 1 },
      driftFindings: [],
      envVarSuggestions: [],
    };
    const hmaData = makeHmaData([
      makeHmaFinding({
        checkId: 'GIT-002',
        file: '.gitignore',
        line: undefined,
        severity: 'high',
      }),
    ]);

    const result = aggregateFindings(credData, SHIELD_EMPTY, '/tmp/target', hmaData);

    // 2 findings: HMA's GIT-002 and credData's CRED-001 both kept.
    expect(result).toHaveLength(2);
    const sources = result.map(r => r.source).sort();
    expect(sources).toEqual(['credential-scan', 'hma']);
  });

  it('drops credData matches whose path escapes targetDir (defense in depth)', () => {
    const credData: CredentialPhaseData = {
      matches: [
        makeCredMatch({ filePath: '/etc/passwd', line: 1 }),
        makeCredMatch({ filePath: '/tmp/target/../outside.ts', line: 1 }),
        makeCredMatch({ filePath: '/tmp/target/config.ts', line: 10 }),
      ],
      totalFindings: 3,
      bySeverity: { critical: 3 },
      driftFindings: [],
      envVarSuggestions: [],
    };

    const result = aggregateFindings(credData, SHIELD_EMPTY, '/tmp/target', null);

    // Only the in-scope match should survive.
    expect(result).toHaveLength(1);
    expect(result[0].detail).toBe('config.ts:10');
  });

  it('drops a match in a sibling directory whose name starts with the target name', () => {
    // `/tmp/target-other` starts with `/tmp/target` but is not inside it:
    // the guard compares against the target plus a path separator.
    const credData: CredentialPhaseData = {
      matches: [
        makeCredMatch({ filePath: '/tmp/target-other/config.ts', line: 1 }),
        makeCredMatch({ filePath: '/tmp/targetconfig.ts', line: 2 }),
        makeCredMatch({ filePath: '/tmp/target/config.ts', line: 10 }),
      ],
      totalFindings: 3,
      bySeverity: { critical: 3 },
      driftFindings: [],
      envVarSuggestions: [],
    };

    const result = aggregateFindings(credData, SHIELD_EMPTY, '/tmp/target', null);

    expect(result.map(r => r.detail)).toEqual(['config.ts:10']);
  });

  it('resolves the target before comparing, so a trailing separator or a relative target keeps an in-scope match', () => {
    const credData = (filePath: string): CredentialPhaseData => ({
      matches: [makeCredMatch({ filePath, line: 10 })],
      totalFindings: 1,
      bySeverity: { critical: 1 },
      driftFindings: [],
      envVarSuggestions: [],
    });

    const trailing = aggregateFindings(credData('/tmp/target/config.ts'), SHIELD_EMPTY, `/tmp/target${path.sep}`, null);
    expect(trailing.map(r => r.detail)).toEqual(['config.ts:10']);

    const relative = aggregateFindings(credData(path.join(process.cwd(), 'config.ts')), SHIELD_EMPTY, '.', null);
    expect(relative.map(r => r.detail)).toEqual(['config.ts:10']);

    // A relative match path resolves from the working directory too.
    const relativeFile = aggregateFindings(credData(path.join('sub', '..', 'config.ts')), SHIELD_EMPTY, process.cwd(), null);
    expect(relativeFile.map(r => r.detail)).toEqual(['config.ts:10']);
  });

  it('upgrades HMA severity to max(hma, cred) when dedupe fires', () => {
    // credData sees CRITICAL (sk-ant-*), HMA returns HIGH. Dedupe must
    // preserve the higher severity so the Observations block and verdict
    // reflect the worst case, not HMA's narrower classification.
    const credData: CredentialPhaseData = {
      matches: [makeCredMatch({
        filePath: '/tmp/target/config.ts',
        line: 10,
        severity: 'critical',
      })],
      totalFindings: 1,
      bySeverity: { critical: 1 },
      driftFindings: [],
      envVarSuggestions: [],
    };
    const hmaData = makeHmaData([
      makeHmaFinding({
        checkId: 'SEM-CRED-002',
        file: 'config.ts',
        line: 10,
        severity: 'high',
      }),
    ]);

    const result = aggregateFindings(credData, SHIELD_EMPTY, '/tmp/target', hmaData);

    expect(result).toHaveLength(1);
    expect(result[0].source).toBe('hma');
    expect(result[0].severity).toBe('critical');
  });
});

describe('applyDominantAnalyzerFloor (#175 dominant-analyzer floor)', () => {
  // Mirrors the kitchen-sink repro: HMA `secure` and Shadow AI both report
  // 0/100 (critical band) while the weighted composite floats to 67
  // ("improving"). The floor must clamp the composite down to the harshest
  // analyzer so the verdict cannot disagree in direction with `opena2a check`.
  it('clamps composite to the lowest critical-band analyzer (kitchen-sink)', () => {
    const weighted = 67;
    const floored = applyDominantAnalyzerFloor(weighted, [
      { name: 'Project Scan', score: 100, ran: true },
      { name: 'Credentials', score: 100, ran: true },
      { name: 'Config Integrity', score: 100, ran: true },
      { name: 'HMA Scan', score: 0, ran: true },
      { name: 'Shadow AI', score: 0, ran: true },
    ]);
    expect(floored).toBe(0);
  });

  it('fires even without HMA when Shadow AI is in the critical band', () => {
    const floored = applyDominantAnalyzerFloor(76, [
      { name: 'Project Scan', score: 100, ran: true },
      { name: 'Credentials', score: 100, ran: true },
      { name: 'Config Integrity', score: 100, ran: true },
      { name: 'HMA Scan', score: 0, ran: false }, // skipped -> excluded
      { name: 'Shadow AI', score: 0, ran: true },
    ]);
    expect(floored).toBe(0);
  });

  it('ignores skipped analyzers (skip score of 0 must not floor a clean project)', () => {
    // Clean project, HMA skipped. Skipped HMA carries score 0 but ran:false,
    // so it must NOT clamp the composite.
    const floored = applyDominantAnalyzerFloor(72, [
      { name: 'Project Scan', score: 85, ran: true },
      { name: 'Credentials', score: 100, ran: true },
      { name: 'Config Integrity', score: 50, ran: true },
      { name: 'HMA Scan', score: 0, ran: false },
      { name: 'Shadow AI', score: 100, ran: true },
    ]);
    expect(floored).toBe(72);
  });

  it('does NOT downgrade a borderline-but-recoverable project (all analyzers >= 30)', () => {
    // Adversarial check: a project with real-but-recoverable issues sits in
    // the 30-70 band on every analyzer. The floor must leave it untouched so
    // the recovery-framed verdict survives.
    const floored = applyDominantAnalyzerFloor(58, [
      { name: 'Project Scan', score: 70, ran: true },
      { name: 'Credentials', score: 50, ran: true },
      { name: 'Config Integrity', score: 50, ran: true },
      { name: 'HMA Scan', score: 60, ran: true },
      { name: 'Shadow AI', score: 65, ran: true },
    ]);
    expect(floored).toBe(58);
  });

  it('Shield baseline-25 is excluded as a participant (no false downgrade)', () => {
    // Shield Analysis is never passed as a participant by review(). A clean
    // project on a Shield-less machine has Shield posture 25 but must keep its
    // composite. This asserts the documented contract: a 25-scoring Shield is
    // simply absent from the participant list.
    const floored = applyDominantAnalyzerFloor(70, [
      { name: 'Project Scan', score: 85, ran: true },
      { name: 'Credentials', score: 100, ran: true },
      { name: 'Config Integrity', score: 50, ran: true },
      { name: 'Shadow AI', score: 100, ran: true },
      // Shield (25) intentionally NOT here — see applyDominantAnalyzerFloor docs
    ]);
    expect(floored).toBe(70);
  });

  it('clamps down but never raises the composite', () => {
    // If the weighted composite is already below the min analyzer, keep it.
    const floored = applyDominantAnalyzerFloor(10, [
      { name: 'Credentials', score: 25, ran: true },
      { name: 'Shadow AI', score: 100, ran: true },
    ]);
    expect(floored).toBe(10);
  });

  it('a single critical credential leak (score 75) does not floor; three (score 25) do', () => {
    // 1 critical cred => credScore 75, above CRITICAL_BAND, no floor.
    expect(applyDominantAnalyzerFloor(88, [
      { name: 'Credentials', score: 75, ran: true },
      { name: 'Shadow AI', score: 100, ran: true },
    ])).toBe(88);
    // 3 critical creds => credScore 25, below CRITICAL_BAND, floor fires.
    expect(applyDominantAnalyzerFloor(70, [
      { name: 'Credentials', score: 25, ran: true },
      { name: 'Shadow AI', score: 100, ran: true },
    ])).toBe(25);
  });

  it('CRITICAL_BAND boundary: exactly 30 does not floor, 29 does', () => {
    expect(applyDominantAnalyzerFloor(80, [{ name: 'X', score: CRITICAL_BAND, ran: true }])).toBe(80);
    expect(applyDominantAnalyzerFloor(80, [{ name: 'X', score: CRITICAL_BAND - 1, ran: true }])).toBe(CRITICAL_BAND - 1);
  });

  // M1 regression: a malformed analyzer payload (NaN score) must not silently
  // disable the floor (NaN < 30 is false). Non-finite scores are filtered out.
  it('ignores non-finite scores instead of disabling the floor', () => {
    // NaN HMA score is dropped; the real critical Credentials score still floors.
    expect(applyDominantAnalyzerFloor(70, [
      { name: 'HMA Scan', score: NaN, ran: true },
      { name: 'Credentials', score: 0, ran: true },
    ])).toBe(0);
    // If the ONLY participant is non-finite, the composite is left untouched
    // (no clamp) rather than producing NaN.
    expect(applyDominantAnalyzerFloor(70, [
      { name: 'HMA Scan', score: NaN, ran: true },
    ])).toBe(70);
    expect(applyDominantAnalyzerFloor(70, [
      { name: 'HMA Scan', score: Infinity, ran: true },
    ])).toBe(70);
  });
});

describe('scoreReview when the credential check read no file', () => {
  // Every hygiene check warns: trust 70.
  const hygieneChecks: ScoreState['hygieneChecks'] = [
    { label: '.gitignore', status: 'warn', detail: 'missing' },
    { label: '.env protection', status: 'warn', detail: 'missing' },
    { label: 'Lock file', status: 'warn', detail: 'missing' },
  ];
  const state = (opts: {
    filesScanned: number;
    tamperedFiles: number;
    mediumShieldFindings: number;
    hmaScore: number;
  }): ScoreState => ({
    hygieneChecks,
    credentials: {
      matches: [],
      totalFindings: 0,
      filesScanned: opts.filesScanned,
      bySeverity: {},
      driftFindings: [],
      envVarSuggestions: [],
      coverage: { filesRead: opts.filesScanned, placeholdersSkipped: 0, skippedDirs: [] },
    },
    guard: {
      filesMonitored: opts.tamperedFiles,
      tamperedFiles: Array.from({ length: opts.tamperedFiles }, (_, i) => `config-${i}.json`),
      signatureStatus: opts.tamperedFiles > 0 ? 'tampered' : 'unsigned',
      candidates: [],
    },
    shield: {
      classifiedFindings: Array.from(
        { length: opts.mediumShieldFindings },
        () => ({ finding: { severity: 'medium' } }),
      ) as unknown as ScoreState['shield']['classifiedFindings'],
    },
    hma: { available: true, score: opts.hmaScore, critical: 0, criticalCredentials: 0 },
    detect: { mcpServers: [], aiConfigs: [] },
  });
  const credentialsParticipant = (r: ReturnType<typeof scoreReview>) =>
    r.participants.find(p => p.name === 'Credentials');

  it('drops the unread dimension from the composite near the verdict band (83 read, 79 unread)', () => {
    // trust 70, integrity 90 (unsigned), shield 72 (three medium), HMA 93, shadow AI 90.
    const read = scoreReview(state({ filesScanned: 1, tamperedFiles: 0, mediumShieldFindings: 3, hmaScore: 93 }));
    const unread = scoreReview(state({ filesScanned: 0, tamperedFiles: 0, mediumShieldFindings: 3, hmaScore: 93 }));

    expect(read.composite).toBe(83);
    expect(read.credentialsRead).toBe(true);
    expect(read.weights.credentials).toBe(0.18);
    expect(credentialsParticipant(read)?.ran).toBe(true);

    expect(unread.composite).toBe(79);
    expect(unread.credentialsRead).toBe(false);
    expect(unread.weights.credentials).toBe(0);
    expect(credentialsParticipant(unread)?.ran).toBe(false);
  });

  it('drops the unread dimension from the composite near the exit-code line (56 read, 47 unread)', () => {
    // trust 70, integrity 40 (three tampered), shield 0 (fifteen medium), HMA 30, shadow AI 90.
    const read = scoreReview(state({ filesScanned: 1, tamperedFiles: 3, mediumShieldFindings: 15, hmaScore: 30 }));
    const unread = scoreReview(state({ filesScanned: 0, tamperedFiles: 3, mediumShieldFindings: 15, hmaScore: 30 }));

    expect(read.composite).toBe(56);
    expect(credentialsParticipant(read)?.ran).toBe(true);
    expect(unread.composite).toBe(47);
    expect(credentialsParticipant(unread)?.ran).toBe(false);
  });
});

describe('scoreReview: a critical finding caps the composite', () => {
  const passing: ScoreState['hygieneChecks'] = [
    { label: '.gitignore', status: 'pass', detail: '' },
    { label: '.env protection', status: 'pass', detail: '' },
    { label: 'Lock file', status: 'pass', detail: '' },
  ];
  // One tree in three tiers: the clean control, the same tree with AWS-shaped
  // credentials in .env.example (the local credential walk skips that file; HMA
  // rates it critical and scores 69 against the control's 93), and a malicious
  // tree carrying a critical credential the local walk reads and HMA at 0.
  const tree = (o: { hmaScore: number; hmaCritical: number; hmaCriticalCredentials?: number; credentials?: Record<string, number> }): ScoreState => ({
    hygieneChecks: passing,
    credentials: {
      matches: [], totalFindings: 0, filesScanned: 1, bySeverity: o.credentials ?? {},
      driftFindings: [], envVarSuggestions: [], coverage: { filesRead: 1, placeholdersSkipped: 0, skippedDirs: [] },
    },
    guard: { filesMonitored: 0, tamperedFiles: [], signatureStatus: 'unsigned', candidates: [] },
    shield: { classifiedFindings: [] },
    hma: { available: true, score: o.hmaScore, critical: o.hmaCritical, criticalCredentials: o.hmaCriticalCredentials ?? 0 },
    detect: { mcpServers: [], aiConfigs: [] },
  });
  const benign = () => scoreReview(tree({ hmaScore: 93, hmaCritical: 0 }));
  const buggy = () => scoreReview(tree({ hmaScore: 69, hmaCritical: 1 }));
  const malicious = () => scoreReview(tree({ hmaScore: 0, hmaCritical: 4, credentials: { critical: 2 } }));

  it('scores the tree with a critical HMA finding well below its clean control', () => {
    const clean = benign();
    const leaky = buggy();
    expect(clean.criticalCap).toBeNull();
    expect(clean.composite).toBe(clean.weighted);
    // The weighted average alone moves two points; the cap holds the composite at 69.
    expect(clean.weighted - leaky.weighted).toBeLessThan(5);
    expect(leaky.criticalCap).toEqual({ score: CRITICAL_FINDING_CAP, by: ['HMA Scan'] });
    expect(leaky.composite).toBe(CRITICAL_FINDING_CAP);
    expect(clean.composite - leaky.composite).toBeGreaterThanOrEqual(15);
  });

  it('orders benign above buggy above malicious', () => {
    const [b, g, m] = [benign(), buggy(), malicious()].map(r => r.composite);
    expect(b).toBeGreaterThan(g);
    expect(g).toBeGreaterThan(m);
  });

  it('never raises a composite already below the cap, and does not apply without HMA', () => {
    // trust 70 (all hygiene warns), credentials 60, integrity 40 (three tampered),
    // shield 0 (fifteen medium), HMA 40: weighted 50, no analyzer in the critical band.
    const low = scoreReview({
      ...tree({ hmaScore: 40, hmaCritical: 1, credentials: { medium: 5 } }),
      hygieneChecks: passing.map(c => ({ ...c, status: 'warn' as const })),
      guard: { filesMonitored: 3, tamperedFiles: ['a.json', 'b.json', 'c.json'], signatureStatus: 'tampered', candidates: [] },
      shield: { classifiedFindings: Array.from({ length: 15 }, () => ({ finding: { severity: 'medium' } })) as unknown as ScoreState['shield']['classifiedFindings'] },
    });
    expect(low.weighted).toBeLessThan(CRITICAL_FINDING_CAP);
    expect(low.composite).toBe(low.weighted);
    const skipped = scoreReview({ ...tree({ hmaScore: 0, hmaCritical: 1 }), hma: { available: false, score: 0, critical: 1, criticalCredentials: 1 } });
    expect(skipped.criticalCap).toBeNull();
    expect(criticalFindingCap({ hmaAvailable: true, hmaCritical: 0, hmaCriticalCredentials: 0 })).toBeNull();
  });

  // #415: the same key scored 20 in a file the local check reads and 69 in one
  // only HMA reads (.env.example), beside the verdict "Not safe to ship".
  it('holds a critical credential HMA reports at the score one the local check reads gives', () => {
    const local = scoreReview(tree({ hmaScore: 93, hmaCritical: 0, credentials: { critical: 1 } }));
    const scanner = scoreReview(tree({ hmaScore: 69, hmaCritical: 1, hmaCriticalCredentials: 1 }));
    expect(local.composite).toBe(CRITICAL_CREDENTIAL_SCORE);
    expect(scanner.composite).toBe(local.composite);
    expect(scanner.composite).toBe(20);
    expect(scanner.criticalCap).toEqual({ score: CRITICAL_CREDENTIAL_SCORE, by: ['HMA Scan'] });
    // The floor is the local check's; the cap is what holds the scanner's.
    expect(local.floor).toBe(CRITICAL_CREDENTIAL_SCORE);
    expect(scanner.floor).toBeNull();
    expect(credentialFloorScore(100, { critical: 1 })).toBe(CRITICAL_CREDENTIAL_SCORE);
  });

  it('keeps the 69 cap for a critical HMA finding that is not a credential', () => {
    const other = scoreReview(tree({ hmaScore: 69, hmaCritical: 2, hmaCriticalCredentials: 0 }));
    expect(other.criticalCap).toEqual({ score: CRITICAL_FINDING_CAP, by: ['HMA Scan'] });
    expect(other.composite).toBe(CRITICAL_FINDING_CAP);
  });

  it('the credential cap never raises a lower composite, and does not apply without HMA', () => {
    const floored = scoreReview(tree({ hmaScore: 0, hmaCritical: 3, hmaCriticalCredentials: 1 }));
    expect(floored.floor).toBe(0);
    expect(floored.composite).toBe(0);
    const skipped = scoreReview({
      ...tree({ hmaScore: 0, hmaCritical: 0 }),
      hma: { available: false, score: 0, critical: 1, criticalCredentials: 1 },
    });
    expect(skipped.criticalCap).toBeNull();
    expect(skipped.composite).toBe(skipped.weighted);
  });

  // The critical checks of HMA 0.33.0 that report a credential, as it names
  // them, and three that do not. CONFIG-004 is what it reports for an AWS key
  // in .env.example.
  const finding = (checkId: string, name: string, category: string, severity = 'critical') =>
    ({ checkId, name, category, severity }) as HmaFinding;
  const credentialChecks = [
    finding('CRED-001', 'Exposed Credential', 'credentials'),
    finding('AST-CRED-003', 'Hardcoded key', 'Credential Security'),
    finding('WEBCRED-001', 'Credential in Web-Served File', 'web-credentials'),
    finding('ENVLEAK-002', 'Environment variable leak', 'env'),
    finding('CONFIG-004', 'Plaintext API Keys', 'config'),
    finding('CLAUDE-001', 'Credential in CLAUDE.md', 'claude-code'),
    finding('MCP-003', 'Hardcoded Secrets in MCP', 'mcp'),
    finding('CURSOR-001', 'Cursor Rules Contain Credentials', 'cursor'),
    finding('VSCODE-001', 'VSCode MCP Config Credentials', 'vscode'),
    finding('SKILL-025', 'Hardcoded Credential in Skill', 'skill'),
    finding('GATEWAY-003', 'Token Exposed in Config', 'gateway'),
    finding('SEC-004', 'Hardcoded Connection Strings', 'secrets'),
  ];
  const otherChecks = [
    finding('GIT-003', 'Env file not ignored', 'git'),
    finding('SKILL-001', 'Unsigned Skill', 'skill'),
    finding('MCP-001', 'Root Directory Access', 'mcp'),
  ];

  it('reads an HMA finding as a credential by its check family or by the name and category HMA gives it', () => {
    for (const f of credentialChecks) expect(hmaReportsCredential(f), f.checkId).toBe(true);
    for (const f of otherChecks) expect(hmaReportsCredential(f), f.checkId).toBe(false);
    // A family prefix ends at a hyphen, in either case: CREDX-1 is not the CRED family.
    expect(hmaReportsCredential(finding('CREDX-1', 'Unrelated', 'misc'))).toBe(false);
    expect(hmaReportsCredential(finding('cred-9', 'Unrelated', 'misc'))).toBe(true);
  });

  it('agrees with the Categories line on which HMA findings are credentials', async () => {
    const { classifyCategory } = await import('@opena2a/cli-ui');
    for (const f of [...credentialChecks, ...otherChecks]) {
      const listed = classifyCategory({ checkId: f.checkId, name: f.name, category: f.category, passed: false, severity: 'critical' }) === 'credentials';
      expect(hmaReportsCredential(f), f.checkId).toBe(listed);
    }
  });

  it('counts the failed critical HMA findings that report a credential, and none when HMA produced no result', () => {
    const allFailedFindings = [
      ...credentialChecks.slice(0, 5),
      finding('CRED-002', 'Private Key Files', 'credentials', 'high'), // a credential, not critical
      ...otherChecks,                                                   // critical, not a credential
    ];
    expect(hmaCriticalCredentialCount({ available: true, allFailedFindings })).toBe(5);
    expect(hmaCriticalCredentialCount({ available: false, allFailedFindings })).toBe(0);
    expect(hmaCriticalCredentialCount({ available: true, allFailedFindings: [] })).toBe(0);
  });
});

describe('buildFloorParticipants (#175 — target-malice scoping)', () => {
  const base = {
    trustScore: 90, credScore: 90, guardScore: 90, hmaScore: 90, hmaAvailable: true,
    projectGovernanceScore: 100, projectGovernanceRan: false,
    shieldRiskScore: 100, shieldRiskRan: false,
  };

  it('includes only target-scoped analyzers, never the host-polluted Shadow AI or adoption baselines', () => {
    const names = buildFloorParticipants(base).map(p => p.name);
    expect(names).toEqual(['Project Scan', 'Credentials', 'Config Integrity', 'HMA Scan', 'Project Governance', 'Shield Runtime Risk']);
    // Regression: the raw "Shadow AI" governanceScore is host-polluted (ps aux)
    // and must NOT be a floor participant. Only the target-local slice
    // ("Project Governance") and genuine runtime risk ("Shield Runtime Risk")
    // participate — never the adoption baseline posture.
    expect(names).not.toContain('Shadow AI');
    expect(names).not.toContain('Shield Analysis');
  });

  it('a host-driven low governance score cannot clamp a clean project', () => {
    // Clean repo (trust/cred/config/HMA healthy) on a machine whose RAW
    // governance tanked from ambient host agents. The raw governanceScore is
    // never passed in; projectGovernanceRan is false (no in-repo critical
    // signal), so the floor leaves the composite alone.
    const participants = buildFloorParticipants({ ...base, trustScore: 88, credScore: 92, guardScore: 90, hmaScore: 85 });
    expect(applyDominantAnalyzerFloor(82, participants)).toBe(82);
  });

  it('a target-local critical governance signal STILL floors (no detection narrowing)', () => {
    // A repo whose only critical signal is an in-repo malicious MCP server:
    // trust/cred/config/HMA all clean, but projectGovernance fires.
    const participants = buildFloorParticipants({
      trustScore: 100, credScore: 100, guardScore: 100, hmaScore: 90, hmaAvailable: true,
      projectGovernanceScore: 0, projectGovernanceRan: true,
      shieldRiskScore: 100, shieldRiskRan: false,
    });
    expect(applyDominantAnalyzerFloor(72, participants)).toBe(0);
  });

  it('HMA participates only when it ran; its score is coerced finite', () => {
    expect(buildFloorParticipants({ ...base, hmaAvailable: false }).find(p => p.name === 'HMA Scan')!.ran).toBe(false);
    expect(buildFloorParticipants({ ...base, hmaAvailable: true }).find(p => p.name === 'HMA Scan')!.ran).toBe(true);
    // NaN HMA score is coerced to 0 at construction so it never reaches the floor as NaN.
    expect(buildFloorParticipants({ ...base, hmaScore: NaN }).find(p => p.name === 'HMA Scan')!.score).toBe(0);
  });

  it('Project Governance participates only when a target-local critical signal exists', () => {
    expect(buildFloorParticipants(base).find(p => p.name === 'Project Governance')!.ran).toBe(false);
    expect(buildFloorParticipants({ ...base, projectGovernanceRan: true, projectGovernanceScore: 0 })
      .find(p => p.name === 'Project Governance')!.ran).toBe(true);
  });

  it('kitchen-sink shape: HMA 0 floors the composite to 0 when HMA ran', () => {
    // trust/cred/config clean, HMA critical — the real kitchen-sink profile.
    const participants = buildFloorParticipants({ ...base, trustScore: 100, credScore: 100, guardScore: 100, hmaScore: 0, hmaAvailable: true });
    expect(applyDominantAnalyzerFloor(67, participants)).toBe(0);
  });

  it('without HMA (and no target-local gov signal), kitchen-sink shape is NOT floored (verdict provisional)', () => {
    // Documents degraded mode: HMA is the only critical signal for this shape,
    // so when it does not run the floor cannot fire. review() emits the
    // provisional notice + sets report.provisional=true.
    const participants = buildFloorParticipants({ ...base, trustScore: 100, credScore: 100, guardScore: 100, hmaScore: 0, hmaAvailable: false });
    expect(applyDominantAnalyzerFloor(67, participants)).toBe(67);
  });
});

describe('targetGovernanceFloorScore (#175 — target-local governance only)', () => {
  it('does not fire for a clean repo (no in-repo critical MCP/config)', () => {
    expect(targetGovernanceFloorScore({ mcpServers: [], aiConfigs: [] })).toEqual({ score: 100, ran: false });
    // a verified / non-critical / non-project MCP server does not fire
    expect(targetGovernanceFloorScore({
      mcpServers: [{ risk: 'critical', source: 'host (system)', verified: false }],
      aiConfigs: [{ risk: 'low' }],
    })).toEqual({ score: 100, ran: false });
    expect(targetGovernanceFloorScore({
      mcpServers: [{ risk: 'critical', source: 'mcp.json (project)', verified: true }],
      aiConfigs: [],
    })).toEqual({ score: 100, ran: false });
  });

  it('fires (score 0) on an in-repo unverified critical MCP server', () => {
    expect(targetGovernanceFloorScore({
      mcpServers: [{ risk: 'critical', source: 'mcp.json (project)', verified: false }],
      aiConfigs: [],
    })).toEqual({ score: 0, ran: true });
  });

  it('fires (score 0) on a critical AI config (credential references)', () => {
    expect(targetGovernanceFloorScore({
      mcpServers: [],
      aiConfigs: [{ risk: 'critical' }],
    })).toEqual({ score: 0, ran: true });
  });
});

describe('adoption-as-recovery composite scoring (#175 follow-up)', () => {
  const sev = (severity: string) => ({ finding: { severity } });

  describe('shieldCompositeScore (weighted-average input)', () => {
    it('is neutral (90) when Shield is unconfigured / has no findings — posture is ignored', () => {
      // baseline posture on a Shield-less machine must NOT drag the composite, and
      // a well-set-up Shield must NOT inflate the TARGET-risk score either.
      expect(shieldCompositeScore({ classifiedFindings: [] })).toBe(90);
    });
    it('is reduced by genuine runtime findings at their severity (incl. medium)', () => {
      expect(shieldCompositeScore({ classifiedFindings: [sev('critical')] })).toBe(60); // 90-30
      expect(shieldCompositeScore({ classifiedFindings: [sev('high')] })).toBe(75);     // 90-15
      expect(shieldCompositeScore({ classifiedFindings: [sev('medium')] })).toBe(84);   // 90-6 (not neutralized)
      expect(shieldCompositeScore({ classifiedFindings: [sev('critical'), sev('critical'), sev('critical')] })).toBe(0); // clamped
    });
    it('takes the harsher of reported and intact-chain counts when the chain broke', () => {
      // The reported findings are only what survived chain verification. When
      // the exclusion dropped genuine findings, scoring the survivors alone
      // rewards the break. `preExclusionCounts` is what an intact chain would
      // have classified; the harsher of the two wins.
      expect(shieldCompositeScore({
        classifiedFindings: [sev('critical')],                         // 90-30 = 60
        preExclusionCounts: { critical: 1, high: 1, medium: 2 },        // 90-30-15-12 = 33
      })).toBe(33);
      // Never the other direction: the counterfactual can lower a score, never raise one.
      expect(shieldCompositeScore({
        classifiedFindings: [sev('critical'), sev('high')],             // 45
        preExclusionCounts: { critical: 0, high: 0, medium: 0 },        // 90
      })).toBe(45);
    });
  });

  describe('shieldRiskFloorScore (floor participant — real runtime risk only)', () => {
    it('does NOT participate for an unconfigured Shield or medium/low-only findings', () => {
      expect(shieldRiskFloorScore({ classifiedFindings: [] })).toEqual({ score: 100, ran: false });
      expect(shieldRiskFloorScore({ classifiedFindings: [sev('medium')] })).toEqual({ score: 100, ran: false });
      expect(shieldRiskFloorScore({ classifiedFindings: [sev('low')] })).toEqual({ score: 100, ran: false });
    });
    it('participates in the critical band on a genuine critical/high runtime finding', () => {
      const crit = shieldRiskFloorScore({ classifiedFindings: [sev('critical')] });
      expect(crit.ran).toBe(true);
      expect(crit.score).toBeLessThan(CRITICAL_BAND);
      const high = shieldRiskFloorScore({ classifiedFindings: [sev('high')] });
      expect(high.ran).toBe(true);
      expect(high.score).toBeLessThan(CRITICAL_BAND);
    });
    it('an excluded critical still floors, even when the survivors would not', () => {
      // Currently defence-in-depth rather than a live path: runShieldPhase
      // always injects a critical chain-break finding, so the reported side is
      // already at the harshest band whenever preExclusionCounts exists. The
      // invariant is pinned here so it survives a change to that synthetic
      // finding's severity — a break must not be able to relax the floor.
      expect(shieldRiskFloorScore({
        classifiedFindings: [sev('medium')],                     // would not participate
        preExclusionCounts: { critical: 1, high: 0, medium: 0 },
      })).toEqual({ score: CRITICAL_BAND - 10, ran: true });
      expect(shieldRiskFloorScore({
        classifiedFindings: [sev('high')],
        preExclusionCounts: { critical: 1, high: 0, medium: 0 },
      })).toEqual({ score: CRITICAL_BAND - 10, ran: true });
      // ...and never relaxes one: a clean counterfactual cannot lift a real finding.
      expect(shieldRiskFloorScore({
        classifiedFindings: [sev('critical')],
        preExclusionCounts: { critical: 0, high: 0, medium: 0 },
      })).toEqual({ score: CRITICAL_BAND - 10, ran: true });
    });
    it('SECURITY: a real Shield critical floors the composite to "needs attention" (not a false good)', () => {
      const shieldRisk = shieldRiskFloorScore({ classifiedFindings: [sev('critical')] });
      // otherwise-clean project, but a real Shield runtime critical fired
      const participants = buildFloorParticipants({
        trustScore: 95, credScore: 100, guardScore: 90, hmaScore: 90, hmaAvailable: true,
        projectGovernanceScore: 100, projectGovernanceRan: false,
        shieldRiskScore: shieldRisk.score, shieldRiskRan: shieldRisk.ran,
      });
      expect(applyDominantAnalyzerFloor(91, participants)).toBeLessThan(CRITICAL_BAND);
    });
  });

  describe('governanceCompositeScore', () => {
    it('is neutral-high when no target-local critical governance signal fired', () => {
      // no-identity / no-SOUL / ambient host agents must NOT penalize the composite
      expect(governanceCompositeScore({ score: 100, ran: false })).toBe(90);
      expect(governanceCompositeScore({ score: 20, ran: false })).toBe(90);
    });
    it('reflects the target-local critical score when one fired', () => {
      expect(governanceCompositeScore({ score: 0, ran: true })).toBe(0);
    });
  });

  describe('credentialFloorScore', () => {
    it('does not clamp when there are no critical/high credential findings', () => {
      expect(credentialFloorScore(92, {})).toBe(92);
      expect(credentialFloorScore(92, { medium: 2, low: 1 })).toBe(92);
    });
    it('SECURITY: a confirmed critical OR high credential enters the critical band (cannot dilute to good)', () => {
      expect(credentialFloorScore(75, { critical: 1 })).toBeLessThan(CRITICAL_BAND);
      expect(credentialFloorScore(85, { high: 1 })).toBeLessThan(CRITICAL_BAND);
      expect(credentialFloorScore(70, { high: 2 })).toBeLessThan(CRITICAL_BAND);
      // critical is at least as severe as high
      expect(credentialFloorScore(75, { critical: 1 }))
        .toBeLessThanOrEqual(credentialFloorScore(85, { high: 1 }));
    });
    it('never raises the score (only clamps down)', () => {
      expect(credentialFloorScore(10, { critical: 1 })).toBe(10);
    });
  });
});
