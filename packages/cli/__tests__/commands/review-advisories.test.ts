// Regression (#420): `opena2a review` and `opena2a init` reported an advisory
// check that made no request.
//
// Both called the check without a Registry URL, so the URL it built was
// relative, fetch refused it, and the empty result was shown as "Advisories
// checked against project dependencies via the OpenA2A Registry. No matching
// advisories found." beside an "Advisories: 0 found" card. The check now
// receives the Registry URL `getRegistryUrl()` resolves, and a run that read
// no advisory list says "not checked".

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { runInNewContext } from 'node:vm';

const REGISTRY_URL = 'https://registry.example.test';

const mockHome = vi.hoisted(() => ({ dir: '' }));
// What getRegistryUrl() answers: a URL, or the error it throws for a refused
// configured URL.
const registry = vi.hoisted(() => ({ answer: 'https://registry.example.test' as string | Error }));

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return {
    ...actual,
    homedir: () => mockHome.dir || actual.homedir(),
  };
});

vi.mock('../../src/util/report-submission.js', () => ({
  recordScanAndMaybePrompt: async () => undefined,
  isContributeEnabled: async () => false,
  getRegistryUrl: async () => {
    if (registry.answer instanceof Error) throw registry.answer;
    return registry.answer;
  },
  submitScanReport: async () => true,
}));

import { review } from '../../src/commands/review.js';
import { init } from '../../src/commands/init.js';
import { assembleReviewClientScript } from '../../src/report/review-assets.js';
import { validateRegistryUrl } from '../../src/util/validate-registry-url.js';

/** The error getRegistryUrl() throws for a configured URL the validator refuses. */
function refusalOf(url: string): Error {
  try {
    validateRegistryUrl(url);
  } catch (err) {
    return err as Error;
  }
  throw new Error(`${url} was not refused`);
}

const ADVISORY = {
  id: 'OA2A-2026-0001',
  summary: 'Advisory in vulnerable-package',
  severity: [{ type: 'ADVISORY', score: 'HIGH' }],
  affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' } }],
  published: '2026-10-01T00:00:00Z',
};

const mockFetch = vi.fn();

function listResponse(advisories: object[], total = advisories.length) {
  return { ok: true, json: async () => ({ advisories, total, format: 'osv' }) };
}

async function silenced<T>(run: () => Promise<T>): Promise<{ result: T; stdout: string; stderr: string }> {
  const origOut = process.stdout.write;
  const origErr = process.stderr.write;
  let stdout = '';
  let stderr = '';
  process.stdout.write = ((chunk: unknown) => { stdout += String(chunk); return true; }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: unknown) => { stderr += String(chunk); return true; }) as typeof process.stderr.write;
  try {
    const result = await run();
    return { result, stdout, stderr };
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

/** The report's embedded data, as written to the HTML file. */
function reportData(reportPath: string): Record<string, any> {
  const html = fs.readFileSync(reportPath, 'utf-8');
  const m = html.match(/<script id="report-data" type="application\/json">([\s\S]*?)<\/script>/);
  if (!m) throw new Error('report-data not found');
  return JSON.parse(m[1].replace(/<\\\//g, '</'));
}

/** The Hygiene tab as visible text, rendered by the report's own client
 *  script after a click on its nav tab. */
function hygieneText(report: object): string {
  const pages: Record<string, { innerHTML: string; querySelectorAll: () => never[] }> = {};
  let onNavClick: ((e: unknown) => void) | null = null;
  const document = {
    getElementById(id: string) {
      if (id === 'report-data') return { textContent: JSON.stringify(report) };
      if (id === 'main-nav') return { addEventListener(_: string, fn: (e: unknown) => void) { onNavClick = fn; } };
      return (pages[id] ??= { innerHTML: '', querySelectorAll: () => [] });
    },
    querySelectorAll: () => [],
  };
  runInNewContext(assembleReviewClientScript(), { document, window: { addEventListener() {} } });
  if (!onNavClick) throw new Error('nav listener not registered');
  (onNavClick as (e: unknown) => void)({
    target: { closest: () => ({ getAttribute: () => 'hygiene' }) },
  });
  return pages['page-hygiene'].innerHTML.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

/** The Overview's verdict heading, rendered by the report's own client script. */
function overviewVerdict(report: object): string {
  const pages: Record<string, { innerHTML: string; querySelectorAll: () => never[] }> = {};
  const document = {
    getElementById(id: string) {
      if (id === 'report-data') return { textContent: JSON.stringify(report) };
      if (id === 'main-nav') return { addEventListener() {} };
      return (pages[id] ??= { innerHTML: '', querySelectorAll: () => [] });
    },
    querySelectorAll: () => [],
  };
  runInNewContext(assembleReviewClientScript(), { document, window: { addEventListener() {} } });
  const m = pages['page-overview'].innerHTML.match(/<h2 class="sum-verdict"[^>]*>([^<]*)<\/h2>/);
  if (!m) throw new Error('Overview verdict not found');
  return m[1];
}

describe('advisory check in review and init (#420)', () => {
  let tempDir: string;
  let tempHome: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-review-adv-'));
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-review-adv-home-'));
    mockHome.dir = tempHome;
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({
      name: 'revfix', version: '1.0.0', dependencies: { 'vulnerable-package': '1.0.0' },
    }));
    vi.stubGlobal('fetch', mockFetch);
    mockFetch.mockReset();
    registry.answer = REGISTRY_URL;
    delete process.env.OPENA2A_ADVISORIES;
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    delete process.env.OPENA2A_ADVISORIES;
    mockHome.dir = '';
    fs.rmSync(tempDir, { recursive: true, force: true });
    fs.rmSync(tempHome, { recursive: true, force: true });
  });

  async function runReview(): Promise<Record<string, any>> {
    const reportPath = path.join(tempHome, 'review.html');
    await silenced(() => review({
      targetDir: tempDir,
      format: 'text',
      reportPath,
      autoOpen: false,
      skipHma: true,
      ci: true,
    }));
    return reportData(reportPath);
  }

  function advisoryRequests(): string[] {
    return mockFetch.mock.calls.map(c => String(c[0])).filter(u => u.includes('/api/v1/trust/advisories'));
  }

  it('review requests the advisory list from the resolved Registry URL and reports the match', async () => {
    mockFetch.mockResolvedValue(listResponse([ADVISORY]));

    const report = await runReview();

    expect(advisoryRequests()).toHaveLength(1);
    expect(advisoryRequests()[0].startsWith(`${REGISTRY_URL}/api/v1/trust/advisories?`)).toBe(true);
    expect(report.initData.advisoriesChecked).toBe(true);
    expect(report.initData.advisoryCount).toBe(1);
    expect(report.initData.matchedPackages).toEqual(['vulnerable-package']);
    const t = hygieneText(report);
    expect(t).toContain('1 found');
    expect(t).toContain('vulnerable-package');
  });

  it('review says "not checked" when no advisory list was read', async () => {
    mockFetch.mockRejectedValue(new Error('getaddrinfo ENOTFOUND registry.example.test'));

    const report = await runReview();

    expect(advisoryRequests()).toHaveLength(1);
    expect(report.initData.advisoriesChecked).toBe(false);
    const t = hygieneText(report);
    expect(t).toContain('not checked');
    expect(t).toContain('no advisory list was read from the OpenA2A Registry');
    expect(t).not.toContain('0 found');
    expect(t).not.toContain('No matching advisories found');
  });

  it('review keeps "0 found" for a list that was read and matched nothing', async () => {
    mockFetch.mockResolvedValue(listResponse([]));

    const report = await runReview();

    expect(report.initData.advisoriesChecked).toBe(true);
    const t = hygieneText(report);
    expect(t).toContain('0 found');
    expect(t).toContain('No matching advisories found');
  });

  it('review writes no advisory cache into the reviewed tree', async () => {
    mockFetch.mockResolvedValue(listResponse([]));

    await runReview();

    expect(fs.existsSync(path.join(tempDir, '.opena2a'))).toBe(false);
  });

  it('init requests the advisory list from the resolved Registry URL', async () => {
    mockFetch.mockResolvedValue(listResponse([ADVISORY]));

    const { stdout } = await silenced(() => init({ targetDir: tempDir, format: 'json' }));
    const json = JSON.parse(stdout);

    expect(advisoryRequests()).toHaveLength(1);
    expect(advisoryRequests()[0].startsWith(`${REGISTRY_URL}/api/v1/trust/advisories?`)).toBe(true);
    expect(json.advisories).toEqual({ checked: true, count: 1, matchedPackages: ['vulnerable-package'] });
  });

  it('init --json says the advisories were not checked when no list was read', async () => {
    mockFetch.mockResolvedValue({ ok: false, status: 503 });

    const { stdout } = await silenced(() => init({ targetDir: tempDir, format: 'json' }));
    const json = JSON.parse(stdout);

    expect(json.advisories).toEqual({ checked: false, count: 0, matchedPackages: [] });
  });
});

describe('advisory findings, scope and reasons in review and init (#464)', () => {
  let tempDir: string;
  let tempHome: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-review-adv-'));
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-review-adv-home-'));
    mockHome.dir = tempHome;
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({
      name: 'revfix', version: '1.0.0', dependencies: { 'vulnerable-package': '1.0.0' },
    }));
    vi.stubGlobal('fetch', mockFetch);
    mockFetch.mockReset();
    registry.answer = REGISTRY_URL;
    delete process.env.OPENA2A_ADVISORIES;
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    delete process.env.OPENA2A_ADVISORIES;
    mockHome.dir = '';
    fs.rmSync(tempDir, { recursive: true, force: true });
    fs.rmSync(tempHome, { recursive: true, force: true });
  });

  async function runReview(verbose = false): Promise<{ report: Record<string, any>; stdout: string; stderr: string }> {
    const reportPath = path.join(tempHome, 'review.html');
    const { stdout, stderr } = await silenced(() => review({
      targetDir: tempDir,
      format: 'text',
      reportPath,
      autoOpen: false,
      skipHma: true,
      ci: true,
      verbose,
    }));
    return { report: reportData(reportPath), stdout, stderr };
  }

  const advisoryFinding = (report: Record<string, any>) =>
    report.reportFindings.find((f: any) => f.foundBy.some((b: any) => b.source === 'advisories'));
  // The finding line lists every severity, so its parts add up to the total.
  const lowCount = (report: Record<string, any>) =>
    report.reportFindings.filter((f: any) => f.severity === 'low').length;

  // The terminal printed "0 findings" and "No security issues detected"
  // while the report counted the matched advisory as a high finding.
  it('the terminal summary counts a matched advisory as the report does', async () => {
    mockFetch.mockResolvedValue(listResponse([ADVISORY]));

    const { report, stdout } = await runReview();

    expect(advisoryFinding(report).severity).toBe('high');
    expect(stdout).toContain(`${report.reportFindings.length} findings (0 critical, 1 high, 0 medium, ${lowCount(report)} low)`);
    expect(stdout).not.toContain('No security issues detected');
  });

  // Regression (#552): the terminal Verdict said "Good overall" for one high
  // advisory while the report's Overview said "Not ready to ship". The score
  // does not weigh an advisory, so it may not soften one.
  it('the terminal Verdict and the report Overview point the same way for a high advisory', async () => {
    mockFetch.mockResolvedValue(listResponse([ADVISORY]));

    const { report, stdout } = await runReview();
    const verdictLine = stdout.split('\n').find(l => /^\s*Verdict\s/.test(l)) ?? '';

    expect(report.compositeScore).toBeGreaterThanOrEqual(80);
    expect(verdictLine).toContain('Not safe as-is.');
    expect(verdictLine).not.toContain('Good overall');
    expect(overviewVerdict(report)).toBe('Not ready to ship: 1 high finding.');
  });

  // Regression (#555): a matched advisory rated below high, or not rated,
  // led a Verdict that closed with "Run `secure --fix` to auto-remediate
  // where possible." That command runs another scanner's fixes; the finding's
  // own fix in the same run is the upgrade.
  const FIXED_IN_1_3_0 = [{
    package: { name: 'vulnerable-package', ecosystem: 'npm' },
    ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.3.0' }] }],
  }];
  const verdictLineOf = (stdout: string) => stdout.split('\n').find(l => /^\s*Verdict\s/.test(l)) ?? '';

  it.each([
    ['LOW', [{ type: 'ADVISORY', score: 'LOW' }]],
    ['MODERATE', [{ type: 'ADVISORY', score: 'MODERATE' }]],
    ['MEDIUM', [{ type: 'ADVISORY', score: 'MEDIUM' }]],
    ['no', undefined],
  ])('the Verdict names the upgrade for a leading advisory of %s severity', async (label, severity) => {
    if (label === 'LOW') {
      // A low advisory leads only where nothing ranks above it: the missing
      // .gitignore is a medium finding and the missing lock file a confirmed
      // low one, so this directory has both files.
      fs.writeFileSync(path.join(tempDir, '.gitignore'), 'node_modules\n.env\n');
      fs.writeFileSync(path.join(tempDir, 'package-lock.json'), JSON.stringify({
        name: 'revfix', version: '1.0.0', lockfileVersion: 3, requires: true,
        packages: { '': { name: 'revfix', version: '1.0.0', dependencies: { 'vulnerable-package': '1.0.0' } } },
      }));
    }
    mockFetch.mockResolvedValue(listResponse([{ ...ADVISORY, severity, affected: FIXED_IN_1_3_0 }]));

    const { report, stdout } = await runReview();
    const verdictLine = verdictLineOf(stdout);

    expect(advisoryFinding(report).fix.command).toBe('npm install vulnerable-package@1.3.0');
    expect(verdictLine).toContain('Usable with caveats. vulnerable-package: Advisory in vulnerable-package');
    expect(verdictLine).toContain('Run `npm install vulnerable-package@1.3.0` to upgrade.');
    expect(verdictLine).not.toContain('secure --fix');
  });

  it('the Verdict gives the upgrade advice for a leading advisory that names no fixed version', async () => {
    mockFetch.mockResolvedValue(listResponse([{ ...ADVISORY, severity: [{ type: 'ADVISORY', score: 'MODERATE' }] }]));

    const { report, stdout } = await runReview();
    const verdictLine = verdictLineOf(stdout);

    expect(advisoryFinding(report).fix).toBeNull();
    expect(verdictLine).toContain('Usable with caveats. vulnerable-package: Advisory in vulnerable-package');
    expect(verdictLine).toContain('Upgrade vulnerable-package to a version OA2A-2026-0001 does not affect.');
    expect(verdictLine).not.toContain('secure --fix');
  });

  it('a matched advisory that names a fixed version gets the install and verify commands', async () => {
    mockFetch.mockResolvedValue(listResponse([{
      ...ADVISORY,
      affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.3.0' }] }] }],
    }]));

    const { report } = await runReview();
    const f = advisoryFinding(report);

    expect(f.fix).toEqual(expect.objectContaining({ command: 'npm install vulnerable-package@1.3.0', tool: 'npm' }));
    expect(f.verify).toEqual(expect.objectContaining({ command: 'npm ls vulnerable-package', tool: 'npm' }));
    expect(f.evidence[0].text).toContain('fixed in vulnerable-package 1.3.0');
  });

  // Regression (#553): the findings below were built from the package name
  // alone and from the first affected package.
  const RANGES_FIXED_IN_1_3_0 = [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.3.0' }] }];
  const fixedAdvisory = { ...ADVISORY, affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: RANGES_FIXED_IN_1_3_0 }] };
  const declare = (dependencies: Record<string, string>) => fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({
    name: 'revfix', version: '1.0.0', dependencies,
  }));
  const install = (name: string, version: string) => {
    fs.mkdirSync(path.join(tempDir, 'node_modules', name), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'node_modules', name, 'package.json'), JSON.stringify({ name, version }));
  };

  it('a range installed at a version the advisory does not affect gives no finding', async () => {
    declare({ 'vulnerable-package': '^2.5.0' });
    install('vulnerable-package', '2.5.0');
    mockFetch.mockResolvedValue(listResponse([fixedAdvisory]));

    const { report } = await runReview();

    expect(report.initData.advisoriesChecked).toBe(true);
    expect(report.initData.advisoryCount).toBe(0);
    expect(report.initData.matchedPackages).toEqual([]);
    expect(advisoryFinding(report)).toBeUndefined();
  });

  it('a range installed at an affected version gets the install command for the fixed version', async () => {
    declare({ 'vulnerable-package': '^1.0.0' });
    install('vulnerable-package', '1.2.0');
    mockFetch.mockResolvedValue(listResponse([fixedAdvisory]));

    const { report } = await runReview();
    const f = advisoryFinding(report);

    expect(report.initData.advisories[0].matched).toEqual([
      { package: 'vulnerable-package', ecosystem: 'npm', declared: '1.0.0', installed: '1.2.0', fixed: ['1.3.0'] },
    ]);
    expect(f.fix).toEqual(expect.objectContaining({ command: 'npm install vulnerable-package@1.3.0', tool: 'npm' }));
  });

  // The installed copy is older than the declared range allows: 1.2.0 is
  // affected, and installing 1.3.0 would go below the ^2.5.0 declared.
  it('no install command names a version older than the one declared', async () => {
    declare({ 'vulnerable-package': '^2.5.0' });
    install('vulnerable-package', '1.2.0');
    mockFetch.mockResolvedValue(listResponse([fixedAdvisory]));

    const f = advisoryFinding((await runReview()).report);

    expect(f.title).toBe('vulnerable-package: Advisory in vulnerable-package');
    expect(f.fix).toBeNull();
    expect(f.verify).toBeNull();
    expect(f.advice).toBe('Upgrade to the version OA2A-2026-0001 names as fixed: vulnerable-package 1.3.0, or later.');
  });

  // The lowest version these ranges allow is not read, so the installed
  // 1.2.0 alone cannot show that 1.3.0 is no older than the one declared.
  it.each([
    '^2.5.0 || ^3.0.0',
    '2.5.0 - 3.0.0',
    '<=3.0.0',
    '*',
  ])('no install command is offered for the declared range %s, whose lowest version is not read', async (range) => {
    declare({ 'vulnerable-package': range });
    install('vulnerable-package', '1.2.0');
    mockFetch.mockResolvedValue(listResponse([fixedAdvisory]));

    const { report } = await runReview();
    const f = advisoryFinding(report);

    expect(report.initData.advisories[0].matched).toEqual([
      { package: 'vulnerable-package', ecosystem: 'npm', declared: null, installed: '1.2.0', fixed: ['1.3.0'] },
    ]);
    expect(f.fix).toBeNull();
    expect(f.verify).toBeNull();
    expect(f.advice).toBe('Upgrade to the version OA2A-2026-0001 names as fixed: vulnerable-package 1.3.0, or later.');
  });

  // `>2` allows 3.0.0 and up, so an advisory fixed in 2.1.0 affects no
  // version it allows, and 2.1.0 is older than every one of them.
  it('a declared range of >2 with nothing installed gives no finding for an advisory fixed in 2.1.0', async () => {
    declare({ 'vulnerable-package': '>2' });
    mockFetch.mockResolvedValue(listResponse([{
      ...ADVISORY,
      affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.1.0' }] }] }],
    }]));

    const { report, stdout } = await runReview();

    expect(report.initData.advisoriesChecked).toBe(true);
    expect(report.initData.advisoryCount).toBe(0);
    expect(report.initData.matchedPackages).toEqual([]);
    expect(report.initData.advisories).toEqual([]);
    expect(advisoryFinding(report)).toBeUndefined();
    expect(JSON.stringify(report.reportFindings)).not.toContain('vulnerable-package@');
    expect(stdout).not.toContain('npm install vulnerable-package');
  });

  // The installed copy is older than the range allows and is affected. The
  // fixed version is the one a `>` range names, or one of a partial version
  // it leaves out, so it is older than every version the range allows.
  it.each([
    ['>2', '2.1.0', '3.0.0'],
    ['>2.1', '2.1.5', '2.2.0'],
    ['>2.x', '2.9.0', '3.0.0'],
    ['>2.1.0', '2.1.0', '2.1.1'],
    ['>2 <5', '2.1.0', '3.0.0'],
    ['>2.1 <=4', '2.1.5', '2.2.0'],
  ])('no install command is offered for the declared range %s and a fix in %s, older than the %s it starts at', async (range, fixed, lowest) => {
    declare({ 'vulnerable-package': range });
    install('vulnerable-package', '1.2.0');
    mockFetch.mockResolvedValue(listResponse([{
      ...ADVISORY,
      affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed }] }] }],
    }]));

    const { report } = await runReview();
    const f = advisoryFinding(report);

    expect(report.initData.advisories[0].matched).toEqual([
      { package: 'vulnerable-package', ecosystem: 'npm', declared: lowest, installed: '1.2.0', fixed: [fixed] },
    ]);
    expect(f.fix).toBeNull();
    expect(f.verify).toBeNull();
    expect(f.advice).toBe(`Upgrade to the version OA2A-2026-0001 names as fixed: vulnerable-package ${fixed}, or later.`);
  });

  // A `>` in a range that holds `||` is not read, so no version is offered.
  it.each([
    '^1.0.0 || >2',
    '>2 || >5',
  ])('no install command is offered for the declared range %s and a fix in 2.1.0', async (range) => {
    declare({ 'vulnerable-package': range });
    install('vulnerable-package', '1.2.0');
    mockFetch.mockResolvedValue(listResponse([{
      ...ADVISORY,
      affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.1.0' }] }] }],
    }]));

    const f = advisoryFinding((await runReview()).report);

    expect(f.fix).toBeNull();
    expect(f.verify).toBeNull();
  });

  it('no install command names a version older than the one installed', async () => {
    declare({ 'vulnerable-package': '1.0.0' });
    install('vulnerable-package', '2.5.0');
    mockFetch.mockResolvedValue(listResponse([fixedAdvisory]));

    const f = advisoryFinding((await runReview()).report);

    expect(f.fix).toBeNull();
    expect(f.advice).toBe('Upgrade to the version OA2A-2026-0001 names as fixed: vulnerable-package 1.3.0, or later.');
  });

  it('no install command is offered when neither a declared nor an installed version is known', async () => {
    declare({ 'vulnerable-package': 'latest' });
    mockFetch.mockResolvedValue(listResponse([fixedAdvisory]));

    const f = advisoryFinding((await runReview()).report);

    expect(f.fix).toBeNull();
    expect(f.advice).toBe('Upgrade to the version OA2A-2026-0001 names as fixed: vulnerable-package 1.3.0, or later.');
  });

  it('an advisory that affects two dependencies names both and offers no install command', async () => {
    declare({ 'vulnerable-package': '1.0.0', 'other-pkg': '1.0.0' });
    mockFetch.mockResolvedValue(listResponse([{
      ...ADVISORY,
      affected: [
        { package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: RANGES_FIXED_IN_1_3_0 },
        { package: { name: 'other-pkg', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.9.9' }] }] },
      ],
    }]));

    const { report } = await runReview();
    const f = advisoryFinding(report);

    expect(report.initData.matchedPackages).toEqual(['vulnerable-package', 'other-pkg']);
    expect(f.title).toBe('vulnerable-package, other-pkg: Advisory in vulnerable-package');
    expect(f.evidence[0].text).toContain('fixed in vulnerable-package 1.3.0, other-pkg 9.9.9');
    expect(f.fix).toBeNull();
    expect(f.verify).toBeNull();
    expect(f.advice).toBe('Upgrade to the version OA2A-2026-0001 names as fixed: vulnerable-package 1.3.0, other-pkg 9.9.9, or later.');
    expect(hygieneText(report)).toContain('other-pkg');
  });

  it('an advisory that affects the npm and the PyPI dependency of one name names both and offers no install command', async () => {
    fs.writeFileSync(path.join(tempDir, 'requirements.txt'), 'vulnerable-package==1.0.0\n');
    mockFetch.mockResolvedValue(listResponse([{
      ...ADVISORY,
      affected: [
        { package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: RANGES_FIXED_IN_1_3_0 },
        { package: { name: 'vulnerable-package', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.3.0' }] }] },
      ],
    }, {
      ...ADVISORY,
      id: 'OA2A-2026-0002',
      affected: [
        { package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: RANGES_FIXED_IN_1_3_0 },
        { package: { name: 'vulnerable-package', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] },
      ],
    }]));

    const { report } = await runReview();
    const findings = report.reportFindings.filter((f: any) => f.foundBy.some((b: any) => b.source === 'advisories'));
    const byId = (id: string) => findings.find((f: any) => f.foundBy[0].checkId === id);

    expect(findings).toHaveLength(2);
    for (const f of findings) {
      expect(f.title).toBe('vulnerable-package: Advisory in vulnerable-package');
      expect(f.fix).toBeNull();
      expect(f.verify).toBeNull();
    }
    expect(byId('OA2A-2026-0001').evidence[0].text).toContain('fixed in vulnerable-package (npm) 1.3.0, vulnerable-package (PyPI) 1.3.0');
    expect(byId('OA2A-2026-0002').evidence[0].text).toContain('fixed in vulnerable-package (npm) 1.3.0, vulnerable-package (PyPI) 2.0.0');
    expect(report.initData.advisories[1].matched.map((d: any) => [d.ecosystem, d.fixed])).toEqual([['npm', ['1.3.0']], ['PyPI', ['2.0.0']]]);
  });

  it('a matched advisory without a fixed version keeps the advice and no command', async () => {
    mockFetch.mockResolvedValue(listResponse([ADVISORY]));

    const f = advisoryFinding((await runReview()).report);

    expect(f.fix).toBeNull();
    expect(f.advice).toBe('Upgrade vulnerable-package to a version OA2A-2026-0001 does not affect.');
  });

  it('the Hygiene tab states the window and the advisories the Registry reported but the request did not read', async () => {
    mockFetch.mockResolvedValue(listResponse([], 250));

    const { report } = await runReview();
    const t = hygieneText(report);

    expect(report.initData.advisoryRead).toEqual(expect.objectContaining({ windowDays: 30, limit: 100, listed: 0, total: 250 }));
    expect(t).toContain('Advisories published in the last 30 days (at most 100) were read from the OpenA2A Registry');
    expect(t).toContain('The Registry reported 250 advisories; 250 were not read or compared.');
    expect(t).toContain('No matching advisories found');
  });

  // Regression (#552): with 150 advisories answered, all 150 were compared
  // while the Hygiene tab said at most 100 were read.
  it('with more advisories answered than the limit, the number compared and the Hygiene tab agree', async () => {
    const answered = Array.from({ length: 150 }, (_, i) => ({ ...ADVISORY, id: `OA2A-2026-${String(i).padStart(4, '0')}` }));
    mockFetch.mockResolvedValue(listResponse(answered));

    const { report } = await runReview();
    const t = hygieneText(report);

    expect(report.initData.advisoryRead).toEqual(expect.objectContaining({ limit: 100, listed: 100, total: 150 }));
    expect(report.initData.advisoryCount).toBe(100);
    expect(t).toContain('100 found');
    expect(t).toContain('(at most 100) were read from the OpenA2A Registry');
    expect(t).toContain('The Registry reported 150 advisories; 50 were not read or compared.');
  });

  it('a refused registry.url is named in --verbose output and on the Hygiene tab', async () => {
    registry.answer = refusalOf('http://registry.internal.example');

    const { report, stderr } = await runReview(true);

    expect(mockFetch).not.toHaveBeenCalled();
    expect(stderr).toContain('Advisories not checked: Registry URL must use HTTPS: http://registry.internal.example');
    expect(report.initData.advisoryRead.notCheckedReason).toBe('Registry URL must use HTTPS: http://registry.internal.example');
    expect(hygieneText(report)).toContain('Reason: Registry URL must use HTTPS: http://registry.internal.example.');
  });

  // Regression (#464): the reason repeated a password holding a space or a
  // `/`, and the part after an `@`, in --verbose output, the JSON and the
  // Hygiene tab.
  it('a refused registry.url holding a user name and password shows neither, whatever the password holds', async () => {
    for (const url of [
      'http://FAKE-user:FAKE pw@registry.internal.example',
      'http://FAKE-user:FAKE\npw@registry.internal.example',
      'http://FAKE-user:FAKE/pw@registry.internal.example',
      'http://FAKE-user:FAKE@pw@registry.internal.example',
      'http://FAKE-user:12/FAKE@registry.internal.example',
    ]) {
      registry.answer = refusalOf(url);

      const { report, stderr } = await runReview(true);

      expect(report.initData.advisoriesChecked, url).toBe(false);
      expect(stderr, url).toContain('Advisories not checked: ');
      const shown = stderr + JSON.stringify(report.initData.advisoryRead) + hygieneText(report);
      expect(shown, url).not.toMatch(/fake/i);
    }
    expect(mockFetch).not.toHaveBeenCalled();
  }, 60_000);

  // Regression (#552): the Hygiene tab said "Run the review again when the
  // Registry is reachable." under a registry.url that was refused, which no
  // amount of waiting corrects.
  const SET_URL_STEP = 'Set registry.url to an https URL, or an http URL on a loopback address, without a user name or password, then run the review again.';
  const WAIT_STEP = 'Run the review again when the Registry is reachable.';

  it('a registry.url the validator refuses is followed by the step that corrects it', async () => {
    for (const url of ['http://registry.internal.example', 'http://FAKE-user:FAKE-pw@registry.internal.example']) {
      registry.answer = refusalOf(url);

      const { report } = await runReview();
      const t = hygieneText(report);

      expect(report.initData.advisoriesChecked, url).toBe(false);
      expect(report.initData.advisoryRead.urlRefused, url).toBe(true);
      expect(t, url).toContain(`Reason: Registry URL must use HTTPS: http://registry.internal.example. ${SET_URL_STEP}`);
      expect(t, url).not.toContain(WAIT_STEP);
      expect(t, url).not.toMatch(/fake/i);
    }
    expect(mockFetch).not.toHaveBeenCalled();
  }, 60_000);

  // The validator accepts this URL and fetch refuses it, as the Request
  // constructor does here.
  it('an https registry.url with a user name and password is followed by the step that corrects it', async () => {
    registry.answer = 'https://FAKE-user:FAKE-pw@registry.internal.example';
    mockFetch.mockImplementation(async (input: string) => new Request(input));

    const { report } = await runReview();
    const t = hygieneText(report);

    expect(report.initData.advisoriesChecked).toBe(false);
    expect(report.initData.advisoryRead.urlRefused).toBe(true);
    expect(t).toContain(SET_URL_STEP);
    expect(t).not.toContain(WAIT_STEP);
    expect(t).not.toMatch(/fake/i);
  });

  it('a registry.url that is accepted and does not answer keeps the step that waits for the Registry', async () => {
    for (const url of [REGISTRY_URL, 'http://localhost:8080']) {
      registry.answer = url;
      mockFetch.mockReset();
      mockFetch.mockRejectedValue(new TypeError('fetch failed', { cause: new Error('connect ECONNREFUSED') }));

      const { report } = await runReview();
      const t = hygieneText(report);

      expect(report.initData.advisoriesChecked, url).toBe(false);
      expect(report.initData.advisoryRead.urlRefused, url).toBe(false);
      expect(t, url).toContain(WAIT_STEP);
      expect(t, url).not.toContain(SET_URL_STEP);
    }
  }, 60_000);

  it('OPENA2A_ADVISORIES=off makes no request and says how to turn the check back on', async () => {
    process.env.OPENA2A_ADVISORIES = 'off';

    const { report } = await runReview();
    const t = hygieneText(report);

    expect(mockFetch).not.toHaveBeenCalled();
    expect(report.initData.advisoriesChecked).toBe(false);
    expect(report.initData.advisoryRead.turnedOff).toBe(true);
    expect(report.initData.advisoryRead.urlRefused).toBe(false);
    expect(t).toContain('not checked');
    expect(t).toContain('Unset OPENA2A_ADVISORIES and drop --no-advisories to check them.');
  });

  it('review --no-advisories makes no request and names the flag as the reason', async () => {
    const reportPath = path.join(tempHome, 'review.html');
    const { stderr } = await silenced(() => review({
      targetDir: tempDir,
      format: 'text',
      reportPath,
      autoOpen: false,
      skipHma: true,
      ci: true,
      verbose: true,
      advisories: false,
    }));
    const report = reportData(reportPath);

    expect(mockFetch).not.toHaveBeenCalled();
    expect(report.initData.advisoriesChecked).toBe(false);
    expect(report.initData.advisoryRead.turnedOff).toBe(true);
    expect(report.initData.advisoryRead.notCheckedReason).toContain('--no-advisories');
    expect(stderr).toContain('Advisories not checked: the advisory request is turned off (--no-advisories)');
    expect(hygieneText(report)).toContain('drop --no-advisories to check them.');
  });

  it('init --no-advisories makes no request and reports the advisories as not checked', async () => {
    const { stdout } = await silenced(() => init({ targetDir: tempDir, format: 'json', advisories: false }));

    expect(mockFetch.mock.calls.filter(c => String(c[0]).includes('/api/v1/trust/advisories'))).toEqual([]);
    const out = JSON.parse(stdout);
    expect(out.advisories.checked).toBe(false);
    expect(out.advisories.count).toBe(0);
  });

  it('init prints Registry advisory text without its control characters', async () => {
    mockFetch.mockResolvedValue(listResponse([{ ...ADVISORY, summary: 'Bad thing\x1b[31mRED\nFORGED LINE' }]));

    const { stdout } = await silenced(() => init({ targetDir: tempDir, format: 'text' }));

    expect(stdout).toContain('Bad thing[31mREDFORGED LINE');
    expect(stdout).not.toContain('\x1b[31mRED');
    expect(stdout.split('\n').some(l => /^\s*FORGED LINE/.test(l))).toBe(false);
  });

  // Regression (#464): the list was read as received, so an entry of the
  // wrong shape stopped review and init with exit 1 and a TypeError, and an
  // advisory ID that was not text left review's Verdict unprinted.
  it('review and init complete on an advisory list holding entries of the wrong shape', async () => {
    const cacheDir = path.join(tempHome, '.opena2a', 'cache');
    const reviewRun = () => silenced(() => review({
      targetDir: tempDir,
      format: 'text',
      reportPath: path.join(tempHome, 'review.html'),
      autoOpen: false,
      skipHma: true,
      ci: true,
    }));
    const initRun = () => silenced(() => init({ targetDir: tempDir, format: 'json' }));

    // The exit codes of the same runs on a well-formed list.
    mockFetch.mockResolvedValue(listResponse([ADVISORY]));
    const expectedReview = await reviewRun();
    fs.rmSync(cacheDir, { recursive: true, force: true });
    const expectedInit = await initRun();
    expect(expectedReview.stdout).toContain('Verdict');

    const answers = [
      [null],
      [{ ...ADVISORY, affected: { package: { name: 'vulnerable-package', ecosystem: 'npm' } } }],
      [{ ...ADVISORY, affected: [null] }],
      [{ ...ADVISORY, affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: {} }] }],
      [{ ...ADVISORY, affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: {} }] }] }],
      [{ ...ADVISORY, affected: [{ package: { name: 'vulnerable-package', ecosystem: 5 }, ranges: [{ type: 'SEMVER', events: [{ fixed: '1.3.0' }] }] }] }],
    ];
    for (const advisories of answers) {
      const label = JSON.stringify(advisories);
      mockFetch.mockResolvedValue(listResponse(advisories as object[]));

      fs.rmSync(cacheDir, { recursive: true, force: true });
      const reviewed = await reviewRun();
      expect(reviewed.result, label).toBe(expectedReview.result);
      expect(reviewed.stdout, label).toContain('Verdict');
      expect(reportData(path.join(tempHome, 'review.html')).initData.advisoriesChecked, label).toBe(true);

      fs.rmSync(cacheDir, { recursive: true, force: true });
      const initialized = await initRun();
      expect(initialized.result, label).toBe(expectedInit.result);
      expect(JSON.parse(initialized.stdout).advisories.checked, label).toBe(true);
    }
  }, 60_000);

  // Regression (#464): a severity entry that was not an object, or whose
  // score was not text, was left out, so the CRITICAL entry after it made
  // the advisory a critical finding.
  it('review and init rate an advisory whose first severity entry is malformed as giving no severity', async () => {
    const cacheDir = path.join(tempHome, '.opena2a', 'cache');
    for (const first of [null, { type: 'ADVISORY', score: 9 }]) {
      const label = JSON.stringify(first);
      mockFetch.mockResolvedValue(listResponse([{ ...ADVISORY, severity: [first, { type: 'ADVISORY', score: 'CRITICAL' }] }]));

      fs.rmSync(cacheDir, { recursive: true, force: true });
      const { report, stdout } = await runReview();
      expect(advisoryFinding(report).severity, label).toBe('medium');
      expect(report.initData.advisories[0].severity, label).toBeNull();
      expect(stdout, label).toContain(`${report.reportFindings.length} findings (0 critical, 0 high, 1 medium, ${lowCount(report)} low)`);

      fs.rmSync(cacheDir, { recursive: true, force: true });
      const initialized = await silenced(() => init({ targetDir: tempDir, format: 'text' }));
      expect(initialized.stdout, label).toContain('[UNKNOWN]');
      expect(initialized.stdout, label).not.toContain('[CRITICAL]');
    }
  }, 60_000);

  it('init --verbose names why the advisories were not checked', async () => {
    registry.answer = refusalOf('http://registry.internal.example');

    const { stdout } = await silenced(() => init({ targetDir: tempDir, format: 'text', verbose: true }));

    expect(stdout).toContain('Advisories not checked: Registry URL must use HTTPS: http://registry.internal.example');
  });
});
