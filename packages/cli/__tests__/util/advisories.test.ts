import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

// The advisory list is cached in the user's home, so each test gets its own.
// `fail` makes the home directory one that cannot be found, as os.homedir()
// reports it.
const mockHome = vi.hoisted(() => ({ dir: '', fail: false }));

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return {
    ...actual,
    homedir: () => {
      if (mockHome.fail) throw new Error('ENOENT: no such file or directory, uv_os_homedir');
      return mockHome.dir || actual.homedir();
    },
  };
});

import { checkAdvisories, fixedVersions, printAdvisoryWarnings, readAdvisories } from '../../src/util/advisories.js';
import { validateRegistryUrl } from '../../src/util/validate-registry-url.js';

const mockFetch = vi.fn();

beforeEach(() => {
  vi.stubGlobal('fetch', mockFetch);
  mockFetch.mockReset();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('advisories', () => {
  let tempDir: string;
  let tempHome: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-advisory-test-'));
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-advisory-home-'));
    mockHome.dir = tempHome;
  });

  afterEach(() => {
    mockHome.dir = '';
    mockHome.fail = false;
    fs.rmSync(tempDir, { recursive: true, force: true });
    fs.rmSync(tempHome, { recursive: true, force: true });
  });

  it('returns empty when no advisories exist', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ advisories: [], total: 0, format: 'osv' }),
    });

    const result = await checkAdvisories(tempDir, 'https://registry.test');
    expect(result.advisories).toHaveLength(0);
    expect(result.matchedPackages).toHaveLength(0);
  });

  it('matches advisories against project dependencies', async () => {
    // Create a package.json with a dependency that has an advisory
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({
      name: 'test-project',
      dependencies: { 'vulnerable-package': '1.0.0', 'safe-package': '2.0.0' },
    }));

    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({
        advisories: [
          {
            id: 'OA2A-2026-0001',
            summary: 'Critical vulnerability in vulnerable-package',
            severity: [{ type: 'ADVISORY', score: 'CRITICAL' }],
            affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' } }],
            published: '2026-03-01T00:00:00Z',
          },
          {
            id: 'OA2A-2026-0002',
            summary: 'Issue in unrelated-package',
            severity: [{ type: 'ADVISORY', score: 'HIGH' }],
            affected: [{ package: { name: 'unrelated-package', ecosystem: 'npm' } }],
            published: '2026-03-01T00:00:00Z',
          },
        ],
        total: 2,
        format: 'osv',
      }),
    });

    const result = await checkAdvisories(tempDir, 'https://registry.test');
    expect(result.advisories).toHaveLength(1);
    expect(result.advisories[0].id).toBe('OA2A-2026-0001');
    expect(result.matchedPackages).toContain('vulnerable-package');
    expect(result.matchedPackages).not.toContain('unrelated-package');
  });

  it('handles network errors gracefully', async () => {
    mockFetch.mockRejectedValue(new Error('Network error'));

    const result = await checkAdvisories(tempDir, 'https://registry.test');
    expect(result.advisories).toHaveLength(0);
    expect(result.total).toBe(0);
  });

  it('handles non-200 responses gracefully', async () => {
    mockFetch.mockResolvedValue({ ok: false, status: 500 });

    const result = await checkAdvisories(tempDir, 'https://registry.test');
    expect(result.advisories).toHaveLength(0);
  });

  it('caches advisory results', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test' }));

    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ advisories: [], total: 0, format: 'osv' }),
    });

    // First call fetches
    await checkAdvisories(tempDir, 'https://registry.test');
    expect(mockFetch).toHaveBeenCalledTimes(1);

    // Second call uses cache
    const result = await checkAdvisories(tempDir, 'https://registry.test');
    expect(mockFetch).toHaveBeenCalledTimes(1); // Not called again
    expect(result.fromCache).toBe(true);
  });

  it('detects Python dependencies from requirements.txt', async () => {
    fs.writeFileSync(path.join(tempDir, 'requirements.txt'), 'flask==2.0.0\nrequests>=2.25\n');

    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({
        advisories: [
          {
            id: 'OA2A-2026-0003',
            summary: 'Flask vulnerability',
            severity: [{ type: 'ADVISORY', score: 'HIGH' }],
            affected: [{ package: { name: 'flask', ecosystem: 'pypi' } }],
            published: '2026-03-01T00:00:00Z',
          },
        ],
        total: 1,
        format: 'osv',
      }),
    });

    const result = await checkAdvisories(tempDir, 'https://registry.test');
    expect(result.advisories).toHaveLength(1);
    expect(result.matchedPackages).toContain('flask');
  });

  describe('matching on ecosystem and version, not the name alone', () => {
    const advisory = (id: string, affected: unknown[]) => ({
      id,
      summary: `Advisory ${id}`,
      severity: [{ type: 'ADVISORY', score: 'HIGH' }],
      affected,
      published: '2026-10-01T00:00:00Z',
    });
    const serve = (advisories: unknown[]) => mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ advisories, total: advisories.length, format: 'osv' }),
    });
    const ids = (result: Awaited<ReturnType<typeof checkAdvisories>>) => result.advisories.map(a => a.id);

    // Regression: an npm advisory flagged a PyPI requirement of the same
    // name, which review reported as a high finding.
    it('does not flag a requirements.txt-only project from an npm advisory with the same package name', async () => {
      fs.writeFileSync(path.join(tempDir, 'requirements.txt'), 'requests==2.31.0\nflask>=2.0\n');
      serve([
        advisory('OA2A-2026-0201', [{ package: { name: 'requests', ecosystem: 'npm' } }]),
        advisory('OA2A-2026-0202', [{ package: { name: 'flask', ecosystem: 'npm' } }]),
      ]);

      const result = await checkAdvisories(tempDir, 'https://registry.test');

      expect(result.checked).toBe(true);
      expect(result.advisories).toHaveLength(0);
      expect(result.matchedPackages).toEqual([]);
    });

    it('flags a requirement from a PyPI advisory, comparing the name as PyPI does', async () => {
      fs.writeFileSync(path.join(tempDir, 'requirements.txt'), 'Flask_Login[extra]==0.6.0 ; python_version >= "3.8"\n');
      serve([advisory('OA2A-2026-0203', [{ package: { name: 'flask-login', ecosystem: 'PyPI' } }])]);

      const result = await checkAdvisories(tempDir, 'https://registry.test');

      expect(ids(result)).toEqual(['OA2A-2026-0203']);
      expect(result.matchedPackages).toEqual(['flask-login']);
    });

    it('does not flag a PyPI advisory against an npm dependency of the same name', async () => {
      fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ dependencies: { requests: '1.0.0' } }));
      serve([advisory('OA2A-2026-0204', [{ package: { name: 'requests', ecosystem: 'PyPI' } }])]);

      expect((await checkAdvisories(tempDir, 'https://registry.test')).advisories).toHaveLength(0);
    });

    it('flags a pinned version inside the range and not one outside it', async () => {
      fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({
        dependencies: { 'old-pkg': '1.2.0', 'new-pkg': '1.3.0', 'last-pkg': '2.0.1', 'pre-pkg': '1.3.0-rc.1' },
      }));
      fs.writeFileSync(path.join(tempDir, 'requirements.txt'), 'flask==2.0.0\ndjango==4.2.1\n');
      const semver = (events: unknown[]) => [{ type: 'SEMVER', events }];
      serve([
        advisory('OA2A-2026-0210', [{ package: { name: 'old-pkg', ecosystem: 'npm' }, ranges: semver([{ introduced: '0' }, { fixed: '1.3.0' }]) }]),
        advisory('OA2A-2026-0211', [{ package: { name: 'new-pkg', ecosystem: 'npm' }, ranges: semver([{ introduced: '0' }, { fixed: '1.3.0' }]) }]),
        advisory('OA2A-2026-0212', [{ package: { name: 'last-pkg', ecosystem: 'npm' }, ranges: semver([{ introduced: '2.0.0' }, { last_affected: '2.0.1' }]) }]),
        advisory('OA2A-2026-0213', [{ package: { name: 'pre-pkg', ecosystem: 'npm' }, ranges: semver([{ introduced: '0' }, { fixed: '1.3.0' }]) }]),
        advisory('OA2A-2026-0214', [{ package: { name: 'flask', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }]),
        advisory('OA2A-2026-0215', [{ package: { name: 'django', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '4.2' }, { fixed: '4.2.2' }] }] }]),
      ]);

      const result = await checkAdvisories(tempDir, 'https://registry.test');

      expect(ids(result)).toEqual(['OA2A-2026-0210', 'OA2A-2026-0212', 'OA2A-2026-0213', 'OA2A-2026-0215']);
      expect(result.matchedPackages).toEqual(['old-pkg', 'last-pkg', 'pre-pkg', 'django']);
    });

    it('flags a dependency whose version is a range or whose advisory range cannot be read', async () => {
      fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({
        dependencies: { 'caret-pkg': '^1.0.0', 'git-pkg': '1.0.0' },
      }));
      serve([
        advisory('OA2A-2026-0220', [{ package: { name: 'caret-pkg', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.1' }] }] }]),
        advisory('OA2A-2026-0221', [{ package: { name: 'git-pkg', ecosystem: 'npm' }, ranges: [{ type: 'GIT', events: [{ introduced: 'abc123' }] }] }]),
      ]);

      expect(ids(await checkAdvisories(tempDir, 'https://registry.test'))).toEqual(['OA2A-2026-0220', 'OA2A-2026-0221']);
    });
  });

  // Regression (#420): review and init called the check with no Registry URL,
  // so the request never left the process and the empty result read as
  // "no matching advisories found". The result now says whether a list was
  // read at all.
  it('requests the list from the Registry URL it is given', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ advisories: [], total: 0, format: 'osv' }),
    });

    await checkAdvisories(tempDir, 'https://registry.test');

    expect(mockFetch).toHaveBeenCalledTimes(1);
    expect(String(mockFetch.mock.calls[0][0])).toMatch(/^https:\/\/registry\.test\/api\/v1\/trust\/advisories\?/);
  });

  it('is checked when a list was read, including an empty one', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ advisories: [], total: 0, format: 'osv' }),
    });

    expect((await checkAdvisories(tempDir, 'https://registry.test')).checked).toBe(true);
    // The second read comes from the cache: still a list that was read.
    const cached = await checkAdvisories(tempDir, 'https://registry.test');
    expect(cached.fromCache).toBe(true);
    expect(cached.checked).toBe(true);
  });

  it('is not checked when no list was read', async () => {
    mockFetch.mockRejectedValue(new Error('Network error'));
    expect((await checkAdvisories(tempDir, 'https://registry.test')).checked).toBe(false);

    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ ok: false, status: 503 });
    expect((await checkAdvisories(tempDir, 'https://registry.test')).checked).toBe(false);

    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ ok: true, json: async () => ({ error: 'maintenance' }) });
    expect((await checkAdvisories(tempDir, 'https://registry.test')).checked).toBe(false);
  });

  it('an empty Registry URL is not checked and sends nothing', async () => {
    const result = await checkAdvisories(tempDir, '');
    expect(result.checked).toBe(false);
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('caches the list in the home directory and writes nothing into the scanned tree', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'test' }));
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ advisories: [], total: 0, format: 'osv' }),
    });

    await checkAdvisories(tempDir, 'https://registry.test');

    expect(fs.readdirSync(tempDir)).toEqual(['package.json']);
    expect(fs.existsSync(path.join(tempHome, '.opena2a', 'cache', 'advisories.json'))).toBe(true);
  });

  // Regression: on a first review or init the cache write is the first write
  // under ~/.opena2a, so it sets that directory's mode. It used the default
  // mode, 755 under a umask of 022, where the other writers there create the
  // directory 700, and files below it became readable by other local users.
  it('creates ~/.opena2a, the cache directory and the cache file for the owner only', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ advisories: [], total: 0, format: 'osv' }),
    });
    const stateDir = path.join(tempHome, '.opena2a');
    expect(fs.existsSync(stateDir)).toBe(false);

    // Checked under the usual umask, whatever the runner's own is.
    const umask = process.umask(0o022);
    try {
      await checkAdvisories(tempDir, 'https://registry.test');
    } finally {
      process.umask(umask);
    }

    const mode = (p: string) => fs.statSync(p).mode & 0o777;
    expect(mode(stateDir)).toBe(0o700);
    expect(mode(path.join(stateDir, 'cache'))).toBe(0o700);
    expect(mode(path.join(stateDir, 'cache', 'advisories.json'))).toBe(0o600);
  });

  it('does not answer from a list cached for another Registry', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ advisories: [], total: 0, format: 'osv' }),
    });

    await checkAdvisories(tempDir, 'https://registry.test');
    const other = await checkAdvisories(tempDir, 'https://other-registry.test');

    expect(mockFetch).toHaveBeenCalledTimes(2);
    expect(String(mockFetch.mock.calls[1][0])).toMatch(/^https:\/\/other-registry\.test\//);
    expect(other.fromCache).toBe(false);
  });

  describe('a list holding entries of the wrong shape (#464)', () => {
    const GOOD = {
      id: 'OA2A-2026-0001',
      summary: 'Advisory in vulnerable-package',
      severity: [{ type: 'ADVISORY', score: 'HIGH' }],
      affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' } }],
      published: '2026-10-01T00:00:00Z',
    };
    // Four entries that are not objects, two objects whose `affected` holds
    // no object, and two that match: a `ranges` object, an `events` object
    // with a numeric ecosystem, and a well-formed entry with a numeric ID,
    // which is left out as it has no text id.
    const MIXED = [
      null, 7, 'text', [],
      { ...GOOD, affected: { package: { name: 'vulnerable-package' } } },
      { ...GOOD, affected: [null, 5] },
      { ...GOOD, affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' }, ranges: {} }] },
      { ...GOOD, affected: [{ package: { name: 'vulnerable-package', ecosystem: 5 }, ranges: [{ type: 'SEMVER', events: {} }] }] },
      { ...GOOD, id: 7 },
    ];

    beforeEach(() => {
      fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({
        name: 'test-project', dependencies: { 'vulnerable-package': '1.0.0' },
      }));
    });

    function expectMixedRead(result: Awaited<ReturnType<typeof checkAdvisories>>): void {
      expect(result.checked).toBe(true);
      expect(result.listed).toBe(4);
      expect(result.total).toBe(9);
      expect(result.matchedPackages).toEqual(['vulnerable-package']);
      expect(result.advisories).toHaveLength(2);
      for (const advisory of result.advisories) {
        expect(typeof advisory.id).toBe('string');
        expect(advisory.affected[0].package.ecosystem === 'npm' || advisory.affected[0].package.ecosystem === '').toBe(true);
        expect(fixedVersions(advisory, 'vulnerable-package')).toEqual([]);
      }
    }

    // Regression (#464): read as received, a null entry or an `affected`
    // object stopped the check with a TypeError, and in review so did a
    // `ranges` or `events` object, a numeric ecosystem or a numeric ID.
    it('reads it from the Registry: the entries that are not objects are left out and the rest compared', async () => {
      mockFetch.mockResolvedValue({ ok: true, json: async () => ({ advisories: MIXED, format: 'osv' }) });

      expectMixedRead(await checkAdvisories(tempDir, 'https://registry.test'));
    });

    it('reads it from the cache the same way, without a request', async () => {
      const cacheDir = path.join(tempHome, '.opena2a', 'cache');
      fs.mkdirSync(cacheDir, { recursive: true });
      fs.writeFileSync(path.join(cacheDir, 'advisories.json'), JSON.stringify({
        fetchedAt: Date.now(), registryUrl: 'https://registry.test', data: { advisories: MIXED, format: 'osv' },
      }));

      const result = await checkAdvisories(tempDir, 'https://registry.test');

      expect(mockFetch).not.toHaveBeenCalled();
      expect(result.fromCache).toBe(true);
      expectMixedRead(result);
    });

    it('caches the list as it was read, and reads that copy back alike', async () => {
      mockFetch.mockResolvedValue({ ok: true, json: async () => ({ advisories: MIXED, format: 'osv' }) });

      await checkAdvisories(tempDir, 'https://registry.test');
      const cached = await checkAdvisories(tempDir, 'https://registry.test');

      expect(mockFetch).toHaveBeenCalledTimes(1);
      expect(cached.fromCache).toBe(true);
      expectMixedRead(cached);
    });

    // Regression (#464): each severity entry that was not an object, or whose
    // score was not text, was left out, so the entry after it rated the
    // advisory. Only the first entry rates an advisory: when it is malformed,
    // the advisory gives no severity.
    it('reads an advisory whose first severity entry is malformed as giving no severity, not by a later entry', async () => {
      const CRITICAL = { type: 'ADVISORY', score: 'CRITICAL' };
      const FIRSTS = [null, 7, 'HIGH', [], { type: 'ADVISORY' }, { type: 'ADVISORY', score: 9 }];
      mockFetch.mockResolvedValue({
        ok: true,
        json: async () => ({
          advisories: [
            ...FIRSTS.map((first, i) => ({ ...GOOD, id: `OA2A-2026-010${i}`, severity: [first, CRITICAL] })),
            { ...GOOD, id: 'OA2A-2026-0199', severity: [{ type: 'ADVISORY', score: 'HIGH' }, CRITICAL] },
          ],
          format: 'osv',
        }),
      });

      const result = await checkAdvisories(tempDir, 'https://registry.test');

      expect(result.advisories).toHaveLength(FIRSTS.length + 1);
      for (const advisory of result.advisories.slice(0, FIRSTS.length)) {
        expect(advisory.severity, advisory.id).toEqual([]);
      }
      expect(result.advisories[FIRSTS.length].severity).toEqual([{ type: 'ADVISORY', score: 'HIGH' }, CRITICAL]);
    });
  });

  // The advisory check never stops review or init, whatever it meets.
  it('leaves the advisories not checked when the read throws', async () => {
    mockFetch.mockResolvedValue({ ok: true, json: async () => ({ advisories: [], total: 0, format: 'osv' }) });
    mockHome.fail = true;

    const result = await readAdvisories(tempDir, async () => 'https://registry.test');

    expect(result.checked).toBe(false);
    expect(result.reason).toBe('the advisory list could not be read or compared');
  });

  it('printAdvisoryWarnings outputs to stdout', () => {
    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => { chunks.push(String(chunk)); return true; }) as any;

    printAdvisoryWarnings({
      advisories: [
        {
          id: 'OA2A-2026-0001',
          summary: 'Test advisory',
          severity: [{ type: 'ADVISORY', score: 'CRITICAL' }],
          affected: [{ package: { name: 'test-pkg', ecosystem: 'npm' } }],
          published: '2026-03-01T00:00:00Z',
        },
      ],
      matchedPackages: ['test-pkg'],
      total: 1,
      fromCache: false,
      checked: true,
    });

    process.stdout.write = origWrite;
    const output = chunks.join('');
    expect(output).toContain('CRITICAL');
    expect(output).toContain('Test advisory');
  });

  // Regression (#464): the advisory text is the Registry's, and init printed
  // it as received, so an ESC sequence reached the terminal and the text
  // after a newline printed as a line of its own.
  it('printAdvisoryWarnings removes control characters from Registry text', () => {
    const chunks: string[] = [];
    const origWrite = process.stdout.write;
    process.stdout.write = ((chunk: any) => { chunks.push(String(chunk)); return true; }) as any;
    try {
      printAdvisoryWarnings({
        advisories: [{
          id: 'OA2A-2026-0001\x1b]0;title\x07',
          summary: 'Bad thing\x1b[31mRED\nFORGED LINE',
          severity: [{ type: 'ADVISORY', score: 'HIGH' }],
          affected: [{ package: { name: 'test-pkg\r\nFORGED PKG', ecosystem: 'npm' } }],
          published: '2026-10-01T00:00:00Z',
        }],
        matchedPackages: ['test-pkg\nFORGED MATCH'],
        total: 1,
        listed: 1,
        fromCache: false,
        checked: true,
        reason: null,
        turnedOff: false,
        urlRefused: false,
      });
    } finally {
      process.stdout.write = origWrite;
    }
    const output = chunks.join('');
    expect(output).not.toContain('\x1b');
    expect(output).not.toContain('\x07');
    expect(output).not.toContain('\r');
    expect(output).toContain('Bad thing[31mREDFORGED LINE');
    expect(output.split('\n').some(l => /^\s*FORGED/.test(l))).toBe(false);
  });

  // Regression (#464): a registry.url ending in "/" requested
  // "//api/v1/trust/advisories".
  it('joins a Registry URL that ends in "/" with one slash', async () => {
    mockFetch.mockResolvedValue({ ok: true, json: async () => ({ advisories: [], total: 0, format: 'osv' }) });

    await checkAdvisories(tempDir, 'https://registry.test/');

    expect(String(mockFetch.mock.calls[0][0])).toMatch(/^https:\/\/registry\.test\/api\/v1\/trust\/advisories\?/);
  });

  it('reads the window and limit it states, and reports a total above the list it read', async () => {
    mockFetch.mockResolvedValue({ ok: true, json: async () => ({ advisories: [], total: 250, format: 'osv' }) });

    const result = await checkAdvisories(tempDir, 'https://registry.test');

    const url = new URL(String(mockFetch.mock.calls[0][0]));
    expect(url.searchParams.get('limit')).toBe('100');
    const days = (Date.now() - Date.parse(url.searchParams.get('since') as string)) / 86_400_000;
    expect(days).toBeGreaterThanOrEqual(29);
    expect(days).toBeLessThanOrEqual(31);
    expect(result.checked).toBe(true);
    expect(result.listed).toBe(0);
    expect(result.total).toBe(250);
  });

  // Regression (#552): a Registry that answered with more advisories than the
  // limit had all of them compared, while the report said at most the limit
  // were read.
  it('compares at most the limit when the Registry answers with more, and keeps the total', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({
      name: 'test-project', dependencies: { 'vulnerable-package': '1.0.0' },
    }));
    const advisories = Array.from({ length: 150 }, (_, i) => ({
      id: `OA2A-2026-${String(i).padStart(4, '0')}`,
      summary: `Advisory ${i}`,
      severity: [{ type: 'ADVISORY', score: 'HIGH' }],
      affected: [{ package: { name: 'vulnerable-package', ecosystem: 'npm' } }],
      published: '2026-10-01T00:00:00Z',
    }));
    mockFetch.mockResolvedValue({ ok: true, json: async () => ({ advisories, total: 150, format: 'osv' }) });

    const result = await checkAdvisories(tempDir, 'https://registry.test');

    expect(result.listed).toBe(100);
    expect(result.total).toBe(150);
    expect(result.advisories).toHaveLength(100);
    expect(result.advisories.map(a => a.id)).toEqual(advisories.slice(0, 100).map(a => a.id));
  });

  // Regression (#464): a refused registry.url left the advisories "not
  // checked" with nothing that named the URL or the refusal.
  it('names the refusal of a configured Registry URL and sends nothing', async () => {
    const direct = await checkAdvisories(tempDir, 'http://registry.internal.example');
    expect(direct.checked).toBe(false);
    expect(direct.reason).toBe('Registry URL must use HTTPS: http://registry.internal.example');

    // A URL carrying a user and password; the reason names the host only.
    // The resolver throws what getRegistryUrl() throws: the validator's own
    // refusal.
    const withUserinfo = 'http://FAKE-user:FAKE-pw@registry.internal.example';
    const resolved = await readAdvisories(tempDir, async () => {
      validateRegistryUrl(withUserinfo);
      return withUserinfo;
    });
    expect(resolved.checked).toBe(false);
    expect(resolved.reason).toBe('Registry URL must use HTTPS: http://registry.internal.example');
    expect(mockFetch).not.toHaveBeenCalled();
  });

  // Regression (#464): the reason was the first line of the refusal's
  // message with `//user:password@` removed only up to a space, a `/` or an
  // `@`, so a password holding one of them reached the terminal, the JSON
  // and the report, whole or in part.
  it('names a refused Registry URL without its user name or password, whatever the password holds', async () => {
    const refused: Array<[string, string]> = [
      ['http://FAKE-user:FAKE pw@registry.internal.example', 'Registry URL must use HTTPS: http://registry.internal.example'],
      ['http://FAKE-user:FAKE\npw@registry.internal.example', 'Registry URL must use HTTPS: http://registry.internal.example'],
      ['http://FAKE-user:FAKE@pw@registry.internal.example', 'Registry URL must use HTTPS: http://registry.internal.example'],
      ['http://FAKE-user:FAKEpw@registry.internal.example/base', 'Registry URL must use HTTPS: http://registry.internal.example/base'],
      // A `/` before the `@` ends the host part, so the URL does not parse...
      ['http://FAKE-user:FAKE/pw@registry.internal.example', 'the configured registry.url is not a valid URL'],
      // ...or parses with the user name as the host and the rest of the
      // password as a port and a path, which are not shown either.
      ['http://FAKE-user:12/FAKE@registry.internal.example', 'the configured registry.url must use HTTPS'],
      ['http://FAKE-user:/FAKE@registry.internal.example', 'the configured registry.url must use HTTPS'],
    ];
    for (const [url, reason] of refused) {
      const direct = await checkAdvisories(tempDir, url);
      const resolved = await readAdvisories(tempDir, async () => {
        validateRegistryUrl(url);
        return url;
      });
      for (const result of [direct, resolved]) {
        expect(result.checked, JSON.stringify(url)).toBe(false);
        expect(result.reason, JSON.stringify(url)).toBe(reason);
        expect(result.reason, JSON.stringify(url)).not.toMatch(/fake/i);
      }
    }
    expect(mockFetch).not.toHaveBeenCalled();
  });

  // Regression (#552): nothing told a registry.url that has to be corrected
  // from a Registry that did not answer, so the report said to wait for the
  // Registry in both cases.
  it('marks a registry.url that cannot be used, and not one whose Registry did not answer', async () => {
    const viaResolver = (url: string) => readAdvisories(tempDir, async () => {
      validateRegistryUrl(url);
      return url;
    });
    // The validator refuses these, in the check and in the resolver.
    for (const url of ['http://registry.internal.example', 'http://FAKE-user:FAKE-pw@registry.internal.example', 'not a url']) {
      expect((await checkAdvisories(tempDir, url)).urlRefused, url).toBe(true);
      expect((await viaResolver(url)).urlRefused, url).toBe(true);
    }
    expect(mockFetch).not.toHaveBeenCalled();

    // The validator accepts an https URL with a user name and password; fetch
    // refuses it, as the Request constructor does here.
    mockFetch.mockImplementation(async (input: string) => new Request(input));
    for (const url of ['https://FAKE-user:FAKE-pw@registry.internal.example', 'https://FAKE-user@registry.internal.example']) {
      const result = await viaResolver(url);
      expect(result.checked, url).toBe(false);
      expect(result.urlRefused, url).toBe(true);
      expect(result.reason, url).not.toMatch(/fake/i);
    }

    // Accepted URLs: https, and http on a loopback address.
    mockFetch.mockReset();
    mockFetch.mockRejectedValue(new TypeError('fetch failed', { cause: new Error('connect ECONNREFUSED') }));
    for (const url of ['https://registry.test', 'http://localhost:8080', 'http://127.0.0.1:8080', 'http://[::1]:8080']) {
      const result = await viaResolver(url);
      expect(result.checked, url).toBe(false);
      expect(result.urlRefused, url).toBe(false);
    }
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ ok: false, status: 503 });
    expect((await viaResolver('https://registry.test')).urlRefused).toBe(false);

    // A list that was read, and a request that was turned off.
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ ok: true, json: async () => ({ advisories: [], total: 0, format: 'osv' }) });
    expect(await viaResolver('https://registry.test')).toEqual(expect.objectContaining({ checked: true, urlRefused: false }));
    expect(await readAdvisories(tempDir, async () => 'https://registry.test', true)).toEqual(expect.objectContaining({ turnedOff: true, urlRefused: false }));
  });

  it('names an error from the Registry URL resolver that is not the validator refusal without its message', async () => {
    const result = await readAdvisories(tempDir, async () => {
      throw new Error('Invalid registry URL: http://FAKE-user:FAKE pw@registry.internal.example');
    });

    expect(result.checked).toBe(false);
    expect(result.reason).toBe('the configured registry.url was refused');
    expect(result.urlRefused).toBe(true);
  });

  // fetch refuses a URL that carries a user name and password, and its
  // message repeats the URL as it was given.
  it('names the Registry by its origin in a request error that repeats the configured URL', async () => {
    mockFetch.mockImplementation(async (input: string) => new Request(input));
    for (const url of [
      'https://FAKE-user:FAKE pw@registry.internal.example',
      'https://FAKE-user:FAKE\npw@registry.internal.example',
      'https://FAKE-user:FAKE@pw@registry.internal.example',
      'https://FAKE-user:FAKEpw@registry.internal.example',
    ]) {
      const result = await checkAdvisories(tempDir, url);

      expect(result.checked, JSON.stringify(url)).toBe(false);
      expect(result.reason, JSON.stringify(url)).toMatch(/^https:\/\/registry\.internal\.example could not be read \(.*https:\/\/registry\.internal\.example\/api\/v1\/trust\/advisories\?/);
      expect(result.reason, JSON.stringify(url)).not.toMatch(/fake/i);
    }
    expect(mockFetch).toHaveBeenCalledTimes(4);
  });

  it('removes a user name and password from a request error that writes the URL as the parser does', async () => {
    mockFetch.mockRejectedValue(new TypeError('fetch failed', {
      cause: new Error('no route to https://FAKE-user:FAKE%20pw@registry.internal.example/api/v1/trust/advisories'),
    }));

    const result = await checkAdvisories(tempDir, 'https://FAKE-user:FAKE pw@registry.internal.example');

    expect(result.reason).toBe('https://registry.internal.example could not be read (fetch failed: no route to https://registry.internal.example/api/v1/trust/advisories)');
  });

  // The request goes to host `fake-user` on port 12; a request error names
  // that host and port, which hold the user name and part of the password.
  it('names a request error without its message when an @ follows the host of the Registry URL', async () => {
    mockFetch.mockRejectedValue(new TypeError('fetch failed', { cause: new Error('getaddrinfo ENOTFOUND fake-user') }));

    const result = await checkAdvisories(tempDir, 'https://FAKE-user:12/FAKE@registry.internal.example');

    expect(mockFetch).toHaveBeenCalledTimes(1);
    expect(result.reason).toBe('the configured Registry could not be read');
  });

  it('names why no list was read: an HTTP status, a timeout, an unreachable host', async () => {
    mockFetch.mockResolvedValue({ ok: false, status: 503 });
    expect((await checkAdvisories(tempDir, 'https://registry.test')).reason).toBe('https://registry.test answered HTTP 503');

    mockFetch.mockReset();
    mockFetch.mockRejectedValue(Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' }));
    expect((await checkAdvisories(tempDir, 'https://registry.test')).reason).toBe('https://registry.test did not answer within 5 seconds');

    mockFetch.mockReset();
    mockFetch.mockRejectedValue(new TypeError('fetch failed', { cause: new Error('getaddrinfo ENOTFOUND registry.test') }));
    expect((await checkAdvisories(tempDir, 'https://registry.test')).reason).toBe('https://registry.test could not be read (fetch failed: getaddrinfo ENOTFOUND registry.test)');
  });

  // Regression (#464): the request could not be skipped.
  describe('OPENA2A_ADVISORIES=off', () => {
    const saved = process.env.OPENA2A_ADVISORIES;
    afterEach(() => {
      if (saved === undefined) delete process.env.OPENA2A_ADVISORIES;
      else process.env.OPENA2A_ADVISORIES = saved;
    });

    it('skips the request and reports the advisories as not checked', async () => {
      process.env.OPENA2A_ADVISORIES = 'off';
      const resolve = vi.fn(async () => 'https://registry.test');

      const result = await readAdvisories(tempDir, resolve);

      expect(mockFetch).not.toHaveBeenCalled();
      expect(resolve).not.toHaveBeenCalled();
      expect(result.checked).toBe(false);
      expect(result.turnedOff).toBe(true);
      expect(result.reason).toContain('OPENA2A_ADVISORIES=off');
    });

    it('any other value makes the request', async () => {
      process.env.OPENA2A_ADVISORIES = 'on';
      mockFetch.mockResolvedValue({ ok: true, json: async () => ({ advisories: [], total: 0, format: 'osv' }) });

      const result = await readAdvisories(tempDir, async () => 'https://registry.test');

      expect(mockFetch).toHaveBeenCalledTimes(1);
      expect(result.checked).toBe(true);
    });
  });

  it('fixedVersions reads plain fixed versions for the package and drops anything else', () => {
    const advisory = {
      id: 'OA2A-2026-0004',
      summary: 'x',
      severity: [],
      published: '2026-10-01T00:00:00Z',
      affected: [
        { package: { name: 'pkg', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.3.0' }, { fixed: '2.0.1-rc.1' }, { fixed: '1.3.0' }, { fixed: '3.0.0; touch x' }] }] },
        { package: { name: 'other', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ fixed: '9.9.9' }] }] },
      ],
    };
    expect(fixedVersions(advisory, 'pkg')).toEqual(['1.3.0', '2.0.1-rc.1']);
    expect(fixedVersions(advisory, 'missing')).toEqual([]);
  });
});
