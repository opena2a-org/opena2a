/**
 * enrichFromRegistry: what is asked of the Registry's batch endpoint and
 * which asset each answer is filed under. An answer carries a name and a type
 * and no ecosystem, so a PyPI package and an npm package of one name are told
 * apart only by the request the answer came back on.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const registry = vi.hoisted(() => ({
  batchQuery: vi.fn(),
}));

vi.mock('@opena2a/registry-client', () => ({
  RegistryClient: class {
    batchQuery = registry.batchQuery;
  },
}));

import { enrichFromRegistry, enrichmentKey, mcpServerAsset } from '../../src/util/registry-enrichment.js';

type Query = { name: string; type: string; ecosystem?: string };

/** An answer for every package asked about, scored by `scoreOf`. */
function answerAll(scoreOf: (query: Query) => number) {
  return async (packages: Query[]) => ({
    results: packages.map((p) => ({
      name: p.name, packageType: p.type, trustScore: scoreOf(p), trustLevel: 3, verdict: 'passed', communityScans: 2, found: true,
    })),
    meta: { total: packages.length, found: packages.length, notFound: 0 },
  });
}

describe('enrichFromRegistry', () => {
  // A lookup is counted in ~/.opena2a/history.json; the count of these
  // lookups goes to a directory of their own.
  let home: string;
  let savedHome: string | undefined;

  beforeEach(() => {
    registry.batchQuery.mockReset();
    savedHome = process.env.HOME;
    home = mkdtempSync(join(tmpdir(), 'opena2a-enrichment-'));
    process.env.HOME = home;
  });

  afterEach(() => {
    if (savedHome === undefined) delete process.env.HOME;
    else process.env.HOME = savedHome;
    rmSync(home, { recursive: true, force: true });
  });

  it('asks for npm packages by name and type in one request, and files each answer under name:type', async () => {
    registry.batchQuery.mockImplementation(answerAll(() => 0.8));

    const enrichments = await enrichFromRegistry(
      [mcpServerAsset('@modelcontextprotocol/server-filesystem', 'npm'), mcpServerAsset('pkg')],
      'https://api.oa2a.org',
    );

    expect(registry.batchQuery.mock.calls.map((call) => call[0])).toEqual([[
      { name: '@modelcontextprotocol/server-filesystem', type: 'mcp_server' },
      { name: 'pkg', type: 'mcp_server' },
    ]]);
    expect([...enrichments.keys()]).toEqual(['@modelcontextprotocol/server-filesystem:mcp_server', 'pkg:mcp_server']);
    expect(enrichments.get('pkg:mcp_server')).toMatchObject({ name: 'pkg', packageType: 'mcp_server', trustScore: 0.8, communityScans: 2 });
  });

  it('asks for a PyPI package in a request of its own, with its ecosystem, and keeps its answer apart from an npm package of the same name', async () => {
    registry.batchQuery.mockImplementation(answerAll((query) => (query.ecosystem === 'pypi' ? 0.3 : 0.9)));
    const npm = mcpServerAsset('mcp-server-fetch', 'npm');
    const pypi = mcpServerAsset('mcp-server-fetch', 'pypi');

    const enrichments = await enrichFromRegistry([npm, pypi], 'https://api.oa2a.org');

    expect(registry.batchQuery.mock.calls.map((call) => call[0])).toEqual([
      [{ name: 'mcp-server-fetch', type: 'mcp_server' }],
      [{ name: 'mcp-server-fetch', type: 'mcp_server', ecosystem: 'pypi' }],
    ]);
    expect(enrichmentKey(npm)).toBe('mcp-server-fetch:mcp_server');
    expect(enrichmentKey(pypi)).toBe('mcp-server-fetch:mcp_server:pypi');
    expect(enrichments.get(enrichmentKey(npm))?.trustScore).toBe(0.9);
    expect(enrichments.get(enrichmentKey(pypi))?.trustScore).toBe(0.3);
  });

  it('keeps the answers of one request when the other fails', async () => {
    registry.batchQuery.mockImplementation(async (packages: Query[]) => {
      if (packages[0].ecosystem === 'pypi') throw new Error('timeout');
      return answerAll(() => 0.9)(packages);
    });

    const enrichments = await enrichFromRegistry(
      [mcpServerAsset('mcp-server-fetch', 'pypi'), mcpServerAsset('pkg', 'npm')],
      'https://api.oa2a.org',
    );

    expect([...enrichments.keys()]).toEqual(['pkg:mcp_server']);
  });

  it('names the packages of the request that failed, with the reason, and not those of the one answered', async () => {
    registry.batchQuery.mockImplementation(async (packages: Query[]) => {
      if (packages[0].ecosystem === 'pypi') throw new Error('timeout');
      return answerAll(() => 0.9)(packages);
    });

    const setAside: { reason: string; packages: string[] }[] = [];
    await enrichFromRegistry(
      [mcpServerAsset('mcp-server-fetch', 'pypi'), mcpServerAsset('mcp-server-git', 'pypi'), mcpServerAsset('pkg', 'npm')],
      'https://api.oa2a.org',
      setAside,
    );

    expect(setAside).toEqual([{ reason: 'timeout', packages: ['mcp-server-fetch', 'mcp-server-git'] }]);
  });

  it('sets nothing aside when every request is answered', async () => {
    registry.batchQuery.mockImplementation(answerAll(() => 0.9));
    const setAside: { reason: string; packages: string[] }[] = [];
    await enrichFromRegistry([mcpServerAsset('pkg', 'npm')], 'https://api.oa2a.org', setAside);
    expect(setAside).toEqual([]);
  });

  it('asks nothing for no assets', async () => {
    expect((await enrichFromRegistry([], 'https://api.oa2a.org')).size).toBe(0);
    expect(registry.batchQuery).not.toHaveBeenCalled();
  });
});
