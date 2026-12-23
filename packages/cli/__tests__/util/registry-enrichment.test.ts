/**
 * What `detect --registry` takes from the Registry's batch answer.
 *
 * The batch answer has a result for every name asked about, the ones the
 * Registry has no record of included: those carry the all-zero packageId (or
 * none), a level of 0 and the verdict "unknown". Kept as a record, such a
 * result was worded by its level and read "Blocked (level 0 of 4)" in red
 * with "Blocked by registry" under it, for a package the Registry never
 * examined. It is left out, so the server stays without trust data.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { enrichFromRegistry } from '../../src/util/registry-enrichment.js';
import { describeTrustAnswer, loadTrustWords } from '../../src/util/trust-answer.js';

const NULL_UUID = '00000000-0000-0000-0000-000000000000';
const REGISTRY = 'https://test-registry.example.com';
const mockFetch = vi.fn();

function batchAnswers(results: Record<string, unknown>[]): void {
  mockFetch.mockImplementation(async () => new Response(
    JSON.stringify({ results, total: results.length }),
    { status: 200, headers: { 'Content-Type': 'application/json' } },
  ));
}

beforeEach(() => {
  mockFetch.mockReset();
  vi.stubGlobal('fetch', mockFetch);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('enrichFromRegistry', () => {
  it('leaves out a package the registry has no record of, whatever level its answer carries', async () => {
    batchAnswers([
      { packageId: NULL_UUID, name: 'zero-id', packageType: 'mcp_server', trustLevel: 0, trustScore: 0, verdict: 'unknown' },
      { name: 'no-id', packageType: 'mcp_server', trustLevel: 0, trustScore: 0, verdict: 'unknown' },
      { packageId: null, name: 'null-id', packageType: 'mcp_server', trustLevel: 0, trustScore: 0, verdict: 'unknown' },
    ]);

    const enrichments = await enrichFromRegistry(
      ['zero-id', 'no-id', 'null-id'].map((name) => ({ name, type: 'mcp_server' })),
      REGISTRY,
    );

    expect(mockFetch).toHaveBeenCalledTimes(1);
    expect([...enrichments.keys()]).toEqual([]);
  });

  it('keeps a package the registry blocks: that level 0 is a verdict', async () => {
    batchAnswers([
      { packageId: '11111111-1111-1111-1111-111111111111', name: 'blocked-pkg', packageType: 'mcp_server', trustLevel: 0, trustScore: 0.05, verdict: 'blocked' },
      { packageId: NULL_UUID, name: 'unknown-pkg', packageType: 'mcp_server', trustLevel: 0, trustScore: 0, verdict: 'unknown' },
      { packageId: '22222222-2222-2222-2222-222222222222', name: 'scanned-pkg', packageType: 'mcp_server', trustLevel: 3, trustScore: 0.92, verdict: 'passed', communityScans: 2 },
    ]);

    const enrichments = await enrichFromRegistry(
      ['blocked-pkg', 'unknown-pkg', 'scanned-pkg'].map((name) => ({ name, type: 'mcp_server' })),
      REGISTRY,
    );

    expect([...enrichments.keys()].sort()).toEqual(['blocked-pkg:mcp_server', 'scanned-pkg:mcp_server']);
    expect(enrichments.get('blocked-pkg:mcp_server')).toMatchObject({ trustLevel: 0, trustScore: 0.05, verdict: 'blocked' });
    expect(enrichments.get('scanned-pkg:mcp_server')).toMatchObject({ trustLevel: 3, trustScore: 0.92, communityScans: 2 });

    // Only the record the registry holds is worded as Blocked.
    const words = await loadTrustWords();
    const labels = [...enrichments.values()].map((e) => describeTrustAnswer(words, e).label);
    expect(labels.sort()).toEqual(['Blocked (level 0 of 4)', 'Scanned (level 3 of 4)']);
  });
});
