/**
 * loadMcpScanCatalog gives protect, init and shield init the catalog, its
 * allowlist and its published example values for the MCP config scans. The
 * loaders of credential-patterns.ts give an empty result when the catalog
 * package cannot be loaded. That is not passed on in silence: it is said once
 * on the error stream, and the scans then run the local patterns only.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';

const load = vi.hoisted(() => ({ fails: false }));

vi.mock('../../src/util/credential-patterns.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/credential-patterns.js')>();
  return {
    ...actual,
    loadCanonicalPatterns: async () => (load.fails ? [] : actual.loadCanonicalPatterns()),
    loadCanonicalAllowlist: async () => (load.fails ? null : actual.loadCanonicalAllowlist()),
    loadKnownExampleKeys: async () => (load.fails ? new Set<string>() : actual.loadKnownExampleKeys()),
  };
});

import { loadMcpScanCatalog } from '../../src/util/ai-config.js';

async function stderrOf<T>(fn: () => Promise<T>): Promise<{ result: T; stderr: string }> {
  const chunks: string[] = [];
  const original = process.stderr.write;
  process.stderr.write = ((chunk: unknown) => { chunks.push(String(chunk)); return true; }) as typeof process.stderr.write;
  try {
    return { result: await fn(), stderr: chunks.join('') };
  } finally {
    process.stderr.write = original;
  }
}

afterEach(() => {
  load.fails = false;
});

describe('loadMcpScanCatalog', () => {
  // This case runs first: the failure is said once per process.
  it('gives the catalog, its allowlist and its example values, and says nothing when they load', async () => {
    const { result, stderr } = await stderrOf(() => loadMcpScanCatalog());

    expect(result.catalog.some(cp => cp.id === 'stripe')).toBe(true);
    expect(typeof result.isKnownExample).toBe('function');
    expect(result.knownExampleKeys.size).toBeGreaterThan(0);
    expect(stderr).toBe('');
  });

  it('says a failed load once on the error stream and gives what the loaders gave', async () => {
    load.fails = true;

    const first = await stderrOf(() => loadMcpScanCatalog());
    expect(first.result).toEqual({ catalog: [], isKnownExample: null, knownExampleKeys: new Set() });
    expect(first.stderr).toBe(
      'The credential catalog (@opena2a/credential-patterns) could not be loaded: MCP configs are matched ' +
      'with the built-in patterns only, and a published example value is not left out.\n',
    );

    const second = await stderrOf(() => loadMcpScanCatalog());
    expect(second.result.catalog).toEqual([]);
    expect(second.stderr).toBe('');
  });
});
