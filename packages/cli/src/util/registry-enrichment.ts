/**
 * Registry enrichment -- queries the OpenA2A Registry for community trust data
 * about detected MCP servers and agents.
 *
 * Used by `opena2a detect --registry` to annotate scan results with trust scores,
 * community scan counts, and verification status from the public registry.
 */

import { getVersion } from './version.js';
import { validateRegistryUrl } from './validate-registry-url.js';
import { recordRegistryLookups } from './report-submission.js';
import { describeRegistryFailure } from './registry-failure.js';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface RegistryEnrichment {
  name: string;
  packageType: string;
  trustScore: number;
  trustLevel: number;
  verdict: string;
  communityScans: number;
  verified: boolean;
  scanStatus: string;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const REGISTRY_TIMEOUT_MS = 5000;
const DEFAULT_REGISTRY_BASE = 'https://api.oa2a.org';

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/** A package to ask the Registry about. `ecosystem` is set only for a package outside npm. */
export interface RegistryAsset {
  name: string;
  type: string;
  ecosystem?: 'npm' | 'pypi';
}

/**
 * The asset detect asks the Registry about for an MCP server that runs
 * `name`. An npm package is asked for by name and type, as it always was; a
 * PyPI package carries its ecosystem, so that the answer is not the one for
 * an npm package of the same name.
 */
export function mcpServerAsset(name: string, ecosystem?: 'npm' | 'pypi'): RegistryAsset {
  return ecosystem === 'pypi' ? { name, type: 'mcp_server', ecosystem } : { name, type: 'mcp_server' };
}

/**
 * The key enrichFromRegistry files the answer for `asset` under:
 * "name:type", followed by ":ecosystem" when the asset names one.
 */
export function enrichmentKey(asset: RegistryAsset): string {
  return asset.ecosystem ? `${asset.name}:${asset.type}:${asset.ecosystem}` : `${asset.name}:${asset.type}`;
}

/**
 * The packages of one request that got no answer, and why. One request holds
 * every package of one ecosystem, and the registry client rejects the whole
 * request when it fails or when one of its results is not a trust answer, so
 * every package of that request is named here, not only the one at fault.
 */
export interface RegistryLookupsSetAside {
  /** Why the request gave no answer, in one line that is safe to print. */
  reason: string;
  /** The packages the request asked about. */
  packages: string[];
}

/** The reason given for a request that failed with an error that says nothing printable. */
const UNNAMED_FAILURE = 'the registry lookup failed';

/**
 * Enrich a list of assets with community trust data from the OpenA2A Registry.
 *
 * Uses the batch endpoint for efficiency, one request for the assets that
 * name no ecosystem and one for each ecosystem named: an answer carries a
 * name and a type and no ecosystem, so only the request it came back on says
 * which of two packages of one name it describes. Handles errors gracefully
 * -- if the registry is unreachable, slow, or returns unexpected data, the
 * assets of that request are left out of the map instead of throwing, and
 * are added to `setAside` with the reason when the caller passes one.
 *
 * @param assets  Array of { name, type } to query (e.g. the packages MCP servers run), with `ecosystem` for a package outside npm
 * @param registryBaseUrl  Base URL of the registry (no trailing slash)
 * @param setAside  Receives one entry for each request that gave no answer
 * @returns Map of enrichmentKey ("name:type", or "name:type:ecosystem") -> enrichment data
 */
export async function enrichFromRegistry(
  assets: RegistryAsset[],
  registryBaseUrl?: string,
  setAside?: RegistryLookupsSetAside[],
): Promise<Map<string, RegistryEnrichment>> {
  const enrichments = new Map<string, RegistryEnrichment>();

  if (assets.length === 0) {
    return enrichments;
  }

  const baseUrl = (registryBaseUrl || DEFAULT_REGISTRY_BASE).replace(/\/+$/, '');
  validateRegistryUrl(baseUrl);

  const byEcosystem = new Map<RegistryAsset['ecosystem'], RegistryAsset[]>();
  for (const asset of assets) {
    byEcosystem.set(asset.ecosystem, [...(byEcosystem.get(asset.ecosystem) ?? []), asset]);
  }

  for (const [ecosystem, group] of byEcosystem) {
    try {
      const { RegistryClient } = await import('@opena2a/registry-client');
      const client = new RegistryClient({
        baseUrl,
        userAgent: `opena2a-cli/${getVersion()}`,
        timeoutMs: REGISTRY_TIMEOUT_MS,
      });

      const response = await client.batchQuery(
        group.map((a) => (ecosystem ? { name: a.name, type: a.type, ecosystem } : { name: a.name, type: a.type })),
      );

      let answered = 0;
      let withSharedScans = 0;
      for (const result of response.results) {
        if (!result.packageType) continue;
        answered++;
        if ((result.communityScans ?? 0) > 0) withSharedScans++;
        const key = enrichmentKey({ name: result.name, type: result.packageType, ecosystem });
        enrichments.set(key, {
          name: result.name,
          packageType: result.packageType,
          trustScore: result.trustScore,
          trustLevel: result.trustLevel,
          verdict: result.verdict,
          communityScans: result.communityScans ?? 0,
          verified: result.verdict === 'verified' || result.trustLevel >= 4,
          scanStatus: result.scanStatus ?? '',
        });
      }
      // Counted on this machine for `opena2a config contribute`; not sent.
      recordRegistryLookups(answered, withSharedScans);
    } catch (err) {
      // Registry unreachable, timed out, or returned bad data: the packages of
      // this request get no trust data, and the caller is told which and why.
      setAside?.push({
        reason: describeRegistryFailure(err) ?? UNNAMED_FAILURE,
        packages: group.map((a) => a.name),
      });
    }
  }

  return enrichments;
}

/**
 * Format a trust score (0-1 float) as a human-readable "X/100" string.
 */
export function formatTrustScore(score: number): string {
  return `${Math.round(score * 100)}/100`;
}

/**
 * Build a concise trust label for text output.
 * Examples: "Trust: 92/100 | 45 community scans"
 *           "Trust: 50/100 | listed"
 *           "No registry data"
 */
export function formatTrustLabel(enrichment: RegistryEnrichment | undefined): string {
  if (!enrichment) {
    return 'No registry data';
  }

  const score = formatTrustScore(enrichment.trustScore);
  const parts = [`Trust: ${score}`];

  if (enrichment.communityScans > 0) {
    parts.push(`${enrichment.communityScans} community scan${enrichment.communityScans !== 1 ? 's' : ''}`);
  } else if (enrichment.verdict) {
    parts.push(enrichment.verdict);
  }

  return parts.join(' | ');
}
