/**
 * The line a user reads when a registry call failed. The errors here are made
 * by the registry client itself, given a fetch that fails the way the runtime
 * does, so the test holds the CLI's line to what the client really says.
 * Nothing reaches the network.
 */
import { describe, it, expect } from 'vitest';
import { RegistryClient } from '@opena2a/registry-client';
import { describeRegistryFailure, retryAfterSecondsOf, retryHint } from '../../src/util/registry-failure.js';

function clientFailingWith(fetchImpl: () => Promise<unknown>): RegistryClient {
  return new RegistryClient({
    baseUrl: 'https://registry.example',
    userAgent: 'opena2a-cli-test/0.0.0',
    fetch: fetchImpl as unknown as typeof fetch,
  });
}

async function errorOf(fetchImpl: () => Promise<unknown>): Promise<unknown> {
  return clientFailingWith(fetchImpl).checkTrust('some-package', 'mcp_server').catch((err: unknown) => err);
}

/** What the runtime's fetch rejects with: "fetch failed", the reason kept in `cause`. */
function fetchFailed(code: string, message: string): () => Promise<never> {
  return async () => {
    throw new TypeError('fetch failed', { cause: Object.assign(new Error(message), { code }) });
  };
}

describe('describeRegistryFailure', () => {
  it.each([
    ['ECONNREFUSED', 'connect ECONNREFUSED 127.0.0.1:443', /refused/],
    ['ENOTFOUND', 'getaddrinfo ENOTFOUND registry.example', /not found/],
    ['CERT_HAS_EXPIRED', 'certificate has expired', /certificate/],
    ['ECONNRESET', 'read ECONNRESET', /reset/],
  ])('names the cause of a network failure (%s)', async (code, message, says) => {
    const line = describeRegistryFailure(await errorOf(fetchFailed(code, message)));
    expect(line).toMatch(says);
    expect(line).toContain(code);
    expect(line).toContain('registry.example');
    expect(line).not.toBe('Registry network error: fetch failed');
  });

  it('gives the wait the registry asked for on a 429, once', async () => {
    const err = await errorOf(async () => new Response('', { status: 429, headers: { 'Retry-After': '30' } }));
    expect(retryAfterSecondsOf(err)).toBe(30);
    expect(retryHint(err)).toBe('Retry after 30 seconds.');
    const line = describeRegistryFailure(err) ?? '';
    expect(line).toContain('429');
    expect(line.match(/30 seconds/g)).toHaveLength(1);
  });

  it('gives no retry hint when the registry named no wait', async () => {
    const err = await errorOf(async () => new Response('', { status: 429 }));
    expect(retryAfterSecondsOf(err)).toBeNull();
    expect(retryHint(err)).toBeNull();
    expect(describeRegistryFailure(err)).toContain('429');
  });

  it('adds the hint to a message that does not name the wait', () => {
    // An error shaped like the client's, whose message says nothing of the wait.
    const err = Object.assign(new Error('Registry API returned 429'), { code: 'rate_limited', retryAfterSeconds: 1 });
    expect(describeRegistryFailure(err)).toBe('Registry API returned 429. Retry after 1 second.');
  });

  it('works with an error that has only a message, as an older client gives', () => {
    expect(describeRegistryFailure(new Error('Registry network error: fetch failed')))
      .toBe('Registry network error: fetch failed');
  });

  it('prints one plain line: no control characters or terminal sequences, bounded length', () => {
    const line = describeRegistryFailure(new Error(`first\r\nsecond \x1B[31mred\x1B[0m\x07 ${'x'.repeat(1000)}`)) ?? '';
    expect(line.startsWith('first second red x')).toBe(true);
    // eslint-disable-next-line no-control-regex
    expect(line).not.toMatch(/[\x00-\x1F\x7F]/);
    expect(line.length).toBeLessThanOrEqual(403);
  });

  it('says nothing for a value that is not an error', () => {
    expect(describeRegistryFailure(undefined)).toBeNull();
    expect(describeRegistryFailure(null)).toBeNull();
    expect(describeRegistryFailure('text')).toBeNull();
    expect(describeRegistryFailure({ message: '' })).toBeNull();
    expect(retryAfterSecondsOf({ retryAfterSeconds: '30' })).toBeNull();
    expect(retryAfterSecondsOf({ retryAfterSeconds: -1 })).toBeNull();
  });
});
