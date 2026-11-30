/**
 * A proxy user name or password with a '%' that does not start a valid
 * percent-escape is reported as such, without printing the credential,
 * when the CLI connects to the proxy itself.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { resetEnvProxy } from '../../src/util/env-proxy.js';
import { AimClient, AimServerError } from '../../src/util/aim-client.js';

// Nothing listens here; the credentials are checked before any connection.
const PROXY = '127.0.0.1:9';

describe('proxy credentials that are not valid percent-encoding', () => {
  afterEach(() => {
    resetEnvProxy();
    vi.unstubAllEnvs();
  });

  function useProxy(url: string): void {
    resetEnvProxy({ builtInProxySupport: false });
    for (const name of ['http_proxy', 'https_proxy', 'no_proxy', 'NO_PROXY', 'NODE_USE_ENV_PROXY']) vi.stubEnv(name, '');
    vi.stubEnv('HTTP_PROXY', url);
    vi.stubEnv('HTTPS_PROXY', url);
  }

  async function failure(target: string): Promise<string> {
    const client = new AimClient(target, { timeoutMs: 5000 });
    const err = await client.health().then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(AimServerError);
    return (err as AimServerError).message;
  }

  it('names the password as invalid percent-encoding, not "URI malformed"', async () => {
    useProxy(`http://alice:FAKEpa%zz@${PROXY}`);
    for (const target of ['http://aim.proxy-creds.invalid', 'https://aim.proxy-creds.invalid']) {
      const message = await failure(target);
      expect(message).toContain('the proxy password is not valid percent-encoding');
      expect(message).not.toMatch(/URI malformed/);
      expect(message).not.toMatch(/alice|FAKEpa/);
    }
  });

  it('names the user name as invalid percent-encoding', async () => {
    useProxy(`http://FAKEal%e2ce:secret@${PROXY}`);
    const message = await failure('https://aim.proxy-creds.invalid');
    expect(message).toContain('the proxy user name is not valid percent-encoding');
    expect(message).not.toMatch(/URI malformed|FAKEal|secret/);
  });
});
