/**
 * Loopback hosts skip the proxy: localhost, 127.0.0.0/8, ::1, the
 * IPv4-mapped loopback range ::ffff:127.0.0.0/104 and 0.0.0.0. Nothing here
 * leaves this machine.
 */
import { describe, it, expect, afterEach } from 'vitest';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { envProxyFor, isNoProxyHost, resetEnvProxy, routeThroughEnvProxy } from '../../src/util/env-proxy.js';
import { realFetch } from '../setup/offline-fetch.js';

const env = { HTTP_PROXY: 'http://proxy:3128', HTTPS_PROXY: 'http://proxy:3128' };

describe('loopback hosts and the proxy', () => {
  afterEach(() => {
    resetEnvProxy();
  });

  it('exempts the IPv4-mapped loopback range and 0.0.0.0', () => {
    expect(envProxyFor('http://[::ffff:127.0.0.1]:8080', env)).toBeNull();
    expect(envProxyFor('http://0.0.0.0:8080', env)).toBeNull();
    expect(envProxyFor('https://[::ffff:127.255.0.9]', env)).toBeNull();
    expect(envProxyFor('http://[0:0:0:0:0:ffff:7f00:1]:8080', env)).toBeNull();
    expect(envProxyFor('http://0:8080', env)).toBeNull();
    expect(envProxyFor('http://127.4.5.6:8080', env)).toBeNull();
    expect(routeThroughEnvProxy('http://[::ffff:127.0.0.1]:8080', env)).toBeNull();
    expect(routeThroughEnvProxy('http://0.0.0.0:8080', env)).toBeNull();
  });

  it('exempts them when the host is written without URL normalisation', () => {
    expect(isNoProxyHost('::ffff:127.0.0.1', '8080', {})).toBe(true);
    expect(isNoProxyHost('[::FFFF:127.0.0.1]', '8080', {})).toBe(true);
    expect(isNoProxyHost('::ffff:7f00:1', '8080', {})).toBe(true);
    expect(isNoProxyHost('0.0.0.0', '8080', {})).toBe(true);
  });

  it('still sends neighbouring addresses through the proxy', () => {
    expect(envProxyFor('http://[::ffff:128.0.0.1]:8080', env)).not.toBeNull();
    expect(envProxyFor('http://[::ffff:10.0.0.1]:8080', env)).not.toBeNull();
    expect(envProxyFor('http://[::7f00:1]:8080', env)).not.toBeNull();
    expect(envProxyFor('http://0.0.0.1:8080', env)).not.toBeNull();
    expect(envProxyFor('http://[::]:8080', env)).not.toBeNull();
    expect(envProxyFor('http://128.0.0.1:8080', env)).not.toBeNull();
  });

  it('keeps them off the proxy once the proxy is on for another host', async () => {
    const proxied: string[] = [];
    const proxy = http.createServer((req, res) => {
      proxied.push(req.url ?? '');
      res.end('proxied');
    });
    await new Promise<void>((resolve) => proxy.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = proxy.address() as AddressInfo;
      const route = routeThroughEnvProxy('http://aim.scratch.invalid', { HTTP_PROXY: `http://127.0.0.1:${port}` });
      expect(route?.routing).toBe('cli');
      // Port 9 (discard) has no listener: a request that goes direct fails,
      // one that goes through the proxy reaches the server above.
      for (const host of ['[::ffff:127.0.0.1]', '0.0.0.0', '[::1]']) {
        const url = `http://${host}:9/`;
        await realFetch(url, { signal: AbortSignal.timeout(5000) }).catch(() => null);
        await new Promise<void>((resolve) => {
          http.get(url, (res) => { res.resume(); res.on('end', resolve); }).on('error', () => resolve());
        });
      }
      expect(proxied).toEqual([]);
    } finally {
      await new Promise<void>((resolve) => proxy.close(() => resolve()));
    }
  });
});
