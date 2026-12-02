/**
 * AIM requests honour HTTPS_PROXY / HTTP_PROXY / NO_PROXY, or the failure
 * names the proxy. The AIM host `aim.scratch.invalid` never resolves, so a
 * request that ignores the proxy cannot reach the stub: only the local proxy
 * maps that host to it. Nothing here leaves 127.0.0.1.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import type { AddressInfo } from 'node:net';
import { promisify } from 'node:util';
import {
  envProxyFor,
  isNoProxyHost,
  redactProxyUrl,
  describeProxyRoute,
  resetEnvProxy,
  routeThroughEnvProxy,
  fetchWithEnvProxy,
} from '../../src/util/env-proxy.js';
import { AimClient, AimServerError } from '../../src/util/aim-client.js';
import { realFetch } from '../setup/offline-fetch.js';

const AIM_HOST = 'aim.scratch.invalid';

const execFileAsync = promisify(execFile);

/** Child processes in this file are TypeScript, run under the workspace's own tsx. */
function resolveTsx(): string {
  const candidates = [
    path.resolve(__dirname, '..', '..', 'node_modules', '.bin', 'tsx'),
    path.resolve(__dirname, '..', '..', '..', '..', 'node_modules', '.bin', 'tsx'),
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) throw new Error(`tsx not found; looked in:\n${candidates.join('\n')}`);
  return found;
}

describe('envProxyFor', () => {
  it('uses HTTPS_PROXY for https targets and HTTP_PROXY for http targets', () => {
    const env = { HTTPS_PROXY: 'http://secure-proxy:3128', HTTP_PROXY: 'http://plain-proxy:3128' };
    expect(envProxyFor('https://aim.example.com', env)).toEqual({ url: 'http://secure-proxy:3128', variable: 'HTTPS_PROXY' });
    expect(envProxyFor('http://aim.example.com', env)).toEqual({ url: 'http://plain-proxy:3128', variable: 'HTTP_PROXY' });
  });

  it('prefers the lower-case variable, as curl and Node do', () => {
    const env = { https_proxy: 'http://lower:1', HTTPS_PROXY: 'http://upper:2' };
    expect(envProxyFor('https://aim.example.com', env)?.variable).toBe('https_proxy');
  });

  it('returns null when no proxy variable is set for the scheme', () => {
    expect(envProxyFor('https://aim.example.com', { HTTP_PROXY: 'http://plain-proxy:3128' })).toBeNull();
    expect(envProxyFor('https://aim.example.com', {})).toBeNull();
  });

  it('removes user name and password from the printed proxy URL', () => {
    const proxyWithUser = 'http://alice:FAKEpass@proxy.corp:8080';
    const proxy = envProxyFor('https://aim.example.com', { HTTPS_PROXY: proxyWithUser });
    expect(proxy?.url).toBe('http://proxy.corp:8080');
    expect(redactProxyUrl(proxyWithUser + '/')).not.toMatch(/alice|FAKEpass/);
  });

  it('removes user name and password from a proxy URL without a scheme or with a / in the password', () => {
    expect(redactProxyUrl('alice:FAKE-PASS@proxy.corp:8080')).toBe('proxy.corp:8080');
    expect(redactProxyUrl('http://alice:FAKE/PASS@proxy.corp:8080')).toBe('http://proxy.corp:8080');
    expect(redactProxyUrl('http://alice:1234/FAKE@proxy.corp:8080')).toBe('http://proxy.corp:8080');
    expect(envProxyFor('https://aim.example.com', { HTTPS_PROXY: 'alice:FAKE-PASS@proxy.corp:8080' })?.url)
      .toBe('proxy.corp:8080');
  });

  it('removes user name and password from a proxy value without a scheme', () => {
    // `new URL('alice:FAKEpass@proxy.corp:8080')` parses with `alice:` as the
    // scheme and keeps the password, so this form needs its own path.
    const proxy = envProxyFor('https://aim.example.com', { HTTPS_PROXY: 'alice:FAKEpass@proxy.corp:8080' });
    expect(proxy?.url).toBe('proxy.corp:8080');
    expect(redactProxyUrl('alice:FAKEpass@proxy.corp:8080')).toBe('proxy.corp:8080');
    expect(redactProxyUrl('alice:FAKEpass@proxy.corp')).toBe('proxy.corp');
    expect(redactProxyUrl('alice@proxy.corp:8080')).toBe('proxy.corp:8080');
    expect(redactProxyUrl('proxy.corp:8080')).toBe('proxy.corp:8080');
    expect(redactProxyUrl('socks5://alice:FAKEpass@proxy.corp:1080')).toBe('socks5://proxy.corp:1080');
  });

  it('removes user name and password from a value with leading whitespace or an @ in the password', () => {
    // `new URL` ignores surrounding whitespace, so the scheme test has to as
    // well, or the value falls through to the scheme-less path and loses its scheme.
    expect(redactProxyUrl(' http://alice:FAKEpass@proxy.corp:8080')).toBe('http://proxy.corp:8080');
    expect(envProxyFor('https://aim.example.com', { HTTPS_PROXY: ' http://alice:FAKEpass@proxy.corp:8080' })?.url)
      .toBe('http://proxy.corp:8080');
    expect(redactProxyUrl('\t\n http://alice:FAKEpass@proxy.corp:8080 \r\n')).toBe('http://proxy.corp:8080');
    // User info ends at the last `@` of the authority, as `new URL` reads it,
    // so a password that contains `@` is removed whole.
    expect(redactProxyUrl('alice:FAKEp@ss@proxy.corp:8080')).toBe('proxy.corp:8080');
    expect(redactProxyUrl('alice:FAKEp@ss@proxy.corp:8080/path')).toBe('proxy.corp:8080/path');
    expect(redactProxyUrl('http://alice:FAKEp@ss@proxy.corp:8080')).toBe('http://proxy.corp:8080');
    // A value `new URL` rejects takes the fallback path, which splits the same way.
    expect(redactProxyUrl('http://alice:FAKEp@ss@proxy corp:8080')).toBe('http://proxy corp:8080');
  });

  it('keeps a leading no-break space or byte order mark, which `new URL` does not ignore', () => {
    // Only U+0000 to U+0020 are trimmed, as the URL parser trims. A value that
    // starts with U+00A0 or U+FEFF is not an http URL to the CLI, so it is not
    // printed as one; its user name and password are still removed.
    for (const lead of ['\u00A0', '\uFEFF']) {
      const raw = `${lead}http://alice:FAKEpass@proxy.corp:8080`;
      expect(redactProxyUrl(raw)).toBe('proxy.corp:8080');
      const route = routeThroughEnvProxy('https://aim.example.com', { HTTPS_PROXY: raw });
      expect(route).toEqual({ proxy: { url: 'proxy.corp:8080', variable: 'HTTPS_PROXY' }, routing: 'direct' });
    }
  });

  it('honours NO_PROXY exact hosts, domain suffixes, ports and *', () => {
    const env = { HTTPS_PROXY: 'http://proxy:3128', NO_PROXY: 'internal.corp, .lan,aim.example.com:8443' };
    expect(envProxyFor('https://internal.corp', env)).toBeNull();
    expect(envProxyFor('https://aim.lan', env)).toBeNull();
    expect(envProxyFor('https://aim.example.com:8443', env)).toBeNull();
    expect(envProxyFor('https://aim.example.com', env)).not.toBeNull();
    expect(envProxyFor('https://notinternal.corp', env)).not.toBeNull();
    expect(isNoProxyHost('anything.example', '443', { NO_PROXY: '*' })).toBe(true);
    expect(isNoProxyHost('api.example.com', '443', { no_proxy: '*.example.com' })).toBe(true);
  });

  it('never sends loopback hosts through the proxy, so a local AIM keeps working', () => {
    const env = { HTTP_PROXY: 'http://proxy:3128', HTTPS_PROXY: 'http://proxy:3128' };
    expect(envProxyFor('http://localhost:8080', env)).toBeNull();
    expect(envProxyFor('http://127.0.0.1:8080', env)).toBeNull();
    expect(envProxyFor('http://[::1]:8080', env)).toBeNull();
  });
});

describe('describeProxyRoute', () => {
  const proxy = { url: 'http://proxy.corp:3128', variable: 'HTTPS_PROXY' };

  it('names the proxy and the variable when the request went through it', () => {
    const line = describeProxyRoute({ proxy, routing: 'cli' }, 'https://aim.example.com');
    expect(line).toContain('http://proxy.corp:3128');
    expect(line).toContain('HTTPS_PROXY');
    expect(line).toContain('aim.example.com');
  });

  it('says the request went direct, with the Node.js version, when the runtime cannot use the proxy', () => {
    const line = describeProxyRoute({ proxy, routing: 'direct' }, 'https://aim.example.com');
    expect(line).toContain('http://proxy.corp:3128');
    expect(line).toContain(process.version);
    expect(line).toMatch(/went direct/);
  });
});

describe('AimClient behind a proxy', () => {
  let aim: http.Server;
  let proxy: http.Server;
  let aimPort: number;
  let proxyUrl: string;
  const proxyLog: string[] = [];
  const proxyAuth: Array<string | undefined> = [];

  beforeAll(async () => {
    aim = http.createServer((req, res) => {
      res.setHeader('content-type', 'application/json');
      if (req.url === '/echo') {
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => res.end(JSON.stringify({ method: req.method, body, type: req.headers['content-type'] })));
        return;
      }
      res.end(req.url === '/health' ? JSON.stringify({ status: 'ok' }) : '{}');
    });
    await new Promise<void>((r) => aim.listen(0, '127.0.0.1', r));
    aimPort = (aim.address() as AddressInfo).port;

    // Knows AIM_HOST; refuses every other destination with 502. Its own
    // upstream requests use a private agent so they never loop through itself.
    const direct = new http.Agent();
    proxy = http.createServer((req, res) => {
      proxyLog.push(`${req.method} ${req.url}`);
      proxyAuth.push(req.headers['proxy-authorization']);
      const target = new URL(req.url ?? '');
      if (target.hostname !== AIM_HOST) { res.statusCode = 502; res.end(); return; }
      const upstream = http.request(
        { host: '127.0.0.1', port: aimPort, method: req.method, path: target.pathname + target.search, headers: req.headers, agent: direct },
        (ur) => { res.writeHead(ur.statusCode ?? 502, ur.headers); ur.pipe(res); },
      );
      req.pipe(upstream);
    });
    proxy.on('connect', (req, socket, head) => {
      proxyLog.push(`CONNECT ${req.url}`);
      proxyAuth.push(req.headers['proxy-authorization']);
      if (req.url === `hang.${AIM_HOST}:443`) {
        // Never answers; lets go once the client closes its side.
        socket.on('end', () => socket.destroy());
        return;
      }
      if (req.url === `ctl.${AIM_HOST}:443`) {
        // A refusal whose status text holds C0 (ESC, BEL) and C1 (0x85, 0x9b)
        // control bytes; Node reads them into statusMessage as they are.
        socket.end(Buffer.concat([
          Buffer.from('HTTP/1.1 502 Bad\x1b[31m Gate\x07', 'latin1'),
          Buffer.from([0x85, 0x9b]),
          Buffer.from('way\r\n\r\n', 'latin1'),
        ]));
        return;
      }
      if (req.url !== `${AIM_HOST}:${aimPort}`) { socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); return; }
      const upstream = net.connect(aimPort, '127.0.0.1', () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        upstream.write(head);
        upstream.pipe(socket);
        socket.pipe(upstream);
      });
      upstream.on('error', () => socket.destroy());
    });
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r));
    proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    proxy.closeAllConnections();
    await new Promise((r) => aim.close(r));
    await new Promise((r) => proxy.close(r));
  });

  beforeEach(() => {
    // With Node.js's built-in proxy support the runtime's own fetch carries
    // a request for AIM_HOST to the local proxy. The suite's offline stub
    // would refuse it by its URL first, and would also refuse the direct
    // request a test expects to fail, whether or not a proxy was turned on.
    vi.stubGlobal('fetch', realFetch);
  });

  afterEach(() => {
    resetEnvProxy();
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    proxyLog.length = 0;
    proxyAuth.length = 0;
  });

  function useProxyEnv(): void {
    for (const name of ['http_proxy', 'https_proxy', 'no_proxy', 'NO_PROXY', 'NODE_USE_ENV_PROXY']) vi.stubEnv(name, '');
    vi.stubEnv('HTTP_PROXY', proxyUrl);
    vi.stubEnv('HTTPS_PROXY', proxyUrl);
  }

  it('reaches AIM through HTTP_PROXY when direct access is impossible', async () => {
    useProxyEnv();
    const client = new AimClient(`http://${AIM_HOST}:${aimPort}`, { timeoutMs: 5000 });
    await expect(client.health()).resolves.toEqual({ status: 'ok' });
    expect(proxyLog.length).toBeGreaterThan(0);
    expect(proxyLog.every((line) => line.includes(AIM_HOST))).toBe(true);
  });

  it('sends https requests to the proxy and names it when the proxy refuses', async () => {
    useProxyEnv();
    const client = new AimClient(`https://${AIM_HOST}`, { timeoutMs: 5000 });
    const err = await client.health().then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(AimServerError);
    expect(proxyLog).toContain(`CONNECT ${AIM_HOST}:443`);
    expect((err as AimServerError).proxyRoute).toEqual({ proxy: { url: proxyUrl, variable: 'HTTPS_PROXY' }, routing: 'cli' });
    expect((err as AimServerError).message).toContain(proxyUrl);
  });

  describe('on a runtime without built-in proxy support', () => {
    // Stands in for Node.js releases without http.setGlobalProxyFromEnv
    // (20.x, 22.x and 24.x before 24.21 among them): the CLI connects to the
    // proxy itself. On such a runtime these run the real path.
    function withoutBuiltInSupport(): void {
      resetEnvProxy({ builtInProxySupport: false });
      useProxyEnv();
    }

    it('reaches AIM through HTTP_PROXY with its own connection to the proxy', async () => {
      withoutBuiltInSupport();
      const client = new AimClient(`http://${AIM_HOST}:${aimPort}`, { timeoutMs: 5000 });
      await expect(client.health()).resolves.toEqual({ status: 'ok' });
      expect(proxyLog).toEqual([`GET http://${AIM_HOST}:${aimPort}/health`]);
      expect(proxyAuth).toEqual([undefined]);
    });

    it('connects to the proxy itself even when NODE_USE_ENV_PROXY=1 is set', async () => {
      // Releases without http.setGlobalProxyFromEnv may ignore the variable.
      withoutBuiltInSupport();
      vi.stubEnv('NODE_USE_ENV_PROXY', '1');
      const client = new AimClient(`http://${AIM_HOST}:${aimPort}`, { timeoutMs: 5000 });
      await expect(client.health()).resolves.toEqual({ status: 'ok' });
      expect(proxyLog).toEqual([`GET http://${AIM_HOST}:${aimPort}/health`]);
    });

    it('does not turn on a proxy for the rest of the process', async () => {
      // Runs in a child process. When the test runner itself starts with
      // NODE_USE_ENV_PROXY=1 and a proxy in HTTP_PROXY or HTTPS_PROXY (as some
      // sandboxes and CI hosts set), Node.js sends this process's global fetch
      // to that proxy from startup, whatever the CLI does, and the request
      // gets an answer. The child starts without any of those variables, then
      // gets this suite's proxy in HTTP_PROXY and HTTPS_PROXY, as useProxyEnv
      // would set them, so only the CLI could make its fetch use the proxy.
      const env: NodeJS.ProcessEnv = {};
      for (const [name, value] of Object.entries(process.env)) {
        if (/^(node_use_env_proxy|(https?|all|no)_proxy)$/i.test(name)) continue;
        env[name] = value;
      }
      if (env.NODE_OPTIONS) env.NODE_OPTIONS = env.NODE_OPTIONS.replace(/--use-env-proxy\b/g, '').trim();
      env.HTTP_PROXY = proxyUrl;
      env.HTTPS_PROXY = proxyUrl;
      const { stdout } = await execFileAsync(
        resolveTsx(),
        [path.resolve(__dirname, 'fixtures', 'env-proxy-global-fetch-child.ts'), `http://${AIM_HOST}:${aimPort}`],
        { env, timeout: 60_000 },
      );
      expect(JSON.parse(stdout.trim())).toEqual({ routing: 'cli', fetched: 'failed' });
      expect(proxyLog).toEqual([]);
    }, 90_000);

    it('sends a request body and its headers through the proxy', async () => {
      withoutBuiltInSupport();
      const url = `http://${AIM_HOST}:${aimPort}/echo`;
      const res = await fetchWithEnvProxy(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ clientId: 'opena2a-cli' }),
      }, routeThroughEnvProxy(url));
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ method: 'POST', body: '{"clientId":"opena2a-cli"}', type: 'application/json' });
    });

    it('opens a CONNECT tunnel for https and names the proxy and its answer when it refuses', async () => {
      withoutBuiltInSupport();
      const client = new AimClient(`https://${AIM_HOST}`, { timeoutMs: 5000 });
      const err = await client.health().then(() => null, (e: unknown) => e);
      expect(err).toBeInstanceOf(AimServerError);
      expect(proxyLog).toEqual([`CONNECT ${AIM_HOST}:443`]);
      expect((err as AimServerError).proxyRoute).toEqual({ proxy: { url: proxyUrl, variable: 'HTTPS_PROXY' }, routing: 'cli' });
      expect((err as AimServerError).message).toContain(proxyUrl);
      expect((err as AimServerError).message).toContain('502');
    });

    it('removes C0 and C1 control characters from the status text of a CONNECT refusal', async () => {
      withoutBuiltInSupport();
      const client = new AimClient(`https://ctl.${AIM_HOST}`, { timeoutMs: 5000 });
      const err = await client.health().then(() => null, (e: unknown) => e);
      expect(err).toBeInstanceOf(AimServerError);
      expect(proxyLog).toEqual([`CONNECT ctl.${AIM_HOST}:443`]);
      const message = (err as AimServerError).message;
      expect(message).toContain(`the proxy answered 502 Bad[31m Gateway to CONNECT ctl.${AIM_HOST}:443`);
      expect(message).not.toMatch(/[\x00-\x1f\x7f-\x9f]/);
    });

    it('sends the proxy user name and password as Proxy-Authorization and never prints them', async () => {
      withoutBuiltInSupport();
      const withCreds = proxyUrl.replace('http://', 'http://alice:FAKEpass@');
      vi.stubEnv('HTTP_PROXY', withCreds);
      vi.stubEnv('HTTPS_PROXY', withCreds);

      const plain = new AimClient(`http://${AIM_HOST}:${aimPort}`, { timeoutMs: 5000 });
      await expect(plain.health()).resolves.toEqual({ status: 'ok' });

      const secure = new AimClient(`https://${AIM_HOST}`, { timeoutMs: 5000 });
      const err = await secure.health().then(() => null, (e: unknown) => e);
      expect(err).toBeInstanceOf(AimServerError);
      const expected = `Basic ${Buffer.from('alice:FAKEpass').toString('base64')}`;
      expect(proxyAuth).toEqual([expected, expected]);
      expect((err as AimServerError).message).toContain(proxyUrl);
      expect((err as AimServerError).message).not.toMatch(/alice|FAKEpass/);
    });

    it('times out and names the proxy when the proxy never answers', async () => {
      withoutBuiltInSupport();
      const client = new AimClient(`https://hang.${AIM_HOST}`, { timeoutMs: 300 });
      const err = await client.health().then(() => null, (e: unknown) => e);
      expect(err).toBeInstanceOf(AimServerError);
      expect((err as AimServerError).message).toMatch(/timed out after 300ms/);
      expect((err as AimServerError).message).toContain(proxyUrl);
    });

    it('goes direct, and says so, when the proxy URL is not an http or https URL', async () => {
      withoutBuiltInSupport();
      vi.stubEnv('HTTPS_PROXY', 'socks5://127.0.0.1:1080');
      const client = new AimClient(`https://${AIM_HOST}`, { timeoutMs: 5000 });
      const err = await client.health().then(() => null, (e: unknown) => e);
      expect((err as AimServerError).proxyRoute?.routing).toBe('direct');
      expect((err as AimServerError).message).toMatch(/went direct/);
      expect(proxyLog).toEqual([]);
    });
  });

  it('never prints the password of a proxy URL without a scheme', async () => {
    useProxyEnv();
    vi.stubEnv('HTTPS_PROXY', 'alice:FAKE-PASS@proxy.corp:8080');
    const client = new AimClient(`https://${AIM_HOST}`, { timeoutMs: 5000 });
    const err = await client.health().then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(AimServerError);
    expect((err as AimServerError).proxyRoute?.proxy.url).toBe('proxy.corp:8080');
    expect((err as AimServerError).message).toContain('proxy.corp:8080');
    expect((err as AimServerError).message).not.toMatch(/alice|FAKE-PASS/);
  });

  it('leaves requests alone when NO_PROXY exempts the AIM host', async () => {
    useProxyEnv();
    vi.stubEnv('NO_PROXY', AIM_HOST);
    const client = new AimClient(`https://${AIM_HOST}`, { timeoutMs: 5000 });
    const err = await client.health().then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(AimServerError);
    expect((err as AimServerError).proxyRoute).toBeUndefined();
    expect(proxyLog).toEqual([]);
  });
});

// Where Node.js offers tls.setDefaultCACertificates, these tests trust a
// throwaway CA in this process only; openssl writes the certificates.
// Without either, they are skipped.
const caStore = tls as unknown as {
  getCACertificates?: (type?: string) => string[];
  setDefaultCACertificates?: (certs: string[]) => void;
};
const canTrustTestCA = typeof caStore.setDefaultCACertificates === 'function'
  && typeof caStore.getCACertificates === 'function'
  && spawnSync('openssl', ['version']).status === 0;

interface ServerCert { key: string; cert: string }

/** A throwaway CA and one server certificate per subjectAltName, in `dir`. */
function makeCertificates(dir: string, sans: Record<string, string>): { ca: string; servers: Record<string, ServerCert> } {
  const file = (name: string, body?: string): string => {
    const p = path.join(dir, name);
    if (body !== undefined) fs.writeFileSync(p, body);
    return p;
  };
  const newKey = (name: string): string => file(name, generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
    .privateKey.export({ type: 'pkcs8', format: 'pem' }) as string);
  // Every signature names SHA-256: LibreSSL (macOS /usr/bin/openssl) signs
  // with SHA-1 by default, and Node.js refuses that as too weak.
  const openssl = (...args: string[]): void => { execFileSync('openssl', args, { stdio: 'pipe' }); };
  const config = file('openssl.cnf', [
    '[req]', 'distinguished_name = dn', '[dn]',
    '[test_ca]', 'basicConstraints = critical, CA:TRUE', 'keyUsage = critical, keyCertSign', '',
  ].join('\n'));
  const caKey = newKey('ca-key.pem');
  const caCert = file('ca.pem');
  openssl('req', '-new', '-x509', '-sha256', '-key', caKey, '-subj', '/CN=opena2a test CA', '-days', '1',
    '-config', config, '-extensions', 'test_ca', '-out', caCert);
  const servers: Record<string, ServerCert> = {};
  let serial = 1;
  for (const [name, san] of Object.entries(sans)) {
    const key = newKey(`${name}-key.pem`);
    const csr = file(`${name}.csr`);
    openssl('req', '-new', '-key', key, '-subj', '/CN=opena2a test server', '-config', config, '-out', csr);
    const ext = file(`${name}.ext`, `subjectAltName = ${san}\nextendedKeyUsage = serverAuth\n`);
    const cert = file(`${name}.pem`);
    serial += 1;
    openssl('x509', '-req', '-sha256', '-in', csr, '-CA', caCert, '-CAkey', caKey, '-set_serial', String(serial),
      '-days', '1', '-extfile', ext, '-out', cert);
    servers[name] = { key: fs.readFileSync(key, 'utf8'), cert: fs.readFileSync(cert, 'utf8') };
  }
  return { ca: fs.readFileSync(caCert, 'utf8'), servers };
}

describe.skipIf(!canTrustTestCA)('certificate check inside the CLI\'s own CONNECT tunnel', () => {
  // On a runtime without built-in proxy support the CLI opens the TLS
  // connection to AIM itself, inside the tunnel. The certificate must be
  // checked against the AIM host, whether the URL names an IP address or a
  // host name. The proxy carries both AIM hosts to one local https stub,
  // which presents the certificate each test sets.
  const IP_HOST = '10.255.255.1';
  let dir: string;
  let certs: Record<string, ServerCert>;
  let previousCA: string[];
  let stub: https.Server;
  let proxy: http.Server;
  let proxyUrl: string;
  const proxyLog: string[] = [];

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-tunnel-tls-'));
    const made = makeCertificates(dir, {
      ip: `IP:${IP_HOST}`,
      loopback: 'DNS:localhost, IP:127.0.0.1',
      name: `DNS:${AIM_HOST}`,
      otherName: 'DNS:other.scratch.invalid',
    });
    certs = made.servers;
    previousCA = caStore.getCACertificates!('default');
    caStore.setDefaultCACertificates!([...previousCA, made.ca]);

    stub = https.createServer(certs.ip, (req, res) => {
      res.setHeader('content-type', 'application/json');
      res.end(req.url === '/health' ? JSON.stringify({ status: 'ok' }) : '{}');
    });
    await new Promise<void>((r) => stub.listen(0, '127.0.0.1', r));
    const stubPort = (stub.address() as AddressInfo).port;

    proxy = http.createServer((_req, res) => { res.statusCode = 502; res.end(); });
    proxy.on('connect', (req, socket, head) => {
      proxyLog.push(`CONNECT ${req.url}`);
      if (req.url !== `${IP_HOST}:443` && req.url !== `${AIM_HOST}:443`) {
        socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
        return;
      }
      const upstream = net.connect(stubPort, '127.0.0.1', () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        upstream.write(head);
        upstream.pipe(socket);
        socket.pipe(upstream);
      });
      upstream.on('error', () => socket.destroy());
      socket.on('error', () => upstream.destroy());
      // Once the stub has closed, keep reading the client side so that the
      // client's close is seen and the tunnel ends.
      upstream.on('close', () => socket.resume());
    });
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r));
    proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    caStore.setDefaultCACertificates!(previousCA);
    proxy.closeAllConnections();
    stub.closeAllConnections();
    await new Promise((r) => proxy.close(r));
    await new Promise((r) => stub.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  beforeEach(() => {
    resetEnvProxy({ builtInProxySupport: false });
    for (const name of ['http_proxy', 'https_proxy', 'no_proxy', 'NO_PROXY', 'NODE_USE_ENV_PROXY', 'HTTP_PROXY']) vi.stubEnv(name, '');
    vi.stubEnv('HTTPS_PROXY', proxyUrl);
  });

  afterEach(() => {
    resetEnvProxy();
    vi.unstubAllEnvs();
    proxyLog.length = 0;
  });

  function healthWith(target: string, cert: ServerCert): Promise<unknown> {
    stub.setSecureContext(cert);
    return new AimClient(target, { timeoutMs: 5000 }).health().then((r) => r, (e: unknown) => e);
  }

  it('accepts a trusted certificate for the AIM IP address', async () => {
    expect(await healthWith(`https://${IP_HOST}`, certs.ip)).toEqual({ status: 'ok' });
    expect(proxyLog).toEqual([`CONNECT ${IP_HOST}:443`]);
  });

  it('refuses a trusted certificate for another name when the AIM URL is an IP address', async () => {
    const err = await healthWith(`https://${IP_HOST}`, certs.loopback);
    expect(err).toBeInstanceOf(AimServerError);
    expect((err as AimServerError).message).toMatch(/altnames/);
    expect(proxyLog).toEqual([`CONNECT ${IP_HOST}:443`]);
  });

  it('accepts a trusted certificate for the AIM host name', async () => {
    expect(await healthWith(`https://${AIM_HOST}`, certs.name)).toEqual({ status: 'ok' });
    expect(proxyLog).toEqual([`CONNECT ${AIM_HOST}:443`]);
  });

  it('refuses a trusted certificate for another host name', async () => {
    const err = await healthWith(`https://${AIM_HOST}`, certs.otherName);
    expect(err).toBeInstanceOf(AimServerError);
    expect((err as AimServerError).message).toMatch(/altnames/);
    expect(proxyLog).toEqual([`CONNECT ${AIM_HOST}:443`]);
  });
});
