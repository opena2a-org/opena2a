// Regression (#464): tests that ran review() or init() without stubbing
// fetch sent the advisory request to the default Registry, and its answer was
// cached under HOME as ~/.opena2a/cache/advisories.json with registryUrl
// https://api.oa2a.org. The setup file (setup/offline-fetch.ts) makes fetch
// in each test process refuse every non-loopback request.
//
// The stub is in the test process and nowhere else (#556): a child process
// that a test starts has its own fetch. The last two tests hold that, and
// hold the two comments that say it to those words.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';
import { promisify } from 'node:util';
import { init } from '../src/commands/init.js';

const execFileAsync = promisify(execFile);

/** A host that never resolves: only a local proxy can answer a request for it. */
const OFFLINE_URL = 'http://offline-scope.invalid/';

/** Prints the status the child's own fetch got, or why it got none. */
const CHILD_FETCH =
  `try { const res = await fetch(${JSON.stringify(OFFLINE_URL)}); console.log(res.status); } ` +
  `catch (err) { console.log('no answer: ' + err.message + ' (' + (err.cause?.code ?? err.cause?.message ?? '') + ')'); }`;

/** The workspace's own tsx, for the one child that is TypeScript. */
function resolveTsx(): string {
  const candidates = [
    path.resolve(__dirname, '..', 'node_modules', '.bin', 'tsx'),
    path.resolve(__dirname, '..', '..', '..', 'node_modules', '.bin', 'tsx'),
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) throw new Error(`tsx not found; looked in:\n${candidates.join('\n')}`);
  return found;
}

/**
 * This process's environment with `proxyUrl` as the only proxy: the runner's
 * own proxy variables are left out, so the child can reach nothing else.
 */
function envWithOnlyProxy(proxyUrl: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [name, value] of Object.entries(process.env)) {
    if (/^(node_use_env_proxy|(https?|all|no)_proxy|npm_config_(https?_|https-|no)?proxy)$/i.test(name)) continue;
    env[name] = value;
  }
  env.NODE_USE_ENV_PROXY = '1';
  env.HTTP_PROXY = proxyUrl;
  env.http_proxy = proxyUrl;
  env.NO_PROXY = '';
  env.no_proxy = '';
  return env;
}

/** The `//` lines directly above the first line of `source` that matches `below`, as one line. */
function commentAbove(source: string, below: RegExp): string {
  const lines = source.split('\n');
  const at = lines.findIndex((line) => below.test(line));
  if (at === -1) throw new Error(`no line matches ${below}`);
  const comment: string[] = [];
  for (let i = at - 1; i >= 0 && /^\s*\/\//.test(lines[i]); i--) comment.unshift(lines[i].replace(/^\s*\/\/\s?/, ''));
  return comment.join(' ');
}

/** The `//` lines a file starts with, as one line. */
function leadingComment(source: string): string {
  const comment: string[] = [];
  for (const line of source.split('\n')) {
    if (!line.startsWith('//')) break;
    comment.push(line.replace(/^\/\/\s?/, ''));
  }
  return comment.join(' ');
}

describe('fetch in a CLI test process refuses non-loopback hosts', () => {
  let tempDir: string;
  let tempHome: string;
  const savedHome = process.env.HOME;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-offline-'));
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-offline-home-'));
    // os.homedir() reads HOME, here and in the shared config reader.
    process.env.HOME = tempHome;
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({
      name: 'offline-fixture', version: '1.0.0', dependencies: { 'left-pad': '1.0.0' },
    }));
  });

  afterEach(() => {
    process.env.HOME = savedHome;
    fs.rmSync(tempDir, { recursive: true, force: true });
    fs.rmSync(tempHome, { recursive: true, force: true });
  });

  it('a request to a non-loopback host is refused', async () => {
    await expect(fetch('https://api.oa2a.org/api/v1/trust/advisories')).rejects.toThrow(/runs offline/);
  });

  it('a request to a loopback server goes through', async () => {
    const server = http.createServer((_req, res) => res.end('ok'));
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const res = await fetch(`http://127.0.0.1:${port}/`);
      expect(await res.text()).toBe('ok');
    } finally {
      server.close();
    }
  });

  it('init() with no fetch stub reads no advisory list and caches nothing under HOME', async () => {
    const origOut = process.stdout.write;
    let stdout = '';
    process.stdout.write = ((chunk: unknown) => { stdout += String(chunk); return true; }) as typeof process.stdout.write;
    try {
      await init({ targetDir: tempDir, format: 'json' });
    } finally {
      process.stdout.write = origOut;
    }

    expect(JSON.parse(stdout).advisories.checked).toBe(false);
    expect(fs.existsSync(path.join(tempHome, '.opena2a', 'cache', 'advisories.json'))).toBe(false);
  });

  it('the stub covers this process and not a child it starts', async () => {
    // Stands in as a proxy. It runs in this process, so every child below is
    // awaited, never run with a blocking call: a blocked process answers nothing.
    // `seen` holds each request with the host it is for: a proxy is asked for
    // the whole URL, and inside a tunnel the request names its host in a header.
    const seen: string[] = [];
    const tunnels: string[] = [];
    const server = http.createServer((req, res) => {
      const target = req.url ?? '';
      seen.push(`${req.method} ${/^http:\/\//.test(target) ? new URL(target).host : req.headers.host}`);
      res.writeHead(200).end('ok');
    });
    // Some runtimes (Node.js 22) ask the proxy for a tunnel even for an http
    // URL. The tunnel ends at this same server, so the request inside it is
    // recorded like any other.
    server.on('connect', (req, socket, head) => {
      tunnels.push(req.url ?? '');
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length > 0) socket.unshift(head);
      server.emit('connection', socket);
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const env = envWithOnlyProxy(`http://127.0.0.1:${port}`);

      // In this process the stub refuses the request before any socket opens.
      await expect(fetch(OFFLINE_URL)).rejects.toThrow(/this test process runs offline \(http:\/\/offline-scope\.invalid\)/);
      expect(seen).toEqual([]);

      // In a child the same call is the runtime's own fetch.
      let printed = (await execFileAsync(
        process.execPath,
        ['--input-type=module', '-e', CHILD_FETCH],
        { env, timeout: 60_000 },
      )).stdout.trim();

      if (printed !== '200') {
        // This runtime ignores NODE_USE_ENV_PROXY (Node.js 20 does), so the
        // child's fetch looked the host up and found nothing. That failure is
        // the runtime's, not this stub's. The request then goes the way
        // util/env-proxy.test.ts sends one on such a runtime: over the CLI's
        // own connection to the proxy.
        expect(printed).toMatch(/^no answer: /);
        expect(printed).not.toMatch(/runs offline/);
        expect(seen).toEqual([]);
        expect(tunnels).toEqual([]);
        printed = (await execFileAsync(
          resolveTsx(),
          [path.resolve(__dirname, 'fixtures', 'offline-scope-proxy-child.ts'), OFFLINE_URL],
          { env, timeout: 60_000 },
        )).stdout.trim();
      }

      expect(printed).toBe('200');
      expect(seen).toEqual(['GET offline-scope.invalid']);
      expect(tunnels.filter((to) => to !== 'offline-scope.invalid:80')).toEqual([]);
    } finally {
      server.close();
    }
  }, 150_000);

  it('the setup file and the config say the stub covers the test process and not its children', () => {
    const cliRoot = path.resolve(__dirname, '..');
    const said = {
      'vitest.config.ts, above setupFiles': commentAbove(
        fs.readFileSync(path.join(cliRoot, 'vitest.config.ts'), 'utf-8'),
        /^\s*setupFiles:/,
      ),
      '__tests__/setup/offline-fetch.ts, header': leadingComment(
        fs.readFileSync(path.join(__dirname, 'setup', 'offline-fetch.ts'), 'utf-8'),
      ),
    };

    for (const [where, comment] of Object.entries(said)) {
      expect(comment, where).toMatch(/\btest process\b/);
      expect(comment, where).toMatch(/\bchild process(es)?\b[^.]*\bnot covered\b/);
      // What the two said before: more than a stub in one process can hold.
      expect(comment, where).not.toMatch(/No test reaches|suite runs offline/i);
    }

    // The header names the test file whose children do read the network, and the hosts.
    const header = said['__tests__/setup/offline-fetch.ts, header'];
    expect(header).toContain('__tests__/release/release-artifact-review.test.ts');
    expect(header).toContain('registry.npmjs.org');
    expect(header).toContain('api.github.com');
    expect(fs.existsSync(path.join(__dirname, 'release', 'release-artifact-review.test.ts'))).toBe(true);
  });
});
