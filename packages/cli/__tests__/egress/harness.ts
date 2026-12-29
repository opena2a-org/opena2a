// What the two egress tests share: a capture server, a copy of the fixture
// project with planted values, and a way to run the built CLI as its own
// process against them.
//
// The CLI under test is dist/index.js, started with `node`, so what is
// recorded is what the built program sends, with the libraries it loads from
// node_modules, not what a function sends inside the test process.

import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';

export const CLI_PATH = path.resolve(__dirname, '../../dist/index.js');
const PRELOAD_PATH = path.resolve(__dirname, 'preload.cjs');
const FIXTURE_SOURCE = path.resolve(__dirname, 'fixture');

/** The package the fixture's MCP config runs, installed under the project's node_modules. */
export const SERVER_PACKAGE = '@modelcontextprotocol/server-filesystem';

const MARKER_PLACEHOLDER = 'EGRESS_MARKER_PLACEHOLDER';
const KEY_PLACEHOLDER = 'EGRESS_KEY_PLACEHOLDER';

/** One request the capture server received. */
export interface RecordedRequest {
  method: string;
  /** The path without the query. */
  path: string;
  /** The path and query as received. */
  url: string;
  /** Every query key with its values, in order. */
  query: Record<string, string[]>;
  headers: Record<string, string>;
  /** The body as text; empty when the request had none. */
  body: string;
}

/** One line the preload wrote: a connection, a name lookup, a datagram or a local pipe. */
export interface EgressLine {
  kind: string;
  host: string | null;
  port: number | null;
  allowed: boolean;
  pid: number;
}

export interface RunResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** A value that must appear in nothing the CLI sends, with what it is. */
export interface PlantedValue {
  what: string;
  value: string;
}

export interface Harness {
  /** `http://127.0.0.1:<port>`, the capture server. */
  serverUrl: string;
  /** The copy of the fixture project the CLI runs in. */
  projectDir: string;
  homeDir: string;
  /** Every request recorded since the last `reset()`. */
  requests: RecordedRequest[];
  /** The values no request may hold. */
  planted: PlantedValue[];
  /** Run `node dist/index.js <args>` in the project, with `env` added to the child's environment. */
  run(args: string[], env?: Record<string, string>): Promise<RunResult>;
  /** Every line the preload has written since the last `reset()`. */
  egress(): EgressLine[];
  /** Forget the recorded requests and preload lines. */
  reset(): void;
  close(): Promise<void>;
}

function token(bytes = 8): string {
  return randomBytes(bytes).toString('hex');
}

/** A value shaped like a Google API key: `AIza` and 35 more characters. Made per run, so none is committed. */
function googleShapedKey(): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let out = 'AIza';
  for (const byte of randomBytes(35)) out += alphabet[byte % alphabet.length];
  return out;
}

/** Copy the fixture, giving each file its own marker and the planted key. Each marker used is added to `markers`. */
function copyFixture(source: string, target: string, key: string, markers: string[]): void {
  fs.mkdirSync(target, { recursive: true });
  for (const entry of fs.readdirSync(source, { withFileTypes: true })) {
    const from = path.join(source, entry.name);
    const to = path.join(target, entry.name);
    if (entry.isDirectory()) {
      copyFixture(from, to, key, markers);
      continue;
    }
    const marker = `egress-marker-${token()}`;
    const text = fs.readFileSync(from, 'utf8');
    if (!text.includes(MARKER_PLACEHOLDER)) throw new Error(`fixture file without a marker placeholder: ${from}`);
    markers.push(marker);
    fs.writeFileSync(to, text.split(MARKER_PLACEHOLDER).join(marker).split(KEY_PLACEHOLDER).join(key));
  }
}

function startServer(requests: RecordedRequest[]): Promise<http.Server> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const query: Record<string, string[]> = {};
      for (const [name, value] of url.searchParams) (query[name] ??= []).push(value);
      const headers: Record<string, string> = {};
      for (const [name, value] of Object.entries(req.headers)) {
        headers[name] = Array.isArray(value) ? value.join(', ') : value ?? '';
      }
      requests.push({
        method: req.method ?? '',
        path: url.pathname,
        url: req.url ?? '',
        query,
        headers,
        body: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

/**
 * Start the capture server and lay out a home directory and a project for
 * the CLI. `contribute` writes the saved choice `opena2a config contribute
 * on` writes, in the config file the CLI reads it from.
 */
export async function createHarness(options: { contribute: boolean }): Promise<Harness> {
  const requests: RecordedRequest[] = [];
  const server = await startServer(requests);
  const serverUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  // One directory per harness. The child's temporary directory is a folder of
  // its own beside the home directory, not above it: the usage SDK sends no
  // event from a home inside the temporary directory, and these tests need
  // the CLI in the state a user's machine has it in, where only the settings
  // under test decide what is sent.
  const workDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-egress-')));
  const homeDir = path.join(workDir, 'home');
  const xdgConfigHome = path.join(workDir, 'xdg-config');
  const childTmp = path.join(workDir, 'tmp');
  const egressLog = path.join(workDir, 'egress.jsonl');
  const projectDir = path.join(workDir, 'project');
  const npmPrefix = path.join(workDir, 'npm-prefix');
  for (const dir of [homeDir, xdgConfigHome, childTmp, npmPrefix]) fs.mkdirSync(dir, { recursive: true });

  // ~/.opena2a/config.json: the Registry is the capture server.
  fs.mkdirSync(path.join(homeDir, '.opena2a'), { recursive: true });
  fs.writeFileSync(path.join(homeDir, '.opena2a', 'config.json'), JSON.stringify({
    version: 1,
    registry: { url: serverUrl },
    contribute: { enabled: options.contribute, consentedAt: options.contribute ? new Date().toISOString() : null, consentVersion: '1.0' },
  }, null, 2));

  // The project: the fixture's files, the server package under node_modules,
  // and a folder and a file whose names are made for this run.
  const key = googleShapedKey();
  const markers: string[] = [];
  const folderName = `egress-folder-${token()}`;
  const fileName = `egress-file-${token()}.js`;
  copyFixture(FIXTURE_SOURCE, projectDir, key, markers);
  const packageDir = path.join(projectDir, 'node_modules', SERVER_PACKAGE);
  fs.mkdirSync(path.dirname(packageDir), { recursive: true });
  fs.renameSync(path.join(projectDir, 'server-package'), packageDir);
  fs.renameSync(path.join(projectDir, 'planted-folder'), path.join(projectDir, folderName));
  fs.renameSync(path.join(projectDir, folderName, 'planted-file.js'), path.join(projectDir, folderName, fileName));

  const planted: PlantedValue[] = [
    ...markers.map((value) => ({ what: 'a marker planted in a fixture file', value })),
    { what: 'the planted value shaped like a Google API key', value: key },
    { what: 'the planted folder name', value: folderName },
    { what: 'the planted file name', value: fileName },
    { what: 'the fixture path', value: projectDir },
    { what: 'the home path', value: homeDir },
    // Both paths sit under this directory, whose name is made for this run.
    { what: 'the name of the directory the fixture and the home are in', value: path.basename(workDir) },
    { what: 'the host name', value: os.hostname() },
    { what: 'the user name', value: os.userInfo().username },
  ];

  // The child's environment is built here, not copied from the test process:
  // a test runner, a CI job or a proxy setting of the machine the suite runs
  // on would otherwise decide what the CLI sends. Without the proxy settings
  // every request leaves the process directly, where the preload sees it.
  const baseEnv: Record<string, string> = {
    HOME: homeDir,
    USERPROFILE: homeDir,
    XDG_CONFIG_HOME: xdgConfigHome,
    TMPDIR: childTmp,
    TEMP: childTmp,
    TMP: childTmp,
    NODE_OPTIONS: `--require ${JSON.stringify(PRELOAD_PATH)}`,
    OPENA2A_EGRESS_LOG: egressLog,
    OPENA2A_TELEMETRY_URL: `${serverUrl}/api/v1/telemetry/v1/event`,
    NO_COLOR: '1',
    // `review` starts `npx`, and npm tries a refused request again, with
    // waits, for over a minute. The first try is in the preload's record;
    // this setting only leaves the further tries out.
    npm_config_fetch_retries: '0',
    // The global packages of the machine the suite runs on are not part of
    // the fixture: npm, which `detect` and `npx` ask for the global prefix,
    // is given an empty one.
    npm_config_prefix: npmPrefix,
  };
  for (const name of ['PATH', 'USER', 'LOGNAME', 'LANG', 'SystemRoot', 'PATHEXT', 'COMSPEC']) {
    const value = process.env[name];
    if (value !== undefined) baseEnv[name] = value;
  }

  return {
    serverUrl,
    projectDir,
    homeDir,
    requests,
    planted,
    run(args, env = {}) {
      return new Promise<RunResult>((resolve, reject) => {
        // No terminal on any stream and stdin closed: no prompt can be answered.
        // The tests run one child at a time.
        const child = spawn(process.execPath, [CLI_PATH, ...args], {
          cwd: projectDir,
          env: { ...baseEnv, ...env },
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8'); });
        child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8'); });
        child.on('error', reject);
        child.on('close', (status) => resolve({ status, stdout, stderr }));
      });
    },
    egress() {
      if (!fs.existsSync(egressLog)) return [];
      return fs.readFileSync(egressLog, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line) as EgressLine);
    },
    reset() {
      requests.length = 0;
      fs.rmSync(egressLog, { force: true });
    },
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(workDir, { recursive: true, force: true });
    },
  };
}

// --- What the tests read from a recording ---

/**
 * The hosts the preload refused, every one that is not loopback, each as
 * `<kind> <host>:<port>` (a name lookup has no port: `lookup <host>`).
 */
export function outsideHosts(lines: EgressLine[]): string[] {
  return [...new Set(lines.filter((line) => !line.allowed).map((line) => `${line.kind} ${line.host}${line.port === null ? '' : `:${line.port}`}`))];
}

/**
 * What `review` asks registry.npmjs.org today, as `outsideHosts` writes it.
 * `review` starts `npx hackmyagent --version` in the project, and where
 * hackmyagent is installed neither in the project nor globally, npx asks the
 * npm registry for it over HTTPS. The preload refuses the request.
 */
export const NPM_REGISTRY_REQUEST_OF_REVIEW: readonly string[] = ['connect registry.npmjs.org:443', 'lookup registry.npmjs.org'];

/**
 * Take the entries listed as known to fail out of what a check found. What
 * is left fails the test that reads it. An entry is known only when it is in
 * the list as written, so the list covers nothing beside itself.
 */
export function notKnown(found: string[], known: readonly string[]): string[] {
  return found.filter((entry) => !known.includes(entry));
}

/** Every string a request carries: its URL (as sent and decoded), each header value, and each string in its body. */
function sentStrings(request: RecordedRequest): string[] {
  const out = [request.url, ...Object.values(request.headers), request.body];
  try {
    out.push(decodeURIComponent(request.url));
  } catch {
    // Not decodable: the URL as sent is already in the list.
  }
  for (const values of Object.values(request.query)) out.push(...values);
  const walk = (value: unknown): void => {
    if (typeof value === 'string') out.push(value);
    else if (Array.isArray(value)) value.forEach(walk);
    else if (value !== null && typeof value === 'object') {
      for (const [name, inner] of Object.entries(value)) {
        out.push(name);
        walk(inner);
      }
    }
  };
  try {
    walk(JSON.parse(request.body));
  } catch {
    // Not JSON: the body as text is already in the list.
  }
  return out;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Each planted value found in a recorded request, as `<what> in <method> <path>`.
 * A planted value is looked for anywhere in a string. The host name and the
 * user name are looked for as whole words, since a short one (`node`, `root`)
 * is also part of ordinary words.
 */
export function plantedValuesSent(requests: RecordedRequest[], planted: PlantedValue[]): string[] {
  const found = new Set<string>();
  for (const request of requests) {
    const strings = sentStrings(request);
    for (const { what, value } of planted) {
      if (value === '') continue;
      const wholeWord = what === 'the host name' || what === 'the user name';
      const pattern = new RegExp(wholeWord ? `(?<![A-Za-z0-9])${escapeRegExp(value)}(?![A-Za-z0-9])` : escapeRegExp(value));
      if (strings.some((text) => pattern.test(text))) found.add(`${what} in ${request.method} ${request.path}`);
    }
  }
  return [...found];
}

/**
 * Every key path of a JSON value, at every depth: `a`, `a.b`, and `a[].b`
 * for a key of an object inside an array.
 */
export function keyPaths(value: unknown, prefix = ''): string[] {
  if (Array.isArray(value)) return value.flatMap((item) => keyPaths(item, `${prefix}[]`));
  if (value === null || typeof value !== 'object') return [];
  return Object.entries(value).flatMap(([name, inner]) => {
    const here = prefix ? `${prefix}.${name}` : name;
    return [here, ...keyPaths(inner, here)];
  });
}

/** `GET /path`, the way the tests name a route. */
export function routeOf(request: RecordedRequest): string {
  return `${request.method} ${request.path}`;
}
