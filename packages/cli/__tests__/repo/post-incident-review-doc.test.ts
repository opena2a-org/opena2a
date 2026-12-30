/**
 * docs/post-incident-review.md, held to the built CLI.
 *
 * The README sends a reader to this page for reading the local audit log, and
 * the page is opened when something has already gone wrong. Each thing it
 * marks up is checked against `dist/index.js`:
 *
 *   1. every `opena2a` command it names answers `--help` with exit code 0, and
 *      that help names each flag the page gives the command;
 *   2. every file and folder it names is where the CLI puts it, in a scratch
 *      HOME and under a scratch OPENA2A_HOME;
 *   3. every field of its sample line and of its field table is in a line the
 *      CLI writes, the chain fields and the signature included;
 *   4. the commands of its code block run as written, and its two verification
 *      steps pass on a log just written and fail on an edited one;
 *   5. every value of `plugin` it lists is one a command writes, and no command
 *      run here writes another;
 *   6. every route of `identity audit` it describes: the local log with and
 *      without the copy of the tools' events, and the server's log while the
 *      agent is connected, with --verbose and when the server does not answer;
 *   7. what the page says the copy of the tools' events leaves out and what it
 *      repeats, through each of the five commands that copy, and what
 *      `identity audit` does with a line that is not JSON;
 *   8. what each of its two `jq` lines prints from a log that holds copied
 *      events of every kind the page names, and the `result` the copy gives
 *      each kind;
 *   9. what its advice to follow the log by name rests on: `tail -F` and
 *      `tail -f`, each run across a rotation.
 *
 * Where the CLI is at fault the case is an expected failure (`it.fails`) with
 * the defect named above it, beside a case that holds what the CLI does today
 * and the page therefore says.
 *
 * Every code span of the page belongs to one of those groups; a span the test
 * does not know fails it, so the page cannot gain a marked-up claim without a
 * proof here.
 *
 * Each run gets folders of its own under the system temp folder and an
 * environment built from scratch with OPENA2A_TELEMETRY=off. Nothing here
 * needs the network: the AIM server of the connected case is a stand-in this
 * file starts on 127.0.0.1 and stops again.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
const REPO_ROOT = path.resolve(CLI_ROOT, '..', '..');
const DOC = 'docs/post-incident-review.md';
const CLI_PATH = path.join(CLI_ROOT, 'dist', 'index.js');
const RUN_TIMEOUT = 60_000;
const SETUP_TIMEOUT = 240_000;

/** The size the page gives for rotation, in bytes. */
const MB = 1024 * 1024;

const page = fs.readFileSync(path.join(REPO_ROOT, DOC), 'utf-8');

// ---------------------------------------------------------------------------
// The page, cut into what it marks up
// ---------------------------------------------------------------------------

interface PageParts {
  /** Lines inside fenced blocks. */
  readonly fenced: string[];
  /** Lines outside them. */
  readonly prose: string[];
}

function cut(markdown: string): PageParts {
  const fenced: string[] = [];
  const prose: string[] = [];
  let inFence = false;
  for (const line of markdown.split('\n')) {
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      continue;
    }
    (inFence ? fenced : prose).push(line);
  }
  return { fenced, prose };
}

function spansOf(line: string): string[] {
  return [...line.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

const parts = cut(page);
/** The commands of the code block: no blank line and no comment line. */
const commandLines = parts.fenced.map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('#'));
const commentLines = parts.fenced.map((l) => l.trim()).filter((l) => l.startsWith('#'));
/** Code spans of the prose, and of the comments inside the code block. */
const codeSpans = [...parts.prose, ...commentLines].flatMap(spansOf);

interface Invocation {
  /** The words after `opena2a`, e.g. ['identity', 'audit']. */
  readonly command: string[];
  readonly flags: string[];
}

/** Every `opena2a <command> [flags]` in a command line or a code span. */
function invocationsIn(text: string): Invocation[] {
  const words = text.split(/\s+/);
  const out: Invocation[] = [];
  for (let i = 0; i < words.length; i++) {
    if (words[i] !== 'opena2a') continue;
    const command: string[] = [];
    const flags: string[] = [];
    let j = i + 1;
    while (j < words.length && /^[a-z][a-z0-9-]*$/.test(words[j])) command.push(words[j++]);
    for (; j < words.length && !['|', '||', '&&', ';'].includes(words[j]); j++) {
      if (/^--?[A-Za-z]/.test(words[j])) flags.push(words[j].split('=')[0]);
    }
    out.push({ command, flags });
  }
  return out;
}

/** The commands the page names, each with every flag the page gives it anywhere. */
function pageCommands(): Map<string, Set<string>> {
  const commands = new Map<string, Set<string>>();
  for (const text of [...commandLines, ...codeSpans]) {
    for (const { command, flags } of invocationsIn(text)) {
      const key = command.join(' ');
      const known = commands.get(key) ?? new Set<string>();
      for (const flag of flags) known.add(flag);
      commands.set(key, known);
    }
  }
  return commands;
}

/** Whether a code span or a word of a command line names a file or a folder. */
function looksLikePath(token: string): boolean {
  if (token.startsWith('@')) return false; // a package name
  return (
    /^(~|\$OPENA2A_HOME|\.opena2a)\//.test(token) ||
    /^[\w-]+(\/[\w-]+)*(\.[\w-]+)*\.(jsonl|json|yaml|yml)(\..+)?$/.test(token)
  );
}

const pagePaths = [
  ...new Set([...codeSpans, ...commandLines.flatMap((l) => l.split(/\s+/))].filter(looksLikePath)),
].sort();

/** The first cell of each row of the page's field table. */
const tableFields = parts.prose
  .filter((l) => /^\|\s*`[^`]+`\s*\|/.test(l))
  .map((l) => spansOf(l)[0]);

/** The sample line: the comment of the code block that holds one JSON object. */
function sampleLine(): Record<string, unknown> {
  const samples = commentLines.map((l) => l.replace(/^#\s*/, '')).filter((l) => l.startsWith('{'));
  expect(samples, 'the code block shows one sample line as a comment').toHaveLength(1);
  return JSON.parse(samples[0]);
}

// ---------------------------------------------------------------------------
// What each code span of the page is, and so which test proves it
// ---------------------------------------------------------------------------

/** Fields the prose names beside those of the table. */
const OTHER_FIELDS = ['sourceEventId', 'id', 'type', 'agentId', 'publicKey', 'outcome', 'verdict'];
/** The tools the page says `identity integrate` wires, with the name each has in a line's `plugin`. */
const TOOLS: ReadonlyArray<readonly [name: string, plugin: string]> = [
  ['Secretless', 'secretless'],
  ['ConfigGuard', 'configguard'],
  ['ARP', 'arp'],
  ['HackMyAgent', 'hma'],
  ['Shield', 'shield'],
];
const RESULTS = ['allowed', 'denied', 'error'];
/** The `plugin` of a line the CLI writes about one of its own commands, and of the line of the identity's creation. */
const OWN_PLUGIN = 'opena2a-cli';
const IDENTITY_PLUGIN = 'aim-core';
/** Every value of `plugin` the page lists; `identity log --plugin` adds the name it is given. */
const PLUGINS = ['cli', OWN_PLUGIN, IDENTITY_PLUGIN, ...TOOLS.map(([, plugin]) => plugin)];
/** The name the runs below give to `identity log --plugin`. */
const TYPED_PLUGIN = 'billing-agent';
/** The commands the page says leave a line of their own, with the `action` of that line. */
const OWN_LINES: ReadonlyArray<readonly [command: string, action: string]> = [
  ['identity integrate', 'identity.attach'],
  ['identity detach', 'identity.detach'],
  ['identity connect', 'identity.connect'],
  ['identity disconnect', 'identity.disconnect'],
];
/** The heading of the table `identity audit` prints from a server. */
const SERVER_HEADING = 'Server Audit Log';
/** The end of the line in which a copy says how many Shield events it left out. */
const LEFT_OUT = 'not imported (unverified)';
/** What `identity audit` prints on stderr when a line of the log is not JSON. */
const UNREADABLE = 'Failed to read audit log';
/** How many of the newest lines of audit.jsonl the copy looks in for an event it has copied. */
const WINDOW = 10_000;
/**
 * The five commands that copy the tools' events, each with the arguments it is
 * run with here. `identity integrate` is given no --tools: it keeps the
 * selection the project has.
 */
const COPYING: ReadonlyArray<readonly [command: string, args: readonly string[]]> = [
  ['identity audit', ['identity', 'audit', '--limit', '200']],
  ['identity trust', ['identity', 'trust']],
  ['identity check-trust', ['identity', 'check-trust', '--min-score', '0']],
  ['identity sync', ['identity', 'sync']],
  ['identity integrate', ['identity', 'integrate']],
];
/** Of those, the three that copy on the way to something else, and say nothing of the copy. */
const COPYING_UNASKED = COPYING.slice(0, 3);
/**
 * What Shield's own log says of an event, and the copy carries in `metadata`:
 * the two values of `outcome` the page names, the mode of the policy, and the
 * `verdict` of a deny under that mode.
 */
const SHIELD_WORDS = ['blocked', 'monitored', 'enforce', 'deny'];
/** Values the page quotes: of `plugin`, of `result`, of `action`, of the server table, and of the library's answer. */
const VALUES = [
  ...PLUGINS,
  ...RESULTS,
  'identity_created',
  ...OWN_LINES.map(([, action]) => action),
  SERVER_HEADING,
  LEFT_OUT,
  UNREADABLE,
  'ok: false',
  'beforeChain',
  'notes',
  ...SHIELD_WORDS,
];
/**
 * Flags the page gives a command and the command honours, which the command's
 * own --help does not name. Each is an expected failure below.
 */
const HELP_OMITS: Readonly<Record<string, readonly string[]>> = {
  'identity audit': ['--verbose', '--api-key'],
};
/** The help that does name each of those flags: the command it belongs to, and what its options are there. */
const NAMED_IN: Readonly<Record<string, readonly [command: readonly string[], among: string]>> = {
  '--verbose': [[], 'the options of every command'],
  '--api-key': [['identity'], 'the options of the identity commands'],
};
/** The variable `identity audit` takes a key for the server from. */
const KEY_VARIABLE = 'OPENA2A_INTERNAL_API_KEY';
/** What the commands of the code block need, the variable that moves the log, and the one that holds a key. */
const TOOLS_AND_NAMES = ['jq', 'grep', '@opena2a/aim-core', 'OPENA2A_HOME', KEY_VARIABLE];
/**
 * The two ways of following a file the page names: by name and by open file.
 * Each is run across a rotation in "following the log across a rotation".
 */
const FOLLOW_BY_NAME = 'tail -F';
const FOLLOW_OPEN_FILE = 'tail -f';

/** The paths the page names, each proven by the test of the same name below. */
const PATHS = [
  '$OPENA2A_HOME/aim-core/audit.jsonl',
  '.opena2a/agent.yaml',
  'audit.jsonl',
  'audit.jsonl.<time>.<pid>.<random>',
  'identities/server.json',
  'identity.json',
  '~/.opena2a/aim-core',
  '~/.opena2a/aim-core/audit.jsonl',
  '~/.opena2a/shield/events.jsonl',
];

// ---------------------------------------------------------------------------
// Scratch folders and runs
// ---------------------------------------------------------------------------

function shellWord(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** The node_modules folder the built CLI loads `@opena2a/aim-core` from. */
function libraryFolder(): string {
  for (let dir = CLI_ROOT; ; dir = path.dirname(dir)) {
    const modules = path.join(dir, 'node_modules');
    if (fs.existsSync(path.join(modules, '@opena2a', 'aim-core', 'package.json'))) return modules;
    if (dir === path.dirname(dir)) throw new Error('@opena2a/aim-core is not installed for packages/cli');
  }
}

interface Sandbox {
  readonly root: string;
  readonly home: string;
  readonly project: string;
  /** The folder the audit log is in. */
  readonly dataDir: string;
  readonly env: NodeJS.ProcessEnv;
}

const sandboxes: Sandbox[] = [];

/**
 * A HOME, a project and an `opena2a` on PATH that runs the build. The
 * environment is built from scratch, not from process.env, so no login, server
 * or vault setting of the developer's shell reaches the commands under test.
 * With `opena2aHome`, OPENA2A_HOME names a folder outside that HOME.
 */
function makeSandbox(name: string, opena2aHome: boolean): Sandbox {
  // realpath: the CLI resolves the project folder, and on macOS the temp folder is a symlink.
  const root = fs.realpathSync(fs.mkdtempSync(path.join(tmpdir(), `opena2a-post-incident-${name}-`)));
  const home = path.join(root, 'home');
  const bin = path.join(root, 'bin');
  const project = path.join(root, 'project');
  const oaHome = path.join(root, 'opena2a-home');
  for (const dir of [project, bin, path.join(home, '.secretless-ai')]) fs.mkdirSync(dir, { recursive: true });

  // No credential store and no cloud command line is reachable: a vault
  // backend with no VAULT_* set fails before any process starts, and the
  // stand-ins exit 1.
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), '{"backend":"vault"}\n');
  const standIns = ['security', 'secret-tool', 'gcloud', 'az', 'aws', 'gh', 'op'];
  for (const tool of standIns) fs.writeFileSync(path.join(bin, tool), '#!/bin/sh\nexit 1\n');
  fs.writeFileSync(
    path.join(bin, 'opena2a'),
    `#!/bin/sh\nexec ${shellWord(process.execPath)} ${shellWord(CLI_PATH)} "$@"\n`,
  );
  for (const tool of [...standIns, 'opena2a']) fs.chmodSync(path.join(bin, tool), 0o755);

  const env: NodeJS.ProcessEnv = {
    PATH: `${bin}:${process.env.PATH}`,
    HOME: home,
    TMPDIR: root,
    NODE_OPTIONS: '',
    // Where the page's `node -e` line finds the library the CLI is built with.
    NODE_PATH: libraryFolder(),
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    OPENA2A_AUTH_FORCE_FILE: '1',
    XDG_CONFIG_HOME: path.join(home, '.config'),
    CI: 'true',
    ...(opena2aHome ? { OPENA2A_HOME: oaHome } : {}),
  };
  const dataDir = opena2aHome ? path.join(oaHome, 'aim-core') : path.join(home, '.opena2a', 'aim-core');
  const sandbox = { root, home, project, dataDir, env };
  sandboxes.push(sandbox);
  return sandbox;
}

afterAll(() => {
  for (const { root } of sandboxes) fs.rmSync(root, { recursive: true, force: true });
});

interface Run {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

/** The built CLI, in the sandbox's project. */
function cli(sandbox: Sandbox, args: string[]): Run {
  const r = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: sandbox.project,
    env: sandbox.env,
    encoding: 'utf-8',
    timeout: RUN_TIMEOUT,
    input: '',
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

/** The same, and it must exit 0. */
function cliOk(sandbox: Sandbox, args: string[]): Run {
  const r = cli(sandbox, args);
  expect(r.status, `opena2a ${args.join(' ')}\n${r.stdout}\n${r.stderr}`).toBe(0);
  return r;
}

/**
 * A command line of the page, handed to bash as written. pipefail: a command
 * that failed is not hidden behind the one that read its output.
 */
function shell(sandbox: Sandbox, line: string, home = sandbox.home): Run {
  const r = spawnSync('bash', ['-o', 'pipefail', '-c', line], {
    cwd: sandbox.project,
    env: { ...sandbox.env, HOME: home },
    encoding: 'utf-8',
    timeout: RUN_TIMEOUT,
    input: '',
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

function have(tool: string, args: string[]): boolean {
  return spawnSync(tool, args, { encoding: 'utf-8', input: '' }).status === 0;
}

const NEEDS_JQ_AND_SHASUM =
  'jq and shasum are required to run the commands the page shows; both are preinstalled on ' +
  'macOS and on the ubuntu-latest runners this suite runs on';

/** The one command line of the page that matches. */
function pageLine(pattern: RegExp): string {
  const found = commandLines.filter((l) => pattern.test(l));
  expect(found, `the code block of ${DOC} has one line matching ${pattern}`).toHaveLength(1);
  return found[0];
}

/** The two `jq` lines of the page that pick lines out of the log. */
const RESULT_DENIED_LINE = /^jq 'select\(\.result == "denied"\)' \S+$/;
const SHIELD_DENY_LINE = /^jq 'select\(\.plugin == "shield" and \.metadata\.verdict == "deny"\)' \S+$/;

/** The JSON objects a `jq` line printed, in the order printed. */
function printedBy(run: Run): Array<Record<string, any>> {
  const all = spawnSync('jq', ['-s', '-c', '.'], { input: run.stdout, encoding: 'utf-8' });
  expect(all.status, all.stderr).toBe(0);
  return JSON.parse(all.stdout);
}

/** The page's `node -e` check, with `dataDir` in place of the default folder it names. */
function libraryCheck(sandbox: Sandbox, dataDir: string): Run {
  const line = pageLine(/verifyAuditLog/);
  expect(line.endsWith(' ~/.opena2a/aim-core'), line).toBe(true);
  return shell(sandbox, `${line.slice(0, -'~/.opena2a/aim-core'.length)}${shellWord(dataDir)}`);
}

interface AuditLine {
  /** The line as it is in the file, without its line end. */
  readonly raw: string;
  readonly json: Record<string, any>;
}

function linesOf(file: string): AuditLine[] {
  return fs
    .readFileSync(file, 'utf-8')
    .split('\n')
    .filter((raw) => raw !== '')
    .map((raw) => ({ raw, json: JSON.parse(raw) }));
}

function auditLines(sandbox: Sandbox): AuditLine[] {
  return linesOf(path.join(sandbox.dataDir, 'audit.jsonl'));
}

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf-8').digest('hex');
}

/** Rotated logs in a folder, oldest first. */
function rotatedIn(dataDir: string): string[] {
  return fs.readdirSync(dataDir).filter((f) => f.startsWith('audit.jsonl.')).sort();
}

/** The action of each row of the table `identity audit` prints. */
function tableActions(stdout: string): string[] {
  return stdout
    .split('\n')
    .map((l) => /^\s+\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\s+(\S+)/.exec(l)?.[1])
    .filter((action): action is string => action !== undefined);
}

/** Add line ends to the log until it is `size` bytes; empty lines are no lines of the log. */
function padTo(sandbox: Sandbox, size: number): void {
  const file = path.join(sandbox.dataDir, 'audit.jsonl');
  fs.appendFileSync(file, Buffer.alloc(size - fs.statSync(file).size, 0x0a));
  expect(fs.statSync(file).size).toBe(size);
}

/** One event as ARP records it; the import copies it under its id. */
function arpViolation(id: string, command: string): string {
  return JSON.stringify({ id, source: 'process', category: 'violation', data: { command } }) + '\n';
}

/**
 * Append `count` lines to the log with the library the CLI is built with: the
 * call `opena2a identity log` makes, in one process. Ten thousand runs of the
 * CLI would take an hour; these are the same chained and signed lines.
 */
function writeLines(sandbox: Sandbox, count: number): void {
  const before = auditLines(sandbox).length;
  const script =
    'const { AIMCore } = require("@opena2a/aim-core");' +
    'const aim = new AIMCore({ agentName: "default" });' +
    'for (let i = 0; i < Number(process.argv[1]); i++) ' +
    'aim.logEvent({ action: "fill", target: String(i), result: "allowed", plugin: "cli" });';
  const r = spawnSync(process.execPath, ['-e', script, String(count)], {
    cwd: sandbox.project,
    env: sandbox.env,
    encoding: 'utf-8',
    timeout: SETUP_TIMEOUT,
    input: '',
  });
  expect(r.status, r.stderr).toBe(0);
  expect(auditLines(sandbox)).toHaveLength(before + count);
}

/** How many lines of audit.jsonl hold each copied tool event, by `sourceEventId`. */
function copiesById(sandbox: Sandbox): Map<string, number> {
  const copies = new Map<string, number>();
  for (const id of copiedIds(sandbox)) copies.set(id, (copies.get(id) ?? 0) + 1);
  return copies;
}

/** Shield's own event log: under the HOME, whether or not OPENA2A_HOME is set. */
function shieldLog(sandbox: Sandbox): string {
  return path.join(sandbox.home, '.opena2a', 'shield', 'events.jsonl');
}

/** The ids of the tool events the log holds, in the order they were copied. */
function copiedIds(sandbox: Sandbox): string[] {
  return auditLines(sandbox)
    .map((l) => l.json.metadata?.sourceEventId)
    .filter((id): id is string => typeof id === 'string');
}

/**
 * A stand-in for an AIM server, on a port of 127.0.0.1 the system picks. It
 * answers the three requests `identity connect` and `identity audit` send,
 * keeps one audit event the local log does not have, and appends every
 * request it gets to the file named as its argument.
 */
const SERVER_EVENT = { createdAt: '2026-01-02T03:04:05Z', action: 'server.only', resource: 'kept-by-server' };
const SERVER_AGENT = 'server-agent-1';
const STAND_IN_SERVER = `
const http = require('node:http');
const fs = require('node:fs');
const server = http.createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    fs.appendFileSync(process.argv[2], JSON.stringify({ method: req.method, url: req.url, key: req.headers['x-api-key'] ?? null }) + '\\n');
    const send = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (req.url === '/health') return send(200, { status: 'ok' });
    if (req.method === 'POST' && req.url === '/api/v1/agents') return send(201, { id: ${JSON.stringify(SERVER_AGENT)}, status: 'verified' });
    if (req.method === 'GET' && req.url.startsWith('/api/v1/agents/${SERVER_AGENT}/audit-logs')) {
      return send(200, { logs: [${JSON.stringify(SERVER_EVENT)}], total: 1 });
    }
    send(404, { error: 'not found' });
  });
});
server.listen(0, '127.0.0.1', () => process.stdout.write(server.address().port + '\\n'));
`;

interface StandInServer {
  readonly url: string;
  /** The requests it has answered, oldest first. */
  requests(): Array<{ method: string; url: string; key: string | null }>;
  /** End the process this file started, and wait until it is gone. */
  stop(): Promise<void>;
}

async function startStandInServer(sandbox: Sandbox): Promise<StandInServer> {
  const script = path.join(sandbox.root, 'stand-in-server.cjs');
  const log = path.join(sandbox.root, 'server-requests.jsonl');
  fs.writeFileSync(script, STAND_IN_SERVER);
  fs.writeFileSync(log, '');
  const child: ChildProcess = spawn(process.execPath, [script, log], { stdio: ['ignore', 'pipe', 'inherit'] });
  const gone = new Promise<void>((resolve) => child.once('exit', () => resolve()));
  const port = await new Promise<number>((resolve, reject) => {
    let out = '';
    child.stdout!.on('data', (chunk: Buffer) => {
      out += chunk.toString('utf-8');
      if (out.includes('\n')) resolve(Number(out.trim()));
    });
    child.once('error', reject);
    child.once('exit', (code) => reject(new Error(`the stand-in server ended with code ${code} before it listened`)));
  });
  expect(Number.isInteger(port) && port > 0, `port ${port}`).toBe(true);
  return {
    url: `http://127.0.0.1:${port}`,
    requests: () => linesOf(log).map((l) => l.json as { method: string; url: string; key: string | null }),
    stop: async () => {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await gone;
    },
  };
}

const TIMESTAMP = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const ED25519_SIGNATURE = /^[A-Za-z0-9+/]{86}==$/;

// ---------------------------------------------------------------------------

describe(`${DOC} says what the built CLI does`, () => {
  it('dist/index.js exists', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  describe('what the page marks up', () => {
    it('has one code block, a field table and a sample line', () => {
      expect(commandLines.length).toBeGreaterThan(0);
      expect(tableFields.length).toBeGreaterThan(0);
      expect(Object.keys(sampleLine()).length).toBeGreaterThan(0);
    });

    it('every code span is a command, a path, a field or a value this file proves', () => {
      const known = new Set([
        ...PATHS,
        ...tableFields,
        ...OTHER_FIELDS,
        ...VALUES,
        ...TOOLS_AND_NAMES,
        FOLLOW_BY_NAME,
        FOLLOW_OPEN_FILE,
      ]);
      const unknown = codeSpans.filter((span) => !span.startsWith('opena2a ') && !known.has(span));
      expect(unknown, 'code spans with no proof in this file').toEqual([]);
    });

    it('quotes every value this file proves, so a proof here is of something the page says', () => {
      for (const value of VALUES) expect(codeSpans, value).toContain(value);
    });

    it('every path it names is one of the paths proven below', () => {
      expect(pagePaths).toEqual(PATHS);
    });

    it('names the five tools identity integrate wires', () => {
      for (const [name] of TOOLS) expect(page, name).toContain(name);
    });
  });

  // 1. Commands and flags ----------------------------------------------------

  describe('every opena2a command and flag exists', () => {
    const commands = pageCommands();

    const flagsOf = (command: string): string[] => [...(commands.get(command) ?? [])].sort();
    const named = (help: string, flag: string): boolean => new RegExp(`(^|\\s)${flag}(\\s|,|=|$)`, 'm').test(help);

    it('the page names the commands that read, write and feed the log, and those that change what audit reads', () => {
      expect([...commands.keys()].sort()).toEqual([
        'guard verify',
        'identity audit',
        'identity check-trust',
        'identity connect',
        'identity create',
        'identity detach',
        'identity disconnect',
        'identity integrate',
        'identity log',
        'identity sync',
        'identity trust',
        'setup',
        'shield evaluate',
        'shield monitor',
        'shield selfcheck',
      ]);
      expect(flagsOf('guard verify')).toEqual(['--enforce']);
      expect(flagsOf('identity create')).toEqual(['--server']);
      expect(flagsOf('identity audit')).toEqual(['--api-key', '--limit', '--verbose']);
      expect(flagsOf('identity integrate')).toEqual(['--no-auto-sync']);
      expect(flagsOf('identity log')).toEqual(['--plugin', '--result']);
      for (const command of [
        'identity check-trust',
        'identity connect',
        'identity detach',
        'identity disconnect',
        'identity sync',
        'identity trust',
        'setup',
        'shield evaluate',
        'shield monitor',
        'shield selfcheck',
      ]) {
        expect(flagsOf(command), command).toEqual([]);
      }
    });

    it('every command the page says leaves a line of its own is one of those commands', () => {
      for (const [command] of OWN_LINES) expect([...commands.keys()], command).toContain(command);
    });

    it('the five commands that copy the tools\' events are among those commands', () => {
      expect(COPYING).toHaveLength(5);
      for (const [command] of COPYING) expect([...commands.keys()], command).toContain(command);
    });

    for (const [command, flags] of commands) {
      const omitted = HELP_OMITS[command] ?? [];
      const inHelp = [...flags].filter((flag) => !omitted.includes(flag));
      it(`opena2a ${command} --help exits 0${inHelp.length ? ` and names ${inHelp.join(', ')}` : ''}`, () => {
        const sandbox = makeSandbox('help', true);
        const help = cliOk(sandbox, [...command.split(' '), '--help']);
        // An unknown subcommand also gets a help text; the usage line is the command's own.
        expect(help.stdout).toMatch(new RegExp(`^Usage: opena2a ${command}( [<[].*)?$`, 'm'));
        for (const flag of inHelp) {
          expect(named(help.stdout, flag), `${flag} in the help of opena2a ${command}`).toBe(true);
        }
      }, RUN_TIMEOUT);

      for (const flag of omitted) {
        it(`the page gives opena2a ${command} the flag ${flag}`, () => {
          expect([...flags]).toContain(flag);
        });

        // The defect: `opena2a identity audit --help` names --limit alone, though the
        // command honours --verbose and --api-key (each proven in the connected case
        // below). The CLI lists --verbose only among the global options of
        // `opena2a --help`, and --api-key only in `opena2a identity --help`.
        it.fails(`opena2a ${command} --help names ${flag}`, () => {
          const help = cli(makeSandbox('help-omits', true), [...command.split(' '), '--help']);
          expect(help.status).toBe(0);
          expect(named(help.stdout, flag)).toBe(true);
        }, RUN_TIMEOUT);

        const [owner, among] = NAMED_IN[flag];
        it(`${['opena2a', ...owner, '--help'].join(' ')} names ${flag} among ${among}`, () => {
          const help = cliOk(makeSandbox('help-root', true), [...owner, '--help']);
          expect(named(help.stdout, flag)).toBe(true);
        }, RUN_TIMEOUT);
      }
    }

    it('identity integrate --help lists the five tools', () => {
      const help = cliOk(makeSandbox('help-tools', true), ['identity', 'integrate', '--help']).stdout;
      const listed = /--tools <list>\s+Comma-separated: (.*)/.exec(help)?.[1].split(/,\s*/) ?? [];
      expect(listed.sort()).toEqual(TOOLS.map(([, plugin]) => plugin).sort());
    }, RUN_TIMEOUT);
  });

  // 2 to 4, in a HOME: the default location, the line format, the code block --

  describe('a log written under a scratch HOME, OPENA2A_HOME unset', () => {
    let sandbox: Sandbox;
    /** The event of the page's sample line, and one more. */
    const sample = sampleLine();

    beforeAll(() => {
      sandbox = makeSandbox('home', false);
      cliOk(sandbox, [
        'identity', 'log',
        '--action', String(sample.action),
        '--target', String(sample.target),
        '--result', String(sample.result),
      ]);
      cliOk(sandbox, ['identity', 'log', '--action', 'db:read', '--target', 'customers']);
    }, SETUP_TIMEOUT);

    it('~/.opena2a/aim-core/audit.jsonl: the log is there, in the folder ~/.opena2a/aim-core', () => {
      const dir = path.join(sandbox.home, '.opena2a', 'aim-core');
      expect(sandbox.dataDir).toBe(dir);
      expect(fs.statSync(dir).isDirectory()).toBe(true);
      expect(fs.statSync(path.join(dir, 'audit.jsonl')).isFile()).toBe(true);
      expect(auditLines(sandbox)).toHaveLength(3);
    });

    it('identity.json: in the same folder, with the public half of the agent key as publicKey', () => {
      const identity = JSON.parse(fs.readFileSync(path.join(sandbox.dataDir, 'identity.json'), 'utf-8'));
      expect(Buffer.from(identity.publicKey, 'base64')).toHaveLength(32);
    });

    it.skipIf(process.platform === 'win32')('the log is readable by its owner alone: mode 600', () => {
      expect(fs.statSync(path.join(sandbox.dataDir, 'audit.jsonl')).mode & 0o777).toBe(0o600);
    });

    it('the log is unencrypted JSON lines: grep finds an event, and each line is one JSON object', () => {
      const file = path.join(sandbox.dataDir, 'audit.jsonl');
      expect(spawnSync('grep', ['-c', '"target":"customers"', file], { encoding: 'utf-8' }).stdout.trim()).toBe('2');
      for (const { json } of auditLines(sandbox)) expect(typeof json).toBe('object');
    });

    it('the sample line has the fields, in the order, of the line identity log writes for that event', () => {
      const written = auditLines(sandbox)[1].json;
      expect(Object.keys(sample)).toEqual(Object.keys(written));
      for (const field of ['action', 'target', 'result', 'plugin', 'seq']) {
        expect(written[field], field).toEqual(sample[field]);
      }
      for (const line of [sample, written]) {
        expect(line.timestamp).toMatch(TIMESTAMP);
        expect(line.prevHash).toMatch(SHA256_HEX);
        expect(line.sig).toMatch(ED25519_SIGNATURE);
      }
    });

    it('plugin is cli for a line from identity log, and result is one of the three values', () => {
      const [, denied, allowed] = auditLines(sandbox).map((l) => l.json);
      expect([denied.plugin, allowed.plugin]).toEqual(['cli', 'cli']);
      expect([denied.result, allowed.result]).toEqual(['denied', 'allowed']);
      const bad = cli(sandbox, ['identity', 'log', '--action', 'x', '--result', 'maybe']);
      expect(bad.status).toBe(1);
      for (const result of RESULTS) expect(bad.stderr, result).toContain(result);
    }, RUN_TIMEOUT);

    it('timestamp is when the line was written, in UTC', () => {
      const before = Date.now();
      cliOk(sandbox, ['identity', 'log', '--action', 'clock:read', '--result', 'error']);
      const last = auditLines(sandbox).at(-1)!.json;
      expect(last.result).toBe('error');
      expect(last.timestamp).toMatch(TIMESTAMP);
      expect(Date.parse(last.timestamp)).toBeGreaterThanOrEqual(before);
      expect(Date.parse(last.timestamp)).toBeLessThanOrEqual(Date.now());
    }, RUN_TIMEOUT);

    it('the first line records the creation of the agent identity, with type and agentId', () => {
      const first = auditLines(sandbox)[0].json;
      expect(first.action).toBe('identity_created');
      expect(first.plugin).toBe(IDENTITY_PLUGIN);
      expect(first.type).toBe('identity_created');
      expect(first.agentId).toMatch(/^aim_/);
      // and no later line is one
      expect(auditLines(sandbox).slice(1).map((l) => l.json.plugin)).not.toContain(IDENTITY_PLUGIN);
    });

    it('seq counts from 1, and prevHash is the SHA-256 of the line before, 64 zeros on the first', () => {
      const lines = auditLines(sandbox);
      lines.forEach(({ json }, i) => {
        expect(json.seq).toBe(i + 1);
        expect(json.prevHash).toBe(i === 0 ? '0'.repeat(64) : sha256(lines[i - 1].raw));
      });
    });

    it('sig is the Ed25519 signature of the agent key over the line without sig', () => {
      const identity = JSON.parse(fs.readFileSync(path.join(sandbox.dataDir, 'identity.json'), 'utf-8'));
      const key = createPublicKey({
        key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(identity.publicKey, 'base64')]),
        format: 'der',
        type: 'spki',
      });
      for (const { raw, json } of auditLines(sandbox)) {
        const tail = `,"sig":${JSON.stringify(json.sig)}}`;
        expect(raw.endsWith(tail), 'sig is the last field').toBe(true);
        const signed = Buffer.from(`${raw.slice(0, -tail.length)}}`, 'utf-8');
        expect(verifySignature(null, signed, key, Buffer.from(json.sig, 'base64'))).toBe(true);
      }
    });

    it('append-only: a write leaves every byte before it as it was', () => {
      const file = path.join(sandbox.dataDir, 'audit.jsonl');
      const before = fs.readFileSync(file);
      cliOk(sandbox, ['identity', 'log', '--action', 'db:read', '--target', 'orders']);
      const after = fs.readFileSync(file);
      expect(after.length).toBeGreaterThan(before.length);
      expect(after.subarray(0, before.length).equals(before)).toBe(true);
    }, RUN_TIMEOUT);

    describe('the commands of the code block, run as written', () => {
      it('jq and shasum are installed', () => {
        expect(have('jq', ['--version']) && have('shasum', ['--version']), NEEDS_JQ_AND_SHASUM).toBe(true);
      });

      it('every command line exits 0', () => {
        for (const line of commandLines) {
          const r = shell(sandbox, line);
          expect(r.status, `${line}\n${r.stdout}\n${r.stderr}`).toBe(0);
        }
      }, commandLines.length * RUN_TIMEOUT);

      it('identity audit --limit 200 prints the lines of the log as one table, in the order written', () => {
        const r = shell(sandbox, pageLine(/^opena2a identity audit/));
        expect(r.status, r.stderr).toBe(0);
        expect(tableActions(r.stdout)).toEqual(auditLines(sandbox).map((l) => l.json.action));
      }, RUN_TIMEOUT);

      // What the two lines print from a log that holds copied tool events is
      // held in "what the two jq lines of the page select" below.
      it('the first jq line prints the one line identity log wrote with denied as result', () => {
        const r = shell(sandbox, pageLine(RESULT_DENIED_LINE));
        expect(r.status, r.stderr).toBe(0);
        const printed = printedBy(r);
        expect(printed).toEqual(auditLines(sandbox).map((l) => l.json).filter((e) => e.result === 'denied'));
        expect(printed.map((e) => [e.plugin, e.action, e.target])).toEqual([['cli', 'db:write', 'customers']]);
      }, RUN_TIMEOUT);

      it('the second jq line prints nothing from a log without Shield events', () => {
        const r = shell(sandbox, pageLine(SHIELD_DENY_LINE));
        expect(r.status, r.stderr).toBe(0);
        expect(auditLines(sandbox).filter((l) => l.json.plugin === 'shield')).toEqual([]);
        expect(printedBy(r)).toEqual([]);
      }, RUN_TIMEOUT);

      it('the tail line prints one line of the log, with the fields of the sample', () => {
        const r = shell(sandbox, pageLine(/^tail -n 1 \S+$/));
        expect(r.status, r.stderr).toBe(0);
        expect(r.stdout.trim()).toBe(auditLines(sandbox).at(-1)!.raw);
        expect(Object.keys(JSON.parse(r.stdout))).toEqual(Object.keys(sample));
      }, RUN_TIMEOUT);

      it('the shasum line and the prevHash line print the same 64 hex digits', () => {
        const hashed = shell(sandbox, pageLine(/shasum -a 256/));
        const recorded = shell(sandbox, pageLine(/jq -r \.prevHash/));
        expect(hashed.status, hashed.stderr).toBe(0);
        expect(recorded.status, recorded.stderr).toBe(0);
        expect(recorded.stdout.trim()).toMatch(SHA256_HEX);
        expect(hashed.stdout.trim().split(/\s+/)[0]).toBe(recorded.stdout.trim());
      }, RUN_TIMEOUT);

      it('the node line checks every link and signature of the fresh log: ok, exit code 0', () => {
        const r = shell(sandbox, pageLine(/verifyAuditLog/));
        expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
        const count = auditLines(sandbox).length;
        expect(r.stdout).toContain('ok: true');
        expect(r.stdout).toContain(`lines: ${count}`);
        expect(r.stdout).toContain(`signed: ${count}`);
      }, RUN_TIMEOUT);

      it('an edited line: the two hash lines differ, and the node line gives ok: false, exit code 1 and the line', () => {
        // A copy of the HOME, with the line before the last one edited.
        const edited = path.join(sandbox.root, 'home-edited');
        fs.cpSync(sandbox.home, edited, { recursive: true });
        const file = path.join(edited, '.opena2a', 'aim-core', 'audit.jsonl');
        const lines = linesOf(file).map((l) => l.raw);
        const at = lines.length - 2;
        const original = lines[at];
        lines[at] = original.replace(/"result":"(\w+)"/, (_, was) => `"result":"${was === 'allowed' ? 'denied' : 'allowed'}"`);
        expect(lines[at]).not.toBe(original);
        fs.writeFileSync(file, lines.join('\n') + '\n');

        const hashed = shell(sandbox, pageLine(/shasum -a 256/), edited);
        const recorded = shell(sandbox, pageLine(/jq -r \.prevHash/), edited);
        expect(hashed.stdout.trim().split(/\s+/)[0]).toMatch(SHA256_HEX);
        expect(hashed.stdout.trim().split(/\s+/)[0]).not.toBe(recorded.stdout.trim());

        const r = shell(sandbox, pageLine(/verifyAuditLog/), edited);
        expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(1);
        expect(r.stdout).toContain('ok: false');
        expect(r.stdout).toMatch(new RegExp(`file: 'audit\\.jsonl',\\s+line: ${at + 1},`));
      }, RUN_TIMEOUT);
    });
  });

  // 2 and 3, under OPENA2A_HOME: an integrated project ------------------------

  describe('a project integrated under a scratch OPENA2A_HOME', () => {
    let sandbox: Sandbox;
    let startedAt: number;
    /** What each tool left behind; ARP's ten events carry a date long past. */
    const arpEvent = (n: number): string =>
      JSON.stringify({
        id: `arp-event-${n}`,
        timestamp: '2020-01-01T00:00:00.000Z',
        source: 'process',
        category: n === 1 ? 'violation' : 'normal',
        severity: n === 1 ? 'high' : 'info',
        description: `spawned child ${n}`,
        data: { command: `child-${n}` },
      });

    beforeAll(() => {
      sandbox = makeSandbox('integrated', true);
      startedAt = Date.now();
      // Shield and ConfigGuard: the CLI's own records, from `shield init`.
      cliOk(sandbox, ['shield', 'init', '--ci']);
      // ARP, HackMyAgent and Secretless: the files the import reads.
      const tools = path.join(sandbox.project, '.opena2a');
      fs.mkdirSync(path.join(tools, 'arp'), { recursive: true });
      fs.mkdirSync(path.join(tools, 'hma'), { recursive: true });
      fs.writeFileSync(
        path.join(tools, 'arp', 'events.jsonl'),
        Array.from({ length: 10 }, (_, i) => arpEvent(i + 1)).join('\n') + '\n',
      );
      fs.writeFileSync(
        path.join(tools, 'hma', 'last-scan.json'),
        JSON.stringify({
          findings: [
            { id: 'hma-finding-1', checkId: 'CRED-001', file: 'config.json', severity: 'high', message: 'a finding' },
            // a finding without an id of its own
            { checkId: 'CRED-002', file: 'settings.json', severity: 'low', message: 'another finding' },
          ],
        }),
      );
      fs.writeFileSync(path.join(sandbox.project, '.secretless.json'), '{"backend":"local"}\n');
      cliOk(sandbox, ['identity', 'integrate']);
    }, SETUP_TIMEOUT);

    it('$OPENA2A_HOME/aim-core/audit.jsonl: the log is there, and none is under the HOME', () => {
      expect(sandbox.dataDir).toBe(path.join(String(sandbox.env.OPENA2A_HOME), 'aim-core'));
      expect(fs.statSync(path.join(sandbox.dataDir, 'audit.jsonl')).isFile()).toBe(true);
      expect(fs.existsSync(path.join(sandbox.home, '.opena2a', 'aim-core'))).toBe(false);
    });

    it('.opena2a/agent.yaml: integrate records the five tools in the project', () => {
      const manifest = fs.readFileSync(path.join(sandbox.project, '.opena2a', 'agent.yaml'), 'utf-8');
      for (const [, plugin] of TOOLS) expect(manifest).toMatch(new RegExp(`^\\s+${plugin}: true$`, 'm'));
    });

    it('the log holds events copied from each of the five tools, with metadata and sourceEventId', () => {
      const lines = auditLines(sandbox).map((l) => l.json);
      for (const [name, plugin] of TOOLS) {
        const copied = lines.filter((e) => e.plugin === plugin);
        expect(copied.length, `lines copied from ${name}`).toBeGreaterThan(0);
        // what the id is, tool by tool, is held by the five cases below
        for (const e of copied) expect(typeof e.metadata.sourceEventId, `${name}: metadata.sourceEventId`).toBe('string');
      }
      const actions = lines.map((e) => String(e.action));
      // ARP runtime events, scan findings, signatures, the Secretless configuration, Shield events
      for (const prefix of ['arp.process.', 'hma.CRED-001', 'configguard.sign', 'secretless.configured', 'shield.']) {
        expect(actions.some((a) => a.startsWith(prefix)), prefix).toBe(true);
      }
    });

    describe('sourceEventId, tool by tool', () => {
      /** The `sourceEventId` of each line copied from a tool, in the order copied. */
      const idsFrom = (plugin: string): string[] =>
        auditLines(sandbox)
          .map((l) => l.json)
          .filter((e) => e.plugin === plugin)
          .map((e) => e.metadata.sourceEventId);
      const inProject = (...file: string[]): string => path.join(sandbox.project, ...file);

      it('the metadata row of the field table says where the id of each tool comes from', () => {
        const row = parts.prose.find((l) => /^\|\s*`metadata`\s*\|/.test(l)) ?? '';
        expect(row).toContain('the `id` the event has in the tool\'s own records for an ARP event, a Shield event and a HackMyAgent finding that has one');
        expect(row).toContain('The copy makes it up for the others');
        expect(row).toContain('from the check and the file of a HackMyAgent finding without one');
        expect(row).toContain('from the file and the time of a ConfigGuard signature');
        expect(row).toContain('from the path of the Secretless configuration');
      });

      it('ARP: the id of the event in the records of ARP', () => {
        const recorded = linesOf(inProject('.opena2a', 'arp', 'events.jsonl')).map((l) => l.json.id);
        expect(recorded).toEqual(Array.from({ length: 10 }, (_, i) => `arp-event-${i + 1}`));
        expect(idsFrom('arp')).toEqual(recorded);
      });

      it('Shield: the id of the event in the event log of Shield', () => {
        const recorded = linesOf(shieldLog(sandbox)).map((l) => l.json.id);
        const copied = idsFrom('shield');
        expect(copied.length).toBeGreaterThan(0);
        expect(new Set(copied).size).toBe(copied.length);
        for (const id of copied) {
          expect(typeof id).toBe('string');
          expect(recorded, id).toContain(id);
        }
      });

      it('HackMyAgent: the id of a finding that has one, and one made up from the check and the file of a finding without', () => {
        const findings = JSON.parse(fs.readFileSync(inProject('.opena2a', 'hma', 'last-scan.json'), 'utf-8')).findings;
        expect(findings.map((f: Record<string, unknown>) => f.id)).toEqual(['hma-finding-1', undefined]);
        expect(idsFrom('hma')).toEqual(['hma-finding-1', 'hma-CRED-002-settings.json']);
        // the made-up id is nowhere in the records of the tool
        expect(fs.readFileSync(inProject('.opena2a', 'hma', 'last-scan.json'), 'utf-8')).not.toContain('hma-CRED-002-settings.json');
      });

      it('ConfigGuard: made up from the file and the time of the signature, which has no id in the records of ConfigGuard', () => {
        const file = inProject('.opena2a', 'guard', 'signatures.json');
        const signatures: Array<Record<string, unknown>> = JSON.parse(fs.readFileSync(file, 'utf-8')).signatures;
        expect(signatures.length).toBeGreaterThan(0);
        for (const signature of signatures) {
          expect(signature).not.toHaveProperty('id');
          expect(typeof signature.filePath).toBe('string');
          expect(String(signature.signedAt)).toMatch(TIMESTAMP);
        }
        const madeUp = signatures.map((s) => `guard-${s.filePath}-${s.signedAt}`);
        expect(idsFrom('configguard')).toEqual(madeUp);
        for (const id of madeUp) expect(fs.readFileSync(file, 'utf-8')).not.toContain(id);
      });

      it('Secretless: made up from the path of the configuration, which has no id', () => {
        const file = inProject('.secretless.json');
        expect(JSON.parse(fs.readFileSync(file, 'utf-8'))).toEqual({ backend: 'local' });
        expect(idsFrom('secretless')).toEqual([`secretless-config-${file}`]);
      });
    });

    it('identity integrate leaves a line of its own: identity.attach, as opena2a-cli, with the project as target', () => {
      const own = auditLines(sandbox).map((l) => l.json).filter((e) => e.plugin === OWN_PLUGIN);
      expect(own).toHaveLength(1);
      expect(own[0]).toMatchObject({ action: 'identity.attach', target: sandbox.project, result: 'allowed' });
      expect(own[0]).not.toHaveProperty('metadata');
      // it is the last line integrate writes, after the events it copied
      expect(auditLines(sandbox).at(-1)!.json).toEqual(own[0]);
    });

    it('a line from identity log carries no metadata', () => {
      cliOk(sandbox, ['identity', 'log', '--action', 'db:read', '--target', 'customers']);
      expect(auditLines(sandbox).at(-1)!.json).not.toHaveProperty('metadata');
      expect(auditLines(sandbox).at(-1)!.json.plugin).toBe('cli');
    }, RUN_TIMEOUT);

    it('identity log --plugin <name> writes that name as plugin', () => {
      cliOk(sandbox, ['identity', 'log', '--action', 'invoice:send', '--target', 'customers', '--plugin', TYPED_PLUGIN]);
      expect(auditLines(sandbox).at(-1)!.json).toMatchObject({ action: 'invoice:send', plugin: TYPED_PLUGIN });
      expect(PLUGINS).not.toContain(TYPED_PLUGIN);
    }, RUN_TIMEOUT);

    it('every field of the table is in the lines the CLI wrote, and the lines have no other field', () => {
      const lines = auditLines(sandbox).map((l) => l.json);
      for (const field of tableFields) {
        expect(lines.some((e) => field in e), `a line with ${field}`).toBe(true);
      }
      const first = ['type', 'agentId'];
      for (const [i, e] of lines.entries()) {
        const extra = Object.keys(e).filter((k) => !tableFields.includes(k) && !(i === 0 && first.includes(k)));
        expect(extra, `line ${i + 1}`).toEqual([]);
      }
    });

    it('the timestamp of a copied event is the time of the copy, not the time the tool recorded', () => {
      const copied = auditLines(sandbox).filter((l) => l.json.plugin === 'arp');
      expect(copied).toHaveLength(10);
      for (const { raw, json } of copied) {
        expect(Date.parse(json.timestamp)).toBeGreaterThanOrEqual(startedAt);
        expect(raw).not.toContain('2020-01-01');
      }
    });

    it('identity audit in the project copies the new events of the tools into the log before it reads it', () => {
      fs.appendFileSync(path.join(sandbox.project, '.opena2a', 'arp', 'events.jsonl'), arpEvent(11) + '\n');
      const before = auditLines(sandbox).length;
      const r = cliOk(sandbox, ['identity', 'audit', '--limit', '200']);
      const lines = auditLines(sandbox).map((l) => l.json);
      // one new event, one new line: what was copied before is not copied again
      expect(lines).toHaveLength(before + 1);
      expect(lines.at(-1)!.metadata.sourceEventId).toBe('arp-event-11');
      expect(r.stdout).toContain('child-11');
      expect(r.stdout).toContain('[arp]');
    }, RUN_TIMEOUT);

    it('--limit 200 shows the most recent lines in the order written, and without --limit the last 10', () => {
      const actions = auditLines(sandbox).map((l) => l.json.action);
      expect(actions.length).toBeGreaterThan(10);
      expect(actions.length).toBeLessThanOrEqual(200);
      expect(tableActions(cliOk(sandbox, ['identity', 'audit', '--limit', '200']).stdout)).toEqual(actions);
      expect(tableActions(cliOk(sandbox, ['identity', 'audit', '--limit', '3']).stdout)).toEqual(actions.slice(-3));
      expect(tableActions(cliOk(sandbox, ['identity', 'audit']).stdout)).toEqual(actions.slice(-10));
    }, 3 * RUN_TIMEOUT);

    it('identity trust and identity check-trust copy the new events of the tools as well', () => {
      const events = path.join(sandbox.project, '.opena2a', 'arp', 'events.jsonl');
      for (const [n, args] of [[12, ['identity', 'trust']], [13, ['identity', 'check-trust', '--min-score', '0']]] as const) {
        fs.appendFileSync(events, arpEvent(n) + '\n');
        const before = auditLines(sandbox).length;
        cliOk(sandbox, [...args]);
        expect(auditLines(sandbox), args.join(' ')).toHaveLength(before + 1);
        expect(auditLines(sandbox).at(-1)!.json.metadata.sourceEventId).toBe(`arp-event-${n}`);
      }
    }, 2 * RUN_TIMEOUT);

    it('identity detach leaves a line of its own: identity.detach, as opena2a-cli, with the project as target', () => {
      cliOk(sandbox, ['identity', 'detach']);
      expect(auditLines(sandbox).at(-1)!.json).toMatchObject({
        action: 'identity.detach',
        target: sandbox.project,
        result: 'allowed',
        plugin: OWN_PLUGIN,
      });
      expect(auditLines(sandbox).at(-1)!.json).not.toHaveProperty('metadata');
    }, RUN_TIMEOUT);

    it('the library check of the page passes on this log', () => {
      const r = libraryCheck(sandbox, sandbox.dataDir);
      expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
      expect(r.stdout).toContain(`signed: ${auditLines(sandbox).length}`);
    }, RUN_TIMEOUT);
  });

  // The routes of identity audit -------------------------------------------------

  describe('a project integrated with --no-auto-sync', () => {
    let sandbox: Sandbox;
    const events = (): string => path.join(sandbox.project, '.opena2a', 'arp', 'events.jsonl');

    beforeAll(() => {
      sandbox = makeSandbox('no-auto-sync', true);
      fs.mkdirSync(path.dirname(events()), { recursive: true });
      fs.writeFileSync(events(), arpViolation('arp-at-integrate', 'curl'));
      cliOk(sandbox, ['identity', 'integrate', '--tools', 'arp', '--no-auto-sync']);
    }, SETUP_TIMEOUT);

    it('identity integrate copies what the tool has recorded so far', () => {
      expect(copiedIds(sandbox)).toEqual(['arp-at-integrate']);
    });

    it('identity audit then copies nothing: it shows the log as it is', () => {
      fs.appendFileSync(events(), arpViolation('arp-after-integrate', 'wget'));
      const before = auditLines(sandbox).map((l) => l.raw);
      const r = cliOk(sandbox, ['identity', 'audit', '--limit', '200']);
      expect(auditLines(sandbox).map((l) => l.raw)).toEqual(before);
      expect(tableActions(r.stdout)).toEqual(before.map((raw) => JSON.parse(raw).action));
      expect(r.stdout).not.toContain('wget');
    }, RUN_TIMEOUT);

    it('identity trust and identity check-trust copy nothing either', () => {
      const before = auditLines(sandbox).map((l) => l.raw);
      cliOk(sandbox, ['identity', 'trust']);
      cliOk(sandbox, ['identity', 'check-trust', '--min-score', '0']);
      expect(auditLines(sandbox).map((l) => l.raw)).toEqual(before);
    }, 2 * RUN_TIMEOUT);

    it('identity sync copies the new events, and only those', () => {
      const before = auditLines(sandbox).length;
      cliOk(sandbox, ['identity', 'sync']);
      expect(auditLines(sandbox)).toHaveLength(before + 1);
      expect(copiedIds(sandbox)).toEqual(['arp-at-integrate', 'arp-after-integrate']);
      expect(auditLines(sandbox).at(-1)!.json.plugin).toBe('arp');
    }, RUN_TIMEOUT);
  });

  describe('an agent connected to an AIM server, under a scratch HOME', () => {
    let sandbox: Sandbox;
    let server: StandInServer;
    const events = (): string => path.join(sandbox.project, '.opena2a', 'arp', 'events.jsonl');
    const auditLine = (): string => pageLine(/^opena2a identity audit/);
    const localActions = (): string[] => auditLines(sandbox).map((l) => String(l.json.action));
    /** The stored connection of a sandbox: identities/server.json in the folder of the log. */
    const connectionFile = (s: Sandbox): string => path.join(s.dataDir, 'identities', 'server.json');
    const connection = (s: Sandbox): Record<string, unknown> => JSON.parse(fs.readFileSync(connectionFile(s), 'utf-8'));

    beforeAll(async () => {
      // A HOME, so the lines of the code block name this log as they are written.
      sandbox = makeSandbox('connected', false);
      server = await startStandInServer(sandbox);
      fs.mkdirSync(path.dirname(events()), { recursive: true });
      fs.writeFileSync(events(), arpViolation('arp-before-connect', 'curl'));
      cliOk(sandbox, ['identity', 'integrate', '--tools', 'arp']);
      cliOk(sandbox, ['identity', 'connect', server.url, '--api-key', 'test-key']);
    }, SETUP_TIMEOUT);

    afterAll(async () => {
      await server?.stop();
    });

    it('identity connect leaves a line of its own: identity.connect, as opena2a-cli, with the server URL as target', () => {
      expect(auditLines(sandbox).at(-1)!.json).toMatchObject({
        action: 'identity.connect',
        target: server.url,
        result: 'allowed',
        plugin: OWN_PLUGIN,
      });
      expect(auditLines(sandbox).at(-1)!.json).not.toHaveProperty('metadata');
    });

    it('identities/server.json: identity connect stores the connection there, with the server, the agent and the API key', () => {
      expect(connection(sandbox)).toMatchObject({ serverUrl: server.url, agentId: SERVER_AGENT, apiKey: 'test-key' });
    });

    it('identity audit --limit 200 prints the server log under its heading, no local line, and copies no tool event', () => {
      fs.appendFileSync(events(), arpViolation('arp-while-connected', 'wget'));
      const before = auditLines(sandbox).map((l) => l.raw);
      const r = shell(sandbox, auditLine());
      expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
      expect(r.stdout).toContain(SERVER_HEADING);
      expect(r.stdout).toContain(server.url);
      // the one event the server keeps, and none of the local lines
      expect(tableActions(r.stdout)).toEqual([SERVER_EVENT.action]);
      for (const action of new Set(localActions())) expect(r.stdout, action).not.toContain(action);
      // the log is as it was: the tool's new event was not copied
      expect(auditLines(sandbox).map((l) => l.raw)).toEqual(before);
      expect(copiedIds(sandbox)).toEqual(['arp-before-connect']);
      expect(server.requests().at(-1)).toEqual({
        method: 'GET',
        url: `/api/v1/agents/${SERVER_AGENT}/audit-logs?pageSize=200`,
        key: 'test-key',
      });
    }, RUN_TIMEOUT);

    it('the lines of the code block that name the file read the local log all the same', () => {
      const last = shell(sandbox, pageLine(/^tail -n 1 \S+$/));
      expect(last.status, last.stderr).toBe(0);
      expect(JSON.parse(last.stdout).action).toBe('identity.connect');
      const checked = shell(sandbox, pageLine(/verifyAuditLog/));
      expect(checked.status, `${checked.stdout}\n${checked.stderr}`).toBe(0);
      expect(checked.stdout).toContain(`signed: ${auditLines(sandbox).length}`);
    }, 2 * RUN_TIMEOUT);

    it('identity audit --verbose prints the local table below the server table, the new tool events copied first', () => {
      const before = auditLines(sandbox).length;
      const r = shell(sandbox, `${auditLine()} --verbose`);
      expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
      expect(auditLines(sandbox)).toHaveLength(before + 1);
      expect(copiedIds(sandbox)).toEqual(['arp-before-connect', 'arp-while-connected']);
      expect(r.stdout.indexOf(SERVER_HEADING)).toBeGreaterThanOrEqual(0);
      expect(tableActions(r.stdout)).toEqual([SERVER_EVENT.action, ...localActions()]);
    }, RUN_TIMEOUT);

    describe('the other commands that store a connection', () => {
      let created: Sandbox;

      it('identity create --server <url> stores one, leaves no line of its own, and identity audit prints the server log', () => {
        created = makeSandbox('connected-by-create', true);
        cliOk(created, ['identity', 'create', '--name', 'by-create', '--server', server.url, '--api-key', 'test-key']);
        expect(connection(created)).toMatchObject({ serverUrl: server.url, agentId: SERVER_AGENT, apiKey: 'test-key' });
        expect(auditLines(created).map((l) => l.json.action)).toEqual(['identity_created']);
        const r = cliOk(created, ['identity', 'audit']);
        expect(r.stdout).toContain(SERVER_HEADING);
        expect(tableActions(r.stdout)).toEqual([SERVER_EVENT.action]);
      }, 2 * RUN_TIMEOUT);

      it('a stored connection that names no agent, or has neither an API key nor a login: identity audit prints the local log and asks the server nothing', () => {
        const whole = connection(created);
        const { apiKey, ...withoutKey } = whole;
        const { agentId, ...withoutAgent } = whole;
        expect([apiKey, agentId]).toEqual(['test-key', SERVER_AGENT]);
        const asked = server.requests().length;
        for (const lacking of [withoutKey, withoutAgent]) {
          fs.writeFileSync(connectionFile(created), JSON.stringify(lacking));
          const r = cliOk(created, ['identity', 'audit']);
          expect(r.stdout).not.toContain(SERVER_HEADING);
          expect(tableActions(r.stdout)).toEqual(['identity_created']);
        }
        expect(server.requests()).toHaveLength(asked);
        // and with both again, the server log
        fs.writeFileSync(connectionFile(created), JSON.stringify(whole));
        expect(cliOk(created, ['identity', 'audit']).stdout).toContain(SERVER_HEADING);
      }, 3 * RUN_TIMEOUT);

      /** The last request the stand-in server answered, when it was for the audit log. */
      const lastAuditRequest = (): { url: string; key: string | null } | undefined => {
        const last = server.requests().at(-1);
        return last?.method === 'GET' && last.url.startsWith(`/api/v1/agents/${SERVER_AGENT}/audit-logs`) ? last : undefined;
      };
      /** A login as `opena2a login` leaves it in a file, with stand-in tokens for the stand-in server. */
      const loginFile = (s: Sandbox): string => path.join(s.home, '.opena2a', 'auth.json');
      const storeLogin = (s: Sandbox, expiresAt: Date): void => {
        fs.mkdirSync(path.dirname(loginFile(s)), { recursive: true });
        fs.writeFileSync(
          loginFile(s),
          JSON.stringify({
            serverUrl: server.url,
            accessToken: 'stand-in-access',
            refreshToken: 'stand-in-refresh',
            expiresAt: expiresAt.toISOString(),
            tokenType: 'Bearer',
            authenticatedAt: new Date().toISOString(),
            tokenStorage: 'file',
          }),
          { mode: 0o600 },
        );
      };

      it('a stored connection without a key: with a key in OPENA2A_INTERNAL_API_KEY, or one typed as --api-key <key>, identity audit prints the server log', () => {
        const whole = connection(created);
        const { apiKey, ...withoutKey } = whole;
        expect(apiKey).toBe('test-key');
        expect(Object.keys(withoutKey).sort()).toEqual(['agentId', 'registeredAt', 'serverUrl']);
        expect(fs.existsSync(loginFile(created))).toBe(false);
        expect(created.env).not.toHaveProperty(KEY_VARIABLE);
        fs.writeFileSync(connectionFile(created), JSON.stringify(withoutKey));
        const local = auditLines(created).map((l) => l.raw);

        // neither: the local log, and the server is asked nothing
        const asked = server.requests().length;
        expect(cliOk(created, ['identity', 'audit']).stdout).not.toContain(SERVER_HEADING);
        expect(server.requests()).toHaveLength(asked);

        // a key in the variable: the server log, asked for with that key
        const withKeyInVariable: Sandbox = { ...created, env: { ...created.env, [KEY_VARIABLE]: 'key-in-variable' } };
        const byVariable = cliOk(withKeyInVariable, ['identity', 'audit', '--limit', '200']);
        expect(byVariable.stdout).toContain(SERVER_HEADING);
        expect(tableActions(byVariable.stdout)).toEqual([SERVER_EVENT.action]);
        expect(lastAuditRequest()).toMatchObject({ url: `/api/v1/agents/${SERVER_AGENT}/audit-logs?pageSize=200`, key: 'key-in-variable' });
        expect(server.requests()).toHaveLength(asked + 1);

        // a key typed with the command: the same
        const typed = cliOk(created, ['identity', 'audit', '--api-key', 'typed-key']);
        expect(typed.stdout).toContain(SERVER_HEADING);
        expect(tableActions(typed.stdout)).toEqual([SERVER_EVENT.action]);
        expect(lastAuditRequest()).toMatchObject({ key: 'typed-key' });
        expect(server.requests()).toHaveLength(asked + 2);

        // none of the three runs wrote to the local log, and the file holds no key still
        expect(auditLines(created).map((l) => l.raw)).toEqual(local);
        expect(connection(created)).toEqual(withoutKey);
        fs.writeFileSync(connectionFile(created), JSON.stringify(whole));
      }, 3 * RUN_TIMEOUT);

      it('a stored connection without a key: with a token in the file, or a login that has not expired, the server log; with an expired login alone, the local log', () => {
        const whole = connection(created);
        const { apiKey, ...withoutKey } = whole;
        expect(apiKey).toBe('test-key');
        const auditRequests = (): number => server.requests().filter((r) => r.url.includes('/audit-logs')).length;

        // a token in the file
        fs.writeFileSync(connectionFile(created), JSON.stringify({ ...withoutKey, accessToken: 'stand-in-access' }));
        let asked = auditRequests();
        const byToken = cliOk(created, ['identity', 'audit']);
        expect(byToken.stdout).toContain(SERVER_HEADING);
        expect(tableActions(byToken.stdout)).toEqual([SERVER_EVENT.action]);
        expect(auditRequests()).toBe(asked + 1);
        expect(lastAuditRequest()).toMatchObject({ key: null });

        // no token in the file, and a login that has not expired
        fs.writeFileSync(connectionFile(created), JSON.stringify(withoutKey));
        storeLogin(created, new Date(Date.now() + 3_600_000));
        asked = auditRequests();
        const byLogin = cliOk(created, ['identity', 'audit']);
        expect(byLogin.stdout).toContain(SERVER_HEADING);
        expect(tableActions(byLogin.stdout)).toEqual([SERVER_EVENT.action]);
        expect(auditRequests()).toBe(asked + 1);
        expect(lastAuditRequest()).toMatchObject({ key: null });

        // the same login, expired: the stand-in server renews none, and the audit log is not asked for
        storeLogin(created, new Date(Date.now() - 3_600_000));
        asked = auditRequests();
        const expired = cliOk(created, ['identity', 'audit']);
        expect(expired.stdout).not.toContain(SERVER_HEADING);
        expect(tableActions(expired.stdout)).toEqual(['identity_created']);
        expect(auditRequests()).toBe(asked);

        fs.rmSync(loginFile(created));
        fs.writeFileSync(connectionFile(created), JSON.stringify(whole));
        expect(cliOk(created, ['identity', 'audit']).stdout).toContain(SERVER_HEADING);
      }, 4 * RUN_TIMEOUT);

      it('setup stores one from a login, and identity audit prints the server log', () => {
        const byLogin = makeSandbox('connected-by-setup', true);
        // A login as `opena2a login` leaves it in a file, with stand-in tokens for the stand-in server.
        fs.mkdirSync(path.join(byLogin.home, '.opena2a'), { recursive: true });
        fs.writeFileSync(
          path.join(byLogin.home, '.opena2a', 'auth.json'),
          JSON.stringify({
            serverUrl: server.url,
            accessToken: 'stand-in-access',
            refreshToken: 'stand-in-refresh',
            expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
            tokenType: 'Bearer',
            authenticatedAt: new Date().toISOString(),
            tokenStorage: 'file',
          }),
          { mode: 0o600 },
        );
        cliOk(byLogin, ['setup', '--ci', '--name', 'by-setup']);
        expect(connection(byLogin)).toMatchObject({ serverUrl: server.url, agentId: SERVER_AGENT });
        expect(connection(byLogin)).not.toHaveProperty('apiKey');
        const r = cliOk(byLogin, ['identity', 'audit']);
        expect(r.stdout).toContain(SERVER_HEADING);
        expect(tableActions(r.stdout)).toEqual([SERVER_EVENT.action]);
      }, 2 * RUN_TIMEOUT);
    });

    it('identity trust copies the new tool events while connected too', () => {
      fs.appendFileSync(events(), arpViolation('arp-trust-while-connected', 'scp'));
      const before = auditLines(sandbox).length;
      cliOk(sandbox, ['identity', 'trust']);
      expect(auditLines(sandbox)).toHaveLength(before + 1);
      expect(copiedIds(sandbox).at(-1)).toBe('arp-trust-while-connected');
    }, RUN_TIMEOUT);

    it('a server that does not answer: a warning on stderr, then the local log, the new tool events copied first', async () => {
      await server.stop();
      fs.appendFileSync(events(), arpViolation('arp-server-down', 'nc'));
      const before = auditLines(sandbox).length;
      const r = shell(sandbox, auditLine());
      expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
      expect(r.stderr).toContain('Could not fetch server audit logs');
      expect(r.stderr).toContain('Showing local audit log.');
      expect(r.stdout).not.toContain(SERVER_HEADING);
      expect(auditLines(sandbox)).toHaveLength(before + 1);
      expect(copiedIds(sandbox).at(-1)).toBe('arp-server-down');
      expect(tableActions(r.stdout)).toEqual(localActions());
    }, RUN_TIMEOUT);

    it('identity disconnect removes the connection, leaves identity.disconnect as opena2a-cli, and identity audit shows the local log again', () => {
      cliOk(sandbox, ['identity', 'disconnect']);
      expect(fs.existsSync(connectionFile(sandbox))).toBe(false);
      expect(auditLines(sandbox).at(-1)!.json).toMatchObject({
        action: 'identity.disconnect',
        target: server.url,
        result: 'allowed',
        plugin: OWN_PLUGIN,
      });
      const r = shell(sandbox, auditLine());
      expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
      expect(r.stderr).not.toContain('Could not fetch server audit logs');
      expect(r.stdout).not.toContain(SERVER_HEADING);
      expect(tableActions(r.stdout)).toEqual(localActions());
    }, 2 * RUN_TIMEOUT);
  });

  describe('a log that starts with a line from before the chain', () => {
    let sandbox: Sandbox;
    const OLD = { timestamp: '2026-01-01T00:00:00.000Z', plugin: 'cli', action: 'old:event', target: '', result: 'allowed' };

    beforeAll(() => {
      sandbox = makeSandbox('before-chain', true);
      fs.mkdirSync(sandbox.dataDir, { recursive: true, mode: 0o700 });
      fs.writeFileSync(path.join(sandbox.dataDir, 'audit.jsonl'), JSON.stringify(OLD) + '\n', { mode: 0o600 });
      cliOk(sandbox, ['identity', 'log', '--action', 'new:event']);
    }, SETUP_TIMEOUT);

    it('the old line stays as it was, without seq, prevHash or sig, and the chain starts after it', () => {
      const lines = auditLines(sandbox).map((l) => l.json);
      expect(lines[0]).toEqual(OLD);
      expect(lines.slice(1).map((e) => [e.action, e.seq])).toEqual([['identity_created', 1], ['new:event', 2]]);
    });

    it('the library check of the page counts it in beforeChain, says so in notes, and passes', () => {
      const r = libraryCheck(sandbox, sandbox.dataDir);
      expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
      expect(r.stdout).toContain('ok: true');
      expect(r.stdout).toContain('beforeChain: 1');
      expect(r.stdout).toContain('signed: 2');
      expect(r.stdout).toMatch(/notes: \[\s+'1 line\(s\) written before the chain began: no seq, prevHash or sig to check'/);
    }, RUN_TIMEOUT);

    it('identity audit shows it like any other line', () => {
      const r = cliOk(sandbox, ['identity', 'audit']);
      expect(tableActions(r.stdout)).toEqual(['old:event', 'identity_created', 'new:event']);
    }, RUN_TIMEOUT);
  });

  // What the copy leaves out, and what it repeats ------------------------------

  describe('a Shield event log whose chain breaks', () => {
    let sandbox: Sandbox;
    /** The ids of Shield's events: the two before the break, and the two from it on. */
    let before: string[];
    let after: string[];
    /** What `identity integrate` printed, run with the break in the log. */
    let integrated: Run;
    /** Whether each command that copies unasked said that it left Shield events out. */
    const said: Record<string, boolean> = {};
    const shieldIds = (): string[] => linesOf(shieldLog(sandbox)).map((l) => String(l.json.id));
    /** The line in which a copy says how many Shield events it left out: it ends with the words the page quotes. */
    const notice = new RegExp(`^\\s*2 Shield events past an event-log chain break ${LEFT_OUT.replace(/[()]/g, '\\$&')}$`, 'm');

    beforeAll(() => {
      sandbox = makeSandbox('shield-break', true);
      cliOk(sandbox, ['shield', 'init', '--ci']);
      before = shieldIds();
      // Two more Shield events, then an edit to the first of them: the chain
      // breaks at event 3 of 4.
      cliOk(sandbox, ['shield', 'init', '--ci']);
      after = shieldIds().slice(before.length);
      const lines = linesOf(shieldLog(sandbox)).map((l) => l.raw);
      const edited = lines[before.length].replace('"outcome":"allowed"', '"outcome":"blocked"');
      expect(edited).not.toBe(lines[before.length]);
      lines[before.length] = edited;
      fs.writeFileSync(shieldLog(sandbox), lines.join('\n') + '\n');
      integrated = cliOk(sandbox, ['identity', 'integrate', '--tools', 'shield']);
    }, SETUP_TIMEOUT);

    it('~/.opena2a/shield/events.jsonl: Shield keeps its event log there, also when OPENA2A_HOME is set', () => {
      expect(sandbox.env.OPENA2A_HOME).toBeDefined();
      expect(fs.statSync(shieldLog(sandbox)).isFile()).toBe(true);
      expect(fs.existsSync(path.join(String(sandbox.env.OPENA2A_HOME), 'shield'))).toBe(false);
      expect([before.length, after.length]).toEqual([2, 2]);
    });

    it('identity integrate copies the events before the break, none at or after it, and says how many it left out', () => {
      expect(copiedIds(sandbox)).toEqual(before);
      expect(auditLines(sandbox).filter((l) => l.json.plugin === 'shield')).toHaveLength(before.length);
      expect(integrated.stdout).toMatch(notice);
    });

    it('shield selfcheck says at which event the chain breaks', () => {
      const r = cli(sandbox, ['shield', 'selfcheck']);
      expect(r.stdout).toContain('Event chain breaks at event 3 of 4.');
    }, RUN_TIMEOUT);

    for (const [command, args] of COPYING_UNASKED) {
      it(`${command} copies no Shield event at or after the break, and prints nothing about it`, () => {
        const lines = auditLines(sandbox).map((l) => l.raw);
        const r = cliOk(sandbox, [...args]);
        expect(auditLines(sandbox).map((l) => l.raw)).toEqual(lines);
        expect(copiedIds(sandbox)).toEqual(before);
        said[command] = `${r.stdout}${r.stderr}`.includes(LEFT_OUT);
        expect(`${r.stdout}${r.stderr}`).not.toMatch(/chain break|unverified|not imported/i);
      }, RUN_TIMEOUT);

      // The defect: `identity audit`, `identity trust` and `identity check-trust`
      // discard the count of Shield events their copy left out past a chain break,
      // which `identity integrate` and `identity sync` print, so a reader of their
      // output cannot tell that Shield events are missing from the log.
      it.fails(`${command} says that its copy left Shield events out`, () => {
        expect(said[command]).toBe(true);
      });
    }

    it('the table of identity audit shows the two Shield events from before the break, and no sign of the others', () => {
      const r = cliOk(sandbox, ['identity', 'audit', '--limit', '200']);
      expect(tableActions(r.stdout).filter((action) => action.startsWith('shield.'))).toHaveLength(before.length);
      expect(r.stdout.match(/\[shield\]/g)).toHaveLength(before.length);
    }, RUN_TIMEOUT);

    it('identity sync copies none of them either, and says how many it left out', () => {
      const lines = auditLines(sandbox).map((l) => l.raw);
      const r = cliOk(sandbox, ['identity', 'sync']);
      expect(r.stdout).toMatch(notice);
      expect(auditLines(sandbox).map((l) => l.raw)).toEqual(lines);
    }, RUN_TIMEOUT);

    it('the events past the break stay in the log of Shield', () => {
      expect(shieldIds()).toEqual([...before, ...after]);
    });
  });

  describe('an ARP event that shield monitor has taken into the log of Shield', () => {
    let sandbox: Sandbox;
    const ARP_ID = 'arp-taken-by-shield';
    const shieldEvents = (): Array<Record<string, any>> => linesOf(shieldLog(sandbox)).map((l) => l.json);

    beforeAll(() => {
      sandbox = makeSandbox('arp-in-shield', true);
      fs.mkdirSync(path.join(sandbox.project, '.opena2a', 'arp'), { recursive: true });
      fs.writeFileSync(path.join(sandbox.project, '.opena2a', 'arp', 'events.jsonl'), arpViolation(ARP_ID, 'curl'));
      cliOk(sandbox, ['shield', 'init', '--ci']);
      cliOk(sandbox, ['shield', 'monitor']);
      cliOk(sandbox, ['identity', 'integrate']);
    }, SETUP_TIMEOUT);

    it('shield monitor took it into the log of Shield, under an id of Shield', () => {
      const taken = shieldEvents().filter((e) => e.source === 'arp');
      expect(taken).toHaveLength(1);
      expect(taken[0].id).not.toBe(ARP_ID);
      expect(JSON.stringify(taken[0])).toContain(ARP_ID);
    });

    it('it is not copied from there: the Shield lines of the log are the other events of Shield', () => {
      const fromShield = auditLines(sandbox).map((l) => l.json).filter((e) => e.plugin === 'shield');
      const others = shieldEvents().filter((e) => e.source !== 'arp').map((e) => e.id);
      expect(others.length).toBeGreaterThan(0);
      expect(fromShield.map((e) => e.metadata.sourceEventId)).toEqual(others);
    });

    it('it is copied once, from the records of ARP in the project, with arp as plugin', () => {
      const fromArp = auditLines(sandbox).map((l) => l.json).filter((e) => e.plugin === 'arp');
      expect(fromArp).toHaveLength(1);
      expect(fromArp[0]).toMatchObject({ target: 'curl', metadata: { sourceEventId: ARP_ID } });
      expect(auditLines(sandbox).filter((l) => l.raw.includes('curl'))).toHaveLength(1);
    });
  });

  describe('a tool event whose copy lies further back than the 10,000 newest lines', () => {
    let sandbox: Sandbox;
    const file = (): string => path.join(sandbox.dataDir, 'audit.jsonl');
    /** The first copy of each tool event, in the order of the log: its id, its tool and the lines after it. */
    const firstCopies = (): Array<{ id: string; plugin: string; linesAfter: number }> => {
      const lines = auditLines(sandbox);
      const seen = new Set<string>();
      return lines.flatMap((l, i) => {
        const id = l.json.metadata?.sourceEventId;
        if (typeof id !== 'string' || seen.has(id)) return [];
        seen.add(id);
        return [{ id, plugin: String(l.json.plugin), linesAfter: lines.length - 1 - i }];
      });
    };
    /** The log with 10,000 lines or more after every copy; each command below meets it so. */
    let longLog: Buffer | undefined;
    /** The most lines one tool event had in the log after a command that copies ran on it. */
    const mostCopies: Record<string, number> = {};

    beforeAll(() => {
      sandbox = makeSandbox('long-log', true);
      cliOk(sandbox, ['shield', 'init', '--ci']);
      const tools = path.join(sandbox.project, '.opena2a');
      fs.mkdirSync(path.join(tools, 'arp'), { recursive: true });
      fs.mkdirSync(path.join(tools, 'hma'), { recursive: true });
      fs.writeFileSync(path.join(tools, 'arp', 'events.jsonl'), arpViolation('arp-long-log', 'curl'));
      fs.writeFileSync(
        path.join(tools, 'hma', 'last-scan.json'),
        JSON.stringify({ findings: [{ id: 'hma-long-log', checkId: 'CRED-001', file: 'config.json', severity: 'high' }] }),
      );
      fs.writeFileSync(path.join(sandbox.project, '.secretless.json'), '{"backend":"local"}\n');
      cliOk(sandbox, ['identity', 'integrate']);
      // Lines until the first event copied has 10,000 lines after it, and the second 9,999.
      writeLines(sandbox, WINDOW - firstCopies()[0].linesAfter);
    }, 2 * SETUP_TIMEOUT);

    it('identity integrate copied the events of each of the five tools once', () => {
      const copies = firstCopies();
      expect([...new Set(copies.map((c) => c.plugin))].sort()).toEqual(TOOLS.map(([, plugin]) => plugin).sort());
      expect([...new Set(copiesById(sandbox).values())]).toEqual([1]);
    });

    it('at the edge: an event with 9,999 lines after its copy is not copied again, one with 10,000 is', () => {
      // The first two events copied are the two of Shield, one line apart.
      const copies = firstCopies();
      const [first, second, ...later] = copies;
      expect([first.plugin, second.plugin]).toEqual(['shield', 'shield']);
      expect([first.linesAfter, second.linesAfter]).toEqual([WINDOW, WINDOW - 1]);
      const atTheEdge = fs.readFileSync(file());

      cliOk(sandbox, ['identity', 'sync']);
      const after = copiesById(sandbox);
      expect(after.get(first.id)).toBe(2);
      expect(after.get(second.id)).toBe(1);
      for (const { id } of later) expect(after.get(id), id).toBe(1);

      // Lines until the last event copied has 10,000 lines after it as well.
      fs.writeFileSync(file(), atTheEdge);
      writeLines(sandbox, WINDOW - copies.at(-1)!.linesAfter);
      expect(firstCopies().at(-1)!.linesAfter).toBe(WINDOW);
      expect(firstCopies().every((c) => c.linesAfter >= WINDOW)).toBe(true);
      longLog = fs.readFileSync(file());
    }, SETUP_TIMEOUT);

    for (const [command, args] of COPYING) {
      it(`${command} copies again every event of every tool, 10,000 lines after their copies`, () => {
        expect(longLog).toBeDefined();
        fs.writeFileSync(file(), longLog!);
        const lines = auditLines(sandbox).length;
        const events = copiesById(sandbox).size;
        cliOk(sandbox, [...args]);
        const copies = copiesById(sandbox);
        mostCopies[command] = Math.max(...copies.values());
        expect([...copies.values()]).toEqual(Array.from({ length: events }, () => 2));
        // and the command wrote those lines: one per event, and its own line if it leaves one
        const own = OWN_LINES.some(([leaves]) => leaves === command) ? 1 : 0;
        expect(auditLines(sandbox)).toHaveLength(lines + events + own);
      }, 2 * RUN_TIMEOUT);

      // The defect: the copy looks for the ids of the events it has copied in the
      // 10,000 newest lines of audit.jsonl only, so every command that copies
      // writes again each tool event whose copy lies further back than that.
      it.fails(`${command} does not copy again an event whose copy lies further back than the 10,000 newest lines`, () => {
        expect(mostCopies[command]).toBe(1);
      });
    }

    it('the two copies of an event differ in nothing but the fields of the chain', () => {
      const ofTheChain = ['timestamp', 'seq', 'prevHash', 'sig'];
      const id = firstCopies()[0].id;
      const [first, second] = auditLines(sandbox)
        .map((l) => l.json)
        .filter((e) => e.metadata?.sourceEventId === id)
        .map((e) => Object.fromEntries(Object.entries(e).filter(([field]) => !ofTheChain.includes(field))));
      expect(Object.keys(first).sort()).toEqual(['action', 'metadata', 'plugin', 'result', 'target']);
      expect(second).toEqual(first);
    });
  });

  describe('a line of the log that is not JSON', () => {
    let sandbox: Sandbox;
    /** The same sandbox, reading a copy of the log whose second line is cut short. */
    let cut: Sandbox;

    beforeAll(() => {
      sandbox = makeSandbox('not-json', true);
      for (const action of ['db:read', 'db:write']) cliOk(sandbox, ['identity', 'log', '--action', action]);
      const home = path.join(sandbox.root, 'opena2a-home-cut');
      fs.cpSync(String(sandbox.env.OPENA2A_HOME), home, { recursive: true });
      cut = { ...sandbox, dataDir: path.join(home, 'aim-core'), env: { ...sandbox.env, OPENA2A_HOME: home } };
      const file = path.join(cut.dataDir, 'audit.jsonl');
      const lines = fs.readFileSync(file, 'utf-8').split('\n');
      expect(lines).toHaveLength(4);
      lines[1] = lines[1].slice(0, 40);
      fs.writeFileSync(file, lines.join('\n'));
    }, SETUP_TIMEOUT);

    it('identity audit prints the table of the whole log, exit code 0', () => {
      const r = cliOk(sandbox, ['identity', 'audit']);
      expect(tableActions(r.stdout)).toEqual(['identity_created', 'db:read', 'db:write']);
    }, RUN_TIMEOUT);

    it('identity audit stops at the cut line: Failed to read audit log and the reason on stderr, no table, exit code 1', () => {
      const r = cli(cut, ['identity', 'audit']);
      expect(r.status).toBe(1);
      expect(r.stderr).toMatch(new RegExp(`^${UNREADABLE}: \\S.*$`, 'm'));
      expect(tableActions(r.stdout)).toEqual([]);
      expect(r.stdout).toBe('');
    }, RUN_TIMEOUT);

    it('the library check of the page gives ok: false, exit code 1 and the number of that line', () => {
      const r = libraryCheck(cut, cut.dataDir);
      expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(1);
      expect(r.stdout).toContain('ok: false');
      expect(r.stdout).toMatch(/file: 'audit\.jsonl',\s+line: 2,/);
    }, RUN_TIMEOUT);
  });

  // Rotation -------------------------------------------------------------------

  describe('rotation at 50 MB', () => {
    let sandbox: Sandbox;
    /** The id of the one tool event, copied into the log before any rotation. */
    const COPIED_BEFORE = 'arp-before-rotation';
    /** Lines of audit.jsonl that hold that event. */
    const copiedAgain = (s: Sandbox): number =>
      auditLines(s).filter((l) => l.json.metadata?.sourceEventId === COPIED_BEFORE).length;
    /** That count after each command that copies ran in the project once the log had rotated. */
    const copiesAfterRotation: Record<string, number> = {};

    beforeAll(() => {
      sandbox = makeSandbox('rotation', true);
      fs.mkdirSync(path.join(sandbox.project, '.opena2a', 'arp'), { recursive: true });
      fs.writeFileSync(
        path.join(sandbox.project, '.opena2a', 'arp', 'events.jsonl'),
        JSON.stringify({ id: COPIED_BEFORE, source: 'process', category: 'violation', data: { command: 'curl' } }) + '\n',
      );
      cliOk(sandbox, ['identity', 'integrate', '--tools', 'arp']);
    }, SETUP_TIMEOUT);

    it('a write to a log of 50 MB leaves it in place; a write to a larger one renames it and starts a new audit.jsonl', () => {
      padTo(sandbox, 50 * MB);
      cliOk(sandbox, ['identity', 'log', '--action', 'at:50mb']);
      expect(rotatedIn(sandbox.dataDir)).toEqual([]);
      const old = auditLines(sandbox);
      expect(old.at(-1)!.json.action).toBe('at:50mb');

      cliOk(sandbox, ['identity', 'log', '--action', 'over:50mb']);
      const rotated = rotatedIn(sandbox.dataDir);
      expect(rotated).toHaveLength(1);
      // audit.jsonl.<time>.<pid>.<random>
      expect(rotated[0]).toMatch(/^audit\.jsonl\.\d{13}\.\d+\.[0-9a-f]{8}$/);
      expect(linesOf(path.join(sandbox.dataDir, rotated[0])).map((l) => l.raw)).toEqual(old.map((l) => l.raw));

      // The new file holds the one new line, linked to the last line of the old file.
      const fresh = auditLines(sandbox);
      expect(fresh.map((l) => l.json.action)).toEqual(['over:50mb']);
      expect(fresh[0].json.seq).toBe(old.at(-1)!.json.seq + 1);
      expect(fresh[0].json.prevHash).toBe(sha256(old.at(-1)!.raw));
    }, 3 * RUN_TIMEOUT);

    it('the library check of the page reads the rotated file as well, and passes', () => {
      const rotated = linesOf(path.join(sandbox.dataDir, rotatedIn(sandbox.dataDir)[0]));
      const r = libraryCheck(sandbox, sandbox.dataDir);
      expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
      expect(r.stdout).toContain(`lines: ${rotated.length + auditLines(sandbox).length}`);
    }, RUN_TIMEOUT);

    it('identity audit reads audit.jsonl only: the lines of the rotated file are not in its table', () => {
      // --dir names a folder that is not integrated, so the read copies nothing.
      const r = cliOk(sandbox, ['identity', 'audit', '--limit', '200', '--dir', sandbox.home]);
      expect(tableActions(r.stdout)).toEqual(['over:50mb']);
    }, RUN_TIMEOUT);

    it('after the rotation each of the five commands copies again the event the rotated file holds', () => {
      const inRotated = linesOf(path.join(sandbox.dataDir, rotatedIn(sandbox.dataDir)[0]));
      expect(inRotated.filter((l) => l.json.metadata?.sourceEventId === COPIED_BEFORE)).toHaveLength(1);
      expect(copiedAgain(sandbox)).toBe(0);
      // Each command meets audit.jsonl as the rotation left it: its one line.
      const file = path.join(sandbox.dataDir, 'audit.jsonl');
      const asRotated = fs.readFileSync(file);
      for (const [command, args] of COPYING) {
        fs.writeFileSync(file, asRotated);
        cliOk(sandbox, [...args]);
        copiesAfterRotation[command] = copiedAgain(sandbox);
        expect(copiesAfterRotation[command], command).toBe(1);
      }
      expect(rotatedIn(sandbox.dataDir)).toHaveLength(1);
    }, COPYING.length * RUN_TIMEOUT);

    // The defect: the copy looks for the ids of the events it has copied in
    // audit.jsonl only and in none of the rotated files, so after a rotation
    // every command that copies writes into the new file each tool event the
    // rotated file already holds.
    it.fails('no command copies again after a rotation an event the rotated file holds', () => {
      expect(Math.max(...Object.values(copiesAfterRotation))).toBe(0);
    });

    it('the last 5 rotated files are kept', () => {
      const real = rotatedIn(sandbox.dataDir);
      expect(real).toHaveLength(1);
      // Five files with the names of older rotations: six with the real one.
      const older = [1, 2, 3, 4, 5].map((n) => `audit.jsonl.100000000000${n}.1.0000000${n}`);
      for (const name of older) fs.writeFileSync(path.join(sandbox.dataDir, name), '');
      padTo(sandbox, 50 * MB + 1);
      cliOk(sandbox, ['identity', 'log', '--action', 'over:50mb:again']);

      // Seven with the file just rotated; the two oldest are gone.
      const kept = rotatedIn(sandbox.dataDir);
      expect(kept).toHaveLength(5);
      expect(kept.slice(0, 4)).toEqual([...older.slice(2), ...real]);
      expect(auditLines(sandbox).map((l) => l.json.action)).toEqual(['over:50mb:again']);
    }, 2 * RUN_TIMEOUT);
  });

  // Every line written above ----------------------------------------------------

  // 8. What the two jq lines select -------------------------------------------

  describe('what the two jq lines of the page select', () => {
    let sandbox: Sandbox;
    /** The file `shield init` signed, and this group then edits. */
    let signedFile: string;
    const DENIED_UNDER_ENFORCE = 'terraform apply';
    const MATCHED_UNDER_ADAPTIVE = 'kubectl get pods';
    const SEVERITIES = ['critical', 'high', 'medium', 'low'];
    const ARP_CATEGORIES = ['violation', 'threat', 'anomaly', 'normal'];
    const ALLOWED = 'allowed';

    /** A name for a line of the log that does not change from run to run. */
    const nameOf = (e: Record<string, any>): string => {
      if (e.plugin === 'shield') {
        const verdict = e.metadata.verdict === undefined ? '' : ` verdict=${e.metadata.verdict}`;
        return `shield ${e.action} outcome=${e.metadata.outcome}${verdict}`;
      }
      if (e.plugin === 'arp' || e.plugin === 'hma') return `${e.plugin} ${e.metadata.sourceEventId}`;
      return `${e.plugin} ${e.action}`;
    };
    const names = (lines: Array<Record<string, any>>): string[] => lines.map(nameOf).sort();
    const all = (): Array<Record<string, any>> => auditLines(sandbox).map((l) => l.json);
    const first = (): Array<Record<string, any>> => printedBy(shell(sandbox, pageLine(RESULT_DENIED_LINE)));
    const second = (): Array<Record<string, any>> => printedBy(shell(sandbox, pageLine(SHIELD_DENY_LINE)));
    const resultRow = (): string => parts.prose.find((l) => /^\|\s*`result`\s*\|/.test(l)) ?? '';
    /** The comment the code block has under the command line that matches. */
    const commentUnder = (pattern: RegExp): string => {
      const lines = parts.fenced.map((l) => l.trim());
      const at = lines.findIndex((l) => pattern.test(l));
      const comment: string[] = [];
      for (let i = at + 1; i < lines.length && lines[i].startsWith('#'); i++) comment.push(lines[i].replace(/^#\s*/, ''));
      return comment.join(' ');
    };

    beforeAll(() => {
      // The page's lines name the log under the HOME, so OPENA2A_HOME is unset.
      sandbox = makeSandbox('selected', false);
      cliOk(sandbox, ['shield', 'init', '--ci']);

      // Shield, a deny rule matched under the mode the policy starts in: exit code 0.
      cliOk(sandbox, ['shield', 'evaluate', MATCHED_UNDER_ADAPTIVE]);
      // Shield, a deny under enforce: no command sets the mode, so the policy file is edited.
      const policyFile = path.join(sandbox.home, '.opena2a', 'shield', 'policy.yaml');
      const policy = JSON.parse(fs.readFileSync(policyFile, 'utf-8'));
      expect(policy.mode).not.toBe('enforce');
      fs.writeFileSync(policyFile, JSON.stringify({ ...policy, mode: 'enforce' }, null, 2) + '\n');
      const denied = cli(sandbox, ['shield', 'evaluate', DENIED_UNDER_ENFORCE]);
      expect(denied.status, `${denied.stdout}\n${denied.stderr}`).toBe(1);
      // A command no rule denies leaves no event.
      cliOk(sandbox, ['shield', 'evaluate', 'git status']);

      // Shield, a tampered config file: found once under --enforce and once without.
      const signatures = JSON.parse(
        fs.readFileSync(path.join(sandbox.project, '.opena2a', 'guard', 'signatures.json'), 'utf-8'),
      ).signatures;
      expect(signatures.length).toBeGreaterThan(0);
      signedFile = path.join(sandbox.project, signatures[0].filePath);
      fs.appendFileSync(signedFile, '\n');
      expect(cli(sandbox, ['guard', 'verify', '--enforce']).status).toBe(3);
      expect(cli(sandbox, ['guard', 'verify']).status).toBe(1);

      // ARP and HackMyAgent: the records the copy reads, one of each kind.
      const tools = path.join(sandbox.project, '.opena2a');
      fs.mkdirSync(path.join(tools, 'arp'), { recursive: true });
      fs.mkdirSync(path.join(tools, 'hma'), { recursive: true });
      fs.writeFileSync(
        path.join(tools, 'arp', 'events.jsonl'),
        ARP_CATEGORIES.map((category) =>
          JSON.stringify({ id: `arp-${category}`, source: 'process', category, data: { command: 'curl' } }),
        ).join('\n') + '\n',
      );
      fs.writeFileSync(
        path.join(tools, 'hma', 'last-scan.json'),
        JSON.stringify({
          findings: SEVERITIES.map((severity) => ({
            id: `hma-${severity}`,
            checkId: 'CRED-001',
            file: `${severity}.json`,
            severity,
            message: 'a finding',
          })),
        }),
      );
      fs.writeFileSync(path.join(sandbox.project, '.secretless.json'), '{"backend":"local"}\n');
      cliOk(sandbox, ['identity', 'integrate']);

      // The lines the CLI logs itself: a denial, an error, and one without --result.
      cliOk(sandbox, ['identity', 'log', '--action', 'db:write', '--target', 'customers', '--result', 'denied']);
      cliOk(sandbox, ['identity', 'log', '--action', 'db:migrate', '--result', 'error']);
      cliOk(sandbox, ['identity', 'log', '--action', 'db:read']);
    }, SETUP_TIMEOUT);

    it('the log holds a line of every kind the page names', () => {
      // What `shield init` itself left in the log of Shield is copied as well: Shield recorded each as allowed.
      const fromInit = (name: string): boolean => name.startsWith('shield ') && name.endsWith(' outcome=allowed');
      const found = names(all());
      expect(found.filter(fromInit).length).toBeGreaterThan(0);
      expect([...new Set(found.filter((name) => !fromInit(name)))]).toEqual(
        [
          'aim-core identity_created',
          ...ARP_CATEGORIES.map((category) => `arp arp-${category}`),
          'cli db:migrate',
          'cli db:read',
          'cli db:write',
          'configguard configguard.sign',
          ...SEVERITIES.map((severity) => `hma hma-${severity}`),
          'opena2a-cli identity.attach',
          'secretless secretless.configured',
          'shield shield.command.monitored outcome=monitored',
          'shield shield.command.monitored outcome=monitored verdict=deny',
          'shield shield.guard.verify outcome=blocked',
          'shield shield.guard.verify outcome=monitored',
        ].sort(),
      );
    });

    it('Shield records the deny under enforce as monitored with the verdict deny, and the tampered file under --enforce as blocked', () => {
      const recorded = linesOf(shieldLog(sandbox)).map((l) => l.json);
      const commands = recorded.filter((e) => e.action === 'command.monitored');
      expect(commands.map((e) => [e.target, e.outcome, e.detail.mode, e.detail.verdict])).toEqual([
        [MATCHED_UNDER_ADAPTIVE, 'monitored', 'adaptive', undefined],
        [DENIED_UNDER_ENFORCE, 'monitored', 'enforce', 'deny'],
      ]);
      const verified = recorded.filter((e) => e.action === 'guard.verify');
      expect(verified.map((e) => [e.category, e.outcome])).toEqual([
        ['config.tampered', 'blocked'],
        ['config.tampered', 'monitored'],
      ]);
    });

    it('the first line prints the lines whose result is denied: the logged denial, the critical and the high finding, the ARP violation and threat, the blocked Shield event', () => {
      const r = shell(sandbox, pageLine(RESULT_DENIED_LINE));
      expect(r.status, r.stderr).toBe(0);
      const printed = printedBy(r);
      expect(printed).toEqual(all().filter((e) => e.result === 'denied'));
      expect(names(printed)).toEqual([
        'arp arp-threat',
        'arp arp-violation',
        'cli db:write',
        'hma hma-critical',
        'hma hma-high',
        'shield shield.guard.verify outcome=blocked',
      ]);
    }, RUN_TIMEOUT);

    it('the first line does not print the command the Shield policy denied under enforce', () => {
      const deny = all().filter((e) => e.target === DENIED_UNDER_ENFORCE);
      expect(deny).toHaveLength(1);
      expect(deny[0]).toMatchObject({
        plugin: 'shield',
        action: 'shield.command.monitored',
        result: ALLOWED,
        metadata: { outcome: 'monitored', verdict: 'deny' },
      });
      expect(first().filter((e) => e.target === DENIED_UNDER_ENFORCE)).toEqual([]);
    }, RUN_TIMEOUT);

    it('the second line prints that command, and no other line', () => {
      const r = shell(sandbox, pageLine(SHIELD_DENY_LINE));
      expect(r.status, r.stderr).toBe(0);
      const printed = printedBy(r);
      expect(printed).toEqual(all().filter((e) => e.target === DENIED_UNDER_ENFORCE));
      expect(names(printed)).toEqual(['shield shield.command.monitored outcome=monitored verdict=deny']);
      expect(printed[0].result).toBe(ALLOWED);
    }, RUN_TIMEOUT);

    it('no line is printed by both, and a deny rule matched under another mode is printed by neither', () => {
      const one = first().map((e) => e.seq);
      const two = second().map((e) => e.seq);
      expect(one.filter((seq) => two.includes(seq))).toEqual([]);
      const matched = all().filter((e) => e.target === MATCHED_UNDER_ADAPTIVE);
      expect(matched).toHaveLength(1);
      expect(matched[0].result).toBe(ALLOWED);
      expect(matched[0].metadata).not.toHaveProperty('verdict');
      expect([...one, ...two]).not.toContain(matched[0].seq);
    }, 2 * RUN_TIMEOUT);

    it('HackMyAgent: denied for a critical or high finding, error for any other', () => {
      const byId = new Map(all().filter((e) => e.plugin === 'hma').map((e) => [e.metadata.sourceEventId, e.result]));
      expect(Object.fromEntries(byId)).toEqual({
        'hma-critical': 'denied',
        'hma-high': 'denied',
        'hma-medium': 'error',
        'hma-low': 'error',
      });
    });

    it('ARP: denied for a violation or a threat, error for an anomaly, allowed for any other event', () => {
      const byId = new Map(all().filter((e) => e.plugin === 'arp').map((e) => [e.metadata.sourceEventId, e.result]));
      expect(Object.fromEntries(byId)).toEqual({
        'arp-violation': 'denied',
        'arp-threat': 'denied',
        'arp-anomaly': 'error',
        'arp-normal': ALLOWED,
      });
    });

    it('Shield: denied for the event its log records as blocked, allowed for every other, with outcome in metadata', () => {
      const copied = all().filter((e) => e.plugin === 'shield');
      expect(copied.length).toBeGreaterThan(0);
      for (const e of copied) {
        expect(e.result, nameOf(e)).toBe(e.metadata.outcome === 'blocked' ? 'denied' : ALLOWED);
      }
      expect(copied.filter((e) => e.metadata.outcome === 'blocked').map((e) => e.action)).toEqual(['shield.guard.verify']);
      // verdict is on the deny under enforce alone
      expect(copied.filter((e) => 'verdict' in e.metadata).map((e) => e.target)).toEqual([DENIED_UNDER_ENFORCE]);
    });

    it('a ConfigGuard signature and the Secretless configuration are allowed', () => {
      for (const plugin of ['configguard', 'secretless']) {
        const copied = all().filter((e) => e.plugin === plugin);
        expect(copied.length, plugin).toBeGreaterThan(0);
        expect([...new Set(copied.map((e) => e.result))], plugin).toEqual([ALLOWED]);
      }
    });

    it('identity log writes the value given with --result, and allowed without one', () => {
      const logged = all().filter((e) => e.plugin === 'cli');
      expect(logged.map((e) => [e.action, e.result])).toEqual([
        ['db:write', 'denied'],
        ['db:migrate', 'error'],
        ['db:read', ALLOWED],
      ]);
    });

    it('the comments under the two lines say what each prints and what it does not', () => {
      const one = commentUnder(RESULT_DENIED_LINE);
      expect(one).toContain('The lines whose `result` is `denied`');
      expect(one).toContain('a line written with `opena2a identity log --result denied`');
      expect(one).toContain('a critical or high HackMyAgent finding');
      expect(one).toContain('an ARP violation or threat');
      expect(one).toContain('an event Shield\'s log records as `blocked`');
      expect(one).toContain('though nothing was denied');
      expect(one).toContain('a command a Shield policy denied is not in it');
      expect(one).not.toMatch(/just the denies/i);
      const two = commentUnder(SHIELD_DENY_LINE);
      expect(two).toContain('The commands a Shield policy in mode `enforce` denied');
      expect(two).toContain('Their `result` is `allowed`, so the line above prints none of them');
    });

    it('the result row of the field table says the same of each kind', () => {
      const row = resultRow();
      expect(row).toContain('the value given with `opena2a identity log --result <result>`, and `allowed` without one');
      expect(row).toContain('`denied` there does not always mean that something was denied');
      expect(row).toContain('HackMyAgent: `denied` for a finding of severity critical or high, `error` for any other finding');
      expect(row).toContain('ARP: `denied` for a violation or a threat, `error` for an anomaly, `allowed` for any other event');
      expect(row).toContain('Shield: `denied` for an event whose `outcome` in Shield\'s log is `blocked`');
      expect(row).toContain('as for a tampered config file found by `opena2a guard verify --enforce`; `allowed` for every other event');
      expect(row).toContain('a command `opena2a shield evaluate` found denied by a policy in mode `enforce`');
      expect(row).toContain('Shield records it with `monitored` as `outcome`');
      expect(row).toContain('the copy keeps the denial in `metadata` alone, as `deny` in `verdict`');
      expect(row).toContain('A ConfigGuard signature and the Secretless configuration are `allowed`');
    });

    it('the library check of the page passes on this log', () => {
      const r = shell(sandbox, pageLine(/verifyAuditLog/));
      expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
      expect(r.stdout).toContain(`signed: ${all().length}`);
    }, RUN_TIMEOUT);
  });

  // 9. Following the log by name ----------------------------------------------

  describe('following the log across a rotation', () => {
    let sandbox: Sandbox;
    let log: string;
    let inodeBefore: number;
    let followed: Run;
    /** What each way of following wrote out. */
    const out = (name: string): string => fs.readFileSync(path.join(sandbox.root, name), 'utf-8');
    const actionsIn = (text: string): string[] =>
      text.split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l).action);
    /**
     * Both ways of following, started on the log of exactly 50 MB. The line
     * written to it then is not a rotation, and the script goes on once each
     * of the two has printed that line, so both are following by then. The
     * next write renames the log. The two are ended by the ids they were
     * started with.
     */
    const FOLLOW = [
      'log=$1; dir=$2',
      `${FOLLOW_BY_NAME} -n 0 "$log" > "$dir/by-name" 2>/dev/null & byName=$!`,
      `${FOLLOW_OPEN_FILE} -n 0 "$log" > "$dir/open-file" 2>/dev/null & openFile=$!`,
      'trap \'kill "$byName" "$openFile" 2>/dev/null\' EXIT',
      'trap \'exit 143\' TERM',
      'seen() { i=0; while [ $i -lt 120 ]; do grep -q "$1" "$2" && return 0; sleep 0.25; i=$((i + 1)); done; return 1; }',
      'sleep 1',
      'opena2a identity log --action at:50mb > /dev/null || exit 11',
      'seen at:50mb "$dir/by-name" || exit 12',
      'seen at:50mb "$dir/open-file" || exit 13',
      'opena2a identity log --action over:50mb > /dev/null || exit 14',
      'opena2a identity log --action after:rotation > /dev/null || exit 15',
      'seen after:rotation "$dir/by-name" || exit 16',
      'sleep 1',
      'exit 0',
    ].join('\n');

    beforeAll(() => {
      sandbox = makeSandbox('followed', true);
      log = path.join(sandbox.dataDir, 'audit.jsonl');
      cliOk(sandbox, ['identity', 'log', '--action', 'before:rotation']);
      padTo(sandbox, 50 * MB);
      inodeBefore = fs.statSync(log).ino;
      const r = spawnSync('bash', ['-c', FOLLOW, 'bash', log, sandbox.root], {
        cwd: sandbox.project,
        env: sandbox.env,
        encoding: 'utf-8',
        timeout: SETUP_TIMEOUT - RUN_TIMEOUT,
        input: '',
      });
      followed = { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
    }, SETUP_TIMEOUT);

    it('the page says to follow audit.jsonl by name, and why', () => {
      expect(page).toContain(
        `follow \`audit.jsonl\` by name (\`${FOLLOW_BY_NAME}\`): after a rotation that name is a new file, ` +
          `and a reader that keeps the old file open (\`${FOLLOW_OPEN_FILE}\`) gets no line written after it.`,
      );
    });

    it('both ways of following ran, and the log rotated once while they did', () => {
      expect(followed.status, `${followed.stdout}\n${followed.stderr}`).toBe(0);
      expect(rotatedIn(sandbox.dataDir)).toHaveLength(1);
    });

    it('after the rotation the name audit.jsonl is a new file: the old one keeps its lines under the rotated name', () => {
      const rotated = path.join(sandbox.dataDir, rotatedIn(sandbox.dataDir)[0]);
      expect(fs.statSync(rotated).ino).toBe(inodeBefore);
      expect(fs.statSync(log).ino).not.toBe(inodeBefore);
      expect(linesOf(rotated).map((l) => l.json.action).slice(-2)).toEqual(['before:rotation', 'at:50mb']);
      expect(auditLines(sandbox).map((l) => l.json.action)).toEqual(['over:50mb', 'after:rotation']);
    });

    it('tail -F, by name, gets the lines written after the rotation', () => {
      expect(actionsIn(out('by-name'))).toEqual(['at:50mb', 'over:50mb', 'after:rotation']);
    });

    it('tail -f, on the open file, gets no line written after the rotation', () => {
      expect(actionsIn(out('open-file'))).toEqual(['at:50mb']);
    });
  });

  describe('the values of plugin the page lists', () => {
    /** Every line of every log the runs above wrote, the rotated files included. */
    const written = (): Array<Record<string, any>> =>
      sandboxes
        .filter(({ dataDir }) => fs.existsSync(path.join(dataDir, 'audit.jsonl')))
        .flatMap(({ dataDir }) => ['audit.jsonl', ...rotatedIn(dataDir)].map((file) => path.join(dataDir, file)))
        .flatMap((file) => linesOf(file).map((l) => l.json));

    it('the plugin row of the field table lists each of them, and no other', () => {
      const row = parts.prose.find((l) => /^\|\s*`plugin`\s*\|/.test(l)) ?? '';
      const listed = spansOf(row).filter((span) => span !== 'plugin' && !span.startsWith('opena2a '));
      expect(listed.sort()).toEqual([...PLUGINS].sort());
      expect(row).toContain('`opena2a identity log --plugin <name>`');
    });

    it('each of them is the plugin of a line a command wrote, and no line has another but the name typed with --plugin', () => {
      const seen = new Set(written().map((e) => e.plugin));
      expect([...seen].sort()).toEqual([...PLUGINS, TYPED_PLUGIN].sort());
    });

    it('the lines of opena2a-cli are the four actions the page names, one per command, each allowed', () => {
      const own = written().filter((e) => e.plugin === OWN_PLUGIN);
      expect([...new Set(own.map((e) => e.action))].sort()).toEqual(OWN_LINES.map(([, action]) => action).sort());
      expect([...new Set(own.map((e) => e.result))]).toEqual(['allowed']);
      // the page pairs each action with the command that writes it
      for (const [command, action] of OWN_LINES) {
        expect(page).toMatch(new RegExp('`opena2a ' + command + '` writes `' + action.replace('.', '\\.') + '`'));
      }
    });

    it('the result of every line is one of the three values', () => {
      expect([...new Set(written().map((e) => e.result))].sort()).toEqual([...RESULTS].sort());
    });
  });
});
