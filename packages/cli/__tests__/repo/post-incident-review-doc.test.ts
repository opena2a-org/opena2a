/**
 * docs/post-incident-review.md states what the built CLI does.
 *
 * The README sends a reader who has just had an incident to this page, so a
 * command, path or field name that is wrong there fails them at the worst
 * moment. Every claim below is read out of the page and tried against
 * `node dist/index.js` in throwaway HOME and project directories; nothing of
 * the developer's own home is read or written, and nothing leaves the machine
 * (the one server is an http listener on 127.0.0.1 inside this process).
 *
 * What is pinned:
 *  - every `opena2a` command, subcommand and flag the page shows is one the
 *    CLI's own help lists, and the command lines of the fenced block run;
 *  - every relative link resolves to a tracked file and a heading in it;
 *  - every path the page names exists after the CLI ran, or is read by the
 *    import when it is planted;
 *  - the field table is the set of keys of the entries the CLI wrote, and the
 *    per-tool table (plugin, source file, action, result, metadata keys) is
 *    what the import writes for each tool;
 *  - a Shield policy deny under enforce is imported as `result: "allowed"`
 *    with `metadata.verdict: "deny"`, so the `.result == "denied"` example
 *    does not select it and the `.metadata.verdict == "deny"` example does;
 *  - `metadata.sourceEventId` is the tool's own id for Shield and ARP and is
 *    built by the import for ConfigGuard, Secretless and a HackMyAgent
 *    finding without an id;
 *  - with a connected AIM server and a stored credential, `identity audit`
 *    prints the server's log and imports nothing;
 *  - when an import runs, where the file is, its modes, rotation and the
 *    re-import that follows one.
 *
 * The HackMyAgent, ARP and Secretless source files are planted in the shape
 * the import reads, because no `opena2a` command writes them offline; the
 * audit entries made from them are written by the CLI.
 *
 * docs/post-incident-review-jq-examples.test.ts already runs the page's jq
 * lines against a log of hand-logged events. This file adds the rest.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, posix, resolve } from 'node:path';

const { savePolicy, createDefaultPolicy } = await import('../../src/shield/policy.js');

const CLI_ROOT = resolve(__dirname, '../..');
const REPO_ROOT = resolve(CLI_ROOT, '../..');
const DOC = 'docs/post-incident-review.md';
const CLI_PATH = join(CLI_ROOT, 'dist/index.js');
const RUN_TIMEOUT = 30_000;
const MB = 1024 * 1024;

const JQ_REQUIRED =
  'jq is required to run the documented examples (`apt-get install jq` / `brew install jq`); ' +
  'it is preinstalled on the ubuntu-latest runners this suite runs on';

const page = fs.readFileSync(join(REPO_ROOT, DOC), 'utf-8');

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/** The page's lines outside fenced blocks, and the command lines of its shell fences. */
function splitPage(markdown: string): { prose: string[]; shell: string[] } {
  const prose: string[] = [];
  const shell: string[] = [];
  let fence: string | null = null;
  for (const line of markdown.split('\n')) {
    const marker = /^```(\S*)\s*$/.exec(line);
    if (marker) {
      fence = fence === null ? marker[1] : null;
      continue;
    }
    if (fence === null) {
      prose.push(line);
    } else if (['', 'bash', 'sh', 'shell'].includes(fence)) {
      const command = line.trim();
      if (command !== '' && !command.startsWith('#')) shell.push(command);
    }
  }
  return { prose, shell };
}

function codeSpans(text: string): string[] {
  return [...text.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

const { prose, shell } = splitPage(page);
const proseText = prose.join('\n');
const spans = codeSpans(proseText);

/** The body rows of the table whose header row starts with `firstHeader`, as cells. */
function tableRows(firstHeader: string): string[][] {
  const cells = (line: string): string[] => line.split('|').slice(1, -1).map((c) => c.trim());
  const start = prose.findIndex(
    (l, i) => l.startsWith('|') && cells(l)[0] === firstHeader && /^\|\s*-{3,}/.test(prose[i + 1] ?? ''),
  );
  if (start === -1) throw new Error(`${DOC}: no table whose first header is ${firstHeader}`);
  const rows: string[][] = [];
  for (const line of prose.slice(start + 2)) {
    if (!line.startsWith('|')) break;
    rows.push(cells(line));
  }
  return rows;
}

/** GitHub's anchor for a heading. */
function slug(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

function headingSlugs(markdown: string): string[] {
  return splitPage(markdown)
    .prose.filter((l) => /^#{1,6} /.test(l))
    .map((l) => slug(l.replace(/^#{1,6} /, '').replace(/`/g, '')));
}

interface Invocation {
  text: string;
  command: string;
  subcommand?: string;
  flags: string[];
}

/** An `opena2a ...` command line, from the fenced block or a code span. */
function parseInvocation(text: string): Invocation {
  const [, command, ...rest] = text.split(/\s+/);
  return {
    text,
    command,
    subcommand: rest[0] !== undefined && !rest[0].startsWith('-') ? rest[0] : undefined,
    flags: rest.filter((t) => t.startsWith('--')),
  };
}

const invocations = [...new Set([...shell, ...spans])].filter((t) => /^opena2a\s/.test(t)).map(parseInvocation);
/** Flags the page names on their own, such as `--no-auto-sync`. */
const bareFlags = [...new Set(spans.filter((s) => /^--[a-z][a-z-]*$/.test(s)))];

// ---------------------------------------------------------------------------
// Sandboxes
// ---------------------------------------------------------------------------

interface Box {
  home: string;
  project: string;
  env: NodeJS.ProcessEnv;
}

interface Entry {
  timestamp: string;
  action: string;
  target: string;
  result: string;
  plugin: string;
  metadata?: Record<string, unknown>;
}

interface Ran {
  status: number | null;
  stdout: string;
  stderr: string;
}

let root: string;
const boxes: Box[] = [];

/**
 * A HOME and a project of its own. The environment is built from scratch, not
 * from process.env, so no login, server or vault setting of the developer's
 * shell reaches the commands under test, and no credential store is
 * reachable: a vault backend with no VAULT_* set fails before any process
 * starts, and the OS keychain tools on PATH exit 1.
 */
function makeBox(name: string): Box {
  const home = join(root, name, 'home');
  const project = join(root, name, 'project');
  const bin = join(root, name, 'bin');
  for (const dir of [project, bin, join(home, '.secretless-ai')]) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(join(home, '.secretless-ai', 'config.json'), '{"backend":"vault"}\n');
  for (const tool of ['security', 'secret-tool']) {
    fs.writeFileSync(join(bin, tool), '#!/bin/sh\nexit 1\n');
    fs.chmodSync(join(bin, tool), 0o755);
  }
  fs.writeFileSync(join(project, 'package.json'), '{"name":"scratch","version":"1.0.0"}\n');
  const box: Box = {
    home,
    project,
    env: {
      PATH: `${bin}:${process.env.PATH}`,
      HOME: home,
      TMPDIR: root,
      NODE_OPTIONS: '',
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      OPENA2A_AUTH_FORCE_FILE: '1',
      XDG_CONFIG_HOME: join(home, '.config'),
      CI: 'true',
    },
  };
  boxes.push(box);
  return box;
}

function cli(box: Box, args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {}): Ran {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: opts.cwd ?? box.project,
    env: { ...box.env, ...opts.env },
    encoding: 'utf8',
    timeout: RUN_TIMEOUT,
    input: '',
  });
  return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
}

/** Run and require exit 0. */
function ok(box: Box, args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {}): Ran {
  const res = cli(box, args, opts);
  expect(res.status, `opena2a ${args.join(' ')}\n${res.stdout}\n${res.stderr}`).toBe(0);
  return res;
}

/** The same, without blocking this process, so the loopback server can answer. */
function cliAsync(box: Box, args: string[]): Promise<Ran> {
  return new Promise((done) => {
    execFile(
      process.execPath,
      [CLI_PATH, ...args],
      { cwd: box.project, env: box.env, encoding: 'utf8', timeout: RUN_TIMEOUT },
      (err, stdout, stderr) => {
        const code = err === null ? 0 : typeof err.code === 'number' ? err.code : null;
        done({ status: code, stdout, stderr });
      },
    );
  });
}

const auditDir = (box: Box): string => join(box.home, '.opena2a', 'aim-core');
const auditFile = (box: Box): string => join(auditDir(box), 'audit.jsonl');
const shieldLog = (box: Box): string => join(box.home, '.opena2a', 'shield', 'events.jsonl');

function entries(box: Box): Entry[] {
  if (!fs.existsSync(auditFile(box))) return [];
  return fs
    .readFileSync(auditFile(box), 'utf-8')
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line) as Entry);
}

function jsonLines(file: string): Array<Record<string, any>> {
  return fs
    .readFileSync(file, 'utf-8')
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line) as Record<string, any>);
}

/** Save the default Shield policy for `mode` where `shield evaluate` loads it in this box. */
function writeShieldPolicy(box: Box, mode: 'enforce' | 'monitor' | 'adaptive'): void {
  savePolicy(createDefaultPolicy(mode), join(box.home, '.opena2a', 'shield', 'policy.yaml'));
}

/** What the shell hook runs: records a match of a deny rule, exits 1 under enforce. */
function shieldEvaluate(box: Box, mode: 'enforce' | 'monitor' | 'adaptive', commandLine: string): void {
  writeShieldPolicy(box, mode);
  const res = cli(box, ['shield', 'evaluate', commandLine]);
  expect(res.status, `${res.stdout}\n${res.stderr}`).toBe(mode === 'enforce' ? 1 : 0);
}

function plant(file: string, content: string): void {
  fs.mkdirSync(resolve(file, '..'), { recursive: true });
  fs.writeFileSync(file, content);
}

function imported(res: Ran): number {
  return (JSON.parse(res.stdout) as { imported: number }).imported;
}

// ---------------------------------------------------------------------------
// The scenario: one project with every tool's records, integrated once
// ---------------------------------------------------------------------------

const ENFORCE_DENY = 'aws s3 ls';
const MONITOR_MATCH = 'aws ec2 describe-instances';
const ADAPTIVE_MATCH = 'aws iam list-users';

const ARP_EVENTS = [
  { id: 'arp-violation-1', category: 'violation', source: 'process', severity: 'high', data: { command: 'curl example.invalid' } },
  { id: 'arp-threat-1', category: 'threat', source: 'network', severity: 'critical', data: { host: 'example.invalid' } },
  { id: 'arp-anomaly-1', category: 'anomaly', source: 'network', severity: 'medium', data: { host: 'api.example.com' } },
  { id: 'arp-normal-1', category: 'normal', source: 'filesystem', severity: 'info', data: { path: 'notes.txt' } },
].map((e) => ({ ...e, timestamp: '2020-01-02T03:04:05.000Z', description: `${e.source} ${e.category}`, classifiedBy: 'L0-rules' }));

const HMA_FINDINGS = [
  { checkId: 'CRED-001', file: 'config.json', severity: 'critical', message: 'hardcoded key', remediation: 'move it to the vault' },
  { checkId: 'MCP-002', file: 'mcp.json', severity: 'high', message: 'unpinned server', remediation: 'pin it' },
  { id: 'finding-with-its-own-id', checkId: 'CFG-003', file: 'settings.json', severity: 'medium', message: 'wide permission', remediation: 'narrow it' },
];

/** Every tool's records, then one integrate. */
let main: Box;
/** The second file the HackMyAgent and Secretless rows name. */
let fallback: Box;
let integratedAt: number;

beforeAll(() => {
  root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'opena2a-post-incident-doc-')));
  if (!fs.existsSync(CLI_PATH)) return;

  main = makeBox('main');
  // ConfigGuard: a signature store and a Shield event, both written by the CLI.
  ok(main, ['guard', 'sign']);
  // Shield: a deny-rule match under each mode, as the shell hook records it.
  shieldEvaluate(main, 'enforce', ENFORCE_DENY);
  shieldEvaluate(main, 'monitor', MONITOR_MATCH);
  shieldEvaluate(main, 'adaptive', ADAPTIVE_MATCH);
  // A Shield event whose outcome is `blocked`: a signed file changed, verified under --enforce.
  fs.writeFileSync(join(main.project, 'package.json'), '{"name":"scratch","version":"1.0.1"}\n');
  cli(main, ['guard', 'verify', '--enforce']);
  plant(join(main.project, '.opena2a', 'arp', 'events.jsonl'), ARP_EVENTS.map((e) => JSON.stringify(e)).join('\n') + '\n');
  plant(join(main.project, '.opena2a', 'hma', 'last-scan.json'), JSON.stringify({ findings: HMA_FINDINGS }));
  plant(join(main.project, '.secretless.json'), '{"backend":"local","secrets":{"EXAMPLE":"ref"}}\n');
  ok(main, ['identity', 'log', '--action', 'db:write', '--target', 'customers', '--result', 'denied']);
  integratedAt = Date.now();
  ok(main, ['identity', 'integrate']);

  fallback = makeBox('fallback');
  plant(join(fallback.project, '.opena2a', 'hma', 'scan-results.json'), JSON.stringify({ findings: HMA_FINDINGS.slice(0, 1) }));
  plant(join(fallback.home, '.secretless', 'config.json'), '{"backend":"local"}\n');
  ok(fallback, ['identity', 'integrate']);
}, 20 * RUN_TIMEOUT);

afterAll(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

const ofPlugin = (box: Box, plugin: string): Entry[] => entries(box).filter((e) => e.plugin === plugin);

// ---------------------------------------------------------------------------
// Commands and flags
// ---------------------------------------------------------------------------

const helpCache = new Map<string, Ran>();
function help(...words: string[]): Ran {
  const key = words.join(' ');
  if (!helpCache.has(key)) helpCache.set(key, cli(main, [...words, '--help']));
  return helpCache.get(key)!;
}

/** The long options an `opena2a [command] --help` lists. */
function listedFlags(...words: string[]): string[] {
  return [...help(...words).stdout.matchAll(/^\s+(?:-\w, )?(--[a-z][a-z-]*)/gm)].map((m) => m[1]);
}

function commandProblem(inv: Pick<Invocation, 'command' | 'subcommand' | 'flags'>): string | null {
  const top = help(inv.command);
  if (top.status !== 0 || !top.stdout.includes(`Usage: opena2a ${inv.command} `)) {
    return `opena2a ${inv.command} is not a command`;
  }
  if (inv.subcommand !== undefined) {
    const sub = help(inv.command, inv.subcommand);
    if (sub.status !== 0 || !sub.stdout.startsWith(`Usage: opena2a ${inv.command} ${inv.subcommand}`)) {
      return `opena2a ${inv.command} has no subcommand ${inv.subcommand}`;
    }
  }
  const known = new Set([...listedFlags(inv.command), ...listedFlags()]);
  const unknown = inv.flags.filter((f) => !known.has(f));
  return unknown.length > 0 ? `opena2a ${inv.command} lists no ${unknown.join(', ')}` : null;
}

describe(`${DOC}: commands and flags`, () => {
  it('dist/index.js exists', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it('the page shows the commands a reader runs after an incident', () => {
    expect(shell.filter((l) => l.startsWith('opena2a '))).toEqual([
      'opena2a identity sync',
      'opena2a identity audit --limit 200',
    ]);
    expect(invocations.map((i) => i.text)).toContain('opena2a identity integrate');
  });

  for (const inv of invocations) {
    it(`${inv.text} is a command, subcommand and flags the CLI lists`, () => {
      expect(commandProblem(inv)).toBeNull();
    });
  }

  it('the check refuses a command, a subcommand and a flag the CLI does not have', () => {
    expect(commandProblem({ command: 'identty', flags: [] })).toMatch(/is not a command/);
    expect(commandProblem({ command: 'identity', subcommand: 'bridge', flags: [] })).toMatch(/no subcommand bridge/);
    expect(commandProblem({ command: 'identity', subcommand: 'audit', flags: ['--denied-only'] })).toMatch(/lists no --denied-only/);
  });

  it('every flag the page names on its own is an identity or global option', () => {
    expect(bareFlags).toEqual(expect.arrayContaining(['--no-auto-sync', '--dir', '--verbose']));
    const known = new Set([...listedFlags('identity'), ...listedFlags()]);
    expect(bareFlags.filter((f) => !known.has(f))).toEqual([]);
  });

  it('the fenced command lines run in the integrated project, in the order shown', () => {
    for (const line of shell.filter((l) => l.startsWith('opena2a '))) {
      ok(main, line.split(/\s+/).slice(1));
    }
  });

  it('identity audit prints the most recent entries oldest first, 10 without --limit', () => {
    expect(page).toContain('(10 without --limit), oldest first');
    const all = entries(main);
    expect(all.length).toBeGreaterThan(10);

    const rows = (out: string): string[] => out.split('\n').filter((l) => /^ {2}\d{4}-\d\d-\d\d \d\d:\d\d:\d\d {2}/.test(l));
    const wide = ok(main, ['identity', 'audit', '--limit', '200']);
    expect(wide.stdout).toContain(`Audit Log (last ${all.length})`);
    // one line each: time in UTC, action, target, result, [plugin]
    expect(rows(wide.stdout).map((l) => l.trim().split(/\s+/).join(' '))).toEqual(
      all.map((e) => `${e.timestamp.slice(0, 19).replace('T', ' ')} ${e.action} ${e.target} ${e.result} [${e.plugin}]`),
    );

    const narrow = ok(main, ['identity', 'audit']);
    expect(narrow.stdout).toContain('Audit Log (last 10)');
    expect(rows(narrow.stdout)).toEqual(rows(wide.stdout).slice(-10));
  });
});

// ---------------------------------------------------------------------------
// Links and paths
// ---------------------------------------------------------------------------

function linkProblem(target: string, tracked: Set<string>): string | null {
  const [file, anchor] = target.split('#');
  const path = file === '' ? DOC : posix.normalize(posix.join(posix.dirname(DOC), file));
  if (!tracked.has(path)) return `${target}: ${path} is not a tracked file`;
  if (anchor === undefined) return null;
  const slugs = headingSlugs(fs.readFileSync(join(REPO_ROOT, path), 'utf-8'));
  return slugs.includes(anchor) ? null : `${target}: ${path} has no heading #${anchor}`;
}

describe(`${DOC}: links and paths`, () => {
  const tracked = new Set(
    execFileSync('git', ['ls-files', '-z'], { cwd: REPO_ROOT, encoding: 'utf8', maxBuffer: 64 * MB }).split('\0'),
  );
  const links = [...proseText.replace(/`[^`]*`/g, '').matchAll(/\[[^\]]+\]\(([^)\s]+)\)/g)].map((m) => m[1]);
  const relative = links.filter((l) => !/^[a-z][a-z0-9+.-]*:/i.test(l));

  it('every relative link resolves to a tracked file and a heading in it', () => {
    expect(relative).toContain('commands.md#give-an-agent-an-identity');
    expect(relative.map((l) => linkProblem(l, tracked)).filter(Boolean)).toEqual([]);
  });

  it('the check refuses a missing file and a missing heading', () => {
    expect(linkProblem('no-such-page.md', tracked)).toMatch(/not a tracked file/);
    expect(linkProblem('commands.md#no-such-heading', tracked)).toMatch(/no heading/);
    expect(linkProblem('#no-such-heading', tracked)).toMatch(/no heading/);
    expect(linkProblem('#the-file', tracked)).toBeNull();
  });

  it('every path the page names exists once the CLI has run, in the home or the project', () => {
    const paths = [...new Set(spans.filter((s) => /^(~\/|\.opena2a\/|\.secretless\.json$)/.test(s)))];
    expect(paths).toEqual(
      expect.arrayContaining(['~/.opena2a/aim-core/audit.jsonl', '.opena2a/agent.yaml', '~/.opena2a/shield/events.jsonl']),
    );
    const found = (p: string): boolean =>
      boxes.some((box) => fs.existsSync(p.startsWith('~/') ? join(box.home, p.slice(2)) : join(box.project, p)));
    expect(paths.filter((p) => !found(p))).toEqual([]);
    // These four are written by the CLI itself, never planted here.
    for (const written of [auditFile(main), shieldLog(main), join(main.project, '.opena2a', 'agent.yaml'), join(main.project, '.opena2a', 'guard', 'signatures.json')]) {
      expect(fs.existsSync(written), written).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// Fields
// ---------------------------------------------------------------------------

describe(`${DOC}: what an entry holds`, () => {
  const fields = tableRows('Field').map((row) => codeSpans(row[0])[0]);

  it('the field table lists the keys of the entries the CLI wrote, all of them and no other', () => {
    const all = entries(main);
    expect(all.length).toBeGreaterThan(0);
    expect([...new Set(all.flatMap((e) => Object.keys(e)))].sort()).toEqual([...fields].sort());
    for (const field of fields) {
      expect(all.some((e) => field in e), `no entry carries ${field}`).toBe(true);
    }
  });

  it('every metadata.<key> the page names, in prose or in a jq line, is a key an imported entry carries', () => {
    const named = [...new Set([...page.matchAll(/\bmetadata\.([A-Za-z]+)/g)].map((m) => m[1]))];
    expect(named).toEqual(expect.arrayContaining(['verdict', 'sourceEventId', 'signedAt']));
    const carried = new Set(entries(main).flatMap((e) => Object.keys(e.metadata ?? {})));
    expect(named.filter((key) => !carried.has(key))).toEqual([]);
  });

  it('result is allowed, denied or error', () => {
    const row = tableRows('Field').find((r) => codeSpans(r[0])[0] === 'result')!;
    expect(codeSpans(row[1]).slice(0, 3)).toEqual(['allowed', 'denied', 'error']);
    expect([...new Set(entries(main).map((e) => e.result))].sort()).toEqual(['allowed', 'denied', 'error']);
    const refused = cli(main, ['identity', 'log', '--action', 'a', '--result', 'blocked']);
    expect(refused.status).toBe(1);
  });

  it('an entry written with identity log has plugin cli and no metadata; --plugin names another', () => {
    const byHand = ofPlugin(main, 'cli');
    expect(byHand.map((e) => `${e.action} ${e.target} ${e.result}`)).toEqual(['db:write customers denied']);
    expect('metadata' in byHand[0]).toBe(false);

    const box = makeBox('by-hand');
    ok(box, ['identity', 'log', '--action', 'db:read', '--target', 'customers', '--plugin', 'my-agent']);
    expect(entries(box).map((e) => e.plugin)).toEqual(['my-agent']);
  });

  it('integrate writes its own entry: plugin opena2a-cli, action identity.attach', () => {
    expect(ofPlugin(main, 'opena2a-cli').map((e) => `${e.action} ${e.target}`)).toEqual([`identity.attach ${main.project}`]);
  });

  it('the timestamp of an imported entry is the time of the import, not the time the tool recorded the event', () => {
    expect(page).toContain('that is the time of the import, not the time the tool recorded the event');
    const shieldTimes = new Map(jsonLines(shieldLog(main)).map((e) => [e.id as string, e.timestamp as string]));
    const importedEntries = entries(main).filter((e) => e.metadata !== undefined);
    expect(importedEntries.length).toBeGreaterThan(10);
    for (const e of importedEntries) {
      expect(new Date(e.timestamp).getTime(), e.action).toBeGreaterThanOrEqual(integratedAt);
    }
    for (const e of ofPlugin(main, 'shield')) {
      const recorded = shieldTimes.get(e.metadata!.sourceEventId as string)!;
      expect(new Date(recorded).getTime()).toBeLessThan(integratedAt);
    }
    // The ARP events here were recorded in 2020.
    expect(ofPlugin(main, 'arp').every((e) => !e.timestamp.startsWith('2020'))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// The per-tool table
// ---------------------------------------------------------------------------

/** The files each row says the import reads, and the box in which this test exercises each. */
const SOURCES: Record<string, string[]> = {
  shield: ['~/.opena2a/shield/events.jsonl'],
  arp: ['.opena2a/arp/events.jsonl'],
  hma: ['.opena2a/hma/last-scan.json', '.opena2a/hma/scan-results.json'],
  configguard: ['.opena2a/guard/signatures.json'],
  secretless: ['.secretless.json', '~/.secretless/config.json'],
};

describe(`${DOC}: what each tool's entries say`, () => {
  const rows = tableRows('`plugin`').map((cells) => ({
    plugin: codeSpans(cells[0])[0],
    sources: codeSpans(cells[1]).filter((s) => /^(~\/|\.)/.test(s)),
    actions: codeSpans(cells[2]),
    results: codeSpans(cells[3]).filter((s) => ['allowed', 'denied', 'error'].includes(s)),
    metadataKeys: codeSpans(cells[4]),
  }));

  it('has one row per tool the import reads', () => {
    expect(rows.map((r) => r.plugin).sort()).toEqual(Object.keys(SOURCES).sort());
  });

  for (const row of rows) {
    describe(`plugin ${row.plugin}`, () => {
      it('is imported from the files the row names', () => {
        expect(row.sources).toEqual(SOURCES[row.plugin]);
        // The first file is read in the main project; a second one where the first is absent.
        expect(ofPlugin(main, row.plugin).length).toBeGreaterThan(0);
        if (row.sources.length > 1) {
          const first = row.sources[0];
          expect(fs.existsSync(join(fallback.project, first))).toBe(false);
          expect(ofPlugin(fallback, row.plugin).length).toBeGreaterThan(0);
        }
      });

      it('carries the action the row gives', () => {
        const actions = ofPlugin(main, row.plugin).map((e) => e.action);
        const [lead, ...examples] = row.actions;
        expect(actions.filter((a) => !(lead.endsWith('.') ? a.startsWith(lead) : a === lead))).toEqual([]);
        for (const example of examples) expect(actions).toContain(example);
      });

      it('carries the results the row gives, and no other', () => {
        expect([...new Set(ofPlugin(main, row.plugin).map((e) => e.result))].sort()).toEqual([...new Set(row.results)].sort());
      });

      it('carries the metadata keys the row gives, and no other', () => {
        const keys = new Set(ofPlugin(main, row.plugin).flatMap((e) => Object.keys(e.metadata ?? {})));
        expect([...keys].sort()).toEqual([...row.metadataKeys].sort());
      });
    });
  }

  it('shield: denied when the Shield outcome is blocked, allowed for every other outcome', () => {
    const outcomes = new Map<string, Set<string>>();
    for (const e of ofPlugin(main, 'shield')) {
      const outcome = e.metadata!.outcome as string;
      outcomes.set(outcome, (outcomes.get(outcome) ?? new Set()).add(e.result));
    }
    expect(Object.fromEntries([...outcomes].map(([k, v]) => [k, [...v]]))).toEqual({
      allowed: ['allowed'],
      monitored: ['allowed'],
      blocked: ['denied'],
    });
  });

  it('shield: ConfigGuard events in the Shield log are imported under the shield plugin', () => {
    const fromGuard = jsonLines(shieldLog(main)).filter((e) => e.source === 'configguard');
    expect(fromGuard.length).toBeGreaterThan(0);
    const shieldIds = ofPlugin(main, 'shield').map((e) => e.metadata!.sourceEventId);
    for (const event of fromGuard) expect(shieldIds).toContain(event.id);
    expect(ofPlugin(main, 'shield').map((e) => e.action)).toContain('shield.guard.sign');
  });

  it('arp: denied for violation and threat, error for anomaly, allowed for any other category', () => {
    const byId = new Map(ofPlugin(main, 'arp').map((e) => [e.metadata!.sourceEventId, e]));
    expect(ARP_EVENTS.map((e) => [e.category, byId.get(e.id)!.result, byId.get(e.id)!.action])).toEqual([
      ['violation', 'denied', 'arp.process.violation'],
      ['threat', 'denied', 'arp.network.threat'],
      ['anomaly', 'error', 'arp.network.anomaly'],
      ['normal', 'allowed', 'arp.filesystem.normal'],
    ]);
  });

  it('hma: denied for severity critical or high, error for any other; action is hma. and the check ID', () => {
    expect(ofPlugin(main, 'hma').map((e) => [e.action, e.target, e.metadata!.severity, e.result])).toEqual([
      ['hma.CRED-001', 'config.json', 'critical', 'denied'],
      ['hma.MCP-002', 'mcp.json', 'high', 'denied'],
      ['hma.CFG-003', 'settings.json', 'medium', 'error'],
    ]);
  });

  it('configguard: one entry per signature in the store guard sign wrote', () => {
    const store = JSON.parse(fs.readFileSync(join(main.project, '.opena2a', 'guard', 'signatures.json'), 'utf-8')) as {
      signatures: Array<{ filePath: string; hash: string; signedAt: string }>;
    };
    expect(store.signatures.length).toBeGreaterThan(0);
    expect(ofPlugin(main, 'configguard').map((e) => [e.target, e.metadata!.hash, e.metadata!.signedAt])).toEqual(
      store.signatures.map((s) => [s.filePath, s.hash, s.signedAt]),
    );
  });

  it('a metadata key is absent when the record has no value for it', () => {
    const [entry] = ofPlugin(fallback, 'hma');
    expect(Object.keys(entry.metadata!).sort()).toEqual(['description', 'remediation', 'severity', 'sourceEventId']);
    const box = makeBox('sparse');
    plant(join(box.project, '.opena2a', 'hma', 'last-scan.json'), JSON.stringify({ findings: [{ checkId: 'X-1', file: 'a.json', severity: 'low' }] }));
    ok(box, ['identity', 'integrate']);
    expect(Object.keys(ofPlugin(box, 'hma')[0].metadata!).sort()).toEqual(['severity', 'sourceEventId']);
  });

  it('no opena2a command writes the HackMyAgent scan files or the Secretless files: only the readers name them', () => {
    expect(page).toContain('No `opena2a` command writes the two HackMyAgent scan files or the two Secretless files today');
    const src = join(CLI_ROOT, 'src');
    const sources = (fs.readdirSync(src, { recursive: true }) as string[])
      .map((f) => f.split('\\').join('/'))
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'));
    const naming = (pattern: RegExp): string[] =>
      sources.filter((f) => pattern.test(fs.readFileSync(join(src, f), 'utf-8'))).sort();
    // A new file in either list reads or writes one of these: if it writes, the page's sentence goes.
    expect(naming(/last-scan\.json|scan-results\.json/)).toEqual(['identity/bridges.ts']);
    expect(naming(/\.secretless\.json|'\.secretless'/)).toEqual([
      'identity/bridges.ts',
      'identity/trust-collector.ts',
      'shield/status.ts',
    ]);
  });
});

// ---------------------------------------------------------------------------
// result is not "what was stopped"
// ---------------------------------------------------------------------------

function haveJq(): boolean {
  return spawnSync('jq', ['--version'], { encoding: 'utf-8' }).status === 0;
}

/** Run a fenced jq line as written, with `~` resolving to the box's home; the entries it printed. */
function runJqExample(box: Box, example: string): Entry[] {
  const res = spawnSync('bash', ['-o', 'pipefail', '-c', example], {
    cwd: box.project,
    env: box.env,
    encoding: 'utf8',
    timeout: RUN_TIMEOUT,
    input: '',
  });
  expect(res.status, `${example}\n${res.stdout}\n${res.stderr}`).toBe(0);
  const packed = spawnSync('jq', ['-s', '-c', '.'], { input: res.stdout, encoding: 'utf-8' });
  expect(packed.status, packed.stderr).toBe(0);
  return JSON.parse(packed.stdout) as Entry[];
}

describe(`${DOC}: reading result`, () => {
  const jqLines = shell.filter((l) => /^jq\s/.test(l));
  const selectsDenied = jqLines.filter((l) => /\.result\s*==\s*"denied"/.test(l));
  const selectsVerdict = jqLines.filter((l) => /\.metadata\.verdict\s*==\s*"deny"/.test(l));
  const monitored = (box: Box, target: string): Entry => ofPlugin(box, 'shield').find((e) => e.target === target)!;

  it('a Shield policy deny under enforce is imported as result allowed with metadata.verdict deny', () => {
    const recorded = jsonLines(shieldLog(main)).find((e) => e.target === ENFORCE_DENY)!;
    expect([recorded.outcome, recorded.detail.mode, recorded.detail.verdict]).toEqual(['monitored', 'enforce', 'deny']);

    const entry = monitored(main, ENFORCE_DENY);
    expect([entry.action, entry.result, entry.metadata!.verdict]).toEqual(['shield.command.monitored', 'allowed', 'deny']);
    expect(page).toContain('`result: "allowed"` with `metadata.verdict: "deny"`');
  });

  it('under monitor and adaptive a deny-rule match has no verdict: allowed, shield.command.monitored', () => {
    for (const target of [MONITOR_MATCH, ADAPTIVE_MATCH]) {
      const entry = monitored(main, target);
      expect([entry.action, entry.result]).toEqual(['shield.command.monitored', 'allowed']);
      expect('verdict' in entry.metadata!).toBe(false);
    }
    expect(page).toMatch(/Under `monitor` and `adaptive` a match of a deny rule has no verdict/);
  });

  it('the page shows one example for each selection', () => {
    expect(selectsDenied).toHaveLength(1);
    expect(selectsVerdict).toHaveLength(1);
    expect(selectsDenied[0]).not.toBe(selectsVerdict[0]);
  });

  it('the result example misses the enforce deny and includes scan findings and ARP violations', () => {
    expect(haveJq(), JQ_REQUIRED).toBe(true);
    const selected = runJqExample(main, selectsDenied[0]);
    const all = entries(main);
    expect(selected).toEqual(all.filter((e) => e.result === 'denied'));
    expect(selected.some((e) => e.target === ENFORCE_DENY)).toBe(false);
    expect(selected.map((e) => e.plugin)).toEqual(expect.arrayContaining(['hma', 'arp', 'shield', 'cli']));
    expect(selected.filter((e) => e.plugin === 'hma').map((e) => e.metadata!.severity).sort()).toEqual(['critical', 'high']);
    expect(page).toMatch(/It misses the Shield policy denies\./);
  });

  it('the verdict example selects the enforce deny, and only it', () => {
    expect(haveJq(), JQ_REQUIRED).toBe(true);
    const selected = runJqExample(main, selectsVerdict[0]);
    expect(selected.map((e) => [e.target, e.result])).toEqual([[ENFORCE_DENY, 'allowed']]);
  });
});

// ---------------------------------------------------------------------------
// metadata.sourceEventId
// ---------------------------------------------------------------------------

describe(`${DOC}: metadata.sourceEventId`, () => {
  const ids = (box: Box, plugin: string): unknown[] => ofPlugin(box, plugin).map((e) => e.metadata!.sourceEventId);

  it('is the id of the event in the tool\'s own log for Shield and ARP', () => {
    const shieldIds = jsonLines(shieldLog(main)).map((e) => e.id);
    expect(ids(main, 'shield').length).toBeGreaterThan(0);
    expect(ids(main, 'shield')).toEqual(shieldIds);
    expect(ids(main, 'arp')).toEqual(ARP_EVENTS.map((e) => e.id));
  });

  it('is built by the import for ConfigGuard: guard-, the file path, - and the signing time', () => {
    expect(spans).toContain('guard-');
    const entry = ofPlugin(main, 'configguard')[0];
    expect(entry.metadata!.sourceEventId).toBe(`guard-${entry.target}-${entry.metadata!.signedAt}`);
    expect(entry.target).toBe('package.json');
    // Nothing in the store carries such an id.
    expect(fs.readFileSync(join(main.project, '.opena2a', 'guard', 'signatures.json'), 'utf-8')).not.toContain('guard-package.json');
  });

  it('is built by the import for Secretless: secretless-config- and the path of the configuration file', () => {
    expect(spans).toContain('secretless-config-');
    const inProject = join(main.project, '.secretless.json');
    expect(ofPlugin(main, 'secretless').map((e) => [e.target, e.metadata!.sourceEventId])).toEqual([
      [inProject, `secretless-config-${inProject}`],
    ]);
    const inHome = join(fallback.home, '.secretless', 'config.json');
    expect(ids(fallback, 'secretless')).toEqual([`secretless-config-${inHome}`]);
  });

  it('is the finding\'s id for HackMyAgent, and hma-, the check ID, - and the file when it has none', () => {
    expect(spans).toContain('hma-');
    expect(ids(main, 'hma')).toEqual(['hma-CRED-001-config.json', 'hma-MCP-002-mcp.json', 'finding-with-its-own-id']);
  });

  it('is what the import recognises a record by: a second import writes nothing', () => {
    const before = entries(main).length;
    const again = ok(main, ['identity', 'sync', '--json']);
    expect(imported(again)).toBe(0);
    expect(entries(main).length).toBe(before);
  });
});

// ---------------------------------------------------------------------------
// When an import runs
// ---------------------------------------------------------------------------

describe(`${DOC}: when an import runs`, () => {
  it('sync and audit import in the integrated directory or the one --dir names, and nowhere else', () => {
    const box = makeBox('where');
    const elsewhere = join(box.home, '..', 'elsewhere');
    fs.mkdirSync(elsewhere);
    ok(box, ['identity', 'integrate']);
    expect(fs.existsSync(join(box.project, '.opena2a', 'agent.yaml'))).toBe(true);
    const count = (): number => entries(box).length;
    const start = count();

    // New records: a signature store and a Shield event.
    ok(box, ['guard', 'sign']);
    expect(count()).toBe(start);

    const sync = cli(box, ['identity', 'sync'], { cwd: elsewhere });
    expect(sync.status).toBe(1);
    ok(box, ['identity', 'audit'], { cwd: elsewhere });
    expect(count()).toBe(start);

    ok(box, ['identity', 'audit', '--dir', box.project], { cwd: elsewhere });
    expect(count()).toBe(start + 2);

    shieldEvaluate(box, 'enforce', ENFORCE_DENY);
    const out = ok(box, ['identity', 'sync', '--dir', box.project], { cwd: elsewhere });
    expect(out.stdout).toContain('Events imported: 1');
    expect(count()).toBe(start + 3);
  });

  it('after integrate --no-auto-sync, audit prints without importing and sync imports', () => {
    const box = makeBox('manual');
    ok(box, ['identity', 'integrate', '--no-auto-sync']);
    const start = entries(box).length;
    shieldEvaluate(box, 'enforce', ENFORCE_DENY);

    const audit = ok(box, ['identity', 'audit', '--limit', '200']);
    expect(audit.stdout).not.toContain(ENFORCE_DENY);
    expect(entries(box).length).toBe(start);

    ok(box, ['identity', 'sync']);
    expect(entries(box).length).toBe(start + 1);
    expect(ok(box, ['identity', 'audit', '--limit', '200']).stdout).toContain(ENFORCE_DENY);
  });

  it('a Shield event at or after a break in the hash chain is not imported, and sync says how many', () => {
    const box = makeBox('chain');
    ok(box, ['identity', 'integrate']);
    shieldEvaluate(box, 'enforce', 'aws first');
    shieldEvaluate(box, 'enforce', 'aws second');
    // Change the first of the two events after it was written.
    fs.writeFileSync(shieldLog(box), fs.readFileSync(shieldLog(box), 'utf-8').replace('aws first', 'aws edited'));

    const out = ok(box, ['identity', 'sync']);
    expect(out.stdout).toContain('2 Shield events past an event-log chain break not imported (unverified)');
    expect(out.stdout).toContain('opena2a shield selfcheck');
    expect(ofPlugin(box, 'shield')).toEqual([]);
  });

  it('with a connected AIM server and a stored credential, audit prints the server\'s log and imports nothing', async () => {
    const box = makeBox('server');
    ok(box, ['identity', 'integrate']);

    const requests: string[] = [];
    const server = http.createServer((req, res) => {
      requests.push(`${req.method} ${req.url}`);
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ logs: [{ createdAt: '2026-01-02T03:04:05Z', action: 'agent.verify', resource: 'from-the-server' }], total: 1 }));
    });
    await new Promise<void>((listening) => server.listen(0, '127.0.0.1', listening));
    const serverUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      // What `identity connect` stores: the server, the agent and a credential for it.
      plant(
        join(auditDir(box), 'identities', 'server.json'),
        JSON.stringify({ serverUrl, agentId: 'agent-under-test', apiKey: 'placeholder', registeredAt: '2026-01-01T00:00:00Z' }),
      );
      // Something to import: a signature store and a Shield event.
      ok(box, ['guard', 'sign']);
      const start = entries(box).length;

      const plain = await cliAsync(box, ['identity', 'audit', '--limit', '200']);
      expect(plain.status, plain.stderr).toBe(0);
      expect(requests).toEqual(['GET /api/v1/agents/agent-under-test/audit-logs?pageSize=200']);
      expect(plain.stdout).toContain('Server Audit Log (1 of 1)');
      expect(plain.stdout).toContain('from-the-server');
      expect(plain.stdout).not.toContain('identity.attach');
      expect(plain.stdout).not.toMatch(/^Audit Log \(last/m);
      expect(entries(box).length).toBe(start);

      // sync imports into the local file either way.
      const sync = await cliAsync(box, ['identity', 'sync']);
      expect(sync.stdout).toContain('Events imported: 2');
      expect(requests).toHaveLength(1);
      expect(entries(box).length).toBe(start + 2);

      // --verbose: the local log after the server's, importing first.
      shieldEvaluate(box, 'enforce', ENFORCE_DENY);
      const verbose = await cliAsync(box, ['identity', 'audit', '--limit', '200', '--verbose']);
      expect(verbose.status, verbose.stderr).toBe(0);
      expect(verbose.stdout.indexOf('Server Audit Log')).toBeGreaterThanOrEqual(0);
      expect(verbose.stdout.indexOf('Audit Log (last')).toBeGreaterThan(verbose.stdout.indexOf('from-the-server'));
      expect(verbose.stdout).toContain(ENFORCE_DENY);
      expect(entries(box).length).toBe(start + 3);
    } finally {
      await new Promise((closed) => server.close(closed));
    }

    // The request fails: a warning, then the local log.
    const down = cli(box, ['identity', 'audit', '--limit', '200']);
    expect(down.status).toBe(0);
    expect(down.stderr).toContain('Could not fetch server audit logs');
    expect(down.stderr).toContain('Showing local audit log.');
    expect(down.stdout).toMatch(/^Audit Log \(last/m);
    expect(down.stdout).toContain('identity.attach');
  });
});

// ---------------------------------------------------------------------------
// The file
// ---------------------------------------------------------------------------

describe(`${DOC}: the file`, () => {
  it('is ~/.opena2a/aim-core/audit.jsonl, one JSON object per line, owner-only', () => {
    expect(page).toContain('The audit log lives at `~/.opena2a/aim-core/audit.jsonl`');
    const lines = fs.readFileSync(auditFile(main), 'utf-8').split('\n').filter(Boolean);
    for (const line of lines) expect(Object.keys(JSON.parse(line) as object)).toContain('timestamp');
    if (process.platform === 'win32') return;
    expect(page).toContain('(mode 600, in a directory of mode 700)');
    expect(fs.statSync(auditFile(main)).mode & 0o777).toBe(0o600);
    expect(fs.statSync(auditDir(main)).mode & 0o777).toBe(0o700);
  });

  it('is $OPENA2A_HOME/aim-core/audit.jsonl when OPENA2A_HOME is set', () => {
    expect(spans).toContain('$OPENA2A_HOME/aim-core/audit.jsonl');
    const box = makeBox('other-home');
    const other = join(box.home, '..', 'opena2a-home');
    ok(box, ['identity', 'log', '--action', 'db:read', '--target', 'customers'], { env: { OPENA2A_HOME: other } });
    expect(jsonLines(join(other, 'aim-core', 'audit.jsonl')).map((e) => e.action)).toEqual(['db:read']);
    expect(fs.existsSync(auditFile(box))).toBe(false);
  });

  it('is only appended to: an import leaves every earlier line as it was', () => {
    const box = makeBox('append');
    ok(box, ['identity', 'log', '--action', 'db:read', '--target', 'customers']);
    const before = fs.readFileSync(auditFile(box), 'utf-8');
    ok(box, ['guard', 'sign']);
    ok(box, ['identity', 'integrate']);
    const after = fs.readFileSync(auditFile(box), 'utf-8');
    expect(after.startsWith(before)).toBe(true);
    expect(after.length).toBeGreaterThan(before.length);
  });

  it('an import looks for sourceEventId in the last 10,000 entries only', () => {
    expect(page).toContain('in its last 10,000 entries');
    const box = makeBox('window');
    ok(box, ['guard', 'sign']);
    ok(box, ['identity', 'integrate']);
    const start = entries(box);
    expect(start.filter((e) => e.metadata?.sourceEventId !== undefined)).toHaveLength(2);

    const filler = (n: number): string =>
      Array.from({ length: n }, (_, i) =>
        JSON.stringify({ timestamp: new Date().toISOString(), action: 'filler', target: String(i), result: 'allowed', plugin: 'cli' }),
      ).join('\n') + '\n';
    // Still inside the window: nothing is written again.
    fs.appendFileSync(auditFile(box), filler(10_000 - start.length));
    expect(imported(ok(box, ['identity', 'sync', '--json']))).toBe(0);
    // Pushed out of it: both records are written again, under the same ids.
    fs.appendFileSync(auditFile(box), filler(start.length));
    expect(imported(ok(box, ['identity', 'sync', '--json']))).toBe(2);
    const ids = entries(box).flatMap((e) => (e.metadata?.sourceEventId === undefined ? [] : [e.metadata.sourceEventId]));
    expect(ids).toHaveLength(4);
    expect(new Set(ids).size).toBe(2);
  });

  it('rotates past 50 MB by renaming, keeps the 5 newest renamed files, and the next import writes the records again', () => {
    expect(page).toContain('Rotation at 50 MB');
    expect(page).toContain('The 5 newest renamed files are kept');
    const box = makeBox('rotation');
    ok(box, ['guard', 'sign']);
    ok(box, ['identity', 'integrate']);
    expect(imported(ok(box, ['identity', 'sync', '--json']))).toBe(0);

    const renamed = (): string[] => fs.readdirSync(auditDir(box)).filter((f) => f.startsWith('audit.jsonl.')).sort();
    const older = Array.from({ length: 7 }, (_, i) => `audit.jsonl.100000000000${i}.1.0000000${i}`);
    for (const name of older) fs.writeFileSync(join(auditDir(box), name), '');

    // Exactly 50 MB is not past it.
    fs.truncateSync(auditFile(box), 50 * MB);
    ok(box, ['identity', 'log', '--action', 'db:read', '--target', 'customers']);
    expect(renamed()).toEqual(older);

    // Larger than 50 MB: the next write renames the file and starts a new one.
    const size = fs.statSync(auditFile(box)).size;
    expect(size).toBeGreaterThan(50 * MB);
    ok(box, ['identity', 'log', '--action', 'db:write', '--target', 'customers']);
    const kept = renamed();
    expect(kept).toHaveLength(5);
    const fresh = kept.filter((f) => !older.includes(f));
    expect(fresh).toHaveLength(1);
    // the time in milliseconds, the process ID and eight random hex digits
    expect(fresh[0]).toMatch(/^audit\.jsonl\.\d{13}\.\d+\.[0-9a-f]{8}$/);
    expect(fs.statSync(join(auditDir(box), fresh[0])).size).toBe(size);
    expect(kept.filter((f) => older.includes(f))).toEqual(older.slice(-4));
    expect(entries(box).map((e) => e.action)).toEqual(['db:write']);

    // identity audit reads audit.jsonl only.
    const audit = ok(box, ['identity', 'audit', '--limit', '200', '--dir', box.home]);
    expect(audit.stdout).toContain('Audit Log (last 1)');

    // The first import after the rotation writes the tools' records again.
    expect(imported(ok(box, ['identity', 'sync', '--json']))).toBe(2);
    expect(entries(box).map((e) => e.plugin).sort()).toEqual(['cli', 'configguard', 'shield']);
  });
});
