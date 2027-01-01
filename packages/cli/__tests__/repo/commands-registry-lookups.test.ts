/**
 * docs/commands.md names every command that makes a lookup at the OpenA2A
 * Registry, says what each lookup sends, and says how to stop it. This suite
 * holds that section to the code, both ways:
 *
 * - The built CLI is run once for each entry of the section's table, with the
 *   tools it bundles. A preload stands in for `fetch` in every process of the
 *   run, writes down each request and answers it, so what a command asks is
 *   read from that record and nothing leaves the machine. The entries of the
 *   table must be the entries of CASES, and each case must make the lookups it
 *   lists: an entry that asks nothing fails, and so does one left out.
 * - Each switch a row names as stopping the lookup is run with each command of
 *   the row, and the run must send no lookup and must not refuse the switch. A
 *   row that names a switch the code does not honour for its command fails: the
 *   runs of NOT_STOPPING show such switches still sending. A row of a command
 *   with no switch must say so in plain words.
 * - Each request's route must stand in the row in a code span, and each field
 *   it carries must have its words there. No request carries the path of the
 *   project or the label of a server.
 * - A lookup CASES does not know is found in two places. Every file under src/
 *   that reads from a server or starts a bundled tool must be in SOURCES. Every
 *   command of a bundled tool must be in the table, or in QUIET with a run that
 *   sends nothing.
 * - Each command and flag the section names is looked up in the CLI's help.
 *
 * No run has a terminal, and each gets an environment built from nothing, so
 * no setting of the machine that runs the suite reaches the CLI.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.js';
import { CLI_PATH, CLI_ROOT, help, problemsOf, readMarkdown, removeSandbox, sandbox } from './readme-commands.js';

const FILE = 'docs/commands.md';
const HEADING = '## Which commands make a Registry lookup';
const SENDS_HEADING = '## Which commands send scan results';
const ANCHOR = '#which-commands-make-a-registry-lookup';
const NO_SWITCH = 'No switch stops it.';
const PAGE = fs.readFileSync(path.resolve(CLI_ROOT, '..', '..', FILE), 'utf-8').replace(/\r\n/g, '\n');
const TEST_TIMEOUT = 120_000;

// ---------------------------------------------------------------------------
// Reading the section
// ---------------------------------------------------------------------------

interface Row {
  /** The invocations of the first cell, without `opena2a`. */
  entries: string[];
  what: string;
  stop: string;
}

/** The text under HEADING up to the next heading; empty when the page has no such section. */
const sectionOf = (page: string): string => (page.split(`\n${HEADING}\n`)[1] ?? '').split(/^#{1,6} /m)[0];

function rowsOf(section: string): Row[] {
  return section.split('\n').filter((line) => line.startsWith('| ') && !line.startsWith('| Command or flag')).map((line) => {
    const [first, what, stop] = line.slice(1, -1).split(' | ').map((cell) => cell.trim());
    return { entries: [...(first ?? '').matchAll(/`opena2a ([^`]+)`/g)].map((m) => m[1]), what: what ?? '', stop: stop ?? '' };
  });
}

const SECTION = sectionOf(PAGE);
const ROWS = rowsOf(SECTION);
const entriesOf = (section: string): string[] => rowsOf(section).flatMap((row) => row.entries);
const rowOf = (entry: string): Row => ROWS.find((row) => row.entries.includes(entry)) ?? { entries: [], what: '', stop: '' };

/** The switches a cell names: each flag and each `NAME=value` in a code span. */
const switchesOf = (cell: string): string[] => [...cell.matchAll(/`(--[a-z][a-z0-9-]*|[A-Z][A-Z0-9_]*=[^`\s]+)`/g)].map((m) => m[1]);

// ---------------------------------------------------------------------------
// What each entry asks
// ---------------------------------------------------------------------------

const ADVISORIES = 'GET /api/v1/trust/advisories';
const QUERY = 'GET /api/v1/trust/query';
const ORACLE = 'GET /api/v1/oracle/<name>';
const BATCH = 'POST /api/v1/trust/batch';
const LOOKUP = 'GET /v1/trust/lookup';
const SEARCH = 'GET /api/v1/registry/search';
const BY_NAME = 'GET /api/v1/registry/packages/by-name/<type>/<name>';
const SCAN_TOKEN = 'POST /api/v1/registry/community/request-scan-token';
const NARRATIVE = 'GET /api/v1/trust/narrative';

/** The requests with a body that ask and carry no result. Every GET asks. */
const ASKING_POSTS = [BATCH, SCAN_TOKEN];

const PKG = 'scratch-server';
const PROJECT = 'scratch-project';
/** The label the scratch project gives its MCP server; it names nothing in the Registry. */
const LABEL = 'scratch-label';

/** The name of the run of an entry with a switch. */
const stopName = (entry: string, named: string): string => `${entry}, with ${named}`;

interface Stop {
  /** The switch as the row writes it. */
  named: string;
  /** The run with the switch; it must send no lookup. */
  args: string[];
  env?: Record<string, string>;
}

interface Case {
  entry: string;
  args: string[];
  /** Commands run first in the same folders; what they send is not counted. */
  before?: string[][];
  /** The lookups the run makes, each route once, sorted. */
  asks: string[];
  /** The name every lookup of the run carries. */
  names: string;
  /** Each switch that stops the lookup; none when the code has no switch. */
  stops: Stop[];
}

const flag = (args: string[], named: string): Stop => ({ named, args: [...args, named] });
const ADVISORY_STOPS = (args: string[]): Stop[] => [flag(args, '--no-advisories'), { named: 'OPENA2A_ADVISORIES=off', args, env: { OPENA2A_ADVISORIES: 'off' } }];
const SIGNED = [['mcp', 'sign', LABEL]];
const SELF_REGISTER = ['self-register', '--only', 'hackmyagent'];
/** The three commands that take a target, and the two ways of naming a skill or an MCP server as one. */
const TARGET_COMMANDS = ['check', 'scan', 'secure'];
const NAMED_TARGETS: Array<[string, string, string]> = [['skill:<name>', 'skill:scratch', 'scratch'], ['mcp:<name>', `mcp:${PKG}`, PKG]];

/** One case for each entry of the table. */
const CASES: Case[] = [
  { entry: 'init', args: ['init'], asks: [ADVISORIES], names: '', stops: ADVISORY_STOPS(['init']) },
  { entry: 'review', args: ['review', '.', '--no-open'], asks: [ADVISORIES], names: '', stops: ADVISORY_STOPS(['review', '.', '--no-open']) },
  { entry: 'detect --registry', args: ['detect', '--registry'], asks: [BATCH], names: PKG, stops: [{ named: '--registry', args: ['detect'] }] },
  { entry: 'verify', args: ['verify'], asks: [ORACLE, QUERY], names: 'hackmyagent', stops: [] },
  { entry: 'mcp audit', args: ['mcp', 'audit'], asks: [QUERY], names: PKG, stops: [flag(['mcp', 'audit'], '--ci')] },
  { entry: 'mcp verify <server>', args: ['mcp', 'verify', LABEL], before: SIGNED, asks: [QUERY], names: PKG, stops: [flag(['mcp', 'verify', LABEL], '--ci')] },
  { entry: 'trust [package]', args: ['trust', PKG], asks: [SEARCH, LOOKUP], names: PKG, stops: [] },
  { entry: 'claim [package]', args: ['claim', PKG], asks: [LOOKUP], names: PKG, stops: [] },
  { entry: 'scan <target>', args: ['scan', PKG], asks: [QUERY], names: PKG, stops: [flag(['scan', PKG], '--no-registry')] },
  { entry: 'secure <target>', args: ['secure', PKG], asks: [QUERY], names: PKG, stops: [flag(['secure', PKG], '--no-registry')] },
  { entry: 'check <target>', args: ['check', PKG], asks: [QUERY], names: PKG, stops: [flag(['check', PKG], '--no-registry')] },
  ...NAMED_TARGETS.map(([written, target, name]): Case => ({ entry: `check ${written}`, args: ['check', target], asks: [NARRATIVE, QUERY], names: name, stops: [] })),
  { entry: 'registry <pkg>', args: ['registry', PKG], asks: [QUERY], names: PKG, stops: [] },
  { entry: 'publish', args: ['publish', PKG], asks: [QUERY], names: PKG, stops: [] },
  { entry: 'self-register', args: [...SELF_REGISTER, '--yes'], asks: [BY_NAME, SCAN_TOKEN], names: 'hackmyagent', stops: [flag(SELF_REGISTER, '--dry-run')] },
];

const caseOf = (entry: string): Case | undefined => CASES.find((c) => c.entry === entry);

/** Switches a reader could take for a stop, with the run that shows the lookup is sent all the same. */
const NOT_STOPPING: Array<{ entry: string; named: string; args: string[] }> = [
  { entry: 'verify', named: '--ci', args: ['verify', '--ci'] },
  { entry: 'check <target>', named: '--ci', args: ['check', PKG, '--ci'] },
  { entry: 'registry <pkg>', named: '--ci', args: ['registry', PKG, '--ci'] },
  { entry: 'registry <pkg>', named: '--no-scan', args: ['registry', PKG, '--no-scan'] },
  ...NAMED_TARGETS.map(([written, target]) => ({ entry: `check ${written}`, named: '--no-registry', args: ['check', target, '--no-registry'] })),
];

/** What the section says in a sentence, with the run that shows it. */
const OTHERS: Record<string, { args: string[]; asks: string[]; names?: string; env?: Record<string, string>; before?: string[][] }> = {
  'check of a directory': { args: ['check', '.'], asks: [] },
  'scan of a directory': { args: ['scan', '.'], asks: [] },
  'verify of one package': { args: ['verify', '--package', 'ai-trust'], asks: [ORACLE, QUERY], names: 'ai-trust' },
  'trust without a package': { args: ['trust'], asks: [SEARCH, LOOKUP], names: PROJECT },
  'trust with a source': { args: ['trust', PKG, '--source', 'pypi'], asks: [SEARCH, LOOKUP], names: PKG },
  'claim without a package': { args: ['claim'], asks: [LOOKUP], names: PROJECT },
  'claim with a source': { args: ['claim', PKG, '--source', 'pypi'], asks: [LOOKUP], names: PKG },
  'publish without a name': { args: ['publish'], asks: [QUERY], names: PROJECT },
  'registry with a type': { args: ['registry', PKG, '--type', 'mcp_server'], asks: [QUERY], names: PKG },
  'mcp verify of a server that is not signed': { args: ['mcp', 'verify', LABEL], asks: [] },
  'admin without a key': { args: ['admin', 'sensors', 'list-pending'], asks: [] },
  // `scan` and `secure` of a skill or an MCP server named as `check` takes it: the row of `check` covers them in a sentence.
  ...Object.fromEntries(TARGET_COMMANDS.filter((command) => command !== 'check').flatMap((command) => NAMED_TARGETS.flatMap(([written, target, name]) => [
    [`${command} ${written}`, { args: [command, target], asks: [NARRATIVE, QUERY], names: name }],
    [stopName(`${command} ${written}`, '--no-registry'), { args: [command, target, '--no-registry'], asks: [NARRATIVE, QUERY], names: name }],
  ]))),
};

/** The commands of a bundled tool that are not in the table, with a run that must send nothing. */
const QUIET: Record<string, string[]> = {
  rollback: ['rollback'],
  'fix-all': ['fix-all', '--dry-run'],
  nanomind: ['nanomind', 'status'],
};

// ---------------------------------------------------------------------------
// The runs
// ---------------------------------------------------------------------------

interface Sent {
  /** The method and the path, with the names in a path replaced by what the page writes for them. */
  route: string;
  path: string;
  query: Record<string, string>;
  body: Record<string, unknown>;
}

interface Run {
  output: string;
  /** Each lookup, in order. */
  asked: Sent[];
  /** The routes of the lookups, each once, sorted. */
  routes: string[];
  /** Every request of the run, lookups or not. */
  all: Sent[];
  /** The folders of the run: nothing sent may name them. */
  dir: string;
}

const routeOf = (method: string, pathname: string): string => `${method} ${pathname
  .replace(/^(\/api\/v1\/oracle\/).+$/, '$1<name>')
  .replace(/^(\/api\/v1\/registry\/packages\/by-name\/).+$/, '$1<type>/<name>')}`;

const BIN_DIR = path.resolve(createRequire(path.join(CLI_ROOT, 'package.json')).resolve('ai-trust/package.json'), '..', '..', '.bin');

/**
 * Stands in for `fetch`: records, answers, and connects nowhere. A lookup is
 * answered with "no record" and a request with a body is accepted. A server on
 * this machine is reported as not running.
 */
const recorder = (log: string): string => `
const fs = require('node:fs');
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input.url || input));
  const method = init.method || 'GET';
  if (url.hostname === '127.0.0.1' || url.hostname === 'localhost') throw new TypeError('fetch failed');
  let body = {};
  try { body = JSON.parse(init.body || '{}'); } catch { body = { unread: String(init.body) }; }
  fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ method, path: url.pathname, query: Object.fromEntries(url.searchParams), body }) + '\\n');
  const answer = method === 'GET' ? null : { accepted: true, scanToken: 't', scanId: 's', publishId: 'p', status: 'accepted', valid: true, results: [] };
  return new Response(JSON.stringify(answer || {}), { status: answer ? 200 : 404, headers: { 'content-type': 'application/json' } });
};
`;

let tools = '';

/** Stand-ins for npm, whose only use here is `npm pack` of the scratch package, and npx, which starts what is on the PATH. */
function makeTools(): void {
  tools = path.join(sandbox().cwd, 'lookup-tools');
  const source = path.join(tools, 'package');
  fs.mkdirSync(source, { recursive: true });
  packageFiles(source);
  const tarball = path.join(tools, `${PKG}.tgz`);
  expect(spawnSync('tar', ['czf', tarball, '-C', tools, 'package']).status).toBe(0);
  fs.writeFileSync(path.join(tools, 'npm'), `#!/bin/sh
[ "$1" = pack ] || exit 1
while [ $# -gt 0 ]; do [ "$1" = --pack-destination ] && to=$2; shift; done
cp '${tarball}' "$to/" && echo ${PKG}.tgz
`, { mode: 0o755 });
  fs.writeFileSync(path.join(tools, 'npx'), '#!/bin/sh\nexec "$@"\n', { mode: 0o755 });
}

const SKILL = '---\nname: scratch\ndescription: scratch\n---\n# Scratch\nA skill of the scratch package.\n';

function packageFiles(dir: string): void {
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: PKG, version: '2.0.0' }));
  fs.writeFileSync(path.join(dir, 'SKILL.md'), SKILL);
}

let made = 0;

function runBuilt(args: string[], setup: { env?: Record<string, string>; before?: string[][] }): Promise<Run> {
  const { env: base } = sandbox();
  const dir = path.join(sandbox().cwd, `lookup-run-${made++}`);
  const [home, project, tmp] = ['home', 'project', 'tmp'].map((name) => path.join(dir, name));
  const installed = path.join(project, 'node_modules', PKG);
  for (const folder of [path.join(home, '.opena2a'), path.join(home, '.nanomind'), installed, tmp]) {
    fs.mkdirSync(folder, { recursive: true });
  }
  // A plain file where the scanner keeps a model it would otherwise download.
  fs.writeFileSync(path.join(home, '.nanomind', 'models'), '');
  // Sharing is off in every run: a lookup does not wait for it.
  fs.writeFileSync(path.join(home, '.opena2a', 'config.json'), JSON.stringify({ contribute: { enabled: false } }));
  fs.writeFileSync(path.join(project, 'package.json'), JSON.stringify({ name: PROJECT, version: '1.2.3' }));
  fs.writeFileSync(path.join(project, 'SKILL.md'), SKILL);
  fs.writeFileSync(path.join(project, '.mcp.json'), JSON.stringify({ mcpServers: { [LABEL]: { command: 'npx', args: ['-y', PKG] } } }));
  packageFiles(installed);

  const log = path.join(dir, 'sent.jsonl');
  const preload = path.join(dir, 'recorder.cjs');
  fs.writeFileSync(preload, recorder(log));
  const { OPENA2A_HOME: _shared, ...env } = base;
  const start = (words: string[]): Promise<string> => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...words], {
      cwd: project,
      env: {
        ...env,
        PATH: [tools, BIN_DIR, base.PATH].join(path.delimiter),
        HOME: home,
        XDG_CONFIG_HOME: path.join(home, '.config'),
        TMPDIR: tmp,
        // The sandbox's own preload refuses every connection that is not to this machine.
        NODE_OPTIONS: `${base.NODE_OPTIONS} --require ${JSON.stringify(preload)}`,
        OPENA2A_CHILD_ENV_ALLOW: 'NODE_OPTIONS,README_COMMANDS_REFUSED',
        ...setup.env,
      },
    });
    let output = '';
    child.stdout.on('data', (chunk: Buffer) => { output += chunk.toString(); });
    child.stderr.on('data', (chunk: Buffer) => { output += chunk.toString(); });
    child.on('error', reject);
    child.stdin.on('error', () => { /* the run ended without reading it */ });
    child.stdin.end('');
    child.on('close', () => resolve(output));
  });
  return (async () => {
    for (const words of setup.before ?? []) await start(words);
    fs.rmSync(log, { force: true });
    const output = await start(args);
    const lines = fs.existsSync(log) ? fs.readFileSync(log, 'utf-8').split('\n').filter(Boolean) : [];
    const all = lines
      .map((line) => JSON.parse(line) as { method: string; path: string; query: Record<string, string>; body: Record<string, unknown> })
      .map(({ method, path: pathname, query, body }): Sent => ({ route: routeOf(method, pathname), path: pathname, query, body }));
    const asked = all.filter(({ route }) => route.startsWith('GET ') || ASKING_POSTS.includes(route));
    return { output, asked, all, routes: [...new Set(asked.map(({ route }) => route))].sort(), dir };
  })();
}

const RUNS = new Map<string, Run>();
const runOf = (name: string): Run => {
  const run = RUNS.get(name);
  if (!run) throw new Error(`no run of ${name}`);
  return run;
};

type Waiting = [string, string[], { env?: Record<string, string>; before?: string[][] }];

/** Runs every entry of `waiting`, at most `atOnce` at a time. */
async function runAll(waiting: Waiting[], atOnce: number): Promise<void> {
  await Promise.all(Array.from({ length: atOnce }, async () => {
    for (let next = waiting.shift(); next; next = waiting.shift()) RUNS.set(next[0], await runBuilt(next[1], next[2]));
  }));
}

beforeAll(async () => {
  sandbox().env.PATH += `${path.delimiter}${BIN_DIR}`;
  makeTools();
  const waiting: Waiting[] = [
    ...CASES.map((c): Waiting => [c.entry, c.args, c]),
    ...CASES.flatMap((c) => c.stops.map((stop): Waiting => [stopName(c.entry, stop.named), stop.args, { env: stop.env, before: c.before }])),
    ...NOT_STOPPING.map(({ entry, named, args }): Waiting => [stopName(entry, named), args, {}]),
    ...Object.entries(OTHERS).map(([name, other]): Waiting => [name, other.args, other]),
    ...Object.entries(QUIET).map(([name, args]): Waiting => [`quiet: ${name}`, args, {}]),
  ];
  // A run is mostly waiting, so several go at once, within the eight processes
  // vitest.workers.ts allows a worker: a run holds two (the CLI and the tool
  // it starts), and three where ai-trust stands between them.
  const throughAiTrust = ([, args]: Waiting): boolean => ['registry', 'publish'].includes(args[0]);
  await runAll(waiting.filter((run) => !throughAiTrust(run)), 4);
  await runAll(waiting.filter(throughAiTrust), 2);
}, 600_000);
afterAll(removeSandbox);

// ---------------------------------------------------------------------------
// The words for what a lookup sends
// ---------------------------------------------------------------------------

/** Fields that ask for more of the answer and say nothing of the package or the project. */
const BOOKKEEPING = new Set(['includeProfile', 'includeDeps']);

/** The words a row uses for each field a route carries, beside BOOKKEEPING. */
const WORDS: Record<string, Record<string, string>> = {
  [ADVISORIES]: { since: 'a date 30 days back', limit: 'the number 100' },
  [QUERY]: { name: 'name', hash: 'a SHA-256 hash of its main file', type: 'type' },
  [ORACLE]: {},
  [NARRATIVE]: { name: 'the name', type: 'the type (`skill` or `mcp`)', version: 'the version `latest`' },
  [BATCH]: { packages: 'the package name and the type `mcp_server`' },
  [LOOKUP]: { package: 'the package name', source: 'source' },
  [SEARCH]: { q: 'the package name' },
  [BY_NAME]: {},
  [SCAN_TOKEN]: { packageName: 'the name', packageType: 'the type', version: 'the version' },
};

/** What a row leaves out of the lookups a run made: a route, or a field of one. */
function unsaid(row: Row, asked: Sent[]): string[] {
  const out = new Set<string>();
  for (const { route, query, body } of asked) {
    if (!row.what.includes(`\`${route}\``)) out.add(`${route} is not in the row`);
    for (const key of [...Object.keys(query), ...Object.keys(body)].filter((k) => !BOOKKEEPING.has(k))) {
      const words = WORDS[route]?.[key];
      if (words === undefined || !row.what.includes(words)) out.add(`${route}: ${key} (${words ?? 'a field this suite has no words for'})`);
    }
  }
  return [...out];
}

/** Every value a request carries, in its path, its query and its body. */
const carried = ({ path: pathname, query, body }: Sent): string => [pathname, ...Object.values(query), JSON.stringify(body)].join('\n');

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

/** What is wrong with the entries of a section: commands it leaves out, and entries this suite has not seen ask. */
function entryProblems(section: string): string[] {
  const named = entriesOf(section);
  const asking = CASES.map((c) => c.entry);
  return [
    ...asking.filter((entry) => !named.includes(entry)).map((entry) => `leaves out \`opena2a ${entry}\``),
    ...named.filter((entry) => !asking.includes(entry)).map((entry) => `names \`opena2a ${entry}\`, which this suite has not seen make a lookup`),
  ];
}

/** Each command and flag a section names that the CLI's help does not have. */
function unknownIn(section: string): string[] {
  const { invocations } = readMarkdown(section, FILE);
  const commands = [...new Set(invocations.map((inv) => inv.args[0]?.text).filter((name) => help([]).commands.has(name)))];
  const known = (name: string): boolean => help([]).flags.has(name) || commands.some((command) => help([command]).flags.has(name));
  return [
    ...invocations.flatMap(problemsOf),
    ...[...section.matchAll(/`(--[a-z][a-z0-9-]*)(?: <[^`>]+>)?`/g)].map((m) => m[1]).filter((name) => !known(name)).map((name) => `the CLI has no flag \`${name}\``),
  ];
}

/** Whether a run took its switch: the CLI did not answer that it has no such option. */
const refused = (output: string): boolean => /unknown option|unknown command/i.test(output);

/** What is wrong with the last cell of a row: a switch the code does not honour, one left out, or none where the code has none. */
function stopProblems(row: Row): string[] {
  const named = switchesOf(row.stop);
  const out: string[] = [];
  for (const entry of row.entries) {
    const stops = caseOf(entry)?.stops ?? [];
    if (stops.length === 0 && row.stop !== NO_SWITCH) out.push(`\`opena2a ${entry}\` has no switch that stops its lookup, and the row must say "${NO_SWITCH}"`);
    for (const name of named) {
      const stop = stops.find((s) => s.named === name);
      if (!stop) {
        const shown = RUNS.get(stopName(entry, name));
        out.push(`\`${name}\` does not stop the lookup of \`opena2a ${entry}\`${shown && shown.routes.length > 0 ? `: with it the run sent ${shown.routes.join(', ')}` : ''}`);
        continue;
      }
      const run = runOf(stopName(entry, name));
      if (run.routes.length > 0) out.push(`\`opena2a ${entry}\` with \`${name}\` still sent ${run.routes.join(', ')}`);
      if (refused(run.output)) out.push(`\`opena2a ${entry}\` does not take \`${name}\``);
    }
    for (const stop of stops.filter((s) => !named.includes(s.named))) out.push(`the row of \`opena2a ${entry}\` does not name \`${stop.named}\`, which stops its lookup`);
  }
  return out;
}

describe(`${FILE}: "${HEADING}"`, () => {
  it('the section stands beside the one on scan results and says no other command makes a lookup', () => {
    expect(SECTION, `${FILE} has no section "${HEADING}"`).not.toBe('');
    const headings = PAGE.split('\n').filter((line) => line.startsWith('## '));
    expect(headings.indexOf(HEADING)).toBe(headings.indexOf(SENDS_HEADING) + 1);
    expect(SECTION).toContain('No command makes a lookup but the ones in this table, and each of them makes it whether sharing is on or off.');
    expect(ROWS.length).toBeGreaterThan(5);
    for (const row of ROWS) for (const cell of [row.what, row.stop]) expect(cell, row.entries.join()).toBeTruthy();
    // The section on scan results sends its reader here for the lookups.
    const sends = (PAGE.split(`\n${SENDS_HEADING}\n`)[1] ?? '').split(/^#{1,6} /m)[0];
    expect(sends).toContain(`](${ANCHOR})`);
  });

  it('its table names every command that makes a lookup, and no other', () => {
    expect(entryProblems(SECTION)).toEqual([]);
  });

  it('a command taken out of the table is reported', () => {
    for (const { entry } of CASES) {
      const without = SECTION.replace(`\`opena2a ${entry}\``, 'it');
      expect(entryProblems(without)).toEqual([`leaves out \`opena2a ${entry}\``]);
    }
    // A whole row gone: each command of the row is reported.
    const row = SECTION.split('\n').find((line) => line.startsWith('| `opena2a secure <target>`')) as string;
    expect(entryProblems(SECTION.replace(`${row}\n`, ''))).toEqual(['scan <target>', 'secure <target>', 'check <target>'].map((entry) => `leaves out \`opena2a ${entry}\``));
    expect(entryProblems(`${SECTION}\n| \`opena2a status\` | x | y |`)).toEqual(['names `opena2a status`, which this suite has not seen make a lookup']);
  });

  it('it names no command or flag the CLI does not have', () => {
    expect(unknownIn(SECTION)).toEqual([]);
    expect(unknownIn('| `opena2a verifyzz` | x | y |').join()).toContain('no command `verifyzz`');
    expect(unknownIn('| `opena2a mcp auditzz` | x | y |').join()).toContain('`mcp auditzz`');
    expect(unknownIn('| `opena2a detect --registryzz` | x | y |').join()).toContain('no flag `--registryzz`');
    expect(unknownIn('| `opena2a init` | x | `--no-advisorieszz` |')).toEqual(['the CLI has no flag `--no-advisorieszz`']);
    expect(unknownIn('for the one package named with `--packagezz <name>`')).toEqual(['the CLI has no flag `--packagezz`']);
  }, TEST_TIMEOUT);

  it('a second name of a command that makes a lookup has an entry of its own', () => {
    for (const [command, { aliases }] of Object.entries(ADAPTER_REGISTRY)) {
      for (const entry of CASES.filter((c) => c.args[0] === command)) {
        for (const alias of aliases ?? []) expect(entriesOf(SECTION)).toContain(entry.entry.replace(command, alias));
      }
    }
    expect(entriesOf(SECTION)).toContain('secure <target>');
  });
});

describe('the built CLI asks what the table says', () => {
  it.each(CASES)('opena2a $entry', ({ entry, asks, names }) => {
    const { routes, output, asked, all, dir } = runOf(entry);
    expect(routes, output).toEqual([...asks].sort());
    expect(unsaid(rowOf(entry), asked)).toEqual([]);
    for (const request of all) {
      // Nothing of the machine or of the config file goes with a request.
      expect(carried(request)).not.toContain(dir);
      expect(carried(request)).not.toContain(LABEL);
    }
    // Each lookup names the package it is about, and the list of advisories names none.
    const naming = asked.filter((request) => carried(request).includes(names));
    if (names === '') expect(asked.map(carried).join('\n')).not.toMatch(new RegExp(`${PKG}|${PROJECT}`));
    else if (entry === 'verify') expect(naming.length).toBeGreaterThan(0);
    else expect(naming).toEqual(asked);
  });

  it.each(Object.keys(OTHERS))('%s', (name) => {
    const { asks, names } = OTHERS[name];
    const { routes, output, asked, all } = runOf(name);
    expect(routes, output).toEqual([...asks].sort());
    if (asks.length === 0) expect(all, output).toEqual([]);
    if (names) expect(asked.filter((request) => carried(request).includes(names))).toEqual(asked);
  });

  it('the advisory request carries a date 30 days back and the number 100, as its row says', () => {
    for (const entry of ['init', 'review']) {
      const [{ query }] = runOf(entry).asked;
      expect(Object.keys(query).sort()).toEqual(['limit', 'since']);
      expect(query.limit).toBe('100');
      const days = (Date.now() - Date.parse(query.since)) / 86_400_000;
      expect(days).toBeGreaterThan(29);
      expect(days).toBeLessThan(32);
    }
  });

  it('`detect --registry` sends the package name and the type of each server, and not its label', () => {
    const [{ body }] = runOf('detect --registry').asked;
    expect(body).toEqual({ packages: [{ name: PKG, type: 'mcp_server' }] });
    expect(rowOf('detect --registry').what).toContain('The label a server has in your config file is not sent.');
    for (const entry of ['mcp audit', 'mcp verify <server>']) {
      expect(runOf(entry).asked.map(({ query }) => query)).toEqual([expect.objectContaining({ name: PKG, type: 'mcp_server' })]);
      expect(rowOf(entry).what).toContain('The label a server has in your config file is not sent.');
    }
  });

  it('`verify` asks three times about each installed tool its row names, or about the one package named', () => {
    const source = fs.readFileSync(path.join(CLI_ROOT, 'src', 'commands', 'verify.ts'), 'utf-8');
    const tools = [...(/export const VERIFIABLE_PACKAGES = \[([^\]]+)\]/.exec(source)?.[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);
    expect(tools.length).toBeGreaterThan(1);
    const { what } = rowOf('verify');
    for (const tool of tools) expect(what).toContain(`\`${tool}\``);
    expect(what).toContain('`--package <name>`');
    const { asked } = runOf('verify');
    const about = [...new Set(asked.map(({ query, path: pathname }) => query.name ?? pathname.split('/').pop()))];
    expect(about.length).toBeGreaterThan(0);
    for (const name of about) {
      expect(tools).toContain(name);
      const mine = asked.filter((request) => request.query.name === name || request.path.endsWith(`/${name}`));
      expect(mine.map(({ route }) => route).sort()).toEqual([ORACLE, QUERY, QUERY]);
      expect(mine.filter(({ query }) => /^[0-9a-f]{64}$/.test(query.hash ?? ''))).toHaveLength(1);
      expect(mine.filter(({ query }) => query.type === 'ai_tool')).toHaveLength(1);
    }
    expect(what).toContain('the type `ai_tool`');
    expect(runOf('verify of one package').asked.map(({ route }) => route).sort()).toEqual([ORACLE, QUERY, QUERY]);
  });

  it('`trust` and `claim` send the source their rows say, and `registry` the type it is given', () => {
    const sources = (name: string): string[] => runOf(name).asked.filter(({ route }) => route === LOOKUP).map(({ query }) => query.source);
    expect(sources('trust [package]')).toEqual(['npm', 'pypi', 'github']);
    expect(rowOf('trust [package]').what).toContain('a source: `npm`, then `pypi` and `github` while the Registry has no record, or only the one given with `--source`');
    expect(sources('trust with a source')).toEqual(['pypi']);
    expect(sources('claim [package]')).toEqual(['npm']);
    expect(rowOf('claim [package]').what).toContain('the source `npm`, or the one given with `--source`');
    expect(sources('claim with a source')).toEqual(['pypi']);
    expect(runOf('registry with a type').asked.map(({ query }) => query.type)).toEqual(['mcp_server']);
    expect(runOf('registry <pkg>').asked.map(({ query }) => query.type)).toEqual([undefined]);
    expect(rowOf('registry <pkg>').what).toContain('with the type when `registry` is given `--type`');
  });

  it('the section says which commands send the name of the project when given none', () => {
    const sentence = '`trust`, `claim` and `publish` send the name of your own project when you give no name, so give one to keep it back.';
    expect(SECTION).toContain(sentence);
    expect(SECTION).toContain('`claim` can go on to send a proof that the package is yours; that request is not a lookup, and this section does not describe it.');
    for (const entry of ['trust [package]', 'claim [package]', 'publish']) expect(rowOf(entry).what).toContain('the `package.json` of the current directory');
    // Every other run of a command of the table leaves the name of the project out.
    for (const { entry } of CASES) expect(runOf(entry).all.map(carried).join('\n'), entry).not.toContain(PROJECT);
  });

  it('`self-register` asks about the tools of OpenA2A, and `admin` asks nothing without a key', () => {
    expect(rowOf('self-register').what).toContain('For each OpenA2A tool in its own list, not your project');
    const { asked } = runOf('self-register');
    expect(asked.map(({ route }) => route)).toEqual([BY_NAME, SCAN_TOKEN]);
    expect(asked[0].path).toBe('/api/v1/registry/packages/by-name/ai_tool/hackmyagent');
    expect(asked[1].body).toEqual(expect.objectContaining({ packageName: 'hackmyagent', packageType: 'ai_tool' }));
    expect(SECTION).toContain('`opena2a admin` is tooling for the operators of the Registry: with an admin key it reads and changes sensor enrolments there, and without a key it stops before any request.');
    expect(runOf('admin without a key').output).toContain('No internal admin key found.');
  });
});

describe('how to stop a lookup', () => {
  it('each switch a row names stops the lookup of each command of the row, and each switch that stops one is named', () => {
    for (const row of ROWS) expect(stopProblems(row), row.entries.join()).toEqual([]);
    const stopping = CASES.flatMap((c) => c.stops);
    expect(stopping.length).toBeGreaterThan(8);
    // The runs with a switch did their work without the lookup.
    for (const c of CASES) for (const stop of c.stops) expect(runOf(stopName(c.entry, stop.named)).routes, stopName(c.entry, stop.named)).toEqual([]);
  });

  it('a row of a command without a switch says so in plain words, and names none', () => {
    const without = CASES.filter((c) => c.stops.length === 0).map((c) => c.entry);
    expect(without).toEqual([
      'verify', 'trust [package]', 'claim [package]',
      'check skill:<name>', 'check mcp:<name>',
      'registry <pkg>', 'publish',
    ]);
    for (const entry of without) {
      expect(rowOf(entry).stop, entry).toBe(NO_SWITCH);
      expect(switchesOf(rowOf(entry).stop)).toEqual([]);
    }
    expect(SECTION).toContain('Where the table says that no switch stops a lookup, the code has none: the only way to keep the name from the Registry is not to run the command.');
  });

  it('a switch the code does not honour for a command is reported when a row names it', () => {
    for (const { entry, named } of NOT_STOPPING) {
      // The run with the switch asked what the run without it asked.
      const { routes, output } = runOf(stopName(entry, named));
      expect(refused(output), output).toBe(false);
      expect(routes, output).toEqual(runOf(entry).routes);
      expect(routes.length).toBeGreaterThan(0);
      const row = rowOf(entry);
      const problems = stopProblems({ ...row, entries: [entry], stop: `${row.stop} Or \`${named}\`.` });
      expect(problems.filter((problem) => problem.startsWith(`\`${named}\` does not stop the lookup of \`opena2a ${entry}\`: with it the run sent `))).toHaveLength(1);
    }
    // A switch that stops one command, named for another.
    const verify = stopProblems({ ...rowOf('verify'), entries: ['verify'], stop: '`--no-advisories`' });
    expect(verify).toContain('`--no-advisories` does not stop the lookup of `opena2a verify`');
    // A switch that stops a command, left out of its row.
    expect(stopProblems({ ...rowOf('init'), stop: '`--no-advisories`' })).toEqual(['init', 'review'].map((entry) => `the row of \`opena2a ${entry}\` does not name \`OPENA2A_ADVISORIES=off\`, which stops its lookup`));
    expect(stopProblems({ ...rowOf('mcp audit'), stop: NO_SWITCH })).toEqual(['mcp audit', 'mcp verify <server>'].map((entry) => `the row of \`opena2a ${entry}\` does not name \`--ci\`, which stops its lookup`));
  });

  it('the section says which switches do not stop a lookup', () => {
    expect(SECTION).toContain('`--ci` does not stop the lookup of `verify`, `check` or `registry`: it changes what is printed or asked, and the request is sent all the same.');
    expect(SECTION).toContain('On `registry`, `--no-scan` does not stop it either: it keeps the package from being scanned.');
    const sentence = 'For a `skill:<name>` or `mcp:<name>` target that flag stops one request of the three, and the other two are sent.';
    expect(SECTION).toContain(`the help of \`check\` does not, and \`check\` honours it all the same. ${sentence}`);
    const named = [...new Set(NOT_STOPPING.map(({ entry, named: name }) => `${name} ${entry.split(' ')[0]}`))].sort();
    expect(named).toEqual(['--ci check', '--ci registry', '--ci verify', '--no-registry check', '--no-scan registry']);
    for (const command of TARGET_COMMANDS) {
      for (const [written, , name] of NAMED_TARGETS) {
        const entry = `${command} ${written}`;
        const plain = runOf(entry).asked;
        expect(plain.map(({ route }) => route).sort(), entry).toEqual([NARRATIVE, QUERY, QUERY]);
        expect(plain.find(({ route }) => route === NARRATIVE)?.query, entry).toEqual({ type: written.split(':')[0], name, version: 'latest' });
        expect(runOf(stopName(entry, '--no-registry')).asked.map(({ route }) => route).sort(), entry).toEqual([NARRATIVE, QUERY]);
      }
    }
    expect(rowOf('check skill:<name>').what).toContain('`GET /api/v1/trust/query` with the name, twice');
    expect(rowOf('check skill:<name>').what).toContain('`scan` and `secure` send the same for such a target.');
  });
});

describe('the flag that stops the lookup of `check`', () => {
  it('is honoured by `check` and listed only in the help of `scan`, as the section says', () => {
    expect(SECTION).toContain('The help of `scan` lists `--no-registry`; the help of `check` does not, and `check` honours it all the same.');
    expect(help(['scan']).flags.has('--no-registry')).toBe(true);
    expect(help(['check']).flags.has('--no-registry')).toBe(false);
    const run = runOf(stopName('check <target>', '--no-registry'));
    expect(refused(run.output), run.output).toBe(false);
    expect(run.all, run.output).toEqual([]);
    // It did the check without the lookup: the scan of the package ran.
    expect(run.output).toContain(PKG);
  }, TEST_TIMEOUT);
});

describe('no other command of the code makes a lookup', () => {
  /** A request that reads, a call of the Registry client, or a bundled tool started. */
  const LOOKING = /\.checkTrust\(|\.batchQuery\(|'GET'|trust\/advisories|spawn\('(?:hackmyagent|npx)'/;

  /** Each file under src/ that LOOKING matches: the commands it asks for, or why it makes no lookup at the Registry. */
  const SOURCES: Record<string, string[] | string> = {
    'commands/claim.ts': ['claim'],
    'commands/mcp-audit.ts': ['mcp'],
    'commands/review.ts': ['review'],
    'commands/self-register.ts': ['self-register'],
    'commands/trust.ts': ['trust'],
    'commands/verify.ts': ['verify'],
    'index.ts': ['check'],
    'router.ts': ['scan', 'check', 'registry', 'publish'],
    'util/advisories.ts': ['init', 'review'],
    'util/registry-enrichment.ts': ['detect'],
    'commands/admin.ts': 'reads sensor enrolments for an operator of the Registry, and only with an admin key',
    'natural/nanomind-classifier.ts': 'asks the daemon on this machine',
    'util/aim-client.ts': 'talks to an AIM server',
    'util/drift-verification.ts': "asks a key's issuer",
    'util/env-proxy.ts': 'hands a request of another file to a proxy',
  };

  it('each source file that reads from a server, or starts a bundled tool, is one this suite knows, and its commands are in the table', () => {
    const src = path.join(CLI_ROOT, 'src');
    const files = (fs.readdirSync(src, { recursive: true }) as string[])
      .filter((file) => file.endsWith('.ts') && LOOKING.test(fs.readFileSync(path.join(src, file), 'utf-8')))
      .map((file) => file.split(path.sep).join('/'));
    expect(files.sort(), 'a file asks or no longer asks: say in SOURCES for which commands').toEqual(Object.keys(SOURCES).sort());
    const named = entriesOf(SECTION).map((entry) => entry.split(' ')[0]);
    for (const commands of Object.values(SOURCES)) {
      if (Array.isArray(commands)) expect(named).toEqual(expect.arrayContaining(commands));
    }
  });

  it('each command of a bundled tool is in the table, or its run sends nothing', () => {
    const bundled = Object.keys(ADAPTER_REGISTRY).filter((name) => ['hackmyagent', 'ai-trust'].includes(ADAPTER_REGISTRY[name].packageName ?? ''));
    expect(bundled).toEqual(expect.arrayContaining(['scan', 'registry']));
    const named = entriesOf(SECTION).map((entry) => entry.split(' ')[0]);
    expect(bundled.filter((name) => !named.includes(name)).sort()).toEqual(Object.keys(QUIET).sort());
    for (const name of Object.keys(QUIET)) {
      const { all, output } = runOf(`quiet: ${name}`);
      expect(all, `${name}\n${output}`).toEqual([]);
    }
  });
});
