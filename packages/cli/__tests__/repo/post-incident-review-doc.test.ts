/**
 * docs/post-incident-review.md states what the built CLI does.
 *
 * The README sends a reader who has just had an incident to this page. Each
 * claim a reader acts on is tried here against dist/index.js:
 *
 * - every `opena2a` command the page shows runs, and every flag it shows is
 *   one the command's --help (or the root --help) lists. `identity` takes
 *   unknown options without a word, so an exit code alone proves nothing
 *   about a flag;
 * - every relative link resolves to a file in the git index, and every
 *   anchor to a heading of that file;
 * - the fields the page lists are the fields of the entries the CLI writes,
 *   from each source in the page's table, with the plugin, action and result
 *   the table gives; the sample entry is the one its command writes;
 * - the log is where the page says, with the modes and rotation it says.
 *
 * The CLI runs in worker threads, each with an environment built from scratch
 * around a scratch HOME, so nothing of the machine's own home is read or
 * written and nothing here spawns a child process. Shield's hash-chained event
 * is written through the build's own writer. Offline, a few seconds.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Worker } from 'node:worker_threads';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';

const CLI_ROOT = resolve(__dirname, '../..');
const REPO_ROOT = resolve(CLI_ROOT, '../..');
const DOC = 'docs/post-incident-review.md';
const DOC_PATH = join(REPO_ROOT, DOC);
const CLI_PATH = join(CLI_ROOT, 'dist/index.js');
const SHIELD_EVENTS_MODULE = join(CLI_ROOT, 'dist/shield/events.js');
const RUN_TIMEOUT = 30_000;

// --- the page ---------------------------------------------------------------

const PAGE = readFileSync(DOC_PATH, 'utf-8');

interface PageParts {
  /** Command lines of the fenced shell blocks, comments and blanks dropped. */
  fenceCommands: string[];
  /** Lines outside fences, inline code and all. */
  prose: string[];
}

function splitPage(markdown: string): PageParts {
  const fenceCommands: string[] = [];
  const prose: string[] = [];
  let fence: string | null = null;
  for (const line of markdown.split('\n')) {
    const marker = /^```(\S*)\s*$/.exec(line);
    if (marker) {
      fence = fence === null ? marker[1] : null;
      continue;
    }
    if (fence === null) {
      prose.push(line);
      continue;
    }
    const text = line.trim();
    if (text === '' || text.startsWith('#')) continue;
    if (['', 'bash', 'sh', 'shell'].includes(fence)) fenceCommands.push(text);
  }
  return { fenceCommands, prose };
}

const PARTS = splitPage(PAGE);

function codeSpans(line: string): string[] {
  return [...line.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

const SPANS = PARTS.prose.flatMap(codeSpans);

/** Every `opena2a ...` command the page shows, in page order, once each. */
const COMMANDS = [
  ...new Set(
    [...PARTS.fenceCommands, ...PARTS.prose.flatMap((l) => codeSpans(l))].filter((c) => /^opena2a\s/.test(c)),
  ),
];
const COMMANDS_IN_ORDER = (() => {
  const positions = COMMANDS.map((c) => [c, PAGE.indexOf(c)] as const);
  return positions.sort((a, b) => a[1] - b[1]).map(([c]) => c);
})();

/** argv after `opena2a`; the page's commands carry no quoting. */
function argvOf(command: string): string[] {
  return command.trim().split(/\s+/).slice(1);
}

/** The command words before the first flag: `identity audit`, `identity log`. */
function wordsOf(command: string): string[] {
  const words: string[] = [];
  for (const token of argvOf(command)) {
    if (token.startsWith('-')) break;
    words.push(token);
  }
  return words;
}

function flagsOf(command: string): string[] {
  return argvOf(command)
    .filter((t) => t.startsWith('--'))
    .map((t) => t.split('=')[0]);
}

function flagValue(command: string, flag: string): string | undefined {
  const argv = argvOf(command);
  const at = argv.indexOf(flag);
  return at === -1 ? undefined : argv[at + 1];
}

/** The lines of the `## <title>` section, up to the next heading of level 1 or 2. */
function section(title: string): string[] {
  const lines = PARTS.prose;
  const start = lines.findIndex((l) => l.trim() === `## ${title}`);
  if (start === -1) throw new Error(`${DOC}: no "## ${title}" heading`);
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((l) => /^#{1,2} /.test(l));
  return end === -1 ? rest : rest.slice(0, end);
}

interface SourceRow {
  source: string;
  readFrom: string | undefined;
  plugin: string;
  action: string;
  denied: string;
}

const SOURCE_ROWS: SourceRow[] = section('Where each entry comes from')
  .filter((l) => l.startsWith('|') && !/^\|\s*-/.test(l))
  .slice(1)
  .map((l) => {
    const cells = l.slice(1, l.lastIndexOf('|')).split('|').map((c) => c.trim());
    const first = (cell: string) => codeSpans(cell)[0] ?? '';
    return {
      source: first(cells[0]) || cells[0],
      readFrom: codeSpans(cells[1])[0],
      plugin: first(cells[2]),
      action: first(cells[3]),
      denied: cells[4],
    };
  });

const LISTED_FIELDS = section('What an entry holds')
  .map((l) => /^- `([A-Za-z]+)`:/.exec(l)?.[1])
  .filter((f): f is string => f !== undefined);

const SAMPLE_ENTRY = SPANS.find((s) => s.startsWith('{"timestamp"'));

// --- the CLI, in a worker ----------------------------------------------------

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

function runCli(argv: string[], env: Record<string, string>): Promise<RunResult> {
  return new Promise((done, fail) => {
    const worker = new Worker(CLI_PATH, { argv, env, stdin: true, stdout: true, stderr: true });
    let stdout = '';
    let stderr = '';
    worker.stdout.on('data', (d) => (stdout += d));
    worker.stderr.on('data', (d) => (stderr += d));
    worker.stdin?.end();
    const timer = setTimeout(() => {
      void worker.terminate();
      fail(new Error(`opena2a ${argv.join(' ')} ran over ${RUN_TIMEOUT} ms\n${stdout}\n${stderr}`));
    }, RUN_TIMEOUT);
    worker.on('error', (err) => (stderr += `${err instanceof Error ? err.stack : String(err)}\n`));
    worker.on('exit', (code) => {
      clearTimeout(timer);
      // Let the piped streams drain before reporting.
      setImmediate(() => done({ code, stdout, stderr }));
    });
  });
}

/** The long flags under the "Options:" heading of a --help text. */
function helpOptions(help: string): Set<string> {
  const start = help.indexOf('\nOptions:\n');
  if (start === -1) return new Set();
  const out = new Set<string>();
  for (const line of help.slice(start + 10).split('\n')) {
    if (line.trim() === '') continue;
    if (!/^\s/.test(line)) break;
    const m = /^\s{2}(?:-\w,\s)?(--[a-z][\w-]*)/.exec(line);
    if (m) out.add(m[1]);
  }
  return out;
}

// --- the git index, read without spawning git -----------------------------

function gitDir(): string {
  const dotGit = join(REPO_ROOT, '.git');
  if (statSync(dotGit).isDirectory()) return dotGit;
  const pointer = /^gitdir:\s*(.+)$/m.exec(readFileSync(dotGit, 'utf-8'));
  if (!pointer) throw new Error(`${dotGit}: no gitdir line`);
  return resolve(REPO_ROOT, pointer[1].trim());
}

/** Paths of the git index (versions 2, 3 and 4). */
function trackedFiles(): Set<string> {
  const buf = readFileSync(join(gitDir(), 'index'));
  if (buf.toString('latin1', 0, 4) !== 'DIRC') throw new Error('the git index has no DIRC signature');
  const version = buf.readUInt32BE(4);
  const count = buf.readUInt32BE(8);
  const out = new Set<string>();
  let at = 12;
  let previous = '';
  for (let n = 0; n < count; n++) {
    const start = at;
    const flags = buf.readUInt16BE(start + 60);
    at = start + 62 + (version >= 3 && flags & 0x4000 ? 2 : 0);
    let path: string;
    if (version === 4) {
      let byte = buf[at++];
      let strip = byte & 0x7f;
      while (byte & 0x80) {
        byte = buf[at++];
        strip = ((strip + 1) << 7) | (byte & 0x7f);
      }
      const end = buf.indexOf(0, at);
      path = previous.slice(0, previous.length - strip) + buf.toString('utf8', at, end);
      at = end + 1;
    } else {
      const end = buf.indexOf(0, at);
      path = buf.toString('utf8', at, end);
      at = start + Math.ceil((end - start + 1) / 8) * 8;
    }
    out.add(path);
    previous = path;
  }
  return out;
}

/** GitHub's heading anchors for a markdown text, duplicates numbered. */
function headingAnchors(markdown: string): Set<string> {
  const seen = new Map<string, number>();
  const out = new Set<string>();
  let inFence = false;
  for (const line of markdown.split('\n')) {
    if (/^```/.test(line)) inFence = !inFence;
    const m = !inFence && /^#{1,6}\s+(.*?)\s*#*\s*$/.exec(line);
    if (!m) continue;
    const base = m[1]
      .toLowerCase()
      .replace(/[^\p{L}\p{N}\s_-]/gu, '')
      .replace(/\s/g, '-');
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    out.add(n === 0 ? base : `${base}-${n}`);
  }
  return out;
}

// --- the sandbox -------------------------------------------------------------

let root: string;
let home: string;
let project: string;
let env: Record<string, string>;
const savedEnv: Record<string, string | undefined> = {};
const runs = new Map<string, RunResult>();
/** The log's entries as they stood when each documented command had run. */
const logAfter = new Map<string, Array<Record<string, unknown>>>();
let entries: Array<Record<string, unknown>> = [];
let startedAt: string;

/** Fixtures per plugin, written at the path the page's table names. */
const FIXTURES: Record<string, (path: string) => Promise<void> | void> = {
  arp: (path) =>
    writeFileSync(
      path,
      [
        { id: 'arp-1', source: 'process', category: 'violation', severity: 'high', description: 'spawned curl', data: { command: 'curl evil.example' }, timestamp: '2020-01-01T00:00:00.000Z' },
        { id: 'arp-2', source: 'network', category: 'anomaly', severity: 'medium', description: 'odd host', data: { host: 'odd.example' }, timestamp: '2020-01-01T00:00:01.000Z' },
        { id: 'arp-3', source: 'filesystem', category: 'normal', severity: 'info', description: 'read', data: { path: 'notes.txt' }, timestamp: '2020-01-01T00:00:02.000Z' },
      ]
        .map((e) => JSON.stringify(e))
        .join('\n') + '\n',
    ),
  hma: (path) =>
    writeFileSync(
      path,
      JSON.stringify({
        findings: [
          { id: 'hma-1', checkId: 'CRED-001', file: 'config.json', severity: 'critical', message: 'hardcoded key' },
          { id: 'hma-2', checkId: 'PERM-002', file: 'agent.yaml', severity: 'low', message: 'broad permission' },
        ],
      }),
    ),
  configguard: (path) =>
    writeFileSync(
      path,
      JSON.stringify({ signatures: [{ filePath: 'mcp.json', hash: 'sha256:00', signedAt: '2026-01-01T00:00:00.000Z', signedBy: 'test' }] }),
    ),
  secretless: (path) => writeFileSync(path, JSON.stringify({ backend: 'local', secrets: { API_KEY: {} } })),
  shield: async (path) => {
    const { writeEvent, getEventsPath } = (await import(SHIELD_EVENTS_MODULE)) as typeof import('../../src/shield/events.js');
    const base = { source: 'shield' as const, category: 'process', agent: null, sessionId: null, orgId: null, managed: false, agentId: null };
    writeEvent({ ...base, severity: 'high', action: 'exec', target: 'rm -rf /', outcome: 'blocked', detail: {} });
    writeEvent({ ...base, severity: 'medium', action: 'exec', target: 'curl x', outcome: 'monitored', detail: { verdict: 'deny' } });
    // The build's writer is what puts the event where Shield keeps it.
    expect(getEventsPath()).toBe(path);
  },
};

/** A page path: `~/` is the scratch HOME, any other path is in the project. */
function sandboxPath(pagePath: string): string {
  return pagePath.startsWith('~/') ? join(home, pagePath.slice(2)) : join(project, pagePath);
}

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'opena2a-post-incident-'));
  home = join(root, 'home');
  project = join(root, 'project');
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });

  // os.homedir() in the CLI's workers reads the process environment, so the
  // scratch HOME is set here too, for the duration of this file only.
  for (const key of ['HOME', 'USERPROFILE', 'OPENA2A_HOME', 'OPENA2A_TELEMETRY']) savedEnv[key] = process.env[key];
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  delete process.env.OPENA2A_HOME;
  process.env.OPENA2A_TELEMETRY = 'off';

  env = {
    HOME: home,
    USERPROFILE: home,
    PATH: process.env.PATH ?? '',
    TMPDIR: root,
    NO_COLOR: '1',
    CI: 'true',
    OPENA2A_TELEMETRY: 'off',
    OPENA2A_AUTH_FORCE_FILE: '1',
    XDG_CONFIG_HOME: join(home, '.config'),
  };

  if (!existsSync(CLI_PATH)) return;
  expect(homedir()).toBe(home);
  startedAt = new Date().toISOString();

  for (const row of SOURCE_ROWS) {
    if (!row.readFrom) continue;
    const write = FIXTURES[row.plugin];
    if (!write) throw new Error(`no fixture for the plugin "${row.plugin}" of the ${row.source} row`);
    const path = sandboxPath(row.readFrom);
    mkdirSync(dirname(path), { recursive: true });
    await write(path);
  }

  const integrate = await runCli(['identity', 'integrate', '--dir', project], env);
  expect(integrate.code, `${integrate.stdout}\n${integrate.stderr}`).toBe(0);

  const log = join(home, '.opena2a', 'aim-core', 'audit.jsonl');
  const readLog = () =>
    readFileSync(log, 'utf-8')
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l) as Record<string, unknown>);

  // Each documented command, in page order, run in the project.
  for (const command of COMMANDS_IN_ORDER) {
    runs.set(command, await runCli([...argvOf(command), '--dir', project], env));
    logAfter.set(command, readLog());
  }
  entries = readLog();
}, 120_000);

afterAll(() => {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  if (root) rmSync(root, { recursive: true, force: true });
});

function byPlugin(plugin: string): Array<Record<string, unknown>> {
  return entries.filter((e) => e.plugin === plugin);
}

function metadataOf(entry: Record<string, unknown>): Record<string, unknown> {
  return (entry.metadata ?? {}) as Record<string, unknown>;
}

// --- the assertions ----------------------------------------------------------

describe(`${DOC} states what the built CLI does`, () => {
  it('dist/index.js exists (run npm run build first)', () => {
    expect(existsSync(CLI_PATH)).toBe(true);
  });

  it('the page shows the commands, the table, the fields and the sample this file checks', () => {
    expect(COMMANDS).toContain('opena2a identity audit --limit 200');
    expect(COMMANDS.some((c) => wordsOf(c).join(' ') === 'identity integrate')).toBe(true);
    expect(SOURCE_ROWS.map((r) => r.plugin)).toEqual(
      expect.arrayContaining(['shield', 'arp', 'hma', 'configguard', 'secretless']),
    );
    expect(LISTED_FIELDS.length).toBeGreaterThan(0);
    expect(SAMPLE_ENTRY).toBeDefined();
  });

  describe('commands and flags', () => {
    it('every documented opena2a command runs and exits 0', () => {
      for (const command of COMMANDS_IN_ORDER) {
        const res = runs.get(command)!;
        expect(res.stderr, command).not.toMatch(/unknown (identity sub)?command/i);
        expect(res.code, `${command}\n${res.stdout}\n${res.stderr}`).toBe(0);
      }
    });

    it('every flag the page shows is one the command lists in its --help', async () => {
      const global = helpOptions((await runCli(['--help'], env)).stdout);
      expect(global.has('--verbose')).toBe(true);
      const accepted = new Set(global);
      for (const command of COMMANDS_IN_ORDER) {
        const help = await runCli([...wordsOf(command).slice(0, 1), '--help'], env);
        const own = helpOptions(help.stdout);
        expect(own.size, `opena2a ${wordsOf(command)[0]} --help lists no options`).toBeGreaterThan(0);
        for (const flag of flagsOf(command)) {
          expect(own.has(flag) || global.has(flag), `${command}: ${flag}`).toBe(true);
        }
        for (const flag of own) accepted.add(flag);
      }
      // A flag named on its own in the prose, such as `--verbose`.
      for (const span of SPANS.filter((s) => /^--[a-z][\w-]*$/.test(s))) {
        expect(accepted.has(span), `\`${span}\``).toBe(true);
      }
    }, 60_000);

    it('identity audit --limit 200 shows the most recent entries, oldest first', () => {
      const command = 'opena2a identity audit --limit 200';
      const res = runs.get(command)!;
      const logged = logAfter.get(command)!;
      const shown = Math.min(200, logged.length);
      expect(res.stdout).toContain(`Audit Log (last ${shown})`);
      const rows = res.stdout.split('\n').filter((l) => /^\s+\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\s/.test(l));
      expect(rows.length).toBe(shown);
      logged.slice(-shown).forEach((e, i) => expect(rows[i], `row ${i + 1}`).toContain(String(e.action)));
    });

    it('identity audit with no --limit shows the last 10', async () => {
      expect(PAGE).toMatch(/With no `--limit`, `opena2a identity audit` shows the last 10 entries/);
      expect(entries.length).toBeGreaterThan(10);
      const res = await runCli(['identity', 'audit', '--dir', project], env);
      expect(res.code).toBe(0);
      expect(res.stdout).toContain('Audit Log (last 10)');
    });
  });

  describe('links and anchors', () => {
    const links = PARTS.prose
      .flatMap((l) => [...l.replace(/`[^`]*`/g, '').matchAll(/\[[^\]]*\]\(([^)\s]+)\)/g)].map((m) => m[1]))
      .filter((t) => !/^[a-z][a-z0-9+.-]*:/i.test(t));

    it('the page has relative links to check', () => {
      expect(links.length).toBeGreaterThan(0);
    });

    it('every relative link resolves to a tracked file and every anchor to a heading in it', () => {
      const tracked = trackedFiles();
      for (const link of links) {
        const [target, anchor] = link.split('#', 2);
        const file = target === '' ? DOC : relative(REPO_ROOT, resolve(dirname(DOC_PATH), target));
        expect(isAbsolute(file) || file.startsWith('..'), `${link} leaves the repository`).toBe(false);
        expect(tracked.has(file), `${link}: ${file} is not tracked`).toBe(true);
        expect(existsSync(join(REPO_ROOT, file)), `${link}: ${file} is missing`).toBe(true);
        if (anchor !== undefined) {
          const anchors = headingAnchors(readFileSync(join(REPO_ROOT, file), 'utf-8'));
          expect(anchors.has(anchor), `${link}: no heading #${anchor} in ${file}`).toBe(true);
        }
      }
    });
  });

  describe('audit log entries', () => {
    it('every field the page lists is in an entry the CLI wrote, and every field written is listed', () => {
      const written = new Set(entries.flatMap((e) => Object.keys(e)));
      for (const field of LISTED_FIELDS) expect(written.has(field), `\`${field}\``).toBe(true);
      for (const field of written) expect(LISTED_FIELDS, `\`${field}\``).toContain(field);
    });

    it('timestamp is ISO 8601 UTC, and an imported event carries the time of the import', () => {
      for (const e of entries) expect(String(e.timestamp)).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
      // The ARP fixture's events are stamped 2020.
      for (const e of byPlugin('arp')) expect(String(e.timestamp) >= startedAt).toBe(true);
    });

    it('result is allowed, denied or error', () => {
      for (const e of entries) expect(['allowed', 'denied', 'error']).toContain(e.result);
    });

    it('imported events carry metadata.sourceEventId, and Shield, ARP and HackMyAgent a severity', () => {
      expect(PAGE).toMatch(/`sourceEventId`/);
      expect(PAGE).toMatch(/`severity` from Shield, ARP and HackMyAgent/);
      const imported = ['shield', 'arp', 'hma', 'configguard', 'secretless'];
      for (const e of entries.filter((x) => imported.includes(String(x.plugin)))) {
        expect(metadataOf(e).sourceEventId, JSON.stringify(e)).toBeDefined();
      }
      for (const e of entries.filter((x) => ['shield', 'arp', 'hma'].includes(String(x.plugin)))) {
        expect(metadataOf(e).severity, JSON.stringify(e)).toBeDefined();
      }
      for (const e of entries.filter((x) => !imported.includes(String(x.plugin)))) {
        expect(e.metadata, JSON.stringify(e)).toBeUndefined();
      }
    });

    it('each source row of the table: its plugin wrote entries with the action it gives', () => {
      for (const row of SOURCE_ROWS) {
        const written = byPlugin(row.plugin);
        expect(written.length, `${row.source}: no entry with plugin "${row.plugin}"`).toBeGreaterThan(0);
        const expected = row.action.startsWith('--')
          ? new RegExp(`^${(flagValue(row.source, row.action) ?? '\0').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`)
          : new RegExp(
              `^${row.action
                .split(/<[^>]+>/)
                .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
                .join('[^.]+')}$`,
            );
        for (const e of written) expect(String(e.action), `${row.source}`).toMatch(expected);
      }
    });

    it('each source row of the table: denied exactly when it says', () => {
      const results = (plugin: string) => byPlugin(plugin).map((e) => `${e.target} ${e.result}`).sort();
      const row = (plugin: string) => SOURCE_ROWS.find((r) => r.plugin === plugin)!.denied;

      expect(row('shield')).toMatch(/blocked/);
      expect(row('shield')).toMatch(/`allowed`, with `verdict` set to `deny` in `metadata`/);
      expect(results('shield')).toEqual(['curl x allowed', 'rm -rf / denied']);
      expect(metadataOf(byPlugin('shield').find((e) => e.target === 'curl x')!).verdict).toBe('deny');

      expect(row('arp')).toMatch(/`violation` or `threat`; `anomaly` gives `error`/);
      expect(results('arp')).toEqual(['curl evil.example denied', 'notes.txt allowed', 'odd.example error']);

      expect(row('hma')).toMatch(/`critical` or `high`; any other severity gives `error`/);
      expect(results('hma')).toEqual(['agent.yaml error', 'config.json denied']);

      for (const plugin of ['configguard', 'secretless', 'opena2a-cli']) {
        expect(row(plugin)).toMatch(/^never/);
        expect(byPlugin(plugin).every((e) => e.result === 'allowed'), plugin).toBe(true);
      }
      expect(byPlugin('configguard').map((e) => e.target)).toEqual(['mcp.json']);
      // One entry for the config file, with its backend and number of secrets.
      const secretless = byPlugin('secretless');
      expect(secretless.length).toBe(1);
      expect(metadataOf(secretless[0])).toMatchObject({ backend: 'local', secretCount: 1 });
    });

    it('an event is imported once', () => {
      const ids = entries.map((e) => metadataOf(e).sourceEventId).filter((id) => id !== undefined);
      expect(new Set(ids).size).toBe(ids.length);
    });

    it('the sample entry is what its identity log command writes', () => {
      const command = SOURCE_ROWS.map((r) => r.source).find((s) => wordsOf(s).join(' ') === 'identity log');
      expect(command, 'the table has an opena2a identity log row').toBeDefined();
      const sample = JSON.parse(SAMPLE_ENTRY!) as Record<string, unknown>;
      const written = entries.filter(
        (e) => e.action === flagValue(command!, '--action') && e.target === flagValue(command!, '--target'),
      );
      expect(written.length).toBe(1);
      expect(Object.keys(written[0])).toEqual(Object.keys(sample));
      expect({ ...written[0], timestamp: sample.timestamp }).toEqual(sample);
      expect(written[0].result).toBe(flagValue(command!, '--result'));
    });
  });

  describe('where the log lives', () => {
    const pagePaths = SPANS.filter((s) => /audit\.jsonl$/.test(s));

    it('the log is at the ~ path the page gives, the folder mode 700 and the file mode 600', () => {
      const homePaths = pagePaths.filter((p) => p.startsWith('~/'));
      expect(homePaths).toContain('~/.opena2a/aim-core/audit.jsonl');
      for (const p of homePaths) {
        const path = sandboxPath(p);
        expect(existsSync(path), p).toBe(true);
        if (process.platform !== 'win32') {
          expect(statSync(path).mode & 0o777).toBe(0o600);
          expect(statSync(dirname(path)).mode & 0o777).toBe(0o700);
        }
      }
    });

    it('with OPENA2A_HOME set, the log is at the $OPENA2A_HOME path the page gives', async () => {
      const paths = pagePaths.filter((p) => p.startsWith('$OPENA2A_HOME/'));
      expect(paths).toEqual(['$OPENA2A_HOME/aim-core/audit.jsonl']);
      const alt = join(root, 'alt-home');
      const res = await runCli(['identity', 'log', '--action', 'alt:check'], { ...env, OPENA2A_HOME: alt });
      expect(res.code, res.stderr).toBe(0);
      expect(readFileSync(join(alt, paths[0].slice('$OPENA2A_HOME/'.length)), 'utf-8')).toContain('"alt:check"');
    });

    it('over 50 MB the file is renamed as the page says and the five most recent renamed files are kept', async () => {
      expect(PAGE).toMatch(/over 50 MB, it first renames the file to `audit\.jsonl\.<time>\.<pid>\.<random>`/);
      expect(PAGE).toMatch(/the five most recent renamed files are kept and older ones are deleted/);
      const rotHome = join(root, 'rotation-home');
      const dir = join(rotHome, '.opena2a', 'aim-core');
      mkdirSync(dir, { recursive: true });
      const log = join(dir, 'audit.jsonl');
      writeFileSync(log, '');
      truncateSync(log, 50 * 1024 * 1024 + 1);
      const old = [1, 2, 3, 4, 5, 6].map((n) => `audit.jsonl.100000000000${n}.1.0000000${n}`);
      for (const name of old) writeFileSync(join(dir, name), '{}\n');

      const res = await runCli(['identity', 'log', '--action', 'rotate:check'], { ...env, HOME: rotHome, USERPROFILE: rotHome });
      expect(res.code, res.stderr).toBe(0);

      expect(readFileSync(log, 'utf-8').trim().split('\n').length).toBe(1);
      const renamed = readdirSync(dir).filter((f) => f.startsWith('audit.jsonl.'));
      expect(renamed.length).toBe(5);
      const fresh = renamed.filter((f) => !old.includes(f));
      expect(fresh.length).toBe(1);
      expect(fresh[0]).toMatch(/^audit\.jsonl\.\d+\.\d+\.[0-9a-f]+$/);
      expect(statSync(join(dir, fresh[0])).size).toBe(50 * 1024 * 1024 + 1);
      // The two oldest went.
      expect(renamed).not.toContain(old[0]);
      expect(renamed).not.toContain(old[1]);
    });
  });
});
