/**
 * scripts/README-demo.md is the page a maintainer follows to set up and record
 * the product demo with scripts/demo-setup.sh, scripts/demo-recording.sh and
 * scripts/demo-short.sh. This suite fails when a statement on it that the
 * repository can decide stops being true:
 *
 * 1. Paths: every path the page shows in a code span or a shell block exists.
 *    A path under `/path/to/opena2a/` is read from the repository root, one
 *    under a package's `dist/` is that package's `bin` and is written by its
 *    build, and a file a script creates while it runs (the temp project under
 *    `/tmp`, the files `demo-setup.sh` writes into it, the `.cast` recordings)
 *    is named in that script's source. The files the page lists as written by
 *    `demo-setup.sh` are exactly the ones it writes.
 * 2. Scripts: every script the page tells the reader to run exists; one the
 *    page runs directly (not through `bash` or `source`) has the execute bit.
 *    The Scripts table's durations are the ones the scripts' headers give, and
 *    the commands it lists for a script are the ones that script runs.
 * 3. Arguments and environment: the recording scripts read no positional
 *    argument or flag outside their helper functions, the page passes them
 *    none, and every environment variable the page names is in its table with
 *    the scripts that read it (and the one that exports it).
 * 4. Commands: each "What each script runs" block is exactly, in order, the
 *    `run_cmd "$CLI ..."` lines of that script; every `opena2a` command line on
 *    the page names a command, subcommand and flags the CLI registers; the
 *    `--ci` tip holds for every command the scripts run; `npm install -g` names
 *    the workspace package whose bin is `opena2a`, and `npm run` a root script.
 * 5. Links: every relative link and heading anchor resolves.
 *
 * Everything is read as text: the CLI's commands and flags come from
 * packages/cli/src/index.ts and src/adapters/registry.ts, not from the built
 * CLI, so no build is needed, no process is spawned and no demo script runs.
 * Each checker is also run on planted markdown so it cannot pass by measuring
 * nothing. Not checked: asciinema's own flags and the embedding snippet, which
 * belong to asciinema, and the tips on terminal theme and size.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PAGE_REL = 'scripts/README-demo.md';
const PAGE_DIR = path.dirname(PAGE_REL);
/** The placeholder the page uses for a checkout of this repository. */
const CHECKOUT = '/path/to/opena2a/';
const SCRIPT_NAMES = ['demo-setup.sh', 'demo-recording.sh', 'demo-short.sh'];

function read(rel: string): string {
  return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
}

function scriptSource(name: string): string {
  return read(path.posix.join(PAGE_DIR, name));
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

const FENCE_LINE = /^\s*(`{3,}|~{3,})\s*([\w-]*)/;

interface Fence {
  lang: string;
  /** 1-based line of the opening fence. */
  line: number;
  lines: string[];
  /** The last non-empty prose line before the fence. */
  lead: string;
}

function fences(markdown: string): Fence[] {
  const out: Fence[] = [];
  let current: Fence | undefined;
  let lastProse = '';
  markdown.split('\n').forEach((raw, index) => {
    const m = FENCE_LINE.exec(raw);
    if (m !== null) {
      if (current === undefined) current = { lang: m[2], line: index + 1, lines: [], lead: lastProse };
      else {
        out.push(current);
        current = undefined;
      }
      return;
    }
    if (current !== undefined) current.lines.push(raw);
    else if (raw.trim() !== '') lastProse = raw.trim();
  });
  return out;
}

/** Fenced blocks holding shell: bash, sh, shell, or no language. */
function shellFences(markdown: string): Fence[] {
  return fences(markdown).filter((f) => ['', 'bash', 'sh', 'shell', 'console'].includes(f.lang));
}

/** Code spans outside fences, with their line. */
function codeSpans(markdown: string): Array<{ line: number; text: string }> {
  const out: Array<{ line: number; text: string }> = [];
  let inFence = false;
  markdown.split('\n').forEach((raw, index) => {
    if (FENCE_LINE.test(raw)) {
      inFence = !inFence;
      return;
    }
    if (inFence) return;
    for (const m of raw.matchAll(/(`+)([^`]+?)\1/g)) out.push({ line: index + 1, text: m[2].trim() });
  });
  return out;
}

/** The lines of a shell fence that are commands: comments and blanks dropped. */
function commandLines(fence: Fence): Array<{ line: number; text: string }> {
  return fence.lines
    .map((text, i) => ({ line: fence.line + 1 + i, text: text.trim().replace(/^\$\s+/, '') }))
    .filter(({ text }) => text !== '' && !text.startsWith('#'));
}

/** Rows of every pipe table: cells, header and separator rows dropped. */
function tableRows(markdown: string, firstHeader: string): string[][] {
  const rows: string[][] = [];
  let inTable = false;
  for (const raw of markdown.split('\n')) {
    if (!raw.trim().startsWith('|')) {
      inTable = false;
      continue;
    }
    const cells = raw.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim());
    if (!inTable) {
      inTable = cells[0] === firstHeader;
      continue;
    }
    if (cells.every((c) => /^:?-+:?$/.test(c))) continue;
    rows.push(cells);
  }
  return rows;
}

function spansIn(text: string): string[] {
  return [...text.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

// ---------------------------------------------------------------------------
// The demo scripts
// ---------------------------------------------------------------------------

/** What a recording script runs: each `run_cmd "$CLI ..."`, written as `opena2a ...`. */
function scriptCommands(source: string): string[] {
  return [...source.matchAll(/^\s*run_cmd\s+"\$CLI\s+([^"]*)"/gm)].map((m) => `opena2a ${m[1].trim()}`);
}

/** The files a script writes with `cat > name`. */
function writtenFiles(source: string): string[] {
  return [...source.matchAll(/^\s*cat\s+>\s*(\S+)/gm)].map((m) => m[1]);
}

/** A script's source without the bodies of the shell functions it defines. */
function withoutFunctions(source: string): string {
  const out: string[] = [];
  let depth = 0;
  for (const line of source.split('\n')) {
    if (depth === 0 && /^\s*[\w-]+\s*\(\)\s*\{\s*$/.test(line)) {
      depth = 1;
      continue;
    }
    if (depth > 0) {
      if (/^\s*\}\s*$/.test(line)) depth = 0;
      continue;
    }
    out.push(line);
  }
  return out.join('\n');
}

/** Ways a shell script reads its positional arguments. */
const READS_ARGUMENTS = /\$[1-9@*#]|\$\{[1-9@*#]|\bgetopts?\b|\bshift\b/;

// ---------------------------------------------------------------------------
// The CLI, read from its source
// ---------------------------------------------------------------------------

interface CliCommand {
  name: string;
  aliases: string[];
  /** Positional arguments after the name in `.command('name <a> [b]')`. */
  args: string[];
  description: string;
  flags: Set<string>;
  /** Flags that take a value. */
  valueFlags: Set<string>;
  /** An adapter: arguments go to the tool it runs, after its `subcommand`. */
  adapterSubcommand?: string;
}

interface CliModel {
  globalFlags: Set<string>;
  globalValueFlags: Set<string>;
  commands: Map<string, CliCommand>;
}

function parseOptions(text: string): { flags: Set<string>; valueFlags: Set<string> } {
  const flags = new Set<string>();
  const valueFlags = new Set<string>();
  for (const m of text.matchAll(/\.option\(\s*(['"])(.*?)\1/g)) {
    const spec = m[2];
    const names = [...spec.matchAll(/(?:^|[\s,|])(--?[A-Za-z][\w-]*)/g)].map((f) => f[1]);
    for (const n of names) {
      flags.add(n);
      if (/[<[]/.test(spec)) valueFlags.add(n);
    }
  }
  return { flags, valueFlags };
}

function loadCli(): CliModel {
  const index = read('packages/cli/src/index.ts');
  const rootStart = index.indexOf(".name('opena2a')");
  if (rootStart === -1) throw new Error("packages/cli/src/index.ts no longer names the program `.name('opena2a')`");
  const firstCommand = index.indexOf('.command(', rootStart);
  const global = parseOptions(index.slice(rootStart, firstCommand));

  const commands = new Map<string, CliCommand>();
  const parts = index.split(/\.command\(/).slice(1);
  for (const part of parts) {
    const spec = /^\s*(['"])(.*?)\1/.exec(part);
    if (spec === null) continue; // `.command(name)`: the adapter loop, read from the registry below
    const end = part.indexOf('.action(');
    const body = end === -1 ? part : part.slice(0, end);
    const [name, ...args] = spec[2].split(/\s+/);
    const description = /\.description\(\s*(['"`])([\s\S]*?)\1/.exec(body)?.[2] ?? '';
    const aliases = [...body.matchAll(/\.alias\(\s*['"]([^'"]+)['"]/g)].map((m) => m[1]);
    commands.set(name, { name, aliases, args, description, ...parseOptions(body) });
  }

  const registry = read('packages/cli/src/adapters/registry.ts');
  const start = registry.indexOf('export const ADAPTER_REGISTRY');
  if (start === -1) throw new Error('packages/cli/src/adapters/registry.ts no longer exports ADAPTER_REGISTRY');
  const block = registry.slice(start, registry.indexOf('\n};', start));
  for (const entry of block.split(/\n {2}(?=['"]?[\w-]+['"]?:\s*\{)/).slice(1)) {
    const name = /^['"]?([\w-]+)['"]?:/.exec(entry)?.[1];
    if (name === undefined) continue;
    const aliasList = /aliases:\s*\[([^\]]*)\]/.exec(entry)?.[1] ?? '';
    commands.set(name, {
      name,
      aliases: [...aliasList.matchAll(/['"]([^'"]+)['"]/g)].map((m) => m[1]),
      args: ['[args...]'],
      description: /description:\s*(['"])(.*?)\1/.exec(entry)?.[2] ?? '',
      flags: new Set(),
      valueFlags: new Set(),
      adapterSubcommand: /subcommand:\s*['"]([^'"]+)['"]/.exec(entry)?.[1],
    });
  }
  return { globalFlags: global.flags, globalValueFlags: global.valueFlags, commands };
}

function findCommand(cli: CliModel, word: string): CliCommand | undefined {
  return cli.commands.get(word) ?? [...cli.commands.values()].find((c) => c.aliases.includes(word));
}

/** A group routes its own subcommands and lists them in its description: `(sign, verify, ...)`. */
function groupSubcommands(cmd: CliCommand): string[] | undefined {
  if (cmd.args[0] !== '[subcommand]' && cmd.args[0] !== '<subcommand>') return undefined;
  const listed = /\(([^)]*)\)/.exec(cmd.description);
  return listed === null ? [] : listed[1].split(/[,|]/).map((s) => s.trim()).filter(Boolean);
}

/** The problems with one `opena2a ...` command line, empty when the CLI's source accepts it. */
function checkCliLine(cli: CliModel, text: string): string[] {
  const words = [...text.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[3] ?? m[1] ?? m[2] ?? '');
  const problems: string[] = [];
  let cmd: CliCommand | undefined;
  let positionals = 0;
  for (let i = 1; i < words.length; i++) {
    const word = words[i];
    if (['|', '||', '&&', ';', '>', '>>', '2>&1'].includes(word) || word.startsWith('#')) break;
    if (word.startsWith('-')) {
      const flag = word.split('=')[0];
      if (flag === '--help' || flag === '-h') continue;
      const own = cmd !== undefined && cmd.flags.has(flag);
      if (!own && !cli.globalFlags.has(flag)) {
        problems.push(`${cmd === undefined ? 'opena2a' : `opena2a ${cmd.name}`} does not accept ${flag}`);
        continue;
      }
      const takesValue = own ? cmd!.valueFlags.has(flag) : cli.globalValueFlags.has(flag);
      if (takesValue && !word.includes('=')) i++;
      continue;
    }
    if (cmd === undefined) {
      cmd = findCommand(cli, word);
      if (cmd === undefined) {
        problems.push(`\`opena2a ${word}\` is not a registered command`);
        return problems;
      }
      continue;
    }
    positionals++;
    if (positionals === 1 && cmd.adapterSubcommand !== undefined) {
      if (word !== cmd.adapterSubcommand && !cmd.aliases.includes(word)) {
        problems.push(`\`opena2a ${cmd.name}\` runs \`${cmd.adapterSubcommand}\`, not \`${word}\``);
      }
      continue;
    }
    const subs = groupSubcommands(cmd);
    if (positionals === 1 && subs !== undefined) {
      if (!subs.includes(word)) problems.push(`\`opena2a ${cmd.name}\` has no subcommand \`${word}\``);
      continue;
    }
    const variadic = cmd.args.some((a) => a.includes('...'));
    if (!variadic && positionals > cmd.args.length) {
      problems.push(`\`opena2a ${cmd.name}\` takes no argument \`${word}\``);
    }
  }
  return problems;
}

/** Every `opena2a` command line on the page: in shell fences and in code spans. */
function pageCliLines(markdown: string): Array<{ line: number; text: string }> {
  const lines = shellFences(markdown).flatMap(commandLines);
  return [...lines, ...codeSpans(markdown)].filter(({ text }) => /^opena2a(\s|$)/.test(text));
}

function cliProblems(cli: CliModel, markdown: string): string[] {
  return pageCliLines(markdown).flatMap(({ line, text }) =>
    checkCliLine(cli, text).map((p) => `line ${line}: ${text}\n    ${p}`),
  );
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/** Words of the page's code that read as paths: a slash, or a file extension. */
function pathTokens(markdown: string): Array<{ line: number; token: string }> {
  const out: Array<{ line: number; token: string }> = [];
  const take = (line: number, text: string) => {
    for (const raw of text.split(/\s+/)) {
      const token = raw.replace(/^["'(]+|["'),;]+$/g, '');
      if (token === '' || token.startsWith('-') || token.includes('$') || token.includes('=')) continue;
      if (/^[a-z][a-z0-9+.-]*:/i.test(token)) continue; // a URL
      if (!/^[\w./*@~-]+$/.test(token)) continue;
      if (token.includes('/') || /\.(sh|md|js|mjs|ts|json|cast|tape|png|gif|svg|yml|yaml)$/.test(token)) {
        out.push({ line, token });
      }
    }
  };
  for (const f of shellFences(markdown)) for (const { line, text } of commandLines(f)) take(line, text);
  for (const { line, text } of codeSpans(markdown)) take(line, text);
  return out;
}

function exists(rel: string): boolean {
  return fs.existsSync(path.join(REPO_ROOT, rel));
}

/** Whether any of the demo scripts names `name` as a word of its source. */
function namedByScript(name: string, sources: Record<string, string>): boolean {
  const re = new RegExp(`(^|[\\s"'/>=])${escapeRe(name)}($|[\\s"'])`, 'm');
  return Object.values(sources).some((s) => re.test(s));
}

/** Why a path the page names does not hold, or undefined when it does. */
function pathProblem(token: string, sources: Record<string, string>): string | undefined {
  if (token.startsWith('/tmp/')) {
    const prefix = token.split('*')[0];
    return Object.values(sources).some((s) => s.includes(prefix))
      ? undefined
      : `no demo script creates anything under ${prefix}`;
  }
  const fromCheckout = token.startsWith(CHECKOUT);
  if (token.startsWith('/') && !fromCheckout) return `${token} is an absolute path outside ${CHECKOUT}`;
  const rel = fromCheckout ? token.slice(CHECKOUT.length) : token;
  const dist = /^(packages\/[^/]+)\/(dist\/.+)$/.exec(rel);
  if (dist !== null) {
    if (!exists(path.join(dist[1], 'package.json'))) return `${dist[1]} is not a package`;
    const pkg = JSON.parse(read(path.join(dist[1], 'package.json'))) as { bin?: Record<string, string>; scripts?: Record<string, string> };
    const targets = Object.values(pkg.bin ?? {}).map((t) => t.replace(/^\.\//, ''));
    if (!targets.includes(dist[2])) return `${rel} is not a bin of ${dist[1]}/package.json`;
    if (pkg.scripts?.build === undefined) return `${dist[1]} has no build script to write ${dist[2]}`;
    return undefined;
  }
  if (rel.includes('/')) {
    if (exists(rel) || exists(path.posix.join(PAGE_DIR, rel))) return undefined;
    return `${token} does not exist in the repository`;
  }
  // A bare file name: a file beside the page, or one a demo script creates.
  if (exists(path.posix.join(PAGE_DIR, rel))) return undefined;
  if (namedByScript(rel, sources)) return undefined;
  return `${token} is neither a file in ${PAGE_DIR}/ nor one a demo script names`;
}

function pathProblems(markdown: string, sources: Record<string, string>): string[] {
  return pathTokens(markdown).flatMap(({ line, token }) => {
    const p = pathProblem(token, sources);
    return p === undefined ? [] : [`line ${line}: \`${token}\`: ${p}`];
  });
}

// ---------------------------------------------------------------------------
// Running scripts
// ---------------------------------------------------------------------------

interface ScriptRun {
  line: number;
  script: string;
  /** Run through an interpreter (`bash`, `sh`, `source`, `.`), not directly. */
  interpreted: boolean;
  /** Words after the script on its command, up to a quote or shell operator. */
  args: string[];
}

const SCRIPT_PATH = /((?:\.\/|\/path\/to\/opena2a\/)?scripts\/[\w.-]+\.(?:sh|mjs|js))/g;

function scriptRuns(markdown: string): ScriptRun[] {
  const runs: ScriptRun[] = [];
  for (const f of shellFences(markdown)) {
    for (const { line, text } of commandLines(f)) {
      for (const m of text.matchAll(SCRIPT_PATH)) {
        const before = text.slice(0, m.index).trimEnd();
        const prev = (before.split(/\s+/).pop() ?? '').replace(/^["']/, '');
        const interpreted = ['bash', 'sh', 'zsh', 'source', '.'].includes(prev);
        const after = text.slice((m.index ?? 0) + m[1].length);
        const rest = /^([^"'|;&><]*)/.exec(after)?.[1] ?? '';
        const rel = m[1].replace(/^\.\//, '').replace(CHECKOUT, '');
        runs.push({ line, script: rel, interpreted, args: rest.trim().split(/\s+/).filter(Boolean) });
      }
    }
  }
  return runs;
}

function executable(rel: string): boolean {
  return (fs.statSync(path.join(REPO_ROOT, rel)).mode & 0o111) !== 0;
}

function runProblems(markdown: string): string[] {
  const problems: string[] = [];
  for (const run of scriptRuns(markdown)) {
    if (!exists(run.script)) {
      problems.push(`line ${run.line}: ${run.script} does not exist`);
      continue;
    }
    if (!run.interpreted && process.platform !== 'win32' && !executable(run.script)) {
      problems.push(`line ${run.line}: ${run.script} is run directly but is not executable`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Environment variables
// ---------------------------------------------------------------------------

interface VariableRow {
  name: string;
  readBy: string[];
  exportedBy: string[];
}

function variableRows(markdown: string): VariableRow[] {
  return tableRows(markdown, 'Variable').map((cells) => ({
    name: spansIn(cells[0])[0] ?? cells[0],
    readBy: spansIn(cells[1] ?? ''),
    exportedBy: [...(cells[2] ?? '').matchAll(/`([^`]+)` exports it/g)].map((m) => m[1]),
  }));
}

/** Environment variables the page's shell blocks use or set. */
function shellVariables(markdown: string): Array<{ line: number; name: string }> {
  const out: Array<{ line: number; name: string }> = [];
  for (const f of shellFences(markdown)) {
    for (const { line, text } of commandLines(f)) {
      for (const m of text.matchAll(/\$\{?([A-Z][A-Z0-9_]*)|\bexport\s+([A-Z][A-Z0-9_]*)=/g)) {
        out.push({ line, name: m[1] ?? m[2] });
      }
    }
  }
  return out;
}

function variableProblems(markdown: string, sources: Record<string, string>): string[] {
  const problems: string[] = [];
  const rows = variableRows(markdown);
  for (const row of rows) {
    if (row.readBy.length === 0) problems.push(`${row.name}: the table names no script that reads it`);
    for (const script of row.readBy) {
      const src = sources[script];
      if (src === undefined) problems.push(`${row.name}: ${script} is not a demo script`);
      else if (!new RegExp(`\\$\\{?${escapeRe(row.name)}\\b`).test(src)) problems.push(`${row.name}: ${script} does not read it`);
    }
    for (const script of row.exportedBy) {
      const src = sources[script];
      if (src === undefined || !new RegExp(`^\\s*export\\s+${escapeRe(row.name)}\\b`, 'm').test(src)) {
        problems.push(`${row.name}: ${script} does not export it`);
      }
    }
  }
  const named = new Set(rows.map((r) => r.name));
  for (const { line, name } of shellVariables(markdown)) {
    if (!named.has(name)) problems.push(`line ${line}: $${name} is not in the page's table of variables`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Links and anchors
// ---------------------------------------------------------------------------

/** GitHub's heading slug: lowercased, punctuation dropped, spaces to hyphens. */
function slug(heading: string): string {
  return heading
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/[`*]/g, '')
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

function anchorsOf(markdown: string): Set<string> {
  const anchors = new Set<string>();
  const seen = new Map<string, number>();
  let inFence = false;
  for (const raw of markdown.split('\n')) {
    if (FENCE_LINE.test(raw)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const heading = /^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$/.exec(raw);
    if (heading !== null) {
      const base = slug(heading[1]);
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      anchors.add(n === 0 ? base : `${base}-${n}`);
    }
    for (const id of raw.matchAll(/<a\s+[^>]*(?:name|id)=["']([^"']+)["']/gi)) anchors.add(id[1]);
  }
  return anchors;
}

/** Inline links `[x](target)` and reference definitions, outside fences and code spans. */
function extractLinks(markdown: string): Array<{ line: number; target: string }> {
  const links: Array<{ line: number; target: string }> = [];
  let inFence = false;
  markdown.split('\n').forEach((raw, index) => {
    if (FENCE_LINE.test(raw)) {
      inFence = !inFence;
      return;
    }
    if (inFence) return;
    const prose = raw.replace(/(`+)[^`]*?\1/g, '');
    for (const m of prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)) {
      links.push({ line: index + 1, target: m[1] });
    }
    const def = /^ {0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$/.exec(prose);
    if (def !== null) links.push({ line: index + 1, target: def[1] });
  });
  return links;
}

function relativeLinks(markdown: string): Array<{ line: number; target: string }> {
  return extractLinks(markdown).filter((l) => !/^[a-z][a-z0-9+.-]*:/i.test(l.target) && !l.target.startsWith('//'));
}

function linkProblems(fileRel: string, markdown: string): string[] {
  const problems: string[] = [];
  const fileAbs = path.join(REPO_ROOT, fileRel);
  for (const { line, target } of relativeLinks(markdown)) {
    const hash = target.indexOf('#');
    const filePart = decodeURIComponent(hash === -1 ? target : target.slice(0, hash));
    const anchor = hash === -1 ? '' : decodeURIComponent(target.slice(hash + 1));
    const resolved =
      filePart === ''
        ? fileAbs
        : filePart.startsWith('/')
          ? path.join(REPO_ROOT, filePart)
          : path.resolve(path.dirname(fileAbs), filePart);
    const rel = path.relative(REPO_ROOT, resolved);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      problems.push(`line ${line}: ${target} points outside the repository`);
      continue;
    }
    if (filePart === '') {
      if (anchor !== '' && !anchorsOf(markdown).has(anchor.toLowerCase())) {
        problems.push(`line ${line}: ${target} has no heading #${anchor} in this page`);
      }
      continue;
    }
    if (!fs.existsSync(resolved)) {
      problems.push(`line ${line}: ${target} resolves to ${rel}, which does not exist`);
      continue;
    }
    if (anchor === '') continue;
    if (!resolved.endsWith('.md')) {
      problems.push(`line ${line}: ${target} carries an anchor into a file that is not markdown`);
      continue;
    }
    if (!anchorsOf(fs.readFileSync(resolved, 'utf-8')).has(anchor.toLowerCase())) {
      problems.push(`line ${line}: ${target} has no heading #${anchor} in ${rel}`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------

describe('scripts/README-demo.md matches the demo scripts and the CLI', () => {
  let page: string;
  let sources: Record<string, string>;
  let cli: CliModel;

  beforeAll(() => {
    page = read(PAGE_REL);
    sources = Object.fromEntries(SCRIPT_NAMES.map((n) => [n, scriptSource(n)]));
    cli = loadCli();
  });

  describe('scripts', () => {
    it('lists in its Scripts table each demo script beside it, and each exists', () => {
      const listed = tableRows(page, 'Script').map((cells) => spansIn(cells[0])[0]);
      expect(listed.sort()).toEqual([...SCRIPT_NAMES].sort());
      for (const name of listed) expect(exists(path.posix.join(PAGE_DIR, name)), name).toBe(true);
    });

    it('gives each script the duration its own header states', () => {
      for (const [cell, duration] of tableRows(page, 'Script').map((c) => [c[0], c[1]] as const)) {
        const name = spansIn(cell)[0];
        const header = sources[name].split('\n').filter((l) => l.startsWith('#')).join('\n');
        const m = /^~?(\d+)\s*(min|sec)$/.exec(duration);
        if (m === null) {
          expect(duration, `${name}: a duration this suite cannot judge`).toBe('n/a');
          expect(scriptCommands(sources[name]), `${name} records commands but has no duration`).toEqual([]);
          continue;
        }
        const unit = m[2] === 'min' ? 'minutes?' : 'seconds?';
        expect(header, `${name}: the header does not give ${duration}`).toMatch(new RegExp(`~?${m[1]} ${unit}\\b`));
      }
    });

    it('names in a Purpose parenthesis the commands the script runs, in order', () => {
      let judged = 0;
      for (const cells of tableRows(page, 'Script')) {
        const listed = /\(([^)]+)\)\s*$/.exec(cells[2] ?? '');
        if (listed === null) continue;
        judged++;
        const name = spansIn(cells[0])[0];
        const words = scriptCommands(sources[name]).map((c) => c.split(/\s+/)[1]);
        expect(listed[1].split(/,\s*/), name).toEqual(words);
      }
      expect(judged).toBeGreaterThan(0);
    });

    it('runs only scripts that exist, and runs directly only executable ones', () => {
      const runs = scriptRuns(page);
      expect(runs.length).toBeGreaterThanOrEqual(3);
      expect(runProblems(page), `${PAGE_REL}:\n${runProblems(page).join('\n')}`).toEqual([]);
    });
  });

  describe('paths', () => {
    it('names only paths the repository holds or a demo script creates', () => {
      const tokens = pathTokens(page).map((t) => t.token);
      // The page names scripts, the built CLI, the temp project and its files.
      expect(tokens).toEqual(expect.arrayContaining(['scripts/demo-setup.sh', '/tmp/opena2a-demo-*', 'demo.cast']));
      const problems = pathProblems(page, sources);
      expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
    });

    it('lists exactly the files demo-setup.sh writes into the project', () => {
      const paragraph = page.split('\n\n').find((p) => /`demo-setup\.sh` creates the project/.test(p));
      expect(paragraph, 'the paragraph on what demo-setup.sh creates is gone').toBeDefined();
      const listed = spansIn(paragraph!).filter((s) => !s.includes('/') && s !== 'demo-setup.sh');
      expect(listed.sort()).toEqual(writtenFiles(sources['demo-setup.sh']).sort());
      expect(paragraph).toMatch(/git repository with one commit/);
      expect(sources['demo-setup.sh']).toMatch(/^git init/m);
      expect(sources['demo-setup.sh'].match(/^git commit/gm)).toHaveLength(1);
    });

    it('says what sourcing demo-setup.sh leaves in the shell', () => {
      const setup = withoutFunctions(sources['demo-setup.sh']);
      if (page.includes('`set -e`')) expect(setup).toMatch(/^set -e\b/m);
      if (/changes into the new project/.test(page)) expect(setup).toMatch(/^cd "\$DEMO_DIR"/m);
    });
  });

  describe('arguments and environment', () => {
    it('passes the scripts no argument, as they read none', () => {
      for (const run of scriptRuns(page)) {
        expect(run.args, `line ${run.line}: ${run.script}`).toEqual([]);
      }
      expect(page).toMatch(/Neither recording script takes flags or arguments/);
      for (const name of SCRIPT_NAMES) {
        expect(withoutFunctions(sources[name]), `${name} reads its arguments`).not.toMatch(READS_ARGUMENTS);
      }
    });

    it('names every environment variable in its table, read by the scripts it lists', () => {
      expect(variableRows(page).map((r) => r.name).sort()).toEqual(['DEMO_DIR', 'OPENA2A_CLI']);
      const problems = variableProblems(page, sources);
      expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
    });
  });

  describe('commands', () => {
    it('shows for each recording script exactly the commands it runs, in order', () => {
      const blocks = shellFences(page).filter((f) => /types and runs, in order/.test(f.lead));
      const scripts = blocks.map((f) => spansIn(f.lead)[0]);
      const recording = SCRIPT_NAMES.filter((n) => scriptCommands(sources[n]).length > 0);
      expect(scripts.sort()).toEqual([...recording].sort());
      for (const f of blocks) {
        const name = spansIn(f.lead)[0];
        expect(commandLines(f).map((l) => l.text), name).toEqual(scriptCommands(sources[name]));
      }
    });

    it('reads a real command model from the CLI source', () => {
      expect(cli.commands.size).toBeGreaterThan(10);
      expect(cli.globalFlags.has('--ci')).toBe(true);
      expect(findCommand(cli, 'scan')?.adapterSubcommand).toBeDefined();
    });

    it('shows no opena2a command, subcommand or flag the CLI does not register', () => {
      expect(pageCliLines(page).length).toBeGreaterThanOrEqual(10);
      const problems = cliProblems(cli, page);
      expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
    });

    it('holds its --ci tip for every command the scripts run', () => {
      const tip = /The `--ci` flag is passed to every command except `([^`]+)`/.exec(page);
      expect(tip, 'the --ci tip is gone or reworded').not.toBeNull();
      const all = SCRIPT_NAMES.flatMap((n) => scriptCommands(sources[n]));
      expect(all.filter((c) => !/\s--ci(\s|$)/.test(c))).toEqual([tip![1]]);
    });

    it('installs the package whose bin is opena2a, and runs a build the root has', () => {
      const pkg = JSON.parse(read('packages/cli/package.json')) as { name: string; bin: Record<string, string> };
      const root = JSON.parse(read('package.json')) as { scripts: Record<string, string> };
      const lines = [...shellFences(page).flatMap(commandLines), ...codeSpans(page)].map((l) => l.text);
      const installs = lines.filter((t) => /^npm (install|i) -g /.test(t));
      expect(installs).toEqual([`npm install -g ${pkg.name}`]);
      expect(Object.keys(pkg.bin)).toContain('opena2a');
      for (const t of lines.filter((l) => /^npm run /.test(l))) {
        expect(root.scripts[t.split(/\s+/)[2]], t).toBeDefined();
      }
    });
  });

  describe('links', () => {
    it('has no relative link or anchor that resolves to nothing', () => {
      expect(relativeLinks(page).length).toBeGreaterThanOrEqual(3);
      const problems = linkProblems(PAGE_REL, page);
      expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
    });
  });

  describe('the checkers themselves, on planted markdown', () => {
    it('refuses an unregistered command, subcommand, flag or adapter argument', () => {
      const md = [
        '```bash',
        'opena2a status --ci',
        'opena2a no-such-command-xyz',
        'opena2a protect --no-such-flag-xyz',
        'opena2a guard no-such-sub-xyz',
        'opena2a scan no-such-sub-xyz',
        'opena2a identity create --name x --ci',
        '```',
      ].join('\n');
      const problems = cliProblems(cli, md);
      expect(problems).toHaveLength(4);
      expect(problems[0]).toContain('no-such-command-xyz');
      expect(problems[1]).toContain('--no-such-flag-xyz');
      expect(problems[2]).toContain('no-such-sub-xyz');
      expect(problems[3]).toContain('`opena2a scan` runs');
    });

    it('refuses a missing path, a file no script creates and a /tmp path no script uses', () => {
      const created = writtenFiles(sources['demo-setup.sh'])[0];
      expect(created, 'demo-setup.sh writes no file to plant').toBeDefined();
      const md = [
        '```bash',
        'bash scripts/demo-renamed.sh',
        'rm -rf /tmp/other-demo-*',
        '```',
        `Files: \`no-such-file.json\`, \`${created}\`, \`/path/to/opena2a/packages/cli/dist/nope.js\`.`,
      ].join('\n');
      const problems = pathProblems(md, sources);
      expect(problems).toHaveLength(4);
      expect(problems.join('\n')).toMatch(/demo-renamed\.sh/);
      expect(problems.join('\n')).toMatch(/\/tmp\/other-demo-/);
      expect(problems.join('\n')).toMatch(/no-such-file\.json/);
      expect(problems.join('\n')).toMatch(/dist\/nope\.js/);
    });

    it('refuses a direct run of a script that is not executable', () => {
      const plain = fs
        .readdirSync(path.join(REPO_ROOT, 'scripts'))
        .map((n) => `scripts/${n}`)
        .find((rel) => rel.endsWith('.mjs') && !executable(rel));
      expect(plain, 'no non-executable script to plant').toBeDefined();
      const md = ['```bash', `${plain}`, `bash ${plain}`, '```'].join('\n');
      const problems = process.platform === 'win32' ? ['skip'] : runProblems(md);
      expect(problems).toHaveLength(1);
    });

    it('refuses a variable the table does not list or a script does not read', () => {
      const md = [
        '| Variable | Read by | Effect |',
        '|---|---|---|',
        '| `NO_SUCH_VAR` | `demo-short.sh` | none. `demo-short.sh` exports it. |',
        '',
        '```bash',
        'export OTHER_VAR=1',
        '```',
      ].join('\n');
      const problems = variableProblems(md, sources);
      expect(problems).toHaveLength(3);
      expect(problems.join('\n')).toMatch(/does not read it/);
      expect(problems.join('\n')).toMatch(/does not export it/);
      expect(problems.join('\n')).toMatch(/OTHER_VAR/);
    });

    it('refuses a dead relative link and a dead anchor', () => {
      const md = [
        '# Heading',
        '[ok](demo-short.sh)',
        '[ok anchor](#heading)',
        '[dead](demo-renamed.sh)',
        '[dead anchor](#no-such-heading)',
      ].join('\n');
      const problems = linkProblems(PAGE_REL, md);
      expect(problems).toHaveLength(2);
      expect(problems[0]).toContain('demo-renamed.sh');
      expect(problems[1]).toContain('#no-such-heading');
    });

    it('sees a script that starts reading its arguments', () => {
      expect(withoutFunctions('f() {\n  echo "$1"\n}\nf x\n')).not.toMatch(READS_ARGUMENTS);
      expect(withoutFunctions('f() {\n  echo "$1"\n}\nf "$1"\n')).toMatch(READS_ARGUMENTS);
    });
  });
});
