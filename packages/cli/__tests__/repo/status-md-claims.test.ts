/**
 * STATUS.md is the page the README's first badge links, so it is the first
 * statement of what works that a reader meets. This suite fails when a
 * statement on it that the repository itself can decide stops being true:
 *
 * 1. Stage. The title, the `**Stage:**` line, the latest row of the status
 *    table and the README's status badge (its text, its image and its link)
 *    name one stage; the stages the page defines are the ones the
 *    organisation's badge forms in docs/readme-header.md offer; the table's
 *    dates are real dates in order, and the maintenance horizon does not end
 *    before the latest status change.
 * 2. "semver honored": every workspace package carries a semantic version.
 * 3. Links: every relative link and heading anchor resolves.
 * 4. Commands: every `opena2a ...` / `npx opena2a-cli ...` line names
 *    commands and flags the built CLI registers.
 * 5. Packages: every package named exists under packages/ with that name,
 *    every version given for one is its package.json version, every Node.js
 *    floor is the `engines.node` floor it concerns, and a stage word given to
 *    a package or command is the page's stage (no package.json or command
 *    declares a stage of its own).
 *
 * Every expected value is read from the repository (package.json files, the
 * command tree of the built CLI, README.md, docs/readme-header.md); none is
 * written here. Statements the repository cannot decide (that the project is
 * actively maintained, how fast patches are triaged, how often the status is
 * reviewed) are not checked.
 *
 * The command tree is read the way __tests__/repo/use-cases-walkthrough.test.ts
 * reads it, which exports no helper to share: dist/index.js is loaded as the
 * main module of a worker thread with commander's parse replaced by a walk of
 * the registered program, so no command runs. The worker scripts are written
 * to a scratch directory as files (no `eval`), the CLI path reaches them only
 * as workerData, and the worker gets an allow-listed environment: no variable
 * of the parent process other than the ones named in workerEnv() reaches it.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Worker } from 'node:worker_threads';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PAGE_REL = 'STATUS.md';
const CLI_PATH = path.resolve(__dirname, '..', '..', 'dist', 'index.js');
const WORKER_TIMEOUT_MS = 30_000;

// ---------------------------------------------------------------------------
// Workspace packages
// ---------------------------------------------------------------------------

interface WorkspacePackage {
  dir: string;
  name: string;
  version: string;
  /** `engines.node` as written, when the package declares one. */
  node: string | undefined;
}

function stringField(value: unknown, key: string): string | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const field: unknown = Reflect.get(value, key);
  return typeof field === 'string' ? field : undefined;
}

function readJsonFile(rel: string): unknown {
  const text = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error(`${rel} is not valid JSON: ${String(err)}`);
  }
}

/** Every directory under packages/ with a package.json, validated, never cast. */
function readWorkspacePackages(): WorkspacePackage[] {
  const packages: WorkspacePackage[] = [];
  for (const dir of fs.readdirSync(path.join(REPO_ROOT, 'packages')).sort()) {
    const rel = path.posix.join('packages', dir, 'package.json');
    if (!fs.existsSync(path.join(REPO_ROOT, rel))) continue;
    const json = readJsonFile(rel);
    const name = stringField(json, 'name');
    const version = stringField(json, 'version');
    if (name === undefined || version === undefined) throw new Error(`${rel} has no string name or version`);
    const engines: unknown = typeof json === 'object' && json !== null ? Reflect.get(json, 'engines') : undefined;
    packages.push({ dir, name, version, node: stringField(engines, 'node') });
  }
  if (packages.length === 0) throw new Error('no package.json under packages/');
  return packages;
}

/** The root package.json's `engines.node`: the floor of the repository as a whole. */
function rootNodeRange(): string | undefined {
  const json = readJsonFile('package.json');
  const engines: unknown = typeof json === 'object' && json !== null ? Reflect.get(json, 'engines') : undefined;
  return stringField(engines, 'node');
}

/** The regular expression semver.org publishes for a version. */
const SEMVER =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;

// ---------------------------------------------------------------------------
// Markdown lines
// ---------------------------------------------------------------------------

interface MdLine {
  line: number;
  text: string;
  /** Inside a fenced block (the fence lines themselves included). */
  fenced: boolean;
  /** The `##` heading the line sits under, '' before the first. */
  section: string;
}

/**
 * Splits markdown into lines, tracking fences as CommonMark does: a fence
 * opened by N backticks (or tildes) closes only on a line of at least N of the
 * same character and nothing else, so a shorter or other fence inside is text.
 */
function mdLines(markdown: string): MdLine[] {
  const out: MdLine[] = [];
  let fence: { char: string; length: number } | undefined;
  let section = '';
  markdown.split('\n').forEach((text, index) => {
    const line = index + 1;
    if (fence === undefined) {
      const open = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(text);
      if (open !== null && !(open[1][0] === '`' && open[2].includes('`'))) {
        fence = { char: open[1][0], length: open[1].length };
        out.push({ line, text, fenced: true, section });
        return;
      }
      const heading = /^ {0,3}##\s+(.*?)\s*#*\s*$/.exec(text);
      if (heading !== null) section = heading[1];
      out.push({ line, text, fenced: false, section });
      return;
    }
    const close = /^ {0,3}(`{3,}|~{3,})\s*$/.exec(text);
    if (close !== null && close[1][0] === fence.char && close[1].length >= fence.length) fence = undefined;
    out.push({ line, text, fenced: true, section });
  });
  return out;
}

function withoutCodeSpans(text: string): string {
  return text.replace(/(`+)[^`]*?\1/g, '');
}

/** A line with its link targets, autolinks and bare URLs blanked: their digits are not claims. */
function withoutUrls(text: string): string {
  return text
    .replace(/\]\([^)]*\)/g, ']()')
    .replace(/<[a-z][a-z0-9+.-]*:[^>]*>/gi, '<>')
    .replace(/\b[a-z][a-z0-9+.-]*:\/\/\S+/gi, '')
    .replace(/^( {0,3}\[[^\]]+\]:)\s*\S+.*$/, '$1');
}

function matchIndex(m: RegExpMatchArray): number {
  if (m.index === undefined) throw new Error(`a match of ${m[0]} carries no index`);
  return m.index;
}

/** A real calendar date in YYYY-MM-DD, as a UTC timestamp; undefined otherwise. */
function isoDate(text: string): number | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  if (m === null) return undefined;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const t = Date.UTC(y, mo - 1, d);
  const back = new Date(t);
  return back.getUTCFullYear() === y && back.getUTCMonth() === mo - 1 && back.getUTCDate() === d ? t : undefined;
}

// ---------------------------------------------------------------------------
// 1. Stage
// ---------------------------------------------------------------------------

/** `status-reference--only-blue` -> ['status', 'reference-only', 'blue'], as shields.io reads it. */
function shieldsParts(url: string): string[] {
  const m = /^https:\/\/img\.shields\.io\/badge\/([^?#]+)/.exec(url);
  if (m === null) return [];
  return m[1]
    .replace(/--/g, '\0')
    .split('-')
    .map((p) => p.replace(/\0/g, '-'));
}

interface StatusBadge {
  line: number;
  alt: string;
  image: string;
  link: string;
}

/** Every `[![Status: x](image)](link)` badge outside fences, or inside them when `fenced` is asked for. */
function statusBadges(markdown: string, fenced: boolean): StatusBadge[] {
  const found: StatusBadge[] = [];
  for (const l of mdLines(markdown)) {
    if (l.fenced !== fenced) continue;
    for (const m of l.text.matchAll(/\[!\[Status: ([^\]]*)\]\(([^)\s]*)\)\]\(([^)\s]*)\)/g)) {
      found.push({ line: l.line, alt: m[1], image: m[2], link: m[3] });
    }
  }
  return found;
}

/** The stages the organisation's status badge forms in docs/readme-header.md offer. */
function badgeStages(headerDoc: string): string[] {
  // The page's model header repeats one of the forms; each stage counts once.
  return [...new Set(statusBadges(headerDoc, true).map((b) => b.alt))];
}

interface StageClaims {
  title: string | undefined;
  stage: string | undefined;
  horizon: string | undefined;
  defined: string[];
  changes: Array<{ line: number; date: string; stage: string }>;
}

function readStageClaims(page: string): StageClaims {
  const claims: StageClaims = { title: undefined, stage: undefined, horizon: undefined, defined: [], changes: [] };
  let dateCol = -1;
  let stageCol = -1;
  for (const l of mdLines(page)) {
    if (l.fenced) continue;
    const title = /^# Status:\s*(\S+)\s*$/.exec(l.text);
    if (title !== null && claims.title === undefined) claims.title = title[1];
    const stage = /^\*\*Stage:\*\*\s*(\S+)\s*$/.exec(l.text);
    if (stage !== null) claims.stage = stage[1];
    if (/^\*\*Maintenance horizon:\*\*/.test(l.text)) claims.horizon = l.text;
    if (/^stage definitions$/i.test(l.section)) {
      const def = /^\s*[-*]\s+\*\*([^*]+)\*\*\s*:/.exec(l.text);
      if (def !== null) claims.defined.push(def[1]);
    }
    if (/^status changes$/i.test(l.section) && /^\s*\|.*\|\s*$/.test(l.text)) {
      const cells = l.text.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
      if (cells.every((c) => /^:?-+:?$/.test(c))) continue;
      if (dateCol === -1) {
        dateCol = cells.findIndex((c) => /^date$/i.test(c));
        stageCol = cells.findIndex((c) => /^stage$/i.test(c));
        if (dateCol === -1 || stageCol === -1) throw new Error(`${PAGE_REL}:${l.line}: the status table names no Date or Stage column`);
        continue;
      }
      claims.changes.push({ line: l.line, date: cells[dateCol] ?? '', stage: cells[stageCol] ?? '' });
    }
  }
  return claims;
}

function stageProblems(page: string, readme: string, offered: string[]): string[] {
  const problems: string[] = [];
  const c = readStageClaims(page);
  if (c.stage === undefined) return ['the page has no `**Stage:**` line'];
  const stage = c.stage;
  if (c.title !== stage) problems.push(`the title names stage ${String(c.title)}, the Stage line ${stage}`);
  if (!c.defined.includes(stage)) problems.push(`stage ${stage} is not one the page defines (${c.defined.join(', ')})`);
  const defined = [...c.defined].sort();
  const offeredSorted = [...offered].sort();
  if (offeredSorted.length === 0) problems.push('docs/readme-header.md offers no status badge form to compare with');
  else if (defined.join(',') !== offeredSorted.join(',')) {
    problems.push(`the page defines ${defined.join(', ')}; docs/readme-header.md offers ${offeredSorted.join(', ')}`);
  }

  if (c.changes.length === 0) problems.push('the status table has no row');
  let previous: number | undefined;
  for (const row of c.changes) {
    const t = isoDate(row.date);
    if (t === undefined) problems.push(`line ${row.line}: ${row.date} is not a real YYYY-MM-DD date`);
    else if (previous !== undefined && t < previous) problems.push(`line ${row.line}: ${row.date} comes before the row above it`);
    if (t !== undefined) previous = t;
    if (!c.defined.includes(row.stage)) problems.push(`line ${row.line}: stage ${row.stage} is not one the page defines`);
  }
  const latest = c.changes[c.changes.length - 1];
  if (latest !== undefined && latest.stage !== stage) {
    problems.push(`the latest status change (line ${latest.line}) is to ${latest.stage}, the Stage line says ${stage}`);
  }
  const through = c.horizon === undefined ? null : /\b(\d{4}-\d{2}-\d{2})\b/.exec(c.horizon);
  if (through !== null) {
    const t = isoDate(through[1]);
    if (t === undefined) problems.push(`the maintenance horizon ${through[1]} is not a real date`);
    else if (previous !== undefined && t < previous) problems.push(`the maintenance horizon ${through[1]} ends before the latest status change`);
  }

  const badges = statusBadges(readme, false);
  if (badges.length !== 1) problems.push(`README.md carries ${badges.length} status badges, not one`);
  for (const b of badges) {
    if (b.alt !== stage) problems.push(`README.md:${b.line}: the badge says ${b.alt}, the page ${stage}`);
    const parts = shieldsParts(b.image);
    if (parts.length !== 3 || parts[0] !== 'status' || parts[1] !== stage) {
      problems.push(`README.md:${b.line}: the badge image ${b.image} does not render status ${stage}`);
    }
    if (b.link !== PAGE_REL) problems.push(`README.md:${b.line}: the badge links ${b.link}, not ${PAGE_REL}`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// 3. Links and anchors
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
  for (const l of mdLines(markdown)) {
    if (l.fenced) continue;
    const heading = /^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$/.exec(l.text);
    if (heading !== null) {
      const base = slug(heading[1]);
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      anchors.add(n === 0 ? base : `${base}-${n}`);
    }
    for (const id of l.text.matchAll(/<a\s+[^>]*(?:name|id)=["']([^"']+)["']/gi)) anchors.add(id[1]);
  }
  return anchors;
}

function extractLinks(markdown: string): Array<{ line: number; target: string }> {
  const links: Array<{ line: number; target: string }> = [];
  for (const l of mdLines(markdown)) {
    if (l.fenced) continue;
    const prose = withoutCodeSpans(l.text);
    for (const m of prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)) links.push({ line: l.line, target: m[1] });
    const def = /^ {0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$/.exec(prose);
    if (def !== null) links.push({ line: l.line, target: def[1] });
  }
  return links;
}

function hasScheme(target: string): boolean {
  return /^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//');
}

function linkProblems(fileRel: string, markdown: string): string[] {
  const problems: string[] = [];
  const fileAbs = path.join(REPO_ROOT, fileRel);
  for (const { line, target } of extractLinks(markdown)) {
    if (hasScheme(target)) continue;
    const hash = target.indexOf('#');
    let filePart: string;
    let anchor: string;
    try {
      filePart = decodeURIComponent(hash === -1 ? target : target.slice(0, hash));
      anchor = hash === -1 ? '' : decodeURIComponent(target.slice(hash + 1));
    } catch {
      problems.push(`line ${line}: ${target} is not valid percent-encoding`);
      continue;
    }
    // path.resolve normalises any `..` the decoding produced before the check below.
    const resolved =
      filePart === '' ? fileAbs : filePart.startsWith('/') ? path.join(REPO_ROOT, filePart) : path.resolve(path.dirname(fileAbs), filePart);
    const rel = path.relative(REPO_ROOT, resolved);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      problems.push(`line ${line}: ${target} points outside the repository`);
      continue;
    }
    if (/(^|[\\/])(node_modules|dist)([\\/]|$)/.test(rel)) {
      problems.push(`line ${line}: ${target} points at build output, not a tracked file`);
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
    if (!resolved.endsWith('.md') || fs.statSync(resolved).isDirectory()) {
      problems.push(`line ${line}: ${target} carries an anchor into a file that is not markdown`);
      continue;
    }
    const anchors = anchorsOf(fs.readFileSync(resolved, 'utf-8'));
    if (!anchors.has(anchor.toLowerCase()) && !anchors.has(anchor)) {
      problems.push(`line ${line}: ${target} has no heading #${anchor} in ${rel}`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// 4. Commands
// ---------------------------------------------------------------------------

interface OptionNode {
  names: string[];
  takesValue: boolean;
}

interface CommandNode {
  name: string;
  aliases: string[];
  description: string;
  options: OptionNode[];
  allowUnknownOption: boolean;
  argumentNames: string[];
  commands: CommandNode[];
}

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((s) => typeof s === 'string');
}

function isOptionNode(v: unknown): v is OptionNode {
  return typeof v === 'object' && v !== null && isStringArray(Reflect.get(v, 'names')) && typeof Reflect.get(v, 'takesValue') === 'boolean';
}

/** Checks the worker's message field by field instead of trusting its shape. */
function isCommandNode(v: unknown): v is CommandNode {
  if (typeof v !== 'object' || v === null) return false;
  const options: unknown = Reflect.get(v, 'options');
  const commands: unknown = Reflect.get(v, 'commands');
  return (
    typeof Reflect.get(v, 'name') === 'string' &&
    isStringArray(Reflect.get(v, 'aliases')) &&
    typeof Reflect.get(v, 'description') === 'string' &&
    Array.isArray(options) &&
    options.every(isOptionNode) &&
    typeof Reflect.get(v, 'allowUnknownOption') === 'boolean' &&
    isStringArray(Reflect.get(v, 'argumentNames')) &&
    Array.isArray(commands) &&
    commands.every(isCommandNode)
  );
}

/** Loads dist/index.js, named only by workerData, as the worker's main module. */
const LOAD_CLI = `
process.argv = [process.execPath, workerData.cli, ...workerData.args];
Module._load(workerData.cli, null, true);
`;

/** Hands back the registered program instead of parsing argv. */
const TREE_SCRIPT = `'use strict';
const { parentPort, workerData } = require('node:worker_threads');
const Module = require('node:module');
const { Command } = Module.createRequire(workerData.cli)('commander');
const walk = (c) => ({
  name: c.name(),
  aliases: c.aliases(),
  description: c.description(),
  options: c.options.map((o) => ({ names: [o.long, o.short].filter(Boolean), takesValue: Boolean(o.required || o.optional) })),
  allowUnknownOption: Boolean(c._allowUnknownOption),
  argumentNames: (c.registeredArguments || c._args || []).map((a) => a.name()),
  commands: c.commands.map(walk),
});
const capture = function () {
  parentPort.postMessage(walk(this));
  process.exit(0);
  return new Promise(() => {});
};
Command.prototype.parseAsync = capture;
Command.prototype.parse = capture;
${LOAD_CLI}`;

/** Runs the CLI (used for `<group> <subcommand> --help` only). */
const RUN_SCRIPT = `'use strict';
const { workerData } = require('node:worker_threads');
const Module = require('node:module');
${LOAD_CLI}`;

/** The worker's whole environment: a scratch home, telemetry and advisories off, and nothing else of the parent's but PATH and the temp-directory variables. */
function workerEnv(home: string): Record<string, string> {
  const env: Record<string, string> = {
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    OPENA2A_TELEMETRY: 'off',
    OPENA2A_ADVISORIES: 'off',
    NO_COLOR: '1',
  };
  for (const key of ['PATH', 'TMPDIR', 'TEMP', 'TMP', 'SystemRoot']) {
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  return env;
}

interface WorkerResult {
  stdout: string;
  stderr: string;
  message: unknown;
}

/**
 * Runs a worker script and settles once: on exit with what it printed, on an
 * error with that error, or, after the timeout, only once the terminated
 * worker has exited, with the timeout.
 */
function runWorker(script: string, args: string[], home: string): Promise<WorkerResult> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(script, { workerData: { cli: CLI_PATH, args }, env: workerEnv(home), stdout: true, stderr: true });
    let stdout = '';
    let stderr = '';
    let message: unknown;
    let settled = false;
    let timedOut = false;
    const settle = (outcome: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      outcome();
    };
    worker.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    worker.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    worker.once('message', (m: unknown) => {
      message = m;
    });
    const timer = setTimeout(() => {
      timedOut = true;
      worker.terminate().catch((err: unknown) => settle(() => reject(new Error(`terminating the worker failed: ${String(err)}`))));
    }, WORKER_TIMEOUT_MS);
    worker.once('error', (err) => settle(() => reject(err)));
    worker.once('exit', () =>
      settle(() =>
        timedOut
          ? reject(new Error(`opena2a ${args.join(' ')} did not finish within ${WORKER_TIMEOUT_MS} ms. stderr:\n${stderr}`))
          : resolve({ stdout, stderr, message }),
      ),
    );
  });
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** A group (`identity`, `shield`, ...) routes its first argument `<subcommand>` itself. */
function isGroup(cmd: CommandNode): boolean {
  return cmd.argumentNames[0] === 'subcommand';
}

interface SubcommandHelp {
  exists: boolean;
  flags: Set<string>;
}

type SubcommandHelpLookup = (group: string, sub: string) => Promise<SubcommandHelp>;

/** `opena2a <group> <sub> --help` prints `Usage: opena2a <group> <sub>` for a subcommand it has. */
function subcommandHelpLookup(script: string, home: string): SubcommandHelpLookup {
  const cache = new Map<string, Promise<SubcommandHelp>>();
  return (group, sub) => {
    const key = `${group} ${sub}`;
    const cached = cache.get(key);
    if (cached !== undefined) return cached;
    const entry = runWorker(script, [group, sub, '--help'], home).then(({ stdout }) => {
      const exists = new RegExp(`^Usage: opena2a ${escapeRegExp(group)} ${escapeRegExp(sub)}(\\s|$)`).test(stdout.trimStart());
      const flags = new Set<string>();
      for (const line of stdout.split('\n')) {
        const row = /^\s+(-[^\s].*?)(?:\s{2,}|$)/.exec(line);
        if (row === null) continue;
        for (const f of row[1].matchAll(/(?:^|[\s,|])(--?[A-Za-z][\w-]*)/g)) flags.add(f[1]);
      }
      return { exists, flags };
    });
    cache.set(key, entry);
    return entry;
  };
}

/** Where an invocation starts: `opena2a`, or `npx [-y] opena2a-cli[@tag]`. */
const INVOCATION = /^(?:npx\s+(?:(?:-y|--yes)\s+)?opena2a-cli(?:@\S+)?|opena2a)(?=\s|$)/;
const SHELL_BREAK = new Set(['|', '||', '&&', ';', '&', '>', '>>', '2>', '2>&1', '<', '\\']);

/** Command lines: in a fence, a line that starts an invocation; elsewhere, a code span that does. */
function extractCommandLines(markdown: string): Array<{ line: number; text: string }> {
  const found: Array<{ line: number; text: string }> = [];
  for (const l of mdLines(markdown)) {
    if (l.fenced) {
      const text = l.text.trim().replace(/^\$\s+/, '');
      if (INVOCATION.test(text)) found.push({ line: l.line, text });
      continue;
    }
    for (const span of l.text.matchAll(/(`+)([^`]+?)\1/g)) {
      const text = span[2].trim().replace(/^\$\s+/, '');
      if (INVOCATION.test(text)) found.push({ line: l.line, text });
    }
  }
  return found;
}

function words(text: string): Array<{ word: string; quoted: boolean }> {
  const out: Array<{ word: string; quoted: boolean }> = [];
  for (const m of text.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)) {
    if (m[3] !== undefined) out.push({ word: m[3], quoted: false });
    else out.push({ word: m[1] ?? m[2] ?? '', quoted: true });
  }
  return out;
}

function findSub(cmd: CommandNode, word: string): CommandNode | undefined {
  return cmd.commands.find((c) => c.name === word || c.aliases.includes(word));
}

function findOption(chain: CommandNode[], flag: string): OptionNode | undefined {
  for (let i = chain.length - 1; i >= 0; i--) {
    const option = chain[i].options.find((o) => o.names.includes(flag));
    if (option !== undefined) return option;
  }
  return undefined;
}

function flagsOf(word: string): string[] {
  if (word.startsWith('--')) return [word.split('=')[0]];
  if (word.length > 2 && !word.includes('=')) return [...word.slice(1)].map((ch) => `-${ch}`);
  return [word.split('=')[0]];
}

/**
 * The problems with one command line. A command that passes unknown options
 * to a bundled tool and is not a group has only its name checked: the CLI
 * cannot vouch for the tool's flags.
 */
async function checkCommandLine(root: CommandNode, text: string, subHelp: SubcommandHelpLookup): Promise<string[]> {
  const all = words(text);
  let i = all[0]?.word === 'npx' ? 1 : 0;
  while (i < all.length && (all[i].word === '-y' || all[i].word === '--yes')) i++;
  i++; // the binary itself

  const problems: string[] = [];
  const chain: CommandNode[] = [root];
  const flags: string[] = [];
  let groupSub: string | undefined;
  let descending = true;
  for (; i < all.length; i++) {
    const { word, quoted } = all[i];
    if (!quoted && (SHELL_BREAK.has(word) || word.startsWith('#'))) break;
    const current = chain[chain.length - 1];
    if (!quoted && /^-[^\d]/.test(word)) {
      const named = flagsOf(word);
      flags.push(...named);
      const option = named.length === 1 ? findOption(chain, named[0]) : undefined;
      if (option?.takesValue === true && !word.includes('=')) {
        const next = all[i + 1];
        if (next === undefined || (!next.quoted && SHELL_BREAK.has(next.word))) problems.push(`${word} takes a value and none follows it`);
        else i++; // the next word is the option's value
      }
      continue;
    }
    if (!descending) continue;
    const sub = quoted ? undefined : findSub(current, word);
    if (sub !== undefined) {
      chain.push(sub);
      continue;
    }
    descending = false;
    if (chain.length === 1) {
      if (quoted || word.startsWith('~') || word === '?') continue; // root smart input
      problems.push(`\`opena2a ${word}\` is not a registered command`);
    } else if (isGroup(current) && !quoted && !word.startsWith('<')) {
      groupSub = word;
    } else if (current.commands.length > 0 && current.argumentNames.length === 0) {
      problems.push(`\`${chain.map((c) => c.name).join(' ')}\` has no subcommand \`${word}\``);
    }
  }

  const leaf = chain[chain.length - 1];
  const where = chain.map((c) => c.name).join(' ');
  let helpFlags = new Set<string>();
  if (groupSub !== undefined) {
    let help: SubcommandHelp;
    try {
      help = await subHelp(leaf.name, groupSub);
    } catch (err) {
      problems.push(`\`${where} ${groupSub} --help\` failed: ${String(err)}`);
      return problems;
    }
    if (!help.exists) {
      problems.push(`\`${where}\` has no subcommand \`${groupSub}\``);
      return problems;
    }
    helpFlags = help.flags;
  }
  if (chain.some((c) => c.allowUnknownOption && !isGroup(c))) return problems;
  for (const flag of flags) {
    if (flag === '--help' || flag === '-h') continue;
    if (findOption(chain, flag) !== undefined || helpFlags.has(flag)) continue;
    problems.push(`\`${groupSub === undefined ? where : `${where} ${groupSub}`}\` does not accept ${flag}`);
  }
  return problems;
}

async function commandProblems(root: CommandNode, markdown: string, subHelp: SubcommandHelpLookup): Promise<string[]> {
  const problems: string[] = [];
  for (const { line, text } of extractCommandLines(markdown)) {
    for (const p of await checkCommandLine(root, text, subHelp)) problems.push(`line ${line}: ${text}\n    ${p}`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// 5. Packages, versions, Node.js floors, per-package stages
// ---------------------------------------------------------------------------

/**
 * Matches a package mention: any name under a scope a workspace package uses
 * (so a misspelt `@scope/name` is caught), and every unscoped workspace name.
 */
function packageMention(packages: WorkspacePackage[]): RegExp {
  const scopes = [...new Set(packages.map((p) => /^(@[^/]+)\//.exec(p.name)?.[1]).filter((s): s is string => s !== undefined))];
  const unscoped = packages.filter((p) => !p.name.startsWith('@')).map((p) => p.name);
  const alternatives = [...scopes.map((s) => `${escapeRegExp(s)}/[a-z0-9][a-z0-9._-]*`), ...unscoped.map(escapeRegExp)];
  return new RegExp(`(?<![\\w@/.-])(${alternatives.join('|')})(?![\\w/-]|\\.\\w)`, 'g');
}

const VERSION = /(?<![\w.-])v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)(?![\w.]*\d)/g;
const NODE_FLOOR = /\bNode(?:\.js)?\s*(?:>=|≥|v)?\s*(\d+(?:\.\d+){0,2})(?![\w.]*\d)/g;
/** What may stand between a package's name and the version given for it. */
const NAME_TO_VERSION = /^[\s`@|(:,]*$/;

/** `>=20.19.0` -> [20, 19, 0]; undefined for any range that is not a plain floor. */
function floorOf(range: string): number[] | undefined {
  const m = /^\s*>=\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*$/.exec(range);
  return m === null ? undefined : [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)];
}

function packageProblems(page: string, packages: WorkspacePackage[], rootNode: string | undefined, stage: string | undefined, defined: string[]): string[] {
  const problems: string[] = [];
  const byName = new Map(packages.map((p) => [p.name, p]));
  const dirs = new Set(packages.map((p) => p.dir));
  const mention = packageMention(packages);
  const stageWord = defined.length === 0 ? null : new RegExp(`(?<![\\w-])(${defined.map(escapeRegExp).join('|')})(?![\\w-])`, 'g');

  for (const l of mdLines(page)) {
    // The definitions and the status table speak of the page's stage, not of a package.
    // Only the definition items and the table rows themselves are skipped: a
    // line written after them under the same heading is still read.
    if (!l.fenced && /^stage definitions$/i.test(l.section) && /^\s*[-*]\s+\*\*[^*]+\*\*\s*:/.test(l.text)) continue;
    if (!l.fenced && /^status changes$/i.test(l.section) && /^\s*\|.*\|\s*$/.test(l.text)) continue;
    const text = withoutUrls(l.text);
    const named: Array<{ pkg: WorkspacePackage; end: number }> = [];
    for (const m of text.matchAll(mention)) {
      const pkg = byName.get(m[1]);
      if (pkg === undefined) problems.push(`line ${l.line}: ${m[1]} is not the name of any package under packages/`);
      else named.push({ pkg, end: matchIndex(m) + m[0].length });
    }
    for (const m of text.matchAll(/(?<![\w/.-])packages\/([A-Za-z0-9._-]+)/g)) {
      if (!dirs.has(m[1])) problems.push(`line ${l.line}: packages/${m[1]} is not a package directory`);
    }

    const accounted = new Set<number>();
    for (const m of text.matchAll(NODE_FLOOR)) {
      const at = matchIndex(m);
      accounted.add(at + m[0].length - m[1].length);
      const stated = m[1].split('.').map(Number);
      while (stated.length < 3) stated.push(0);
      const owner = [...named].reverse().find((n) => n.end <= at) ?? named[0];
      const range = owner === undefined ? rootNode : owner.pkg.node;
      const whose = owner === undefined ? 'the root package.json' : owner.pkg.name;
      const floor = range === undefined ? undefined : floorOf(range);
      if (floor === undefined) problems.push(`line ${l.line}: Node.js ${m[1]} is stated, and ${whose} declares no plain engines.node floor`);
      else if (floor.join('.') !== stated.join('.')) {
        problems.push(`line ${l.line}: Node.js ${m[1]} is stated, and ${whose} declares engines.node ${String(range)}`);
      }
    }

    for (const m of text.matchAll(VERSION)) {
      const at = matchIndex(m);
      if (accounted.has(at + m[0].length - m[1].length)) continue;
      const owner = [...named].reverse().find((n) => n.end <= at && NAME_TO_VERSION.test(text.slice(n.end, at)));
      if (owner === undefined) problems.push(`line ${l.line}: version ${m[1]} names no package it belongs to`);
      else if (owner.pkg.version !== m[1]) {
        problems.push(`line ${l.line}: ${owner.pkg.name} ${m[1]} is stated, and its package.json says ${owner.pkg.version}`);
      }
    }

    const speaksOfTool = named.length > 0 || extractCommandLines(l.text).length > 0;
    if (stageWord !== null && speaksOfTool) {
      for (const m of text.matchAll(stageWord)) {
        if (m[1] !== stage) problems.push(`line ${l.line}: gives a package or command stage ${m[1]}; none declares a stage of its own and the page's is ${String(stage)}`);
      }
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------

describe('STATUS.md claims', () => {
  let home: string | undefined;
  let root: CommandNode | undefined;
  let subHelp: SubcommandHelpLookup | undefined;
  let page = '';
  let readme = '';
  let headerDoc = '';
  let packages: WorkspacePackage[] = [];

  beforeAll(async () => {
    page = fs.readFileSync(path.join(REPO_ROOT, PAGE_REL), 'utf-8');
    readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf-8');
    headerDoc = fs.readFileSync(path.join(REPO_ROOT, 'docs', 'readme-header.md'), 'utf-8');
    packages = readWorkspacePackages();
    if (!fs.existsSync(CLI_PATH)) throw new Error(`${CLI_PATH} is missing: run npm run build first`);
    const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-status-md-'));
    home = scratch;
    const treeScript = path.join(scratch, 'tree.cjs');
    const runScript = path.join(scratch, 'run.cjs');
    fs.writeFileSync(treeScript, TREE_SCRIPT, { mode: 0o600 });
    fs.writeFileSync(runScript, RUN_SCRIPT, { mode: 0o600 });
    const userHome = path.join(scratch, 'home');
    fs.mkdirSync(userHome);
    const { message, stderr } = await runWorker(treeScript, ['--help'], userHome);
    if (!isCommandNode(message)) throw new Error(`the CLI handed back no command tree. stderr:\n${stderr}`);
    root = message;
    subHelp = subcommandHelpLookup(runScript, userHome);
  }, 60_000);

  afterAll(() => {
    if (home !== undefined) fs.rmSync(home, { recursive: true, force: true });
  });

  function tree(): { root: CommandNode; subHelp: SubcommandHelpLookup } {
    if (root === undefined || subHelp === undefined) throw new Error('the command tree was not loaded');
    return { root, subHelp };
  }

  function pageStage(): string {
    const stage = readStageClaims(page).stage;
    if (stage === undefined) throw new Error(`${PAGE_REL} has no **Stage:** line`);
    return stage;
  }

  it('reads a real command tree and real packages to judge by', () => {
    const t = tree();
    expect(t.root.name).toBe('opena2a');
    expect(t.root.commands.length).toBeGreaterThan(10);
    expect(t.root.commands.some((c) => c.options.length > 0)).toBe(true);
    expect(packages.some((p) => p.dir === 'cli')).toBe(true);
    expect(badgeStages(headerDoc).length).toBeGreaterThan(0);
  });

  it('names one stage everywhere: title, Stage line, latest change, README badge', () => {
    const problems = stageProblems(page, readme, badgeStages(headerDoc));
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('honors semver: every workspace package carries a semantic version', () => {
    const bad = packages.filter((p) => !SEMVER.test(p.version)).map((p) => `${p.name}: ${p.version}`);
    expect(bad).toEqual([]);
  });

  it('has no relative link or anchor that resolves to nothing', () => {
    const problems = linkProblems(PAGE_REL, page);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('shows no command, subcommand or flag the built CLI does not accept', async () => {
    const t = tree();
    const problems = await commandProblems(t.root, page, t.subHelp);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('names no package, version, Node.js floor or package stage the repository contradicts', () => {
    const c = readStageClaims(page);
    const problems = packageProblems(page, packages, rootNodeRange(), c.stage, c.defined);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  describe('the checkers themselves, on synthetic markdown', () => {
    /** A leaf command with a long option, read from the tree. */
    function sampleCommand(): { cmd: CommandNode; flag: string; valueFlag: string | undefined } {
      for (const cmd of tree().root.commands) {
        if (cmd.allowUnknownOption || cmd.commands.length > 0) continue;
        const long = cmd.options.flatMap((o) => o.names).filter((n) => n.startsWith('--'));
        const first = long[0];
        if (first === undefined) continue;
        const valueOption = cmd.options.find((o) => o.takesValue && o.names.some((n) => n.startsWith('--')));
        return { cmd, flag: first, valueFlag: valueOption?.names.find((n) => n.startsWith('--')) };
      }
      throw new Error('no registered leaf command with a long option to sample');
    }

    function samplePackages(): { lib: WorkspacePackage; withFloor: WorkspacePackage } {
      const withFloor = packages.find((p) => p.node !== undefined && floorOf(p.node) !== undefined);
      const lib = packages.find((p) => p.name.startsWith('@'));
      if (withFloor === undefined || lib === undefined) throw new Error('no scoped package, or none with a plain engines.node floor, to sample');
      return { lib, withFloor };
    }

    function otherStage(): string {
      const stage = pageStage();
      const other = readStageClaims(page).defined.find((s) => s !== stage);
      if (other === undefined) throw new Error(`${PAGE_REL} defines no stage other than ${stage}`);
      return other;
    }

    it('accepts registered commands and flags, and refuses unregistered ones', async () => {
      const t = tree();
      const { cmd, flag, valueFlag } = sampleCommand();
      const good = [
        '```bash',
        `$ opena2a ${cmd.name} ${flag}${valueFlag === undefined ? '' : ` ${valueFlag} x`} | jq .`,
        '```',
        `Run \`npx -y opena2a-cli ${cmd.name} --help\`.`,
      ].join('\n');
      expect(extractCommandLines(good)).toHaveLength(2);
      expect(await commandProblems(t.root, good, t.subHelp)).toEqual([]);

      const bad = ['```', 'opena2a no-such-command-xyz', `opena2a ${cmd.name} --no-such-flag-xyz`, '```'];
      if (valueFlag !== undefined) bad.splice(3, 0, `opena2a ${cmd.name} ${valueFlag}`);
      const problems = await commandProblems(t.root, bad.join('\n'), t.subHelp);
      expect(problems).toHaveLength(valueFlag === undefined ? 2 : 3);
      expect(problems[0]).toContain('no-such-command-xyz');
      expect(problems[1]).toContain('--no-such-flag-xyz');
      if (valueFlag !== undefined) expect(problems[2]).toContain('takes a value');
    });

    it("judges a group's subcommand by the CLI's own help", async () => {
      const t = tree();
      const sample = t.root.commands
        .filter(isGroup)
        .map((group) => ({ group, sub: /\(([a-z][\w-]*)[,)]/.exec(group.description)?.[1] }))
        .find((s) => s.sub !== undefined);
      if (sample?.sub === undefined) throw new Error('no registered group names a subcommand in its description');
      const { group, sub } = sample;
      expect(await commandProblems(t.root, `\`opena2a ${group.name} ${sub} --json\``, t.subHelp)).toEqual([]);
      const problems = await commandProblems(t.root, `\`opena2a ${group.name} no-such-subcommand-xyz\``, t.subHelp);
      expect(problems).toHaveLength(1);
      expect(problems[0]).toContain('no-such-subcommand-xyz');
    });

    it('tracks fences by character and length, so a shorter fence inside a longer one is text', () => {
      const md = ['````markdown', '```', 'opena2a inside-the-outer-fence', '```', '````', 'prose'].join('\n');
      const fenced = mdLines(md).map((l) => l.fenced);
      expect(fenced).toEqual([true, true, true, true, true, false]);
    });

    it('refuses dead links and anchors, bad encoding, anchors into non-markdown and paths outside the repository', () => {
      const md = [
        '# Top',
        '[ok](README.md)',
        '[ok anchor](#top)',
        '[ok external](https://example.com/a/1.2.3/b)',
        '[dead](no-such-file.md)',
        '[dead anchor](#no-such-heading)',
        '[bad encoding](README.md#%ZZ)',
        '[not markdown](package.json#name)',
        '[outside](../outside.md)',
        '`[not a link](nowhere.md)`',
      ].join('\n');
      const problems = linkProblems(PAGE_REL, md);
      expect(problems).toHaveLength(5);
      expect(problems[0]).toContain('no-such-file.md');
      expect(problems[1]).toContain('#no-such-heading');
      expect(problems[2]).toContain('percent-encoding');
      expect(problems[3]).toContain('not markdown');
      expect(problems[4]).toContain('outside the repository');
    });

    it('refuses an unknown package, a wrong version, a wrong Node.js floor and a stray version, and ignores URLs', () => {
      const { lib, withFloor } = samplePackages();
      const floor = floorOf(withFloor.node ?? '');
      if (floor === undefined) throw new Error('sampled package lost its floor');
      const scope = lib.name.split('/')[0];
      const c = readStageClaims(page);
      const good = [
        `\`${lib.name}@${lib.version}\` lives in packages/${lib.dir}; see https://example.com/v/9.9.9.`,
        `${withFloor.name} needs Node.js ${floor.join('.')}.`,
      ].join('\n');
      expect(packageProblems(good, packages, rootNodeRange(), c.stage, c.defined)).toEqual([]);

      const bad = [
        `${scope}/no-such-package-xyz is stable.`,
        `${lib.name} ${lib.version}9`,
        `${withFloor.name} needs Node.js ${floor[0] + 1}.`,
        'released as 9.9.9',
        'see packages/no-such-dir-xyz',
      ].join('\n');
      const problems = packageProblems(bad, packages, rootNodeRange(), c.stage, c.defined);
      expect(problems).toHaveLength(5);
      expect(problems[0]).toContain('no-such-package-xyz');
      expect(problems[1]).toContain(`its package.json says ${lib.version}`);
      expect(problems[2]).toContain('engines.node');
      expect(problems[3]).toContain('names no package');
      expect(problems[4]).toContain('no-such-dir-xyz');
    });

    it("refuses a stage given to a package that is not the page's", () => {
      const { lib } = samplePackages();
      const c = readStageClaims(page);
      const md = `${lib.name} is ${otherStage()}.`;
      const problems = packageProblems(md, packages, rootNodeRange(), c.stage, c.defined);
      expect(problems).toHaveLength(1);
      expect(problems[0]).toContain('declares a stage of its own');
    });

    it('refuses a page whose Stage line, latest change or horizon disagree', () => {
      const stage = pageStage();
      const other = otherStage();
      const offered = badgeStages(headerDoc);
      const restaged = page.replace(/^(\*\*Stage:\*\*\s*)\S+/m, `$1${other}`);
      expect(stageProblems(restaged, readme, offered).join('\n')).toContain(`the Stage line ${other}`);
      const badRow = page.replace(new RegExp(`^(\\|\\s*\\d{4}-\\d{2}-\\d{2}\\s*\\|\\s*)${escapeRegExp(stage)}`, 'm'), `$1${other}`);
      expect(stageProblems(badRow, readme, offered).join('\n')).toContain('latest status change');
      const earlyHorizon = page.replace(/^(\*\*Maintenance horizon:\*\*.*?)\d{4}-\d{2}-\d{2}/m, '$11999-01-01');
      expect(stageProblems(earlyHorizon, readme, offered).join('\n')).toContain('ends before the latest status change');
      const badBadge = readme.replace(/\[!\[Status: [^\]]*\]/, `[![Status: ${other}]`);
      expect(stageProblems(page, badBadge, offered).join('\n')).toContain('README.md');
    });
  });
});
