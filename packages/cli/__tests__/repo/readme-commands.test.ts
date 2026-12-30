/**
 * Every `opena2a` and `npx opena2a-cli` invocation the root README.md writes
 * is one the CLI built from this tree has: its command, its subcommand and
 * every flag written with it.
 *
 * What is read from the README:
 *
 * 1. Each invocation in a fenced block, of any language (the sample output
 *    under Quick start prints `opena2a protect 'my-agent'`), with its
 *    `# comment` dropped.
 * 2. Each invocation in an inline code span.
 * 3. Each flag that stands alone in a code span (`--no-open`). It belongs to
 *    the commands named by code spans in the nearest sentence of its paragraph
 *    that names any, the flag's own sentence first: `--no-open` to `review`,
 *    `--no-advisories` to `init` and to `review`. With no command named before
 *    it, it must be an option of the program itself.
 *
 * What it is compared with: the help the built CLI prints. This file holds no
 * list of commands, subcommands or flags.
 *
 * - The program names come from packages/cli/package.json: a key of `bin`,
 *   and `npx` followed by the package name.
 * - A command is a row of the Commands section of `opena2a --help`.
 * - A flag is a row of the Options section of the command's own `--help`, of
 *   its subcommand's, or of `opena2a --help` (the program's options are taken
 *   after a command too).
 * - What the word after a command is, is read from the Usage line of the
 *   command's help. A row of its own Commands section is a subcommand
 *   (`benchmark run`). `[subcommand]`: `opena2a <command> <word> --help` must
 *   exit 0, and the options it lists count for the invocation. `[action]`:
 *   the word must be one of the alternatives the description lists
 *   (`on | off | status`). `[args...]` is a command that hands its arguments
 *   to another tool and prints that tool's help: the word must start one of
 *   the `opena2a <command> <word>` usage lines, and a flag must be written on
 *   one. Any other name (`[directory]`, `[target]`, `[package]`) is an
 *   argument, and so is every later word, `<placeholder>` and quoted string:
 *   `my-agent`, `<target>`, `<pkg>`, `KEY`, `X`. Nothing after a bare `--` is
 *   read: it is the reader's own command.
 * - An invocation whose first word is not a command is input for the CLI to
 *   interpret: the quoted `"~keyword"` search and the natural-language
 *   phrase. It is run with the built CLI, and must exit 0 and answer with at
 *   least one command, each of which the CLI has. A misspelled command ends
 *   here too, and the CLI's `unknown command` answer is the failure.
 *
 * A failure names the README line, the invocation and the command or flag
 * the CLI does not have.
 *
 * Not covered here, because another test already holds it:
 *
 * - readme-walk.test.ts and readme-walk-commands.test.ts (the two commands a
 *   walk of opena2a-cli 0.10.13 failed at) run `npx opena2a-cli review
 *   my-agent` and `opena2a find hardcoded credentials` as packages/cli/README.md
 *   writes them and hold their exit codes and output. This file runs no
 *   `review`, and asks of the phrase only that the CLI takes it.
 * - natural/docs-nl-examples.test.ts resolves the root README's phrase to the
 *   credential scan with the matcher, in process; which command the phrase
 *   becomes is left to it.
 * - docs/secrets-subcommands.test.ts looks every `opena2a secrets` subcommand
 *   of the README and docs/commands.md up in the engine's help module. This
 *   file reads the same usage lines from the built CLI to find the flag
 *   written with the subcommand (`--only`), which that file does not check.
 * - readme-shape.test.ts ties `npx opena2a-cli init my-agent` to its capture,
 *   docs-invocation-code-span.test.ts and docs-npx-explicit-target.test.ts
 *   hold where an `npx opena2a-cli` invocation sits and that it names its
 *   target, and readme-claims-ledger.test.ts keeps the ledger of the README's
 *   claims. None of them asks whether the CLI has the command or the flag.
 *
 * A command named alone in prose (`init`, `protect`) is not asserted: without
 * a list, a misspelled one cannot be told from any other word. It only says
 * which command a flag beside it belongs to.
 *
 * Nothing is downloaded and nothing is written outside one temporary folder.
 * Every run of the CLI gets its home, its temporary directory and its working
 * directory there, an environment built from nothing, a preload that refuses
 * and records a connection to any host other than this machine, and an `npx`
 * that records what it was asked for and exits 1. Both records must be empty
 * when the suite ends. Only `--help` and the two input forms are run; with no
 * terminal the CLI prints the command a phrase matched and does not run it.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(CLI_ROOT, '..', '..');
const CLI_PATH = path.join(CLI_ROOT, 'dist', 'index.js');
const README = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf-8');
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;
const RUN_TIMEOUT = 60_000;
const TEST_TIMEOUT = 120_000;

// ---------------------------------------------------------------------------
// The program names, from the package
// ---------------------------------------------------------------------------

const PACKAGE = JSON.parse(fs.readFileSync(path.join(CLI_ROOT, 'package.json'), 'utf-8')) as {
  name: string;
  bin: Record<string, string>;
};
/** The command a global install gives: `opena2a`. */
const BIN_NAMES = Object.keys(PACKAGE.bin);

const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Where an invocation starts: `npx <package>` or a bin name, as a word of its
 * own. Not inside a path, a URL, a package name or another word:
 * `~/.opena2a/shield`, `opena2a.org`, `opena2a-org/tap/opena2a`,
 * `npm install -g opena2a-cli`.
 */
const LAUNCHER = new RegExp(
  `(?<![\\w./@~-])(?:npx\\s+(?:(?:-y|--yes)\\s+)?${escapeRegExp(PACKAGE.name)}|(?:${BIN_NAMES.map(escapeRegExp).join('|')}))(?![\\w./@-])`,
);

// ---------------------------------------------------------------------------
// Reading the README
// ---------------------------------------------------------------------------

interface Token {
  text: string;
  /** Written inside quotes: one argument, whatever it holds. */
  quoted: boolean;
}

interface Invocation {
  /** 1-based line of the README. */
  line: number;
  where: 'fenced block' | 'code span';
  /** The invocation as the README writes it, comment dropped. */
  text: string;
  /** The words after the program name, up to a bare `--`. */
  args: Token[];
}

interface FlagMention {
  line: number;
  flag: string;
  /** The single-word code spans before it in its paragraph, with the sentence each is in. */
  earlier: Array<{ word: string; sentence: number }>;
  sentence: number;
}

const FENCE = /^\s*(?:`{3}|~{3})/;
/** A flag that stands alone in a code span. */
const BARE_FLAG = /^--[a-z][a-z0-9-]*$/;
const BARE_WORD = /^[a-z][a-z0-9-]*$/;

/** Splits the way a shell does for words and quotes; a quote may sit inside a word. */
function tokenize(text: string): Token[] {
  const out: Token[] = [];
  let current = '';
  let quoted = false;
  let open: string | null = null;
  let started = false;
  for (const ch of text) {
    if (open) {
      if (ch === open) open = null;
      else current += ch;
    } else if (ch === '"' || ch === "'") {
      open = ch;
      quoted = true;
      started = true;
    } else if (/\s/.test(ch)) {
      if (started) out.push({ text: current, quoted });
      current = '';
      quoted = false;
      started = false;
    } else {
      current += ch;
      started = true;
    }
  }
  if (started) out.push({ text: current, quoted });
  return out;
}

/** The invocations of one piece of text: a fenced line or the content of a code span. */
function invocationsOf(text: string, line: number, where: Invocation['where']): Invocation[] {
  const out: Invocation[] = [];
  // One command per side of a shell operator.
  for (const part of text.split(/\s(?:&&|\|\||\||;)\s/)) {
    const match = LAUNCHER.exec(part);
    if (!match) continue;
    const written = part.slice(match.index).trim();
    const tokens = tokenize(part.slice(match.index + match[0].length));
    const end = tokens.findIndex((t) => !t.quoted && t.text === '--');
    out.push({ line, where, text: written, args: end === -1 ? tokens : tokens.slice(0, end) });
  }
  return out;
}

function readMarkdown(markdown: string): { invocations: Invocation[]; flags: FlagMention[] } {
  const invocations: Invocation[] = [];
  const flags: FlagMention[] = [];
  let inFence = false;
  // The paragraph being read: its single-word spans so far, and the sentence count.
  let earlier: FlagMention['earlier'] = [];
  let sentence = 0;
  const endParagraph = () => {
    earlier = [];
    sentence = 0;
  };

  markdown.split('\n').forEach((raw, index) => {
    const line = index + 1;
    if (FENCE.test(raw)) {
      inFence = !inFence;
      endParagraph();
      return;
    }
    if (inFence) {
      const hash = raw.search(/(^|\s)#(\s|$)/);
      invocations.push(...invocationsOf(hash === -1 ? raw : raw.slice(0, hash), line, 'fenced block'));
      return;
    }
    // A blank line, a heading or a list item starts a new paragraph.
    if (raw.trim() === '' || /^\s*(#{1,6}\s|[-*+]\s|\d+\.\s)/.test(raw)) endParagraph();

    // Prose and code spans in turn. A sentence ends in prose only: the `?` in
    // a span such as `GET /path?since=...` ends none.
    const pieces = raw.split(/(`[^`]+`)/);
    for (const piece of pieces) {
      if (!/^`[^`]+`$/.test(piece)) {
        sentence += (piece.match(/[.!?](?=\s|$)/g) ?? []).length;
        continue;
      }
      const span = piece.slice(1, -1).trim();
      if (BARE_FLAG.test(span)) flags.push({ line, flag: span, earlier: [...earlier], sentence });
      else if (BARE_WORD.test(span) && !LAUNCHER.test(span)) earlier.push({ word: span, sentence });
      invocations.push(...invocationsOf(span, line, 'code span'));
    }
  });
  return { invocations, flags };
}

// ---------------------------------------------------------------------------
// Asking the built CLI
// ---------------------------------------------------------------------------

/** Refuses, before any lookup, a connection to a host that is not this machine, and records the host. */
const OFFLINE_PRELOAD = `
const net = require('node:net');
const fs = require('node:fs');
const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  if (typeof first === 'string') return connect.apply(this, args); // a local socket path
  const options = typeof first === 'object' && first !== null
    ? first
    : { port: first, host: typeof args[1] === 'string' ? args[1] : undefined };
  const host = options.host || 'localhost';
  if (options.path !== undefined || LOOPBACK.has(host)) return connect.apply(this, args);
  fs.appendFileSync(process.env.README_COMMANDS_REFUSED, host + '\\n');
  const error = Object.assign(new Error('connect ENETUNREACH ' + host + ' (this test runs offline)'), { code: 'ENETUNREACH' });
  process.nextTick(() => this.destroy(error));
  return this;
};
`;

let base = '';
let cwd = '';
let env: NodeJS.ProcessEnv = {};
const logPath = (name: string): string => path.join(base, `${name}.log`);
const logLines = (name: string): string[] =>
  fs.existsSync(logPath(name)) ? fs.readFileSync(logPath(name), 'utf-8').split('\n').filter(Boolean) : [];

/** The one temporary folder everything here is written under; made on first use. */
function sandbox(): void {
  if (base) return;
  base = fs.mkdtempSync(path.join(tmpdir(), 'readme-commands-'));
  const dir = (name: string): string => {
    const full = path.join(base, name);
    fs.mkdirSync(full);
    return full;
  };
  cwd = dir('cwd');
  const bin = dir('bin');
  const home = dir('home');
  // Stand-ins: `npx` records what it was asked to run and exits 1, so no
  // package is fetched; the two that would open a browser do nothing.
  fs.writeFileSync(path.join(bin, 'npx'), `#!/bin/sh\necho "$*" >> '${logPath('npx')}'\nexit 1\n`, { mode: 0o755 });
  for (const name of ['open', 'xdg-open']) {
    fs.writeFileSync(path.join(bin, name), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  }
  const preload = path.join(base, 'offline.cjs');
  fs.writeFileSync(preload, OFFLINE_PRELOAD);
  // Built from nothing, so no setting of the machine running the suite (CI,
  // a proxy, a token) reaches the CLI.
  env = {
    PATH: [bin, path.dirname(process.execPath), '/usr/bin', '/bin', '/usr/sbin', '/sbin'].join(':'),
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    OPENA2A_HOME: dir('opena2a-home'),
    TMPDIR: dir('tmp'),
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    NODE_OPTIONS: `--require ${JSON.stringify(preload)}`,
    README_COMMANDS_REFUSED: logPath('refused'),
  };
}

afterAll(() => {
  if (base) fs.rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCli(args: string[]): Run {
  sandbox();
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], { cwd, env, encoding: 'utf8', timeout: RUN_TIMEOUT });
  return {
    status: res.status,
    stdout: (res.stdout ?? '').replace(STRIP_ANSI, ''),
    stderr: (res.stderr ?? '').replace(STRIP_ANSI, ''),
  };
}

/** The first line a run printed: its error when it has one. */
function firstLine(run: Run): string {
  return `${run.stderr}\n${run.stdout}`.split('\n').find((l) => l.trim() !== '')?.trim() ?? '(it printed nothing)';
}

interface HelpPage {
  /** What was asked: `opena2a identity create --help`. */
  asked: string;
  status: number | null;
  text: string;
  run: Run;
  /** The words of the Usage line after `opena2a`. */
  usage: string[];
  /** The lines between the Usage line and the first section, as one line. */
  description: string;
  /** Each flag of the Options section, and whether it is declared with a `<value>`. */
  flags: Map<string, boolean>;
  /** Each name and alias of the Commands section. */
  commands: Set<string>;
}

/** The rows of a help section: the lines indented by two columns under `Name:`, up to the description. */
function sectionTerms(lines: string[], name: string): string[] {
  const out: string[] = [];
  let inside = false;
  for (const l of lines) {
    if (/^\S/.test(l)) {
      inside = l.trim() === `${name}:`;
      continue;
    }
    const row = /^ {2}(\S.*?)(?: {2,}\S.*)?$/.exec(l);
    if (inside && row) out.push(row[1]);
  }
  return out;
}

const FLAG_IN_TEXT = /(?<![\w-])--?[A-Za-z][\w-]*/g;

function parseHelp(asked: string, run: Run): HelpPage {
  const text = `${run.stdout}\n${run.stderr}`;
  const lines = text.split('\n');
  const usageAt = lines.findIndex((l) => /^Usage: /.test(l));
  const usage = usageAt === -1 ? [] : lines[usageAt].replace(/^Usage:\s+\S+\s*/, '').split(/\s+/).filter(Boolean);
  const description: string[] = [];
  for (let i = usageAt + 1; usageAt !== -1 && i < lines.length; i++) {
    if (/^[A-Z][^:]*:$/.test(lines[i])) break;
    description.push(lines[i].trim());
  }
  const flags = new Map<string, boolean>();
  for (const term of sectionTerms(lines, 'Options')) {
    for (const flag of term.match(FLAG_IN_TEXT) ?? []) flags.set(flag, /<[^>]+>/.test(term));
  }
  const commands = new Set<string>();
  for (const term of sectionTerms(lines, 'Commands')) {
    for (const name of term.split(/\s+/)[0].split('|')) commands.add(name);
  }
  return { asked, status: run.status, text, run, usage, description: description.join(' '), flags, commands };
}

const pages = new Map<string, HelpPage>();

/** `opena2a <words> --help`, asked once. */
function help(words: string[]): HelpPage {
  const key = words.join(' ');
  let page = pages.get(key);
  if (!page) {
    page = parseHelp(['opena2a', ...words, '--help'].join(' '), runCli([...words, '--help']));
    pages.set(key, page);
  }
  return page;
}

// ---------------------------------------------------------------------------
// Checking an invocation
// ---------------------------------------------------------------------------

const isPlaceholder = (t: Token): boolean => /^[<[].*[>\]]$/.test(t.text);
const isFlag = (t: Token): boolean => !t.quoted && /^-{1,2}[A-Za-z]/.test(t.text);

/** The names the Usage line gives the words after the command, in order: `subcommand`, `args...`, `directory`. */
function operandNames(page: HelpPage): string[] {
  return page.usage
    .filter((word) => /^[<[].*[>\]]$/.test(word))
    .map((word) => word.slice(1, -1))
    .filter((name) => name !== 'options' && name !== 'command');
}

/**
 * What the word after `command` is, from the command's help. Returns the page
 * whose flags count for the invocation when the word is a subcommand, and
 * adds to `problems` when the CLI does not have it.
 */
function resolveOperand(command: string, word: string, where: string, problems: string[]): HelpPage | null {
  const page = help([command]);
  if (page.commands.has(word)) return help([command, word]);

  const first = operandNames(page)[0];
  if (first === 'subcommand') {
    const sub = help([command, word]);
    if (sub.status === 0) return sub;
    problems.push(`${where}: the CLI has no subcommand \`${command} ${word}\`: \`${sub.asked}\` exited ${sub.status} with "${firstLine(sub.run)}"`);
    return null;
  }
  if (first === 'action') {
    const listed = [...page.description.matchAll(/[\w-]+(?:\s*\|\s*[\w-]+)+/g)].flatMap((m) => m[0].split(/\s*\|\s*/));
    if (listed.length === 0) {
      problems.push(`${where}: this test cannot tell whether the CLI has \`${command} ${word}\`: \`${page.asked}\` lists no actions`);
    } else if (!listed.includes(word)) {
      problems.push(`${where}: the CLI has no \`${command} ${word}\`: \`${page.asked}\` names ${listed.join(' | ')}`);
    }
    return null;
  }
  if (first === 'args...') {
    // The command hands its words to another tool, whose help it prints: the
    // usage lines there are written `opena2a <command> <word> ...`.
    const prefix = `opena2a ${command} `;
    const usageLines = page.text.split('\n').map((l) => l.trim()).filter((l) => l.startsWith(prefix));
    if (usageLines.length === 0) {
      problems.push(`${where}: this test cannot tell whether the CLI has \`${command} ${word}\`: \`${page.asked}\` prints no \`${prefix.trim()} ...\` usage line`);
      return null;
    }
    const own = usageLines.filter((l) => l.slice(prefix.length).split(/\s+/)[0] === word);
    if (own.length === 0) {
      problems.push(`${where}: the CLI has no subcommand \`${command} ${word}\`: no usage line of \`${page.asked}\` starts with \`${prefix}${word}\``);
      return null;
    }
    const flags = new Map<string, boolean>();
    for (const l of own) for (const flag of l.match(FLAG_IN_TEXT) ?? []) flags.set(flag, false);
    return { ...page, asked: `the \`${prefix}${word}\` usage lines of \`${page.asked}\``, flags, commands: new Set() };
  }
  // `[directory]`, `[target]`, `[package]`: an argument.
  return null;
}

/** An invocation whose first word is no command: a search, a phrase, or a misspelled command. */
function checkInput(inv: Invocation, where: string): string[] {
  const first = inv.args[0];
  const run = runCli(inv.args.map((t) => t.text));
  if (run.status !== 0) {
    return [`${where}: the CLI has no command \`${first.text}\` and does not take these words as a search or a phrase: it exited ${run.status} with "${firstLine(run)}"`];
  }
  const root = help([]);
  const answered = [...run.stdout.matchAll(/\bopena2a ([a-z][\w-]*)/g)].map((m) => m[1]);
  if (answered.length === 0) {
    return [`${where}: the CLI took \`${first.text}\` as input and answered with no command: "${firstLine(run)}"`];
  }
  return [...new Set(answered)]
    .filter((name) => !root.commands.has(name))
    .map((name) => `${where}: the CLI answered with \`opena2a ${name}\`, a command it does not have`);
}

/** Everything the CLI does not have of one invocation; empty when it has it all. */
function problemsOf(inv: Invocation): string[] {
  const where = `README.md line ${inv.line}: \`${inv.text}\``;
  const args = inv.args;
  // The program name alone starts the guided mode: no command, no flag.
  if (args.length === 0) return [];
  const root = help([]);
  if (root.status !== 0 || root.commands.size === 0) {
    return [`${where}: \`${root.asked}\` exited ${root.status} and lists ${root.commands.size} commands`];
  }

  const problems: string[] = [];
  const known: HelpPage[] = [root];
  const flags: string[] = [];
  let command: string | null = null;
  let operandSeen = false;
  const path_: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (isFlag(token)) {
      const name = token.text.split('=')[0];
      flags.push(name);
      // `--name X`: X is the flag's value where a page declares one.
      const takesValue = known.some((page) => page.flags.get(name) === true);
      if (takesValue && !token.text.includes('=') && i + 1 < args.length && !isFlag(args[i + 1])) i++;
      continue;
    }
    if (command === null) {
      // `opena2a <command>`: nothing is named.
      if (isPlaceholder(token)) return problems;
      if (token.quoted || !root.commands.has(token.text)) {
        // A flag or a placeholder is no part of a phrase or a search.
        if (args.some((t) => isFlag(t) || isPlaceholder(t))) {
          return [`${where}: the CLI has no command \`${token.text}\`: it is not in the Commands of \`${root.asked}\``];
        }
        return checkInput(inv, where);
      }
      command = token.text;
      path_.push(command);
      const page = help([command]);
      if (page.status !== 0) {
        problems.push(`${where}: \`${page.asked}\` exited ${page.status} with "${firstLine(page.run)}"`);
      }
      known.push(page);
      continue;
    }
    if (!operandSeen) {
      operandSeen = true;
      if (token.quoted || isPlaceholder(token)) continue;
      const sub = resolveOperand(command, token.text, where, problems);
      if (sub) {
        known.push(sub);
        path_.push(token.text);
      }
    }
  }

  for (const flag of flags) {
    if (known.some((page) => page.flags.has(flag))) continue;
    const of = path_.length === 0 ? 'opena2a' : `opena2a ${path_.join(' ')}`;
    problems.push(`${where}: the CLI has no flag \`${flag}\` for \`${of}\`: it is in none of ${known.map((p) => `\`${p.asked}\``).join(', ')}`);
  }
  return problems;
}

/** The commands a flag standing alone belongs to: those named in the nearest sentence that names any. */
function commandsOf(mention: FlagMention): string[] {
  const root = help([]);
  const named = mention.earlier.filter((e) => root.commands.has(e.word));
  if (named.length === 0) return [];
  const nearest = Math.max(...named.map((e) => e.sentence));
  return [...new Set(named.filter((e) => e.sentence === nearest).map((e) => e.word))];
}

function problemsOfFlag(mention: FlagMention): string[] {
  const root = help([]);
  const where = `README.md line ${mention.line}: \`${mention.flag}\``;
  const commands = commandsOf(mention);
  if (commands.length === 0) {
    return root.flags.has(mention.flag)
      ? []
      : [`${where}: no command is named before it, and the CLI has no flag \`${mention.flag}\` in \`${root.asked}\``];
  }
  return commands
    .filter((command) => !help([command]).flags.has(mention.flag) && !root.flags.has(mention.flag))
    .map((command) => `${where}: the CLI has no flag \`${mention.flag}\` for \`opena2a ${command}\`: it is in neither \`${help([command]).asked}\` nor \`${root.asked}\``);
}

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

const { invocations: INVOCATIONS, flags: FLAGS } = readMarkdown(README);

/** The README with one line replaced: for showing that a wrong line is caught. */
function readmeWith(line: number, change: (text: string) => string): string {
  const lines = README.split('\n');
  lines[line - 1] = change(lines[line - 1]);
  return lines.join('\n');
}

describe('what this suite reads and asks', () => {
  beforeAll(() => {
    sandbox();
  });

  it('dist/index.js exists: run `npm run build` first', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it('the package gives the program names the README uses', () => {
    expect(BIN_NAMES.length).toBeGreaterThan(0);
    expect(PACKAGE.bin[BIN_NAMES[0]]).toBe(path.relative(CLI_ROOT, CLI_PATH));
    expect(LAUNCHER.test(BIN_NAMES[0])).toBe(true);
    expect(LAUNCHER.test(`npx ${PACKAGE.name}`)).toBe(true);
    // The package name alone installs the CLI; it does not start it.
    expect(LAUNCHER.test(`npm install -g ${PACKAGE.name}`)).toBe(false);
  });

  it('the README has invocations in fenced blocks and in code spans, and flags that stand alone', () => {
    expect(INVOCATIONS.filter((inv) => inv.where === 'fenced block' && inv.args.length > 0).length).toBeGreaterThan(0);
    expect(INVOCATIONS.filter((inv) => inv.where === 'code span' && inv.args.length > 0).length).toBeGreaterThan(0);
    expect(FLAGS.length).toBeGreaterThan(0);
    // Every fence that opens is closed, so no prose is read as a block.
    expect(README.split('\n').filter((l) => FENCE.test(l)).length % 2).toBe(0);
  });

  it('`opena2a --help` lists the commands and the options of the program', () => {
    const root = help([]);
    expect(root.status, root.text).toBe(0);
    expect(root.commands.size).toBeGreaterThan(0);
    expect(root.flags.size).toBeGreaterThan(0);
    expect(root.flags.has('--help')).toBe(true);
  }, TEST_TIMEOUT);

  it('refuses a connection to another host and records it', () => {
    // 192.0.2.1 is an address reserved for documentation; nothing is sent to it.
    const script =
      "require('node:net').connect(443, '192.0.2.1').on('error', (e) => { console.log(e.code); })" +
      ".on('connect', () => { console.log('connected'); process.exit(0); });";
    const res = spawnSync(process.execPath, ['-e', script], { cwd, env, encoding: 'utf8', timeout: RUN_TIMEOUT });
    expect(res.stdout.trim()).toBe('ENETUNREACH');
    expect(logLines('refused')).toEqual(['192.0.2.1']);
    fs.rmSync(logPath('refused'));
  }, TEST_TIMEOUT);
});

describe('every invocation in README.md is one the CLI has', () => {
  for (const inv of INVOCATIONS) {
    if (inv.args.length === 0) continue;
    it(`line ${inv.line}, ${inv.where}: ${inv.text}`, () => {
      expect(problemsOf(inv)).toEqual([]);
    }, TEST_TIMEOUT);
  }
});

describe('every flag README.md names alone is a flag of the command it is written about', () => {
  for (const mention of FLAGS) {
    it(`line ${mention.line}: ${mention.flag}`, () => {
      expect(problemsOfFlag(mention)).toEqual([]);
    }, TEST_TIMEOUT);
  }
});

describe('a README line the CLI does not have fails, naming the line and what is missing', () => {
  /** The invocations that name a command of the CLI, one per command. */
  function commandInvocations(): Invocation[] {
    const root = help([]);
    const seen = new Set<string>();
    return INVOCATIONS.filter((inv) => {
      const first = inv.args[0];
      if (!first || first.quoted || !root.commands.has(first.text) || seen.has(first.text)) return false;
      seen.add(first.text);
      return true;
    });
  }
  const NO_SUCH_FLAG = '--no-such-flag-zz';
  /** The invocation's text with its command word, the first word after the program name, rewritten. */
  function afterCommand(inv: Invocation, rewrite: (command: string) => string): string {
    const command = inv.args[0].text;
    const start = LAUNCHER.exec(inv.text)![0].length;
    return inv.text.slice(0, start) + inv.text.slice(start).replace(command, rewrite(command));
  }

  it('a flag the CLI does not have, written after each command', () => {
    const targets = commandInvocations();
    expect(targets.length).toBeGreaterThan(0);
    for (const inv of targets) {
      const changed = readMarkdown(readmeWith(inv.line, (text) => text.replace(inv.text, afterCommand(inv, (command) => `${command} ${NO_SUCH_FLAG}`))));
      const found = changed.invocations.filter((c) => c.line === inv.line).flatMap(problemsOf);
      expect(found.some((p) => p.includes(`README.md line ${inv.line}:`) && p.includes(`no flag \`${NO_SUCH_FLAG}\``)), `${inv.text}\n${found.join('\n')}`).toBe(true);
    }
  }, TEST_TIMEOUT);

  it('a command the CLI does not have, in place of each command', () => {
    for (const inv of commandInvocations()) {
      const command = inv.args[0].text;
      const wrong = `${command}zz`;
      const changed = readMarkdown(readmeWith(inv.line, (text) => text.replace(inv.text, afterCommand(inv, () => wrong))));
      const found = changed.invocations.filter((c) => c.line === inv.line).flatMap(problemsOf);
      expect(found.some((p) => p.includes(`README.md line ${inv.line}:`) && p.includes(`no command \`${wrong}\``)), `${inv.text}\n${found.join('\n')}`).toBe(true);
    }
  }, TEST_TIMEOUT);

  it('a subcommand or action the CLI does not have, in place of each one', () => {
    const root = help([]);
    let changed = 0;
    for (const inv of INVOCATIONS) {
      const [first, second] = inv.args;
      if (!first || first.quoted || !root.commands.has(first.text)) continue;
      if (!second || isFlag(second) || second.quoted || isPlaceholder(second)) continue;
      // The second word is a subcommand or an action when the command's help says so.
      const page = help([first.text]);
      if (!page.commands.has(second.text) && !['subcommand', 'action', 'args...'].includes(operandNames(page)[0])) continue;
      const wrong = `${second.text}zz`;
      const found: string[] = [];
      resolveOperand(first.text, wrong, `README.md line ${inv.line}`, found);
      expect(found.some((p) => p.includes(`README.md line ${inv.line}`) && p.includes(`\`${first.text} ${wrong}\``)), `${inv.text}\n${found.join('\n')}`).toBe(true);
      changed++;
    }
    expect(changed).toBeGreaterThan(0);
  }, TEST_TIMEOUT);

  it('a flag that stands alone and that its command does not have', () => {
    for (const mention of FLAGS) {
      const found = problemsOfFlag({ ...mention, flag: NO_SUCH_FLAG });
      expect(found.length, `line ${mention.line}`).toBeGreaterThan(0);
      for (const p of found) {
        expect(p).toContain(`README.md line ${mention.line}:`);
        expect(p).toContain(`no flag \`${NO_SUCH_FLAG}\``);
      }
    }
  }, TEST_TIMEOUT);
});

describe('no run left this machine or fetched a package', () => {
  it('no connection to another host was tried, and `npx` was asked for nothing', () => {
    // Every run above has ended by now: the suites of a file run in order.
    expect(logLines('refused')).toEqual([]);
    expect(logLines('npx')).toEqual([]);
  });
});
