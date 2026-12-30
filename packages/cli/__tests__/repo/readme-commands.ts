/**
 * Decides whether each `opena2a` and `npx opena2a-cli` invocation a README
 * writes, and each flag it names alone, is one the CLI built from this tree
 * has. Shared by the tests of the two READMEs: readme-commands.test.ts (the
 * root README.md) and cli-package-readme.test.ts (packages/cli/README.md, the
 * npm page of opena2a-cli).
 *
 * What is read from the README:
 *
 * 1. Each invocation in a fenced block, of any language (sample output
 *    names commands too: `opena2a protect 'my-agent'`), with its
 *    `# comment` dropped.
 * 2. Each invocation in an inline code span.
 * 3. Each flag that stands alone in a code span (`--no-open`). In its own
 *    sentence it belongs to the nearest list of commands before it (`--registry`
 *    to `detect` in "on `init`, `review` and `trust`, and on `detect` only when
 *    you pass `--registry`"), else to the nearest after it (`--no-advisories` on
 *    `init` and `review`). With no command in its own sentence, it belongs to
 *    those of the nearest earlier sentence of its paragraph that names any.
 *    With none there, it must be an option of the program itself.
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
 * A command named alone in prose (`init`, `protect`) is not asserted: without
 * a list, a misspelled one cannot be told from any other word. It only says
 * which command a flag beside it belongs to.
 *
 * Nothing is downloaded and nothing is written outside one temporary folder.
 * Every run of the CLI gets its home, its temporary directory and its working
 * directory there, an environment built from nothing, a preload that refuses
 * and records a connection to any host other than this machine, and an `npx`
 * that records what it was asked for and exits 1. Both records must be empty
 * when a suite ends. Only `--help` and the two input forms are run; with no
 * terminal the CLI prints the command a phrase matched and does not run it.
 */
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';

export const CLI_ROOT = path.resolve(__dirname, '..', '..');
export const CLI_PATH = path.join(CLI_ROOT, 'dist', 'index.js');
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;
export const RUN_TIMEOUT = 60_000;

// ---------------------------------------------------------------------------
// The program names, from the package
// ---------------------------------------------------------------------------

export const PACKAGE = JSON.parse(fs.readFileSync(path.join(CLI_ROOT, 'package.json'), 'utf-8')) as {
  name: string;
  bin: Record<string, string>;
};
/** The command a global install gives: `opena2a`. */
export const BIN_NAMES = Object.keys(PACKAGE.bin);

const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Where an invocation starts: `npx <package>` or a bin name, as a word of its
 * own. Not inside a path, a URL, a package name or another word:
 * `~/.opena2a/shield`, `opena2a.org`, `opena2a-org/tap/opena2a`,
 * `npm install -g opena2a-cli`.
 */
export const LAUNCHER = new RegExp(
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

export interface Invocation {
  /** The README it is written in, as a failure names it: `README.md`. */
  file: string;
  /** 1-based line of the README. */
  line: number;
  where: 'fenced block' | 'code span';
  /** The invocation as the README writes it, comment dropped. */
  text: string;
  /** The words after the program name, up to a bare `--`. */
  args: Token[];
}

interface NamedWord {
  word: string;
  sentence: number;
  /** The run of code spans joined by commas, `and` and `or` it is part of. */
  list: number;
}

export interface FlagMention {
  file: string;
  line: number;
  flag: string;
  /** The single-word code spans before it in its paragraph. */
  earlier: NamedWord[];
  /** The single-word code spans after it in its own sentence. */
  later: NamedWord[];
  sentence: number;
}

export const FENCE = /^\s*(?:`{3}|~{3})/;
/** A flag that stands alone in a code span. */
const BARE_FLAG = /^--[a-z][a-z0-9-]*$/;
const BARE_WORD = /^[a-z][a-z0-9-]*$/;
/** What stands between two code spans of one list: `a`, `b`, and `c`. */
const LIST_SEPARATOR = /^\s*(?:,|,?\s*(?:and|or)|\/)\s*$/;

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
function invocationsOf(text: string, file: string, line: number, where: Invocation['where']): Invocation[] {
  const out: Invocation[] = [];
  // One command per side of a shell operator.
  for (const part of text.split(/\s(?:&&|\|\||\||;)\s/)) {
    const match = LAUNCHER.exec(part);
    if (!match) continue;
    const written = part.slice(match.index).trim();
    const tokens = tokenize(part.slice(match.index + match[0].length));
    const end = tokens.findIndex((t) => !t.quoted && t.text === '--');
    out.push({ file, line, where, text: written, args: end === -1 ? tokens : tokens.slice(0, end) });
  }
  return out;
}

/** What a README names; `file` is how a failure names that README. */
export function readMarkdown(markdown: string, file: string): { invocations: Invocation[]; flags: FlagMention[] } {
  const invocations: Invocation[] = [];
  const flags: FlagMention[] = [];
  let inFence = false;
  // The paragraph being read: its single-word spans and flags so far, and the
  // sentence and list counts.
  let earlier: NamedWord[] = [];
  let mentions: FlagMention[] = [];
  let sentence = 0;
  let list = 0;
  const endParagraph = () => {
    earlier = [];
    mentions = [];
    sentence = 0;
    list = 0;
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
      invocations.push(...invocationsOf(hash === -1 ? raw : raw.slice(0, hash), file, line, 'fenced block'));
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
        if (!LIST_SEPARATOR.test(piece)) list++;
        continue;
      }
      const span = piece.slice(1, -1).trim();
      if (BARE_FLAG.test(span)) {
        const mention: FlagMention = { file, line, flag: span, earlier: [...earlier], later: [], sentence };
        mentions.push(mention);
        flags.push(mention);
      } else if (BARE_WORD.test(span) && !LAUNCHER.test(span)) {
        const named = { word: span, sentence, list };
        earlier.push(named);
        for (const mention of mentions) if (mention.sentence === sentence) mention.later.push(named);
      }
      invocations.push(...invocationsOf(span, file, line, 'code span'));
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
export const logPath = (name: string): string => path.join(base, `${name}.log`);
export const logLines = (name: string): string[] =>
  fs.existsSync(logPath(name)) ? fs.readFileSync(logPath(name), 'utf-8').split('\n').filter(Boolean) : [];

/**
 * The one temporary folder everything here is written under, made on first
 * use, and the working directory and environment every run gets.
 */
export function sandbox(): { cwd: string; env: NodeJS.ProcessEnv } {
  if (base) return { cwd, env };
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
  return { cwd, env };
}

/** Removes that folder; each suite calls it when its last run has ended. */
export function removeSandbox(): void {
  if (base) fs.rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
}

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCli(args: string[]): Run {
  const { cwd, env } = sandbox();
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
export function help(words: string[]): HelpPage {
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

export const isPlaceholder = (t: Token): boolean => /^[<[].*[>\]]$/.test(t.text);
export const isFlag = (t: Token): boolean => !t.quoted && /^-{1,2}[A-Za-z]/.test(t.text);

/** The names the Usage line gives the words after the command, in order: `subcommand`, `args...`, `directory`. */
export function operandNames(page: HelpPage): string[] {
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
export function resolveOperand(command: string, word: string, where: string, problems: string[]): HelpPage | null {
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
export function problemsOf(inv: Invocation): string[] {
  const where = `${inv.file} line ${inv.line}: \`${inv.text}\``;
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

/**
 * The commands a flag standing alone belongs to: in its own sentence the
 * nearest list of commands before it, else the nearest after it; else every
 * command of the nearest earlier sentence that names any.
 */
function commandsOf(mention: FlagMention): string[] {
  const root = help([]);
  const isCommand = (named: NamedWord): boolean => root.commands.has(named.word);
  const words = (named: NamedWord[]): string[] => [...new Set(named.map((n) => n.word))];
  const earlier = mention.earlier.filter(isCommand);
  const before = earlier.filter((n) => n.sentence === mention.sentence);
  if (before.length > 0) return words(before.filter((n) => n.list === before[before.length - 1].list));
  const after = mention.later.filter(isCommand);
  if (after.length > 0) return words(after.filter((n) => n.list === after[0].list));
  return words(earlier.filter((n) => n.sentence === earlier[earlier.length - 1].sentence));
}

export function problemsOfFlag(mention: FlagMention): string[] {
  const root = help([]);
  const where = `${mention.file} line ${mention.line}: \`${mention.flag}\``;
  const commands = commandsOf(mention);
  if (commands.length === 0) {
    return root.flags.has(mention.flag)
      ? []
      : [`${where}: no command is named with it, and the CLI has no flag \`${mention.flag}\` in \`${root.asked}\``];
  }
  return commands
    .filter((command) => !help([command]).flags.has(mention.flag) && !root.flags.has(mention.flag))
    .map((command) => `${where}: the CLI has no flag \`${mention.flag}\` for \`opena2a ${command}\`: it is in neither \`${help([command]).asked}\` nor \`${root.asked}\``);
}
