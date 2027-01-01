/**
 * Every invocation of the CLI that a demo source types names a command, a
 * subcommand and flags the CLI built from this tree has.
 *
 * The demo sources are what the recorded demos are made from:
 *
 * - scripts/demo-recording.sh, scripts/demo-setup.sh and scripts/demo-short.sh,
 *   read by their paths: the suite fails if one is gone.
 * - every file under docs/vhs and docs/demos that is text, whatever it is
 *   called. A file that holds a NUL byte or is not UTF-8 (the recordings
 *   themselves) is not read; the suite names it as skipped.
 *
 * What the CLI has is taken from the CLI, never from a list written here, the
 * way use-case-pages-commands.test.ts takes it (that part of this file is a
 * copy of its way):
 *
 * - The program names come from packages/cli/package.json: a key of `bin`,
 *   `npx` followed by the package name, and the path of the `bin` file.
 * - The commands, their aliases, their arguments and their options are the
 *   commander program dist/index.js registers. It is loaded as the main module
 *   of a worker thread with commander's parse replaced by a walk of the
 *   program it was called on, so no command runs.
 * - A command whose first argument is declared as `subcommand` (`identity`,
 *   `mcp`, `guard`, ...) routes that word itself. The CLI's help says whether
 *   it has the word: `opena2a <command> <word> --help` prints `Usage: opena2a
 *   <command> <word>` for a subcommand it has. The options that help lists
 *   count for the invocation, beside the ones the command registers.
 * - A command whose first argument is declared as `action` takes one of the
 *   actions its description lists (`on | off | status`) or, where that lists
 *   none, one of the rows of the actions section of `opena2a <command> --help`
 *   (`Valid actions:`). A command whose description lists the words of its
 *   first argument by the argument's name (`demo [scenario]`: `(scenarios:
 *   aim, dvaa)`) takes one of those.
 * - A command declared with `[args...]` alone (`scan`, `secrets`, `broker`,
 *   ...) hands its words to another tool. src/adapters/registry.ts, which
 *   src/index.ts registers these commands from, says which word after it is
 *   the CLI's own: the adapter's `subcommand`, which the CLI takes off the
 *   words when it is typed (`scan secure`), and the words that start an
 *   `opena2a <command> <word>` line of the help the adapter prints itself
 *   (`broker start`). Any other bare word goes to the tool, which this test
 *   does not start: it is reported, as a subcommand the CLI does not have of
 *   its own, unless the file writes it as an argument (rule 5).
 * - A first word that is no command is asked of the functions src/index.ts
 *   itself calls (the `~search` and `?` operators, a phrase).
 *
 * How an invocation is found in a file:
 *
 * 1. How the file names the CLI. By a program name that is a word of its own
 *    (`opena2a`, `npx opena2a-cli`; not inside a path, a URL or a package
 *    name), by the path of the built CLI (`node .../packages/cli/dist/index.js`,
 *    `node_modules/.bin/opena2a`), or by a variable the file sets to one of
 *    those: `CLI=opena2a`, `CLI="${OPENA2A_CLI:-opena2a}"` (both names then
 *    stand for the CLI), a tape's `Env CLI "opena2a"`. Words the variable
 *    holds after the program (`CLI="opena2a --ci"`) belong to every
 *    invocation made through it.
 * 2. What is read of each kind of file.
 *    - A shell script (`.sh`, or a `#!` line naming a shell): every line. A
 *      comment is not typed and is not read.
 *    - A VHS tape (`.tape`): the text its `Type` commands type, joined up to
 *      the `Enter` that runs it, read as one line of shell. The tape's own
 *      comments and its other commands (`Require opena2a`) type nothing.
 *    - Any other text file: every line, with the markup tags taken off a
 *      `.html` file.
 * 3. Where on a line an invocation starts. Where a shell would start a
 *    command: at the start of the line, after an operator (`&&`, `|`, `;`,
 *    `$(`), after a word that takes a command (`eval`, `exec`, `then`, ...) or
 *    an environment assignment, and at the start of a quoted string, which is
 *    how a script hands a command to the function that types and runs it
 *    (`run_cmd "$CLI init --ci" 3`). Also after a label that ends in a colon
 *    (`echo "Next: opena2a status"`), because a viewer runs what the demo
 *    tells them to. A program name anywhere else is a mention in a sentence
 *    (`scene "What can opena2a do?"`): it is counted, not looked up.
 * 4. Where it ends: at the end of the line, at a shell operator, at a
 *    `# comment`, at a bare `--`, and where the quotes it started in close.
 * 5. Arguments. A quoted word, a placeholder, a shell variable and every word
 *    after the command and its subcommand is an argument: a directory, a
 *    package, a name. It is not looked up. So is the first word after a
 *    command that declares an argument there (`[directory]`, `[package]`,
 *    `[target]`). After a command that hands its words to another tool the
 *    first word is an argument only where it is written as one: quoted, a
 *    placeholder, or a path (`.`, `./agent`, `~/agent`, `demo/agent`). The
 *    word after a flag is its value when the CLI declares the flag with one.
 * 6. The program name alone names no command and no flag. It is read, and it
 *    does not count as an invocation found.
 *
 * A flag must be one the CLI itself defines: for the command, a command above
 * it (the program's own `--ci`, `--json`, `--format`), or the subcommand's
 * help.
 *
 * The suite names every file it read, fails when it finds no invocation, and
 * fails when a program name in a file is neither read as an invocation nor
 * counted as a mention, so it cannot pass by reading nothing. It shows on the
 * files' own lines that a command, a flag and the word after every command
 * that takes one (a subcommand, an action, a listed word, the subcommand of a
 * command that hands its words on) is reported with the file, the line and
 * what is missing when the CLI does not have it.
 *
 * Nothing is spawned, no demo script runs and nothing leaves this machine: the
 * worker threads refuse and record every child process and every connection,
 * and the record must be empty when the suite ends.
 */
import { describe, it, expect, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Worker } from 'node:worker_threads';
import { classifyInput } from '../../src/router.js';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.js';
import { matchIntent } from '../../src/natural/intent-map.js';
import { isPhraseArgument, shouldTryNaturalLanguageFallback } from '../../src/natural/known-commands.js';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(CLI_ROOT, '..', '..');
const CLI_PATH = path.join(CLI_ROOT, 'dist', 'index.js');
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;
const WORKER_TIMEOUT = 60_000;
const TEST_TIMEOUT = 120_000;

/** The scripts the task names, read by their paths. */
const SCRIPTS = ['scripts/demo-recording.sh', 'scripts/demo-setup.sh', 'scripts/demo-short.sh'];
/** The folders whose every text file is read. */
const FOLDERS = ['docs/vhs', 'docs/demos'];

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
const toPosix = (p: string): string => p.split(path.sep).join('/');

/** Rule 1: `npx [-y] <package>[@tag]` or a bin name, as a word of its own. */
const NAME_SOURCE =
  `(?<![\\w./@~-])(?:npx\\s+(?:(?:-y|--yes)\\s+)?${escapeRegExp(PACKAGE.name)}(?:@[\\w.-]+)?` +
  `|(?:${BIN_NAMES.map(escapeRegExp).join('|')}))(?![\\w./@-])`;

/** Where the CLI is on disk: the built file in this repository, and the link an install makes. */
const CLI_FILES = [
  ...Object.values(PACKAGE.bin).map((bin) => toPosix(path.relative(REPO_ROOT, path.join(CLI_ROOT, bin)))),
  ...BIN_NAMES.map((bin) => `node_modules/.bin/${bin}`),
];
const PATH_BODY = `[\\w./~\${}-]*(?:${CLI_FILES.map(escapeRegExp).join('|')})`;
/** Rule 1: the path of the CLI, with `node` before it or not, quoted or not. */
const PATH_SOURCE = `(?<![\\w./@~\${}-])(?:node\\s+)?(?:(?<q>["'])${PATH_BODY}\\k<q>|${PATH_BODY})(?![\\w./@-])`;

const isNameLauncher = (text: string): boolean => new RegExp(`^(?:${NAME_SOURCE})$`).test(text);
const isLauncher = (text: string): boolean => new RegExp(`^(?:${NAME_SOURCE}|${PATH_SOURCE})$`).test(text);

// ---------------------------------------------------------------------------
// Reading the files
// ---------------------------------------------------------------------------

interface Token {
  text: string;
  /** Written inside quotes: one argument, whatever it holds. */
  quoted: boolean;
}

interface Invocation {
  /** The file, relative to the repository root. */
  file: string;
  /** 1-based line of the file. */
  line: number;
  /** The invocation as the file writes it, up to where it ends. */
  text: string;
  /** How the file names the CLI here. */
  by: 'name' | 'path' | 'variable';
  /** The words after the program name, the words a variable holds first. */
  args: Token[];
}

/** A program name that starts no invocation, and why. */
interface Mention {
  file: string;
  line: number;
  why: 'comment' | 'sentence' | 'argument' | 'tape command';
}

/** A variable the file sets to the CLI. */
interface CliVariable {
  file: string;
  line: number;
  name: string;
}

type Kind = 'shell script' | 'VHS tape' | 'text';

interface Reading {
  file: string;
  kind: Kind;
  invocations: Invocation[];
  mentions: Mention[];
  variables: CliVariable[];
  /** The variables that stand for the CLI, and the words each holds after the program. */
  cliVariables: Map<string, Token[]>;
  /** Program names the reader came by and put in `invocations`, `mentions` or `variables`. */
  accounted: number;
  /** Program names in the file, counted without reading it. */
  written: number;
}

/** Rule 4: an unquoted word that ends the invocation. `<` alone is a redirect; `<name>` is a placeholder. */
const ENDS_INVOCATION = /^(?:\|\|?|&&?|;|\\|--|#.*|\(.*|\d?>.*|<<?)$/;

/**
 * The words after the program name, split the way a shell does: quotes group
 * and may sit inside a word, and so does `$( ... )`. Stops where rule 4 ends
 * the invocation, and says how much of `rest` it read.
 */
function readArgs(rest: string): { args: Token[]; length: number } {
  const args: Token[] = [];
  let i = 0;
  for (;;) {
    while (i < rest.length && /\s/.test(rest[i])) i++;
    if (i >= rest.length) return { args, length: rest.length };
    const start = i;
    let text = '';
    let quoted = false;
    let open: string | null = null;
    let depth = 0;
    for (; i < rest.length; i++) {
      const ch = rest[i];
      if (open !== null) {
        if (ch === open) open = null;
        else text += ch;
      } else if (depth > 0) {
        text += ch;
        if (ch === '(') depth++;
        else if (ch === ')') depth--;
      } else if (ch === '"' || ch === "'") {
        open = ch;
        quoted = true;
      } else if (ch === '$' && rest[i + 1] === '(') {
        text += '$(';
        i++;
        depth = 1;
      } else if (/\s/.test(ch)) {
        break;
      } else {
        text += ch;
      }
    }
    if (!quoted && ENDS_INVOCATION.test(text)) return { args, length: start };
    if (!quoted && text.length > 1 && text.endsWith(';')) {
      args.push({ text: text.slice(0, -1), quoted });
      return { args, length: i - 1 };
    }
    args.push({ text, quoted });
  }
}

/** The quote that is open at `index` of a line, if one is. */
function openQuoteAt(line: string, index: number): string | null {
  let open: string | null = null;
  for (const ch of line.slice(0, index)) {
    if (open !== null) {
      if (ch === open) open = null;
    } else if (ch === '"' || ch === "'") {
      open = ch;
    }
  }
  return open;
}

/** Rule 2: a line of shell without its comment, and the comment. */
function splitComment(line: string): { code: string; comment: string } {
  let open: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (open !== null) {
      if (ch === open) open = null;
    } else if (ch === '"' || ch === "'") {
      open = ch;
    } else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return { code: line.slice(0, i), comment: line.slice(i) };
    }
  }
  return { code: line, comment: '' };
}

/** Rule 3: the words of a shell line that take a command after them, and the prompts a command is shown after. */
const TAKES_A_COMMAND = new Set(['eval', 'exec', 'then', 'do', 'else', 'elif', 'if', 'while', 'until', 'time', 'sudo', 'command', 'env', 'nohup', 'xargs', '$', '>', '%']);

/** Rule 3: whether a shell would start a command at `index` of the line, or a label introduces one there. */
function startsCommand(line: string, index: number): boolean {
  const before = line.slice(0, index).replace(/\s+$/, '');
  if (before === '') return true;
  const last = before[before.length - 1];
  if ('|&;(){!`'.includes(last)) return true;
  // The quote that opens the string the program name starts.
  if (last === '"' || last === "'") return openQuoteAt(line, before.length) === last;
  const word = /(\S+)$/.exec(before)![1].replace(/^["'`(]+/, '');
  return TAKES_A_COMMAND.has(word) || /^[A-Za-z_]\w*=\S*$/.test(word) || word.endsWith(':');
}

/** The names a file's launcher may take: the program's, the CLI's path, and the file's own variables. */
function launcherSource(reading: Reading): string {
  const names = [...reading.cliVariables.keys()].map(escapeRegExp).join('|');
  const variable = names === '' ? '' : `|(?<![\\w$\\\\])(?:"\\$\\{?(?<quotedVar>${names})\\}?"|\\$\\{(?<bracedVar>${names})\\}|\\$(?<bareVar>${names})(?!\\w))`;
  return `${NAME_SOURCE}|${PATH_SOURCE}${variable}`;
}

const variableOf = (match: RegExpExecArray | RegExpMatchArray): string | undefined =>
  match.groups?.quotedVar ?? match.groups?.bracedVar ?? match.groups?.bareVar;

const countNames = (text: string): number => [...text.matchAll(new RegExp(NAME_SOURCE, 'g'))].length;

const ASSIGNMENT = /^\s*(?:(?:export|local|readonly|declare|typeset)\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)=(.*)$/;

/**
 * Rule 1: what a value makes of a variable. The words it holds after the
 * program when the value is the CLI, `null` when it is anything else. A
 * `${OTHER:-value}` whose default is the CLI makes OTHER stand for it too.
 */
function cliValue(reading: Reading, written: string, alsoNamed: string[]): Token[] | null {
  let value = written.trim();
  const quote = value[0];
  if ((quote === '"' || quote === "'") && value.endsWith(quote) && value.length > 1 && !value.slice(1, -1).includes(quote)) value = value.slice(1, -1).trim();
  const fallback = /^\$\{([A-Za-z_]\w*):?[-=](.*)\}$/.exec(value);
  if (fallback !== null) {
    const inner = cliValue(reading, fallback[2], alsoNamed);
    if (inner !== null) alsoNamed.push(fallback[1]);
    return inner;
  }
  const match = new RegExp(`^(?:${launcherSource(reading)})`).exec(value);
  if (match === null) return null;
  const rest = value.slice(match[0].length);
  if (rest !== '' && !/^\s/.test(rest)) return null;
  const { args, length } = readArgs(rest);
  // A value that goes on after the invocation (`opena2a status | tee log`) is a command line, not the CLI.
  if (length !== rest.length) return null;
  const held = variableOf(match);
  return [...(held === undefined ? [] : reading.cliVariables.get(held)!), ...args];
}

/** Reads one line of shell: an assignment that names the CLI, and the invocations rule 3 finds. */
function readShellLine(reading: Reading, raw: string, lineOf: (index: number) => number, comments: boolean): void {
  const { code, comment } = comments ? splitComment(raw) : { code: raw, comment: '' };
  for (const match of comment.matchAll(new RegExp(NAME_SOURCE, 'g'))) {
    reading.mentions.push({ file: reading.file, line: lineOf(code.length + match.index), why: 'comment' });
    reading.accounted++;
  }

  const assignment = ASSIGNMENT.exec(code);
  if (assignment !== null) {
    const alsoNamed: string[] = [];
    const held = cliValue(reading, assignment[2], alsoNamed);
    if (held !== null) {
      const line = lineOf(code.indexOf(assignment[1]));
      for (const name of [assignment[1], ...alsoNamed]) {
        reading.cliVariables.set(name, held);
        reading.variables.push({ file: reading.file, line, name });
      }
      reading.accounted += countNames(code);
      // The words the variable holds are looked up where it is set, too.
      if (held.length > 0) reading.invocations.push({ file: reading.file, line, text: code.trim(), by: 'variable', args: held });
      return;
    }
  }

  let readUpTo = 0;
  for (const match of code.matchAll(new RegExp(launcherSource(reading), 'g'))) {
    const named = isNameLauncher(match[0]);
    const line = lineOf(match.index);
    if (named) reading.accounted++;
    // A program name inside the arguments of the invocation before it is an argument.
    if (match.index < readUpTo) {
      if (named) reading.mentions.push({ file: reading.file, line, why: 'argument' });
      continue;
    }
    if (!startsCommand(code, match.index)) {
      if (named) reading.mentions.push({ file: reading.file, line, why: 'sentence' });
      continue;
    }
    const after = match.index + match[0].length;
    let rest = code.slice(after);
    // Rule 4: an invocation that starts inside quotes, backticks or `$(` ends where they close.
    const opener = code.slice(0, match.index).replace(/\s+$/, '').slice(-1);
    const closer = opener === '`' ? '`' : opener === '(' ? ')' : openQuoteAt(code, match.index);
    if (closer !== null && rest.includes(closer)) rest = rest.slice(0, rest.indexOf(closer));
    const { args, length } = readArgs(rest);
    readUpTo = after + length;
    const variable = variableOf(match);
    reading.invocations.push({
      file: reading.file,
      line,
      text: code.slice(match.index, readUpTo).trim(),
      by: variable !== undefined ? 'variable' : named ? 'name' : 'path',
      args: [...(variable === undefined ? [] : reading.cliVariables.get(variable)!), ...args],
    });
  }
}

/** The words of a tape line: bare words and quoted strings, up to its comment. */
function tapeTokens(line: string): { tokens: Token[]; comment: string } {
  const tokens: Token[] = [];
  let i = 0;
  for (;;) {
    while (i < line.length && /\s/.test(line[i])) i++;
    if (i >= line.length) return { tokens, comment: '' };
    const ch = line[i];
    if (ch === '#') return { tokens, comment: line.slice(i) };
    if (ch === '"' || ch === "'" || ch === '`') {
      const end = line.indexOf(ch, i + 1);
      tokens.push({ text: line.slice(i + 1, end === -1 ? line.length : end), quoted: true });
      i = end === -1 ? line.length : end + 1;
    } else {
      const start = i;
      while (i < line.length && !/\s/.test(line[i])) i++;
      tokens.push({ text: line.slice(start, i), quoted: false });
    }
  }
}

/** Rule 2: what a tape types, joined up to the `Enter` that runs it. */
function readTape(reading: Reading, text: string): void {
  let typed = '';
  /** Where in `typed` each `Type` starts, and its line. */
  let starts: Array<{ at: number; line: number }> = [];
  const run = (): void => {
    const segments = starts;
    const lineOf = (index: number): number => [...segments].reverse().find((s) => s.at <= index)?.line ?? segments[0].line;
    if (typed.trim() !== '') readShellLine(reading, typed, lineOf, true);
    typed = '';
    starts = [];
  };
  text.split('\n').forEach((raw, index) => {
    const line = index + 1;
    const { tokens, comment } = tapeTokens(raw);
    for (let n = countNames(comment); n > 0; n--) {
      reading.mentions.push({ file: reading.file, line, why: 'comment' });
      reading.accounted++;
    }
    for (let t = 0; t < tokens.length; t++) {
      const token = tokens[t];
      if (token.quoted) continue;
      if (/^Type(?:@\S+)?$/.test(token.text)) {
        while (t + 1 < tokens.length && tokens[t + 1].quoted) {
          starts.push({ at: typed.length, line });
          typed += tokens[++t].text;
        }
      } else if (token.text === 'Enter' || /^Ctrl\+[CU]$/i.test(token.text)) {
        run();
      } else if (token.text === 'Env' && tokens[t + 2]?.quoted === true) {
        readShellLine(reading, `${tokens[t + 1].text}="${tokens[t + 2].text}"`, () => line, false);
        t += 2;
      } else if (isNameLauncher(token.text)) {
        // `Require opena2a`: the tape names the program; nothing is typed.
        reading.mentions.push({ file: reading.file, line, why: 'tape command' });
        reading.accounted++;
      }
    }
  });
  run();
}

const ENTITIES: Record<string, string> = { '&lt;': '<', '&gt;': '>', '&amp;': '&', '&quot;': '"', '&#39;': "'", '&nbsp;': ' ' };

/** Rule 2: a `.html` file without its tags. */
function withoutMarkup(text: string): string {
  return text.replace(/<\/?[A-Za-z][^>\n]*>/g, ' ').replace(/&(?:lt|gt|amp|quot|#39|nbsp);/g, (entity) => ENTITIES[entity]);
}

function kindOf(file: string, text: string): Kind {
  if (/\.tape$/i.test(file)) return 'VHS tape';
  if (/\.(?:sh|bash|zsh)$/i.test(file) || /^#!.*\b(?:sh|bash|zsh)\b/.test(text)) return 'shell script';
  return 'text';
}

function readSource(file: string, written: string): Reading {
  const kind = kindOf(file, written);
  const text = /\.html?$/i.test(file) ? withoutMarkup(written) : written;
  const reading: Reading = { file, kind, invocations: [], mentions: [], variables: [], cliVariables: new Map(), accounted: 0, written: countNames(text) };
  if (kind === 'VHS tape') readTape(reading, text);
  else text.split('\n').forEach((raw, index) => readShellLine(reading, raw, () => index + 1, kind === 'shell script'));
  return reading;
}

/** Every file under a folder of the repository, relative to its root, in a fixed order. */
function filesUnder(folder: string): string[] {
  const dir = path.join(REPO_ROOT, folder);
  if (!fs.existsSync(dir)) return [];
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = `${folder}/${entry.name}`;
    if (entry.isDirectory()) out.push(...filesUnder(rel));
    else if (entry.isFile()) out.push(rel);
  }
  return out.sort();
}

/** The file as text, or `null` for one that is not: it holds a NUL byte or is not UTF-8. */
function textOf(file: string): string | null {
  const bytes = fs.readFileSync(path.join(REPO_ROOT, file));
  if (bytes.includes(0)) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

const MISSING_SCRIPTS = SCRIPTS.filter((file) => !fs.existsSync(path.join(REPO_ROOT, file)));
const FOLDER_FILES = FOLDERS.map((folder) => ({ folder, files: filesUnder(folder) }));
const CANDIDATES = [...new Set([...SCRIPTS.filter((file) => !MISSING_SCRIPTS.includes(file)), ...FOLDER_FILES.flatMap((f) => f.files)])];
/** The files that are not text: the recordings. */
const SKIPPED: string[] = [];
const READINGS: Reading[] = [];
for (const file of CANDIDATES) {
  const text = textOf(file);
  if (text === null) SKIPPED.push(file);
  else READINGS.push(readSource(file, text));
}
const INVOCATIONS = READINGS.flatMap((r) => r.invocations);

// ---------------------------------------------------------------------------
// The CLI's own command definitions
// ---------------------------------------------------------------------------

interface OptionNode {
  /** `--format`, and `-c` where the option has a short form. */
  names: string[];
  takesValue: boolean;
}

interface CommandNode {
  name: string;
  aliases: string[];
  description: string;
  options: OptionNode[];
  /** The names the command declares for its arguments, in order. */
  argumentNames: string[];
  commands: CommandNode[];
}

/**
 * The start of every worker: nothing is spawned and no connection is opened.
 * Each try is refused and reported to the suite, which fails on any.
 */
const WORKER_PREAMBLE = `
const { parentPort, workerData } = require('node:worker_threads');
const Module = require('node:module');
const refuse = (what) => {
  parentPort.postMessage({ refused: what });
  return Object.assign(new Error(what + ' (this test spawns nothing and runs offline)'), { code: 'ENETUNREACH' });
};
const childProcess = require('node:child_process');
for (const name of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) {
  childProcess[name] = (...args) => { throw refuse('child_process.' + name + ' ' + String(args[0])); };
}
const net = require('node:net');
net.Socket.prototype.connect = function (...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const to = typeof first === 'object' && first !== null ? (first.host || first.path || 'localhost') + ':' + (first.port || '') : String(first);
  const error = refuse('connect ' + to);
  process.nextTick(() => this.destroy(error));
  return this;
};
globalThis.fetch = (input) => Promise.reject(refuse('fetch ' + String(input && input.url ? input.url : input)));
`;

/** Loads dist/index.js as the main module of the worker with the given argv. */
const LOAD_CLI = `
process.argv = [process.execPath, workerData.cli, ...workerData.args];
Module._load(workerData.cli, null, true);
`;

/**
 * Hands back the registered program instead of parsing argv: commander's
 * parse is replaced, in the commander instance dist/index.js itself resolves,
 * by a walk of the program it was called on. The options of a command are the
 * ones it registers and the ones its help shows (`--help`, where the command
 * keeps commander's).
 */
const TREE_SOURCE = `${WORKER_PREAMBLE}
const { Command } = Module.createRequire(workerData.cli)('commander');
const walk = (c) => {
  const options = new Map();
  for (const o of [...c.options, ...c.createHelp().visibleOptions(c)]) options.set(o.flags, o);
  return {
    name: c.name(),
    aliases: c.aliases(),
    description: c.description(),
    options: [...options.values()].map((o) => ({
      names: [o.long, o.short].filter(Boolean),
      takesValue: Boolean(o.required || o.optional),
    })),
    argumentNames: (c.registeredArguments || c._args || []).map((a) => a.name()),
    commands: c.commands.map(walk),
  };
};
const capture = function () {
  parentPort.postMessage({ tree: walk(this) });
  process.exit(0);
  return new Promise(() => {});
};
Command.prototype.parseAsync = capture;
Command.prototype.parse = capture;
${LOAD_CLI}`;

/** Runs the CLI as written: used for `<command> <subcommand> --help` only. */
const RUN_SOURCE = `${WORKER_PREAMBLE}${LOAD_CLI}`;

let scratch = '';
/** What a worker tried to spawn or connect to; must stay empty. */
const refused: string[] = [];

/** The one temporary folder the workers get their home and temporary directory in; made on first use. */
function workerEnv(): NodeJS.ProcessEnv {
  if (scratch === '') scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'demo-sources-'));
  const dir = (name: string): string => {
    const full = path.join(scratch, name);
    fs.mkdirSync(full, { recursive: true });
    return full;
  };
  const home = dir('home');
  // Built from nothing, so no setting of the machine running the suite (CI, a proxy, a token) reaches the CLI.
  return {
    PATH: [path.dirname(process.execPath), '/usr/bin', '/bin'].join(path.delimiter),
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    OPENA2A_HOME: dir('opena2a-home'),
    TMPDIR: dir('tmp'),
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
  };
}

afterAll(() => {
  if (scratch !== '') fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

interface WorkerResult {
  stdout: string;
  stderr: string;
  tree?: CommandNode;
}

function runCliWorker(source: string, args: string[]): Promise<WorkerResult> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(source, {
      eval: true,
      workerData: { cli: CLI_PATH, args },
      env: workerEnv(),
      stdout: true,
      stderr: true,
    });
    const result: WorkerResult = { stdout: '', stderr: '' };
    worker.stdout.on('data', (chunk: Buffer) => {
      result.stdout += chunk.toString().replace(STRIP_ANSI, '');
    });
    worker.stderr.on('data', (chunk: Buffer) => {
      result.stderr += chunk.toString().replace(STRIP_ANSI, '');
    });
    worker.on('message', (m: { tree?: CommandNode; refused?: string }) => {
      if (m.tree !== undefined) result.tree = m.tree;
      if (m.refused !== undefined) refused.push(`opena2a ${args.join(' ')}: ${m.refused}`);
    });
    const timer = setTimeout(() => {
      void worker.terminate();
      reject(new Error(`opena2a ${args.join(' ')} did not finish within ${WORKER_TIMEOUT / 1000}s. stderr:\n${result.stderr}`));
    }, WORKER_TIMEOUT);
    worker.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    worker.once('exit', () => {
      clearTimeout(timer);
      resolve(result);
    });
  });
}

let treeLoad: Promise<CommandNode> | undefined;

/** The program dist/index.js registers, asked once. */
function commandTree(): Promise<CommandNode> {
  treeLoad ??= runCliWorker(TREE_SOURCE, ['--help']).then(({ tree, stderr }) => {
    if (tree === undefined) throw new Error(`the CLI never reached its parse step. stderr:\n${stderr}`);
    return tree;
  });
  return treeLoad;
}

/** What `opena2a <command> <word> --help` says: whether the subcommand exists, and the flags its help lists. */
interface SubcommandHelp {
  asked: string;
  exists: boolean;
  /** Each flag of the help's Options, and whether it is declared with a value. */
  flags: Map<string, boolean>;
  firstLine: string;
}

const subcommandHelps = new Map<string, Promise<SubcommandHelp>>();

function subcommandHelp(command: string, word: string): Promise<SubcommandHelp> {
  const key = `${command} ${word}`;
  let entry = subcommandHelps.get(key);
  if (entry === undefined) {
    entry = runCliWorker(RUN_SOURCE, [command, word, '--help']).then(({ stdout, stderr }) => {
      const lines = stdout.split('\n');
      const usage = new RegExp(`^Usage: (?:${BIN_NAMES.map(escapeRegExp).join('|')}) ${escapeRegExp(key)}(?:\\s|$)`);
      const flags = new Map<string, boolean>();
      for (const l of lines) {
        // An option row: two columns in, the flags, then the description.
        const row = /^ {2}(-\S.*?)(?: {2,}\S.*)?$/.exec(l);
        if (row === null) continue;
        for (const flag of row[1].match(/(?<![\w-])--?[A-Za-z][\w-]*/g) ?? []) flags.set(flag, /[<[]/.test(row[1]));
      }
      const firstLine = `${stderr}\n${stdout}`.split('\n').find((l) => l.trim() !== '')?.trim() ?? '(it printed nothing)';
      return { asked: `opena2a ${key} --help`, exists: lines.some((l) => usage.test(l)), flags, firstLine };
    });
    subcommandHelps.set(key, entry);
  }
  return entry;
}

const helpActions = new Map<string, Promise<string[]>>();

/** The actions `opena2a <command> --help` lists: the first word of each row of its actions section (`Valid actions:`). */
function actionsOfHelp(command: string): Promise<string[]> {
  let entry = helpActions.get(command);
  if (entry === undefined) {
    entry = runCliWorker(RUN_SOURCE, [command, '--help']).then(({ stdout }) => {
      const actions: string[] = [];
      let inside = false;
      for (const l of stdout.split('\n')) {
        if (/^\S/.test(l)) {
          inside = /\bactions:$/i.test(l.trim());
          continue;
        }
        // A row: two columns in, the action, then what follows it. A wrapped description is further in.
        const row = /^ {2}([\w-]+)(?:\s|$)/.exec(l);
        if (inside && row !== null) actions.push(row[1]);
      }
      return actions;
    });
    helpActions.set(command, entry);
  }
  return entry;
}

// ---------------------------------------------------------------------------
// Checking an invocation
// ---------------------------------------------------------------------------

/** Rule 5: `<name>`, `[name]`, `$NAME`, `${NAME}`, `$(command)`. */
const isPlaceholder = (t: Token): boolean => !t.quoted && /^(?:<.*>|\[.*\]|\$[\w{(].*)$/.test(t.text);
/** Rule 5: a word written as a path: `.`, `..`, `~`, `./agent`, `~/agent`, `demo/agent`. */
const isPath = (t: Token): boolean => !t.quoted && /^(?:\.{1,2}|~)$|\//.test(t.text);
const isFlag = (t: Token): boolean => !t.quoted && /^--?[A-Za-z]/.test(t.text);

function findCommand(parent: CommandNode, word: string): CommandNode | undefined {
  return parent.commands.find((c) => c.name === word || c.aliases.includes(word));
}

/** The option a flag names on the command or a command above it. */
function findOption(chain: CommandNode[], flag: string): OptionNode | undefined {
  for (let i = chain.length - 1; i >= 0; i--) {
    const option = chain[i].options.find((o) => o.names.includes(flag));
    if (option !== undefined) return option;
  }
  return undefined;
}

/** The actions a command's description lists: `on | off | status`. */
function listedActions(command: CommandNode): string[] {
  return [...command.description.matchAll(/[\w-]+(?:\s*\|\s*[\w-]+)+/g)].flatMap((m) => m[0].split(/\s*\|\s*/));
}

/** The words a command's description lists for its first argument, by the argument's name: `(scenarios: aim, dvaa)`, `(type: skill)`. */
function listedValues(command: CommandNode): string[] {
  const name = command.argumentNames[0];
  if (name === undefined) return [];
  const listed = new RegExp(`\\(${escapeRegExp(name)}s?:\\s*([^)]*)\\)`, 'i').exec(command.description);
  return listed === null ? [] : listed[1].split(',').map((word) => word.trim()).filter((word) => /^[\w-]+$/.test(word));
}

/**
 * What the first word after a command is, from how the CLI declares the
 * command. Every kind but `argument` is looked up; none is left out for the
 * name of its argument.
 */
type WordKind = 'subcommand' | 'action' | 'handed on' | 'listed' | 'registered' | 'argument';

function wordKind(command: CommandNode): WordKind {
  const first = command.argumentNames[0];
  if (first === 'subcommand') return 'subcommand';
  if (first === 'action') return 'action';
  // `[args...]` alone: the command hands its words to another tool.
  if (first === 'args') return 'handed on';
  if (listedValues(command).length > 0) return 'listed';
  if (first === undefined && command.commands.length > 0) return 'registered';
  // `[directory]`, `[package]`, `[target]`, `[file]`: rule 5.
  return 'argument';
}

/**
 * The words a command that hands its words on has of its own, and the tool
 * the rest go to, from the adapter src/index.ts registers the command from.
 * `subcommand` is the word src/router.ts takes off the words when it is typed
 * (`scan secure .` runs the tool's `secure .`, not `secure secure .`); the
 * help an adapter prints itself names its words on `opena2a <command> <word>`
 * lines, the way readme-commands.test.ts reads them from the help.
 */
function handedOn(command: CommandNode): { own: string[]; tool: string } {
  const adapter = ADAPTER_REGISTRY[command.name];
  if (adapter === undefined) return { own: [], tool: 'a tool this test does not find in src/adapters/registry.ts' };
  const own = new Set<string>(adapter.subcommand === undefined ? [] : [adapter.subcommand]);
  const usage = new RegExp(`^(?:${BIN_NAMES.map(escapeRegExp).join('|')}) ${escapeRegExp(command.name)} ([\\w-]+)(?:\\s|$)`);
  for (const l of (adapter.ownHelp ?? '').split('\n')) {
    const line = usage.exec(l.trim());
    if (line !== null) own.add(line[1]);
  }
  const tool = adapter.packageName ?? adapter.command ?? adapter.image ?? adapter.pythonModule ?? adapter.name;
  return { own: [...own], tool: adapter.subcommand === undefined ? tool : `${tool} ${adapter.subcommand}` };
}

/** A first word that is no command: an operator, a phrase, or a command the CLI does not have. */
function inputProblems(root: CommandNode, inv: Invocation, where: string): string[] {
  // The words as the CLI receives them: the shell has taken the quotes.
  const words = inv.args.map((t) => t.text);
  const first = inv.args.find((t) => !isFlag(t))!.text;
  // `~query` searches the commands and `?` recommends some: no command is
  // named. classifyInput takes the operator off the query. A word it hands
  // back whole is its last resort for one unknown word, which src/index.ts
  // never asks it about: that word goes to commander and is an unknown command.
  const classified = classifyInput(words);
  const isOperator = (classified.type === 'search' || classified.type === 'context') && classified.value !== words.join(' ').trim();
  if (isOperator) return [];

  let phrase: string | null = null;
  if (isPhraseArgument(words)) phrase = words[0].trim();
  else if (shouldTryNaturalLanguageFallback(words)) phrase = words.join(' ');
  if (phrase === null) {
    return [`${where}: the CLI has no command \`${first}\`: it is not registered, and the CLI does not take these words as a search or a phrase`];
  }
  const match = matchIntent(phrase);
  if (match === null) {
    return [`${where}: the CLI has no command \`${first}\`, and its phrase matcher finds no command for "${phrase}"`];
  }
  const target = match.command.split(/\s+/).filter((w) => !BIN_NAMES.includes(w))[0];
  if (target === undefined || findCommand(root, target) === undefined) {
    return [`${where}: the CLI takes "${phrase}" as a phrase and answers with \`${match.command}\`, a command it does not have`];
  }
  return [];
}

/** Everything the CLI does not have of one invocation; empty when it has it all. */
async function problemsOf(inv: Invocation): Promise<string[]> {
  const where = `${inv.file} line ${inv.line}: \`${inv.text}\``;
  const root = await commandTree();
  const problems: string[] = [];
  const chain: CommandNode[] = [root];
  /** The words that named the chain below the program: `mcp`, `audit`. */
  const named: string[] = [];
  const flags: string[] = [];
  let subcommand: SubcommandHelp | null = null;
  let operandSeen = false;

  for (let i = 0; i < inv.args.length; i++) {
    const token = inv.args[i];
    if (isFlag(token)) {
      const name = token.text.split('=')[0];
      flags.push(name);
      // Rule 5: `--name value` where the CLI declares the flag with a value.
      const takesValue = findOption(chain, name)?.takesValue ?? subcommand?.flags.get(name) ?? false;
      if (takesValue && !token.text.includes('=') && i + 1 < inv.args.length && !isFlag(inv.args[i + 1])) i++;
      continue;
    }
    if (operandSeen) continue;
    const current = chain[chain.length - 1];
    if (chain.length === 1) {
      // Rule 5: `opena2a <command>` names nothing; the flags are still the program's.
      if (isPlaceholder(token)) {
        operandSeen = true;
        continue;
      }
      const command = token.quoted ? undefined : findCommand(root, token.text);
      if (command === undefined) return inputProblems(root, inv, where);
      chain.push(command);
      named.push(token.text);
      continue;
    }
    const registered = token.quoted || isPlaceholder(token) ? undefined : findCommand(current, token.text);
    if (registered !== undefined) {
      chain.push(registered);
      named.push(token.text);
      continue;
    }
    operandSeen = true;
    // Rule 5: a quoted word and a placeholder are arguments.
    if (token.quoted || isPlaceholder(token)) continue;
    const of = `opena2a ${named.join(' ')}`;
    const kind = wordKind(current);
    if (kind === 'subcommand') {
      const help = await subcommandHelp(current.name, token.text);
      if (help.exists) {
        subcommand = help;
        named.push(token.text);
      } else {
        problems.push(`${where}: the CLI has no subcommand \`${named.join(' ')} ${token.text}\`: \`${help.asked}\` answers "${help.firstLine}"`);
      }
    } else if (kind === 'action') {
      const described = listedActions(current);
      const listed = described.length > 0 ? described : await actionsOfHelp(current.name);
      if (listed.length === 0) {
        problems.push(`${where}: this test cannot tell whether the CLI has \`${named.join(' ')} ${token.text}\`: neither the description of \`${of}\` nor \`${of} --help\` lists its actions`);
      } else if (!listed.includes(token.text)) {
        problems.push(`${where}: the CLI has no \`${named.join(' ')} ${token.text}\`: \`${of}\` takes ${listed.join(' | ')}`);
      }
    } else if (kind === 'handed on') {
      const { own, tool } = handedOn(current);
      if (own.includes(token.text)) {
        named.push(token.text);
      } else if (!isPath(token)) {
        // Rule 5: written as a path, the word is an argument of the tool. Bare, it is not known to be anything.
        const takes = own.length === 0 ? 'has no subcommand of its own' : `has ${own.map((w) => `\`${w}\``).join(', ')}`;
        problems.push(`${where}: the CLI has no subcommand \`${named.join(' ')} ${token.text}\` of its own: \`${of}\` ${takes} and hands every other word to ${tool}, and this test cannot tell what that tool takes; a word that is an argument is read as one where it is quoted or written as a path (\`./${token.text}\`)`);
      }
    } else if (kind === 'listed') {
      const listed = listedValues(current);
      if (!listed.includes(token.text)) {
        problems.push(`${where}: the CLI has no \`${named.join(' ')} ${token.text}\`: \`${of}\` takes ${listed.join(' | ')}`);
      }
    } else if (kind === 'registered') {
      problems.push(`${where}: the CLI has no subcommand \`${named.join(' ')} ${token.text}\`: \`${of}\` has ${current.commands.map((c) => c.name).join(', ')}`);
    }
    // `argument`, a declared argument (`[directory]`, `[package]`, `[target]`): rule 5.
  }

  const of = named.length === 0 ? 'opena2a' : `opena2a ${named.join(' ')}`;
  for (const flag of flags) {
    if (findOption(chain, flag) !== undefined || subcommand?.flags.has(flag) === true) continue;
    const passesOn = chain[chain.length - 1].argumentNames[0] === 'args'
      ? `; \`${of}\` hands the flags it does not define to the tool it runs, and this test cannot tell what that tool takes`
      : '';
    problems.push(`${where}: the CLI has no flag \`${flag}\` for \`${of}\`: it is not an option of ${chain.map((c) => `\`${c.name}\``).join(' or ')}${subcommand === null ? '' : ` and \`${subcommand.asked}\` does not list it`}${passesOn}`);
  }
  return problems;
}

/** Whether the invocation names anything to look up: rule 6 leaves the program name alone out. */
const namesSomething = (inv: Invocation): boolean => inv.args.length > 0;

/** The invocation's first word that is not a flag or a flag's value, when it is a registered command. */
function commandToken(root: CommandNode, inv: Invocation): { index: number; command: CommandNode } | null {
  for (let i = 0; i < inv.args.length; i++) {
    const token = inv.args[i];
    if (isFlag(token)) {
      if (findOption([root], token.text.split('=')[0])?.takesValue === true && !token.text.includes('=')) i++;
      continue;
    }
    const command = token.quoted ? undefined : findCommand(root, token.text);
    return command === undefined ? null : { index: i, command };
  }
  return null;
}

/** The invocation with one of its words replaced. */
function withArg(inv: Invocation, index: number, text: string): Invocation {
  const args = inv.args.map((t, i) => (i === index ? { text, quoted: false } : t));
  return { ...inv, args, text: `${inv.text} [with \`${inv.args[index].text}\` written as \`${text}\`]` };
}

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

describe('what this suite reads and asks', () => {
  it('dist/index.js exists: run `npm run build` first', () => {
    expect(fs.existsSync(CLI_PATH), CLI_PATH).toBe(true);
  });

  it('the package gives the names a file can start the CLI by', () => {
    expect(BIN_NAMES.length).toBeGreaterThan(0);
    expect(PACKAGE.bin[BIN_NAMES[0]]).toBe(path.relative(CLI_ROOT, CLI_PATH));
    expect(isLauncher(BIN_NAMES[0])).toBe(true);
    expect(isLauncher(`npx ${PACKAGE.name}`)).toBe(true);
    expect(isLauncher(`npx -y ${PACKAGE.name}@latest`)).toBe(true);
    const built = toPosix(path.relative(REPO_ROOT, CLI_PATH));
    expect(isLauncher(`node /path/to/checkout/${built}`)).toBe(true);
    expect(isLauncher(`"$ROOT/${built}"`)).toBe(true);
    expect(isLauncher(`./node_modules/.bin/${BIN_NAMES[0]}`)).toBe(true);
    // The package name alone installs the CLI; it does not start it.
    expect(isLauncher(`npm install -g ${PACKAGE.name}`)).toBe(false);
    expect(isLauncher(`~/.${BIN_NAMES[0]}/aim-core`)).toBe(false);
    expect(isLauncher(`https://registry.${BIN_NAMES[0]}.org/badge`)).toBe(false);
    expect(isLauncher(`/tmp/${BIN_NAMES[0]}-demo-XXXX`)).toBe(false);
  });

  it('the three demo scripts are there and are read', () => {
    expect(MISSING_SCRIPTS, 'a demo script this suite reads by its path is gone').toEqual([]);
    for (const script of SCRIPTS) {
      expect(READINGS.find((r) => r.file === script)?.kind, script).toBe('shell script');
    }
  });

  it('docs/vhs and docs/demos hold text files, and every one of them is read', () => {
    for (const { folder, files } of FOLDER_FILES) {
      expect(files.length, `no file was found under ${folder}`).toBeGreaterThan(0);
      const read = files.filter((file) => READINGS.some((r) => r.file === file));
      expect(read.length, `no file under ${folder} is text`).toBeGreaterThan(0);
      // A file is read or it is not text: none is left out for its name.
      expect([...read, ...files.filter((file) => SKIPPED.includes(file))].sort()).toEqual(files);
    }
    for (const file of SKIPPED) {
      const bytes = fs.readFileSync(path.join(REPO_ROOT, file));
      expect(bytes.includes(0) || bytes.toString('utf-8').includes('\uFFFD'), `${file} is text and was not read`).toBe(true);
    }
    expect(READINGS.some((r) => r.kind === 'VHS tape')).toBe(true);
    console.log(
      [
        `demo sources read (${READINGS.length}):`,
        ...READINGS.map((r) => `  ${r.file} (${r.kind}): ${r.invocations.length} invocation(s), ${r.mentions.length} mention(s)`),
        `not text, not read (${SKIPPED.length}): ${SKIPPED.join(', ')}`,
      ].join('\n'),
    );
  });

  it('the files hold invocations, by name and through a variable, in scripts and in tapes', () => {
    expect(INVOCATIONS.filter(namesSomething).length, 'no invocation of the CLI was found in any demo source').toBeGreaterThan(0);
    for (const kind of ['shell script', 'VHS tape'] as const) {
      const found = READINGS.filter((r) => r.kind === kind).flatMap((r) => r.invocations).filter(namesSomething);
      expect(found.length, `no invocation was found in any ${kind}`).toBeGreaterThan(0);
    }
    expect(INVOCATIONS.some((inv) => inv.by === 'name')).toBe(true);
    expect(INVOCATIONS.some((inv) => inv.by === 'variable')).toBe(true);
    // A script that sets a variable to the CLI and types commands through it has them read.
    for (const r of READINGS) {
      if (r.variables.length > 0 && SCRIPTS.includes(r.file)) expect(r.invocations.some((inv) => inv.by === 'variable'), r.file).toBe(true);
    }
  });

  it('every program name a file writes is read: as an invocation, a variable, or a mention that starts no command', () => {
    for (const r of READINGS) {
      expect(r.accounted, `${r.file}: it writes the program name ${r.written} time(s) and ${r.accounted} were read`).toBe(r.written);
    }
    // A reader that took every name for a mention would leave nothing checked.
    const mentions = READINGS.flatMap((r) => r.mentions).filter((m) => m.why !== 'comment');
    expect(mentions.length).toBeLessThan(INVOCATIONS.filter(namesSomething).length);
  });

  it('the built CLI registers commands with options and arguments', async () => {
    const root = await commandTree();
    expect(BIN_NAMES).toContain(root.name);
    // A loader that broke would hand back an empty program; one that half-broke, too little to judge by.
    expect(root.commands.length).toBeGreaterThan(10);
    expect(root.options.length).toBeGreaterThan(0);
    expect(root.commands.some((c) => c.options.some((o) => o.takesValue))).toBe(true);
    expect(root.commands.some((c) => c.options.some((o) => !o.takesValue))).toBe(true);
    expect(root.commands.some((c) => c.argumentNames[0] === 'subcommand')).toBe(true);
  }, TEST_TIMEOUT);

  it('the files name commands of that program, so there is something to look up', async () => {
    const root = await commandTree();
    const named = new Set(INVOCATIONS.map((inv) => commandToken(root, inv)?.command.name).filter(Boolean));
    expect(named.size).toBeGreaterThan(1);
    expect(INVOCATIONS.some((inv) => inv.args.some(isFlag))).toBe(true);
  }, TEST_TIMEOUT);
});

describe('every invocation a demo source types is one the CLI has', () => {
  for (const inv of INVOCATIONS) {
    if (!namesSomething(inv)) continue;
    it(`${inv.file} line ${inv.line}: ${inv.text}`, async () => {
      expect(await problemsOf(inv)).toEqual([]);
    }, TEST_TIMEOUT);
  }
});

describe('how an invocation is found in a file', () => {
  const bin = BIN_NAMES[0];
  const npx = `npx ${PACKAGE.name}`;
  const built = toPosix(path.relative(REPO_ROOT, CLI_PATH));
  const script = (lines: string[]): Reading => readSource('synthetic.sh', lines.join('\n'));
  const tape = (lines: string[]): Reading => readSource('synthetic.tape', lines.join('\n'));
  const texts = (r: Reading): string[] => r.invocations.map((inv) => inv.text);
  const words = (inv: Invocation): string[] => inv.args.map((t) => t.text);

  it('rule 1: by name, by the path of the built CLI, and through a variable set to either', () => {
    const r = script([
      '#!/bin/bash',
      `CLI="\${OPENA2A_CLI:-${bin}}"`,
      `BUILT="node /path/to/checkout/${built}"`,
      `export WITH_FLAG="${npx} --ci"`,
      'OTHER="$HOME/bin/some-tool"',
      `${bin} one --ci`,
      `${npx} two`,
      `node "$ROOT/${built}" three --json`,
      `./node_modules/.bin/${bin} four`,
      'run_cmd "$CLI five --ci" 3',
      '"${CLI}" six',
      '$OPENA2A_CLI seven',
      '$BUILT eight',
      '$WITH_FLAG nine',
      '$OTHER ten --not-looked-up',
      '$CLINIC eleven',
    ]);
    expect(r.variables.map((v) => v.name).sort()).toEqual(['BUILT', 'CLI', 'OPENA2A_CLI', 'WITH_FLAG']);
    expect(r.invocations.map((inv) => [inv.line, inv.by, words(inv).join(' ')])).toEqual([
      // The words a variable holds are looked up where it is set, and with every invocation made through it.
      [4, 'variable', '--ci'],
      [6, 'name', 'one --ci'],
      [7, 'name', 'two'],
      [8, 'path', 'three --json'],
      [9, 'path', 'four'],
      [10, 'variable', 'five --ci'],
      [11, 'variable', 'six'],
      [12, 'variable', 'seven'],
      [13, 'variable', 'eight'],
      [14, 'variable', '--ci nine'],
    ]);
    expect(r.accounted).toBe(r.written);
  });

  it('rule 1: a program name inside a path, a URL or a package name starts nothing', () => {
    const r = script([
      `DEMO_DIR=$(mktemp -d /tmp/${bin}-demo-XXXX)`,
      `npm install -g ${PACKAGE.name}`,
      `ls ~/.${bin}/aim-core`,
      `echo "#   GitHub:   https://github.com/${bin}-org/${bin}"`,
      `curl https://registry.${bin}.org/badge`,
    ]);
    expect(r.invocations).toEqual([]);
    expect(r.mentions).toEqual([]);
    expect(r.written).toBe(0);
  });

  it('rule 2: a comment of a shell script is not read, and what a script prints for the viewer is', () => {
    const r = script([
      `# Git init so ${bin} detects it as a project`,
      `${bin} one   # then ${bin} no-such-command-zz`,
      `echo "# not a comment: ${bin} two"`,
      `echo "${bin} three"`,
    ]);
    expect(texts(r)).toEqual([`${bin} one`, `${bin} two`, `${bin} three`]);
    expect(r.mentions.map((m) => [m.line, m.why])).toEqual([[1, 'comment'], [2, 'comment']]);
    expect(r.accounted).toBe(r.written);
  });

  it('rule 2: a tape is read for what it types, joined up to the Enter that runs it', () => {
    const r = tape([
      `# ${bin} shield status + log -- a title, in a comment`,
      'Output docs/vhs/synthetic.gif',
      `Require ${bin}`,
      'Set Shell "bash"',
      'Hide',
      `Type "cd /tmp/lab && ${bin} one --ci --format json > /dev/null 2>&1 && clear"`,
      'Enter',
      'Show',
      `Type "# ${bin} typed-as-a-comment"`,
      'Enter',
      `Type@50ms '${bin} two --count 5' Sleep 1s Enter`,
      `Type "${bin} "`,
      'Type "three"',
      'Type " --json"',
      'Enter',
      `Type "Enter the ${bin} cave"`,
      'Enter',
      'Env CLI "' + npx + '"',
      'Type `$CLI four`',
    ]);
    expect(r.invocations.map((inv) => [inv.line, words(inv).join(' ')])).toEqual([
      [6, 'one --ci --format json'],
      [11, 'two --count 5'],
      [12, 'three --json'],
      // Typed and never run by an Enter: still what the recording shows.
      [19, 'four'],
    ]);
    expect(r.mentions.map((m) => [m.line, m.why])).toEqual([[1, 'comment'], [3, 'tape command'], [9, 'comment'], [16, 'sentence']]);
    expect(r.variables.map((v) => [v.line, v.name])).toEqual([[18, 'CLI']]);
    expect(r.accounted).toBe(r.written);
  });

  it('rule 2: any other text file is read line by line, a .html file without its tags', () => {
    const page = readSource('synthetic.html', [`<p>Run <code>${bin} one --ci</code> first.</p>`, `<pre>$ ${npx} two &amp;&amp; ${bin} three &lt;dir&gt;</pre>`].join('\n'));
    expect(page.kind).toBe('text');
    expect(page.invocations.map((inv) => [inv.line, words(inv).join(' ')])).toEqual([[2, 'two'], [2, 'three <dir>']]);
    // In a sentence, the name starts no command; it is counted.
    expect(page.mentions.map((m) => [m.line, m.why])).toEqual([[1, 'sentence']]);
    const note = readSource('synthetic.txt', [`# About ${bin} recordings`, `$ ${bin} one`, `Next: ${bin} two`].join('\n'));
    expect(note.invocations.map((inv) => words(inv).join(' '))).toEqual(['one', 'two']);
    expect(note.mentions.map((m) => [m.line, m.why])).toEqual([[1, 'sentence']]);
  });

  it('rule 3: an invocation starts where a shell starts a command, at the start of a quoted string, and after a label', () => {
    const r = script([
      `cd "$DEMO_DIR" && ${bin} one; ${bin} two | tee log`,
      `if ${bin} three; then ${bin} four; fi`,
      `OUT=$(${bin} five --json)`,
      `NO_COLOR=1 ${bin} six`,
      `eval ${bin} seven`,
      `run_cmd "${bin} eight --ci" 3`,
      `ssh "$host" 'cd /srv && ${npx} nine --ci' --not-a-flag`,
      `echo "#   Next:  ${bin} ten"`,
      `scene "What can ${bin} do?"`,
      `echo "Thanks for watching ${bin} eleven"`,
    ]);
    expect(texts(r)).toEqual([
      `${bin} one`,
      `${bin} two`,
      `${bin} three`,
      `${bin} four`,
      `${bin} five --json`,
      `${bin} six`,
      `${bin} seven`,
      `${bin} eight --ci`,
      `${npx} nine --ci`,
      `${bin} ten`,
    ]);
    expect(r.mentions.map((m) => [m.line, m.why])).toEqual([[9, 'sentence'], [10, 'sentence']]);
    expect(r.accounted).toBe(r.written);
  });

  it('rule 4: an invocation ends at an operator, a comment, a bare `--` and where its quotes close', () => {
    const r = script([
      `${npx} one "$HOME" --format json > out.json`,
      `${bin} two --json | jq . && ${bin} three 2>/dev/null`,
      `${bin} four -- other --theirs`,
      `run_cmd "${bin} five --dry-run --ci" 3 --not-a-flag`,
      `${bin} six ${bin} seven`,
    ]);
    expect(texts(r)).toEqual([
      `${npx} one "$HOME" --format json`,
      `${bin} two --json`,
      `${bin} three`,
      `${bin} four`,
      `${bin} five --dry-run --ci`,
      `${bin} six ${bin} seven`,
    ]);
    // A program name among the arguments of an invocation is an argument.
    expect(r.mentions.map((m) => [m.line, m.why])).toEqual([[5, 'argument']]);
  });

  it('rule 5: a quoted word, a placeholder and a shell variable are arguments, and the word after a valued flag is its value', async () => {
    const [inv] = script([`${bin} <command> "quoted word" [dir] $HOME \${NAME} $(pwd) plain`]).invocations;
    expect(inv.args.map((t) => isPlaceholder(t) || t.quoted)).toEqual([true, true, true, true, true, true, false]);

    const root = await commandTree();
    const valued = root.options.find((o) => o.takesValue && o.names.some((n) => n.startsWith('--')))!;
    const flag = valued.names.find((n) => n.startsWith('--'))!;
    const group = root.commands.find((c) => c.argumentNames[0] === 'subcommand')!;
    // Read as a value, `no-such-word-zz` is not asked about; read as a subcommand it is a failure.
    const [value, subcommand] = script([`${bin} ${group.name} ${flag} no-such-word-zz`, `${bin} ${group.name} no-such-word-zz`]).invocations;
    expect(await problemsOf(value)).toEqual([]);
    expect((await problemsOf(subcommand)).join('\n')).toContain(`no subcommand \`${group.name} no-such-word-zz\``);
  }, TEST_TIMEOUT);

  it('rule 6: the program name alone is read and names nothing', async () => {
    const r = script([`${bin}                    # the guided mode`]);
    expect(r.invocations).toHaveLength(1);
    expect(namesSomething(r.invocations[0])).toBe(false);
    expect(await problemsOf(r.invocations[0])).toEqual([]);
  }, TEST_TIMEOUT);
});

describe('a line the CLI does not have fails, naming the file, the line and what is missing', () => {
  const NO_SUCH_FLAG = '--no-such-flag-zz';

  it('a flag the CLI does not have, written after each invocation that names a command', async () => {
    const root = await commandTree();
    const targets = INVOCATIONS.filter((inv) => commandToken(root, inv) !== null);
    expect(targets.length).toBeGreaterThan(0);
    for (const inv of targets) {
      const found = await problemsOf({ ...inv, args: [...inv.args, { text: NO_SUCH_FLAG, quoted: false }] });
      expect(found.some((p) => p.startsWith(`${inv.file} line ${inv.line}:`) && p.includes(`no flag \`${NO_SUCH_FLAG}\``)), `${inv.text}\n${found.join('\n')}`).toBe(true);
    }
  }, TEST_TIMEOUT);

  it('a command the CLI does not have, in place of each command', async () => {
    const root = await commandTree();
    let changed = 0;
    for (const inv of INVOCATIONS) {
      const at = commandToken(root, inv);
      if (at === null) continue;
      // Hyphenated, so the CLI reads it as a command and not as the first word of a phrase.
      const wrong = `${inv.args[at.index].text}-zz`;
      expect(findCommand(root, wrong)).toBeUndefined();
      const found = await problemsOf(withArg(inv, at.index, wrong));
      expect(found.some((p) => p.startsWith(`${inv.file} line ${inv.line}:`) && p.includes(`no command \`${wrong}\``)), `${inv.text}\n${found.join('\n')}`).toBe(true);
      changed++;
    }
    expect(changed).toBeGreaterThan(0);
  }, TEST_TIMEOUT);

  it('a word the CLI does not have, in place of the word after each command that takes one', async () => {
    const root = await commandTree();
    /** The kinds of command whose word was replaced, and how many times. */
    const changed = new Map<WordKind, number>();
    /** The words that were not replaced, and why: each is an argument by rule 5. */
    const notReplaced: string[] = [];
    for (const inv of INVOCATIONS) {
      const at = commandToken(root, inv);
      if (at === null) continue;
      const next = inv.args[at.index + 1];
      if (next === undefined || isFlag(next)) continue;
      const kind = wordKind(at.command);
      // Rule 5, and nothing else, leaves a word out: no command is passed over for how it declares the word.
      const argument = next.quoted || isPlaceholder(next) || kind === 'argument' || (kind === 'handed on' && isPath(next));
      if (argument) {
        notReplaced.push(`${inv.file} line ${inv.line}: \`${next.text}\` after \`${at.command.name}\` (${at.command.argumentNames[0] ?? 'no argument declared'})`);
        continue;
      }
      expect(await problemsOf(inv), inv.text).toEqual([]);
      const wrong = `${next.text}zz`;
      const found = await problemsOf(withArg(inv, at.index + 1, wrong));
      const names = new RegExp(`the CLI has no (?:subcommand )?\`${escapeRegExp(`${at.command.name} ${wrong}`)}\``);
      expect(found.some((p) => p.startsWith(`${inv.file} line ${inv.line}:`) && names.test(p)), `${inv.text}\n${found.join('\n')}`).toBe(true);
      changed.set(kind, (changed.get(kind) ?? 0) + 1);
    }
    expect([...changed.values()].reduce((sum, n) => sum + n, 0)).toBeGreaterThan(0);
    console.log(
      [
        `the word after a command, replaced by one the CLI does not have: ${[...changed].map(([kind, n]) => `${n} ${kind}`).join(', ')}`,
        `read as an argument, not replaced (${notReplaced.length}):${notReplaced.map((line) => `\n  ${line}`).join('')}`,
      ].join('\n'),
    );
  }, TEST_TIMEOUT);

  it('each kind of command that takes a word after it: the word it has passes, a wrong one is reported', async () => {
    const root = await commandTree();
    const bin = BIN_NAMES[0];
    const problems = async (line: string): Promise<string[]> => {
      const { invocations } = readSource('scripts/synthetic.sh', line);
      expect(invocations, line).toHaveLength(1);
      return problemsOf(invocations[0]);
    };
    /** `word` passes after `command`, and `word`zz is reported with the file, the line and both words. */
    const holds = async (command: CommandNode, word: string): Promise<void> => {
      expect(await problems(`${bin} ${command.name} ${word} --ci`), `${command.name} ${word}`).toEqual([]);
      const found = await problems(`${bin} ${command.name} ${word}zz --ci`);
      expect(found, `${command.name} ${word}zz`).toHaveLength(1);
      expect(found[0]).toMatch(new RegExp(`^scripts/synthetic\\.sh line 1: .*the CLI has no (?:subcommand )?\`${escapeRegExp(`${command.name} ${word}zz`)}\``));
    };
    const ofKind = (kind: WordKind): CommandNode[] => root.commands.filter((c) => wordKind(c) === kind);

    // Every command of the program is of one kind, and the kinds that take a word are all there.
    for (const kind of ['subcommand', 'action', 'handed on', 'listed', 'argument'] as const) {
      expect(ofKind(kind).length, kind).toBeGreaterThan(0);
    }

    // An action the description lists, and one only the command's help lists.
    const described = ofKind('action').find((c) => listedActions(c).length > 0)!;
    await holds(described, listedActions(described)[0]);
    for (const command of ofKind('action').filter((c) => listedActions(c).length === 0)) {
      const actions = await actionsOfHelp(command.name);
      expect(actions.length, `opena2a ${command.name} --help lists no actions`).toBeGreaterThan(0);
      await holds(command, actions[0]);
    }

    // A word the description lists for the first argument.
    for (const command of ofKind('listed')) await holds(command, listedValues(command)[0]);

    // A command that hands its words on: every word it has of its own, by its name and by its aliases.
    const adapters = ofKind('handed on');
    expect(adapters.map((c) => c.name).sort()).toEqual(Object.keys(ADAPTER_REGISTRY).sort());
    let own = 0;
    for (const command of adapters) {
      for (const word of handedOn(command).own) {
        await holds(command, word);
        own++;
      }
      for (const alias of command.aliases) {
        for (const word of handedOn(command).own) {
          expect(await problems(`${bin} ${alias} ${word} --ci`)).toEqual([]);
          expect((await problems(`${bin} ${alias} ${word}zz --ci`)).join('\n')).toContain(`no subcommand \`${alias} ${word}zz\``);
        }
      }
      // Rule 5: written as an argument, the word is one; bare, it is not known to be.
      expect(await problems(`${bin} ${command.name} ./no-such-word-zz --ci`)).toEqual([]);
      expect(await problems(`${bin} ${command.name} . --ci`)).toEqual([]);
      expect(await problems(`${bin} ${command.name} "no-such-word-zz" --ci`)).toEqual([]);
      expect(await problems(`${bin} ${command.name} <directory> --ci`)).toEqual([]);
      const bare = await problems(`${bin} ${command.name} no-such-word-zz --ci`);
      expect(bare).toHaveLength(1);
      expect(bare[0]).toContain(`the CLI has no subcommand \`${command.name} no-such-word-zz\` of its own`);
      expect(bare[0]).toContain('this test cannot tell what that tool takes');
    }
    expect(own).toBeGreaterThan(0);
    // The word src/router.ts takes off is the adapter's `subcommand`, and the word of an adapter's own help is one too.
    expect(adapters.some((c) => ADAPTER_REGISTRY[c.name].subcommand !== undefined && handedOn(c).own.includes(ADAPTER_REGISTRY[c.name].subcommand!))).toBe(true);
    expect(adapters.some((c) => handedOn(c).own.some((word) => word !== ADAPTER_REGISTRY[c.name].subcommand))).toBe(true);

    // A command that declares an argument takes any word there: rule 5.
    const plain = ofKind('argument').find((c) => c.argumentNames[0] === 'directory')!;
    expect(await problems(`${bin} ${plain.name} no-such-word-zz --ci`)).toEqual([]);
  }, TEST_TIMEOUT);

  it('the same, read from a script and a tape as they would be written', async () => {
    const root = await commandTree();
    const group = root.commands.find((c) => c.argumentNames[0] === 'subcommand')!;
    // A command that hands its words on, and the word it has of its own: `scan secure`.
    const adapter = root.commands.find((c) => wordKind(c) === 'handed on' && handedOn(c).own.length > 0)!;
    const [own] = handedOn(adapter).own;
    const script = readSource(
      'scripts/synthetic.sh',
      [
        'CLI="${OPENA2A_CLI:-' + BIN_NAMES[0] + '}"',
        '',
        `run_cmd "$CLI ${group.name}-zz --ci" 3`,
        `run_cmd "$CLI ${group.name} ${NO_SUCH_FLAG}" 3`,
        `run_cmd "$CLI ${adapter.name} ${own} --ci" 4`,
        `run_cmd "$CLI ${adapter.name} ${own}zz --ci" 4`,
      ].join('\n'),
    );
    const tape = readSource('docs/vhs/synthetic.tape', ['Hide', `Type "${BIN_NAMES[0]} ${group.name} no-such-word-zz"`, 'Enter', `Type "${BIN_NAMES[0]} ${adapter.name} ${own}zz"`, 'Enter'].join('\n'));
    const found = (await Promise.all([...script.invocations, ...tape.invocations].map(problemsOf))).flat();
    expect(found).toHaveLength(5);
    expect(found[0]).toContain(`scripts/synthetic.sh line 3: \`$CLI ${group.name}-zz --ci\`: the CLI has no command \`${group.name}-zz\``);
    expect(found[1]).toContain(`scripts/synthetic.sh line 4: \`$CLI ${group.name} ${NO_SUCH_FLAG}\`: the CLI has no flag \`${NO_SUCH_FLAG}\``);
    expect(found[2]).toContain(`scripts/synthetic.sh line 6: \`$CLI ${adapter.name} ${own}zz --ci\`: the CLI has no subcommand \`${adapter.name} ${own}zz\``);
    expect(found[3]).toContain(`docs/vhs/synthetic.tape line 2: \`${BIN_NAMES[0]} ${group.name} no-such-word-zz\`: the CLI has no subcommand \`${group.name} no-such-word-zz\``);
    expect(found[4]).toContain(`docs/vhs/synthetic.tape line 4: \`${BIN_NAMES[0]} ${adapter.name} ${own}zz\`: the CLI has no subcommand \`${adapter.name} ${own}zz\``);
  }, TEST_TIMEOUT);
});

describe('no worker spawned a process or opened a connection', () => {
  it('a worker that tries either is refused, and the try is recorded', async () => {
    const before = refused.length;
    // 192.0.2.1 is an address reserved for documentation; nothing is sent to it.
    const source = `${WORKER_PREAMBLE}
      try { require('node:child_process').spawnSync(process.execPath, ['--version']); } catch (e) { console.log(e.code); }
      require('node:net').connect(443, '192.0.2.1').on('error', (e) => { console.log(e.code); });
    `;
    const { stdout } = await runCliWorker(source, ['(a probe of the refusal)']);
    expect(stdout.trim().split('\n')).toEqual(['ENETUNREACH', 'ENETUNREACH']);
    const recorded = refused.splice(before);
    expect(recorded).toHaveLength(2);
    expect(recorded[0]).toContain('child_process.spawnSync');
    expect(recorded[1]).toContain('connect 192.0.2.1:443');
  }, TEST_TIMEOUT);

  it('nothing was refused', () => {
    // Every worker above has ended by now: the suites of a file run in order.
    expect(refused).toEqual([]);
  });
});
