/**
 * Every `opena2a ...` and `npx opena2a-cli ...` invocation in a fenced block of
 * a page under docs/use-cases names a command, a subcommand and flags the CLI
 * built from this tree has.
 *
 * The pages are the walkthroughs the README's Documentation list sends a
 * reader to: developers, security teams, MCP server authors, CI. Every `.md`
 * file under the folder is read, whatever it is called. docs/USE-CASES.md, the
 * index above them, is not read here: use-cases-walkthrough.test.ts holds it.
 *
 * What the CLI has is taken from the CLI, never from a list written here:
 *
 * - The program names come from packages/cli/package.json: a key of `bin`,
 *   and `npx` followed by the package name.
 * - The commands, their aliases, their arguments and their options are the
 *   commander program dist/index.js registers. It is loaded as the main module
 *   of a worker thread with commander's parse replaced by a walk of the
 *   program it was called on, so no command runs.
 * - A command whose first argument is declared as `subcommand` (`identity`,
 *   `mcp`, `guard`, ...) routes that word itself, so the program does not list
 *   its subcommands. The CLI's help does: `opena2a <command> <word> --help`
 *   prints `Usage: opena2a <command> <word>` for a subcommand it has, and the
 *   command's own usage for one it has not. The options that help lists count
 *   for the invocation, beside the ones the command registers.
 * - A command whose first argument is declared as `action` and whose
 *   description lists the actions (`on | off | status`) takes one of them.
 * - What the CLI does with a first word that is no command is asked of the
 *   functions src/index.ts itself calls: classifyInput for the `~search` and
 *   `?` operators (an operator is a word it takes off the query),
 *   isPhraseArgument and shouldTryNaturalLanguageFallback for a phrase,
 *   matchIntent for the command the phrase becomes, which must be a
 *   registered one. A misspelled command the phrase matcher would answer is
 *   taken as a phrase here, as the CLI takes it; any other is a failure.
 *
 * The rules for a line that is not meant to be run as written:
 *
 * 1. Where an invocation starts and ends. It starts at a program name that is
 *    a word of its own: not inside a path, a URL or a package name
 *    (`~/.opena2a/aim-core`, `registry.opena2a.org`, `opena2a-org/...`,
 *    `npm install -g opena2a-cli`). It ends at the end of the line, at a shell
 *    operator (`|`, `&&`, `;`, `>`, `2>`, a trailing `\`), at a `# comment`,
 *    at a bare `--`, and at a word that opens a parenthesis: the note a line
 *    of output carries after a command (`mcp audit  (run from project dir)`).
 *    In a block that is run, an invocation that starts inside quotes
 *    (`ssh host 'npx opena2a-cli detect ...'`) ends where the quotes close.
 * 2. Arguments. A quoted word, a `<placeholder>` or `[placeholder]`, a shell
 *    variable or substitution (`$HOME`, `${NAME}`, `$(hostname)`) and every
 *    word after the command and its subcommand is an argument: a directory, a
 *    package, a name. It is not looked up. A placeholder where the command
 *    belongs (`opena2a <command>`) names nothing, and nothing is checked
 *    before it but the flags.
 * 3. The value of a flag. The word after a flag is its value when the CLI
 *    declares the flag with one (`--format json`, `--report out.html`).
 * 4. The output of a command. A fence with no language (or `text`, `txt`,
 *    `output`) is a capture of what a command printed. Its lines are read like
 *    any other, because a command the output recommends (`Fix: opena2a mcp
 *    audit`) is one a reader will run; the words after it on the line (`Run:
 *    opena2a scan-soul to verify governance coverage`) are arguments by rule
 *    2. One kind of output line is set aside: a sentence about the program,
 *    where the program name is followed by the word `is` (`opena2a is a
 *    separate CLI — install with: ...`). The suite fails if the CLI gains a
 *    command called `is`, and shows that the same line with any other word is
 *    checked.
 * 5. The program name alone (`opena2a`, the guided mode) names no command
 *    and no flag. It is read, and it does not count as an invocation found.
 *
 * A flag must be one the CLI itself defines: for the command, a command above
 * it (the program's own `--ci`, `--json`, `--format`), or the subcommand's
 * help. A command that hands flags it does not define to the tool it runs
 * (`scan`, `secrets`, ...) gets no pass for them: this file cannot tell what
 * that tool takes, and says so in the failure.
 *
 * The suite fails when it finds no page, no invocation in a fenced block, or
 * no command to look up, and it shows on the pages' own lines that a command,
 * a subcommand or a flag the CLI does not have is reported.
 *
 * Nothing is spawned and nothing leaves this machine: the worker threads
 * refuse and record every child process and every connection, and the record
 * must be empty when the suite ends. They get a scratch home and temporary
 * directory, removed afterwards.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Worker } from 'node:worker_threads';
import { classifyInput } from '../../src/router.js';
import { matchIntent } from '../../src/natural/intent-map.js';
import { isPhraseArgument, shouldTryNaturalLanguageFallback } from '../../src/natural/known-commands.js';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(CLI_ROOT, '..', '..');
const PAGES_DIR = path.join(REPO_ROOT, 'docs', 'use-cases');
const CLI_PATH = path.join(CLI_ROOT, 'dist', 'index.js');
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;
const WORKER_TIMEOUT = 60_000;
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

/** Rule 1: `npx [-y] <package>[@tag]` or a bin name, as a word of its own. */
const LAUNCHER_SOURCE =
  `(?<![\\w./@~-])(?:npx\\s+(?:(?:-y|--yes)\\s+)?${escapeRegExp(PACKAGE.name)}(?:@[\\w.-]+)?` +
  `|(?:${BIN_NAMES.map(escapeRegExp).join('|')}))(?![\\w./@-])`;
const isLauncher = (text: string): boolean => new RegExp(LAUNCHER_SOURCE).test(text);

// ---------------------------------------------------------------------------
// Reading the pages
// ---------------------------------------------------------------------------

interface Token {
  text: string;
  /** Written inside quotes: one argument, whatever it holds. */
  quoted: boolean;
}

interface Invocation {
  /** The page, relative to the repository root. */
  page: string;
  /** 1-based line of the page. */
  line: number;
  /** `run`: a block a reader runs. `output`: a capture of what a command printed. */
  block: 'run' | 'output';
  /** The invocation as the page writes it, up to where it ends. */
  text: string;
  /** The words after the program name. */
  args: Token[];
}

interface SetAside {
  page: string;
  line: number;
  text: string;
}

interface PageReading {
  invocations: Invocation[];
  /** Rule 4: the sentences about the program in a block of output. */
  setAside: SetAside[];
  /** The lines that open or close a fence. */
  fenceLines: number;
}

const FENCE = /^\s*(`{3,}|~{3,})\s*([\w+-]*)/;
/** Rule 4: the fence languages of a capture. */
const OUTPUT_LANGUAGES = new Set(['', 'text', 'txt', 'output']);
/** Rule 1: an unquoted word that ends the invocation. `<` alone is a redirect; `<name>` is a placeholder. */
const ENDS_INVOCATION = /^(?:\|\|?|&&?|;|\\|--|#.*|\(.*|\d?>.*|<<?)$/;
/** Rule 4: the word that makes an output line a sentence about the program. */
const SENTENCE_WORD = 'is';

/**
 * The words after the program name, split the way a shell does: quotes group
 * and may sit inside a word, and so does `$( ... )`. Stops where rule 1 ends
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

function readPage(page: string, markdown: string): PageReading {
  const invocations: Invocation[] = [];
  const setAside: SetAside[] = [];
  let fenceLines = 0;
  /** The fence the line is in: its marker and its kind. */
  let fence: { marker: string; block: Invocation['block'] } | null = null;

  markdown.split('\n').forEach((raw, index) => {
    const line = index + 1;
    const mark = FENCE.exec(raw);
    if (fence === null) {
      if (mark !== null) {
        fenceLines++;
        fence = { marker: mark[1], block: OUTPUT_LANGUAGES.has(mark[2].toLowerCase()) ? 'output' : 'run' };
      }
      return;
    }
    // A fence closes on its own marker, at least as long, with nothing after it.
    if (mark !== null && mark[1][0] === fence.marker[0] && mark[1].length >= fence.marker.length && raw.trim() === mark[1]) {
      fenceLines++;
      fence = null;
      return;
    }
    const block = fence.block;

    let readUpTo = 0;
    for (const match of raw.matchAll(new RegExp(LAUNCHER_SOURCE, 'g'))) {
      // A program name inside the arguments of the invocation before it is an argument.
      if (match.index < readUpTo) continue;
      const after = match.index + match[0].length;
      let rest = raw.slice(after);
      // Rule 1: an invocation that starts inside quotes ends where they close.
      const quote = block === 'run' ? openQuoteAt(raw, match.index) : null;
      if (quote !== null && rest.includes(quote)) rest = rest.slice(0, rest.indexOf(quote));
      const { args, length } = readArgs(rest);
      readUpTo = after + length;
      const text = raw.slice(match.index, readUpTo).trim();
      // Rule 4: a sentence about the program, in a block of output.
      if (block === 'output' && args.length > 0 && !args[0].quoted && args[0].text === SENTENCE_WORD) {
        setAside.push({ page, line, text });
        continue;
      }
      invocations.push({ page, line, block, text, args });
    }
  });
  return { invocations, setAside, fenceLines };
}

/** Every `.md` file under docs/use-cases, relative to the repository root, in a fixed order. */
function findPages(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...findPages(full));
    else if (entry.isFile() && entry.name.toLowerCase().endsWith('.md')) out.push(path.relative(REPO_ROOT, full).split(path.sep).join('/'));
  }
  return out.sort();
}

const PAGES = findPages(PAGES_DIR).map((page) => {
  const markdown = fs.readFileSync(path.join(REPO_ROOT, page), 'utf-8');
  return { page, markdown, ...readPage(page, markdown) };
});
const INVOCATIONS = PAGES.flatMap((p) => p.invocations);
const SET_ASIDE = PAGES.flatMap((p) => p.setAside);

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
  if (scratch === '') scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'use-case-pages-'));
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

// ---------------------------------------------------------------------------
// Checking an invocation
// ---------------------------------------------------------------------------

/** Rule 2: `<name>`, `[name]`, `$NAME`, `${NAME}`, `$(command)`. */
const isPlaceholder = (t: Token): boolean => !t.quoted && /^(?:<.*>|\[.*\]|\$[\w{(].*)$/.test(t.text);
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
  const where = `${inv.page} line ${inv.line}: \`${inv.text}\``;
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
      // Rule 3: `--name value` where the CLI declares the flag with a value.
      const takesValue = findOption(chain, name)?.takesValue ?? subcommand?.flags.get(name) ?? false;
      if (takesValue && !token.text.includes('=') && i + 1 < inv.args.length && !isFlag(inv.args[i + 1])) i++;
      continue;
    }
    if (operandSeen) continue;
    const current = chain[chain.length - 1];
    if (chain.length === 1) {
      // Rule 2: `opena2a <command>` names nothing; the flags are still the program's.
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
    // Rule 2: a quoted word and a placeholder are arguments.
    if (token.quoted || isPlaceholder(token)) continue;
    const of = `opena2a ${named.join(' ')}`;
    const firstArgument = current.argumentNames[0];
    if (firstArgument === 'subcommand') {
      const help = await subcommandHelp(current.name, token.text);
      if (help.exists) {
        subcommand = help;
        named.push(token.text);
      } else {
        problems.push(`${where}: the CLI has no subcommand \`${named.join(' ')} ${token.text}\`: \`${help.asked}\` answers "${help.firstLine}"`);
      }
    } else if (firstArgument === 'action') {
      const listed = listedActions(current);
      if (listed.length > 0 && !listed.includes(token.text)) {
        problems.push(`${where}: the CLI has no \`${named.join(' ')} ${token.text}\`: \`${of}\` takes ${listed.join(' | ')}`);
      }
    } else if (current.argumentNames.length === 0 && current.commands.length > 0) {
      problems.push(`${where}: the CLI has no subcommand \`${named.join(' ')} ${token.text}\`: \`${of}\` has ${current.commands.map((c) => c.name).join(', ')}`);
    }
    // Any other declared argument (`[directory]`, `[package]`, `[target]`): rule 2.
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

/** Whether the invocation names anything to look up: rule 5 leaves the program name alone out. */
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

  it('the package gives the program names the pages use', () => {
    expect(BIN_NAMES.length).toBeGreaterThan(0);
    expect(PACKAGE.bin[BIN_NAMES[0]]).toBe(path.relative(CLI_ROOT, CLI_PATH));
    expect(isLauncher(BIN_NAMES[0])).toBe(true);
    expect(isLauncher(`npx ${PACKAGE.name}`)).toBe(true);
    expect(isLauncher(`npx -y ${PACKAGE.name}@latest`)).toBe(true);
    // The package name alone installs the CLI; it does not start it.
    expect(isLauncher(`npm install -g ${PACKAGE.name}`)).toBe(false);
    expect(isLauncher(`~/.${BIN_NAMES[0]}/aim-core`)).toBe(false);
    expect(isLauncher(`https://registry.${BIN_NAMES[0]}.org/badge`)).toBe(false);
  });

  it('there are pages under docs/use-cases, and their fenced blocks hold invocations', () => {
    expect(PAGES.length, 'no .md file was found under docs/use-cases').toBeGreaterThan(0);
    for (const p of PAGES) {
      // Every fence that opens is closed, so no prose is read as a block and no block as prose.
      expect(p.fenceLines % 2, `${p.page}: a fence is left open`).toBe(0);
    }
    expect(INVOCATIONS.filter(namesSomething).length, 'no invocation was found in a fenced block of any page').toBeGreaterThan(0);
    // Both ways of starting the CLI are read, in blocks that are run and in output.
    expect(INVOCATIONS.some((inv) => inv.text.startsWith('npx '))).toBe(true);
    expect(INVOCATIONS.some((inv) => BIN_NAMES.some((bin) => inv.text.startsWith(`${bin} `)))).toBe(true);
    expect(INVOCATIONS.some((inv) => inv.block === 'run')).toBe(true);
    expect(INVOCATIONS.some((inv) => inv.block === 'output')).toBe(true);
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

  it('the pages name commands of that program, so there is something to look up', async () => {
    const root = await commandTree();
    const named = new Set(INVOCATIONS.map((inv) => commandToken(root, inv)?.command.name).filter(Boolean));
    expect(named.size).toBeGreaterThan(1);
    expect(INVOCATIONS.some((inv) => inv.args.some(isFlag))).toBe(true);
  }, TEST_TIMEOUT);
});

describe('every invocation in a fenced block of a page under docs/use-cases is one the CLI has', () => {
  for (const inv of INVOCATIONS) {
    if (!namesSomething(inv)) continue;
    it(`${inv.page} line ${inv.line}: ${inv.text}`, async () => {
      expect(await problemsOf(inv)).toEqual([]);
    }, TEST_TIMEOUT);
  }
});

describe('the rules for a line that is not run as written', () => {
  const read = (lines: string[]): PageReading => readPage('synthetic.md', lines.join('\n'));
  const bin = BIN_NAMES[0];
  const npx = `npx ${PACKAGE.name}`;

  it('rule 1: an invocation ends at an operator, a comment, a bare `--`, a note in parentheses and the closing quote', () => {
    const { invocations } = read([
      '```bash',
      `${npx} one "$HOME" --format json > out.json`,
      `${bin} two my-agent --ci      # No prompts`,
      `${bin} three --json | jq . && ${bin} four; ${bin} five 2>/dev/null`,
      `ssh "$machine" '${npx} six "$HOME" --export-csv /tmp/a.csv' 2>/dev/null --not-a-flag`,
      `${bin} seven -- other --theirs`,
      `${bin} eight --out assets-$(date --iso).csv \\`,
      `      - run: ${npx} nine`,
      '```',
      '```',
      `  Audit:    ${npx} ten audit  (run from project dir --not-a-flag)`,
      '```',
    ]);
    expect(invocations.map((inv) => inv.text)).toEqual([
      `${npx} one "$HOME" --format json`,
      `${bin} two my-agent --ci`,
      `${bin} three --json`,
      `${bin} four`,
      `${bin} five`,
      `${npx} six "$HOME" --export-csv /tmp/a.csv`,
      `${bin} seven`,
      `${bin} eight --out assets-$(date --iso).csv`,
      `${npx} nine`,
      `${npx} ten audit`,
    ]);
    // The flag inside `$( ... )` belongs to the command substituted, not to the invocation.
    expect(invocations[7].args.filter(isFlag).map((t) => t.text)).toEqual(['--out']);
  });

  it('rule 1: a program name inside a path, a URL or a package name starts nothing, and prose outside a fence is not read', () => {
    const { invocations, fenceLines } = read([
      `Run ${bin} nothing here: this line is outside a fence.`,
      '```yaml',
      `  uses: ${bin}-org/trust-badge-action@v1`,
      `  key: \${{ runner.os }}-npm-${bin}`,
      `  run: npm install -g ${PACKAGE.name}`,
      `  Stored in:   /home/dev/.${bin}/aim-core`,
      `  Report: /tmp/${bin}-review-1.html`,
      `![Trust Score](https://registry.${bin}.org/badge/your-package)`,
      '```',
    ]);
    expect(invocations).toEqual([]);
    expect(fenceLines).toBe(2);
  });

  it('rule 2: a quoted word, a placeholder and a shell variable are arguments', () => {
    const { invocations } = read(['```bash', `${bin} <command> "quoted word" [dir] $HOME \${NAME} $(pwd) plain`, '```']);
    expect(invocations[0].args.map((t) => isPlaceholder(t) || t.quoted)).toEqual([true, true, true, true, true, true, false]);
  });

  it('rule 2: a placeholder where the command belongs names nothing, and its flags are still looked up', async () => {
    const root = await commandTree();
    const flag = root.options.flatMap((o) => o.names).find((n) => n.startsWith('--'))!;
    const [fine, wrong] = read(['```bash', `${bin} <command> ${flag}`, `${bin} <command> --no-such-flag-zz`, '```']).invocations;
    expect(await problemsOf(fine)).toEqual([]);
    expect((await problemsOf(wrong)).join('\n')).toContain('no flag `--no-such-flag-zz`');
  }, TEST_TIMEOUT);

  it('rule 3: the word after a flag declared with a value is its value, not a subcommand', async () => {
    const root = await commandTree();
    const valued = root.options.find((o) => o.takesValue && o.names.some((n) => n.startsWith('--')))!;
    const flag = valued.names.find((n) => n.startsWith('--'))!;
    const group = root.commands.find((c) => c.argumentNames[0] === 'subcommand')!;
    // Read as a value, `no-such-word-zz` is not asked about; read as a subcommand it would be a failure.
    const [before, after] = read(['```bash', `${bin} ${flag} no-such-word-zz ${group.name}`, `${bin} ${group.name} ${flag} no-such-word-zz`, '```']).invocations;
    expect(await problemsOf(before)).toEqual([]);
    expect(await problemsOf(after)).toEqual([]);
    const [unvalued] = read(['```bash', `${bin} ${group.name} no-such-word-zz`, '```']).invocations;
    expect((await problemsOf(unvalued)).join('\n')).toContain(`no subcommand \`${group.name} no-such-word-zz\``);
  }, TEST_TIMEOUT);

  it('rule 4: in output, a sentence about the program is set aside, and only that', async () => {
    const root = await commandTree();
    // The rule names one word. A command of that name would make the sentence an invocation.
    expect(findCommand(root, SENTENCE_WORD)).toBeUndefined();

    const sentence = `  ${bin} ${SENTENCE_WORD} a separate CLI — install with: npm i -g ${PACKAGE.name}`;
    const output = read(['```', sentence, `  Fix: ${bin} no-such-command-zz --ci`, '```']);
    expect(output.setAside.map((s) => s.line)).toEqual([2]);
    expect(output.invocations.map((inv) => inv.line)).toEqual([3]);
    expect((await problemsOf(output.invocations[0])).join('\n')).toContain('no command `no-such-command-zz`');

    // The same sentence with another word, and the sentence in a block that is run, are checked and fail.
    const other = read(['```', sentence.replace(` ${SENTENCE_WORD} `, ' was '), '```']);
    expect(other.setAside).toEqual([]);
    expect((await problemsOf(other.invocations[0])).join('\n')).toContain('no command `was`');
    const run = read(['```bash', sentence, '```']);
    expect(run.setAside).toEqual([]);
    expect((await problemsOf(run.invocations[0])).join('\n')).toContain(`no command \`${SENTENCE_WORD}\``);
  }, TEST_TIMEOUT);

  it('rule 4: every line the pages have set aside is such a sentence in a block of output', () => {
    for (const s of SET_ASIDE) {
      const raw = PAGES.find((p) => p.page === s.page)!.markdown.split('\n')[s.line - 1];
      expect(raw, `${s.page} line ${s.line}`).toMatch(new RegExp(`${LAUNCHER_SOURCE}\\s+${SENTENCE_WORD}\\s`));
    }
    // A rule that set aside as much as it read would leave little checked.
    expect(SET_ASIDE.length).toBeLessThan(INVOCATIONS.filter(namesSomething).length);
  });

  it('rule 5: the program name alone is read and names nothing', async () => {
    const { invocations } = read(['```bash', `${bin}                    # Interactive guided wizard`, '```']);
    expect(invocations).toHaveLength(1);
    expect(namesSomething(invocations[0])).toBe(false);
    expect(await problemsOf(invocations[0])).toEqual([]);
  }, TEST_TIMEOUT);

  it('a first word that is no command is an operator or a phrase only where the CLI takes it as one', async () => {
    const root = await commandTree();
    const command = root.commands.find((c) => c.argumentNames[0] !== 'subcommand' && c.argumentNames[0] !== 'args')!;
    const lines = [
      `${bin} ?`,
      `${bin} ~shadow ai`,
      `${bin} find hardcoded credentials`,
      `${bin} "find hardcoded credentials"`,
      // A misspelled command: one word, with a flag, compound, and words no phrase matches.
      `${bin} ${command.name}zz`,
      `${bin} ${command.name}zz my-agent --ci`,
      `${bin} ${command.name}-zz my-agent`,
      `${bin} zzqx zzqy zzqz`,
    ];
    const found = await Promise.all(read(['```bash', ...lines, '```']).invocations.map(problemsOf));
    expect(found.slice(0, 4)).toEqual([[], [], [], []]);
    for (const problems of found.slice(4)) {
      expect(problems).toHaveLength(1);
      expect(problems[0]).toContain('the CLI has no command `');
    }
  }, TEST_TIMEOUT);
});

describe('a page line the CLI does not have fails, naming the page, the line and what is missing', () => {
  const NO_SUCH_FLAG = '--no-such-flag-zz';

  it('a flag the CLI does not have, written after each invocation that names a command', async () => {
    const root = await commandTree();
    const targets = INVOCATIONS.filter((inv) => commandToken(root, inv) !== null);
    expect(targets.length).toBeGreaterThan(0);
    for (const inv of targets) {
      const found = await problemsOf({ ...inv, args: [...inv.args, { text: NO_SUCH_FLAG, quoted: false }] });
      expect(found.some((p) => p.startsWith(`${inv.page} line ${inv.line}:`) && p.includes(`no flag \`${NO_SUCH_FLAG}\``)), `${inv.text}\n${found.join('\n')}`).toBe(true);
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
      expect(found.some((p) => p.startsWith(`${inv.page} line ${inv.line}:`) && p.includes(`no command \`${wrong}\``)), `${inv.text}\n${found.join('\n')}`).toBe(true);
      changed++;
    }
    expect(changed).toBeGreaterThan(0);
  }, TEST_TIMEOUT);

  it('a subcommand the CLI does not have, in place of each subcommand', async () => {
    const root = await commandTree();
    let changed = 0;
    for (const inv of INVOCATIONS) {
      const at = commandToken(root, inv);
      if (at === null || at.command.argumentNames[0] !== 'subcommand') continue;
      const next = inv.args[at.index + 1];
      if (next === undefined || isFlag(next) || next.quoted || isPlaceholder(next)) continue;
      const wrong = `${next.text}zz`;
      const found = await problemsOf(withArg(inv, at.index + 1, wrong));
      expect(found.some((p) => p.startsWith(`${inv.page} line ${inv.line}:`) && p.includes(`no subcommand \`${at.command.name} ${wrong}\``)), `${inv.text}\n${found.join('\n')}`).toBe(true);
      changed++;
    }
    expect(changed).toBeGreaterThan(0);
  }, TEST_TIMEOUT);

  it('a flag the CLI does not define, on a command that hands its flags to another tool', async () => {
    const root = await commandTree();
    const adapter = root.commands.find((c) => c.argumentNames[0] === 'args')!;
    const [inv] = readPage('synthetic.md', ['```bash', `${BIN_NAMES[0]} ${adapter.name} my-agent ${NO_SUCH_FLAG}`, '```'].join('\n')).invocations;
    const found = await problemsOf(inv);
    expect(found).toHaveLength(1);
    expect(found[0]).toContain(`no flag \`${NO_SUCH_FLAG}\``);
    expect(found[0]).toContain('this test cannot tell what that tool takes');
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
