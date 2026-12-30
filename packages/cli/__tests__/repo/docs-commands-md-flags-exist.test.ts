/**
 * Every `opena2a ...` and `npx opena2a-cli ...` invocation docs/commands.md
 * writes, in a fenced block or a code span, names a command path and flags the
 * CLI built from this tree has.
 *
 * readme-commands.ts finds the invocations and looks them up, as it does for
 * the two READMEs; its header says how. commands-page-complete.test.ts asks it
 * the same of this page while holding that the page names every command. Some
 * wrong words pass both, because the module takes them for an argument or a
 * phrase. They are found here, from what the CLI's own help lists:
 *
 * - `opena2a broker statuszz`: the Usage line lists `<start|stop|status>`.
 * - `opena2a demo aimzz`: the description of `[scenario]` lists
 *   `scenarios: aim, dvaa`.
 * - `opena2a benchmark runzz`: a command that has subcommands and also takes a
 *   directory. A bare word is read as a subcommand; a directory is written
 *   `./runzz`.
 * - `opena2a admin sensors list-pendingzz`, `opena2a config contribute onzz`:
 *   the help lists the words that follow `sensors` and `contribute`.
 * - `opena2a demozz aim`: the CLI answers these words as a phrase. This page is
 *   a command reference, so an unquoted first word must be a command. A quoted
 *   phrase and a `~search` are still asked of the CLI.
 *
 * CHECKED ONLY AS FAR AS THE COMMAND WORD. One test below carries the list of
 * these invocations in its name:
 *
 * - A command src/adapters/registry.ts hands to a Docker image or a Python
 *   tool: today `opena2a train` and `opena2a crypto scan`. The CLI prints no
 *   help of that tool, so it has no record of the tool's flags. Such a flag is
 *   returned as unchecked, never as checked. The one thing more it knows is
 *   the verbs of the Python tool that src/util/rebrand.ts rewrites, so `scan`
 *   is looked up there.
 * - An invocation inside a sentence of a ```text block, which is wrapped prose
 *   the CLI prints: `opena2a scan and opena2a check on a directory`. A line
 *   there that is a label and a command (`Turn on:  opena2a config contribute
 *   on`) is checked in full.
 *
 * For every other adapter, `opena2a <command> --help` lists the words and
 * flags of the tool it runs, and they are looked up there.
 *
 * Nothing after a bare `--` is read, and `<target>`, `<pkg>`, `KEY` and `X` are
 * arguments. What is no invocation is held elsewhere: a flag in a code span of
 * its own (`--no-open`) or in a sentence of the ```text block by
 * commands-page-complete.test.ts, and the `secret set` and `vault revoke` of the
 * `opena2a secrets ...` row by docs/secrets-subcommands.test.ts.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.js';
import { rebrandBundledCommands } from '../../src/util/rebrand.js';
import {
  CLI_PATH, CLI_ROOT, FENCE, LAUNCHER,
  help, isFlag, isPlaceholder, logLines, operandNames, problemsOf, readMarkdown, removeSandbox, sandbox,
  type Invocation,
} from './readme-commands.js';

const FILE = 'docs/commands.md';
const PAGE = fs.readFileSync(path.resolve(CLI_ROOT, '..', '..', FILE), 'utf-8');
const TEST_TIMEOUT = 120_000;

beforeAll(() => {
  // `opena2a registry --help` starts `ai-trust`, a dependency of the CLI, from
  // the PATH. An npm install puts it there; without it the CLI asks `npx`.
  const { env } = sandbox();
  const manifest = createRequire(path.join(CLI_ROOT, 'package.json')).resolve('ai-trust/package.json');
  env.PATH += `${path.delimiter}${path.resolve(manifest, '..', '..', '.bin')}`;
});
afterAll(removeSandbox);

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

interface PageInvocation extends Invocation {
  /** Part of a sentence in a block of output: only its command word is one. */
  inSentence: boolean;
}

const OUTPUT_FENCE = /^\s*[`~]+\s*(?:te?xt|output)?\s*$/;
/** `Turn on:  opena2a ...`: a label, then nothing but the command. */
const LABELLED = new RegExp(`^[^:]*:\\s+${LAUNCHER.source}`);

/** The invocations of the page, each on the line it is written on. */
function readPage(markdown: string): PageInvocation[] {
  const text = markdown
    // A line a trailing `\` continues, as one line; no later line moves.
    .replace(/(?:[^\n]*\\\n)+[^\n]*/g, (lines) =>
      lines.replace(/\s*\\\n\s*/g, ' ') + '\n'.repeat(lines.split('\n').length - 1))
    // `[--limit N]`: an optional flag is a flag.
    .replace(/\[(--?[a-z][^\][`\n]*)\]/g, '$1');

  const sentences: PageInvocation[] = [];
  let fence: 'commands' | 'output' | null = null;
  const lines = text.split('\n');
  const rest = lines.map((raw, index) => {
    if (FENCE.test(raw)) {
      fence = fence !== null ? null : OUTPUT_FENCE.test(raw) ? 'output' : 'commands';
      return raw;
    }
    if (fence !== 'output' || LABELLED.test(raw)) return raw;
    // Wrapped prose: the command word may stand on the next line.
    const next = lines[index + 1] ?? '';
    for (const match of raw.matchAll(new RegExp(LAUNCHER.source, 'g'))) {
      const after = raw.slice(match.index + match[0].length);
      const word = /^\s*([^\s,.;:]+)/.exec(after.trim() === '' && !FENCE.test(next) ? next : after)?.[1];
      if (word === undefined) continue;
      sentences.push({
        file: FILE, line: index + 1, where: 'fenced block', text: `${match[0]} ${word}`,
        args: [{ text: word, quoted: false }], inSentence: true,
      });
    }
    return '';
  });
  const written = readMarkdown(rest.join('\n'), FILE).invocations.map((inv) => ({
    ...inv,
    // `opena2a mcp ...`: the dots stand for the subcommands the row describes.
    args: inv.args.filter((t) => t.text !== '...'),
    inSentence: false,
  }));
  return [...written, ...sentences].filter((inv) => inv.args.length > 0).sort((a, b) => a.line - b.line);
}

// ---------------------------------------------------------------------------
// Checking an invocation
// ---------------------------------------------------------------------------

interface Result {
  /** What the CLI does not have, each by name. */
  problems: string[];
  /** Flags of another tool the CLI has no record of: neither right nor wrong. */
  unchecked: string[];
}

/** A command handed to a tool whose help the CLI never prints. */
function hasNoHelpOfItsTool(command: string): boolean {
  const adapter = ADAPTER_REGISTRY[command];
  return adapter !== undefined && adapter.ownHelp === undefined && (adapter.method === 'docker' || adapter.method === 'python');
}

const onlyTheCommandWord = (inv: PageInvocation): boolean => inv.inSentence || hasNoHelpOfItsTool(inv.args[0].text);

/** A word that can name a subcommand: not quoted, no placeholder, no path. */
const isName = (t: Invocation['args'][number] | undefined): boolean =>
  t !== undefined && !t.quoted && !isFlag(t) && !isPlaceholder(t) && /^[\w-]+$/.test(t.text);

/** The words `opena2a <command>` takes next, where its help lists them and the shared module does not read them. */
function listedWords(command: string): string[] | null {
  const page = help([command]);
  const operand = operandNames(page)[0] ?? '';
  if (operand.includes('|')) return operand.split('|');
  if (operand === 'action') {
    const rows = page.text.split(/^Valid actions:$/m)[1];
    return rows === undefined ? null : [...rows.matchAll(/^ {2}([a-z][\w-]*)/gm)].map((m) => m[1]);
  }
  const named = /^\w+$/.test(operand) ? new RegExp(`\\b${operand}s: ([\\w-]+(?:, [\\w-]+)*)`).exec(page.description) : null;
  if (named) return named[1].split(', ');
  return page.commands.size > 0 ? [...page.commands] : null;
}

/** The words that follow `opena2a <command> <word>`, where the help lists them: `sensors list-pending|approve|reject`. */
function listedAfter(command: string, word: string): string[] | null {
  const text = help([command]).text.replace(/\s+/g, ' ');
  const match = new RegExp(`(?<![\\w-])${word} [<[]?([\\w-]+(?:\\|[\\w-]+)+)`).exec(text);
  return match ? match[1].split('|') : null;
}

function check(inv: PageInvocation): Result {
  const where = `${inv.file} line ${inv.line}: \`${inv.text}\``;
  const root = help([]);
  const [first, second, third] = inv.args;
  const command = first.text;

  if (isName(first) && !root.commands.has(command)) {
    return { problems: [`${where}: the CLI has no command \`${command}\`: it is not in the Commands of \`${root.asked}\``], unchecked: [] };
  }
  if (!isName(first)) return { problems: problemsOf(inv), unchecked: [] };
  if (inv.inSentence) return { problems: [], unchecked: [] };

  if (hasNoHelpOfItsTool(command)) {
    const module = ADAPTER_REGISTRY[command].pythonModule;
    const known = module === undefined || !isName(second)
      || rebrandBundledCommands(`${module} ${second.text}`) === `opena2a ${command} ${second.text}`;
    return {
      problems: known ? [] : [`${where}: the CLI has no record of \`${command} ${second.text}\`: src/util/rebrand.ts lists no such verb of ${module}`],
      unchecked: inv.args.filter(isFlag).map((t) => t.text.split('=')[0]).filter((flag) => !root.flags.has(flag)),
    };
  }

  const problems: string[] = [];
  const asked = help([command]).asked;
  const words = isName(second) ? listedWords(command) : null;
  if (words !== null && !words.includes(second.text)) {
    problems.push(`${where}: the CLI has no \`${command} ${second.text}\`: \`${asked}\` lists ${words.join(', ')}`);
  }
  const later = isName(second) && isName(third) ? listedAfter(command, second.text) : null;
  if (later !== null && !later.includes(third.text)) {
    problems.push(`${where}: the CLI has no \`${command} ${second.text} ${third.text}\`: \`${asked}\` lists ${later.join(', ')}`);
  }
  // A word looked up here is handed on as a quoted one, an argument, so the
  // shared module asks only about the flags; a subcommand with a help page of
  // its own stays, for the flags that page lists.
  const settled = words !== null && !help([command]).commands.has(second.text);
  const args = settled ? [first, { ...second, quoted: true }, ...inv.args.slice(2)] : inv.args;
  return { problems: [...problems, ...problemsOf({ ...inv, args })], unchecked: [] };
}

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

const INVOCATIONS = readPage(PAGE);
const COMMAND_WORD_ONLY = INVOCATIONS.filter(onlyTheCommandWord);
const named = (inv: PageInvocation): string => `line ${inv.line}: ${inv.text}`;

describe(`what this suite reads of ${FILE}`, () => {
  it('dist/index.js exists: run `npm run build` first', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it('it has invocations in fenced blocks and in code spans, with flags, and every fence is closed', () => {
    expect(INVOCATIONS.some((inv) => inv.where === 'fenced block' && !inv.inSentence)).toBe(true);
    expect(INVOCATIONS.some((inv) => inv.where === 'code span')).toBe(true);
    expect(INVOCATIONS.some((inv) => inv.args.some(isFlag))).toBe(true);
    expect(PAGE.split('\n').filter((l) => FENCE.test(l)).length % 2).toBe(0);
  });
});

describe(`every invocation in ${FILE} is one the CLI has`, () => {
  it.each(INVOCATIONS.filter((inv) => !onlyTheCommandWord(inv)).map((inv) => [named(inv), inv] as const))('%s', (_name, inv) => {
    expect(check(inv)).toEqual({ problems: [], unchecked: [] });
  }, TEST_TIMEOUT);

  it(`checked only as far as the command word: ${COMMAND_WORD_ONLY.map(named).join('; ')}`, () => {
    expect(COMMAND_WORD_ONLY.flatMap((inv) => check(inv).problems)).toEqual([]);
  }, TEST_TIMEOUT);
});

describe('the checker, on sample lines', () => {
  const results = (markdown: string): Result[] => readPage(markdown).map(check);

  it.each([
    ['a command', 'Run `opena2a reviewzz my-agent`.', 'no command `reviewzz`'],
    ['a command in the npx form', '```bash\nnpx opena2a-cli reviewzz\n```', 'no command `reviewzz`'],
    ['a command the CLI would answer as a phrase', 'Run `opena2a demozz aim`.', 'no command `demozz`'],
    ['a command in a sentence of output', '```text\nSent by opena2a\ndetectzz, for a server.\n```', 'no command `detectzz`'],
    ['a flag', 'Run `opena2a detect --reportzz`.', 'no flag `--reportzz` for `opena2a detect`'],
    ['a flag in the npx form', '```bash\nnpx opena2a-cli detect --reportzz  # comment\n```', 'no flag `--reportzz`'],
    ['a short flag', 'Run `opena2a runtime tail [-z N]`.', 'no flag `-z`'],
    ['a flag of another command', 'Run `opena2a init --registry`.', 'no flag `--registry` for `opena2a init`'],
    ['a flag on a continued line', '```bash\nopena2a protect \\\n  --dry-run \\\n  --grantzz X\n```', 'no flag `--grantzz`'],
    ['a flag of a subcommand', 'Run `opena2a benchmark run --suitezz X`.', 'no flag `--suitezz` for `opena2a benchmark run`'],
    ['a flag the help of an adapter does not list', 'Run `opena2a fix-all --dry-runzz`.', 'no flag `--dry-runzz`'],
    ['a flag before a bare --', 'Run `opena2a secrets run --onlyzz KEY -- cmd --theirs`.', 'no flag `--onlyzz`'],
    ['a subcommand', 'Run `opena2a mcp auditzz`.', 'no subcommand `mcp auditzz`'],
    ['a subcommand beside a directory', 'Run `opena2a benchmark runzz`.', 'no `benchmark runzz`'],
    ['a subcommand of an adapter with help of its own', 'Run `opena2a broker statuszz`.', 'no `broker statuszz`'],
    ['a scenario', 'Run `opena2a demo aimzz`.', 'no `demo aimzz`'],
    ['an action', 'Run `opena2a config contributezz on`.', 'no `config contributezz`'],
    ['the word after an action', '```text\nTurn on:  opena2a config contribute onzz\n```', 'no `config contribute onzz`'],
    ['the word after a subcommand', 'Run `opena2a admin sensors list-pendingzz`.', 'no `admin sensors list-pendingzz`'],
    ['a verb of the Python tool', 'Run `opena2a crypto scanzz`.', 'no record of `crypto scanzz`'],
  ])('reports by name what the CLI does not have: %s', (_what, markdown, missing) => {
    const problems = results(markdown).flatMap((r) => r.problems);
    expect(problems, problems.join('\n')).toHaveLength(1);
    expect(problems[0]).toContain(`${FILE} line `);
    expect(problems[0]).toContain(missing);
  }, TEST_TIMEOUT);

  it.each([
    'opena2a detect --registry',
    'npx opena2a-cli review --no-open',
    'opena2a check <target>',
    'opena2a trust <pkg>',
    'opena2a identity create --name X --type custom',
    'opena2a runtime tail [-c N]',
    'opena2a benchmark ./runzz --level L2',
    'opena2a benchmark run --suite <path>',
    'opena2a fix-all --dry-run',
    'opena2a config contribute on',
    'opena2a admin sensors approve X --yes',
    'opena2a secrets run --only KEY -- mycmd --no-such-flag-zz',
  ])('nothing is reported for `%s`', (invocation) => {
    expect(results(`Run \`${invocation}\`.`)).toEqual([{ problems: [], unchecked: [] }]);
  }, TEST_TIMEOUT);

  it('a flag of a tool the CLI has no help of is returned as unchecked, not as checked', () => {
    expect(results('Run `opena2a crypto scan --theirs X --json`, then `opena2a train --theirs`.')).toEqual([
      { problems: [], unchecked: ['--theirs'] },
      { problems: [], unchecked: ['--theirs'] },
    ]);
  }, TEST_TIMEOUT);
});

describe('no run left this machine or fetched a package', () => {
  it('no connection to another host was tried, and `npx` was asked for nothing', () => {
    // Every run above has ended by now: the suites of a file run in order.
    expect(logLines('refused')).toEqual([]);
    expect(logLines('npx')).toEqual([]);
  });
});
