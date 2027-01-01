/**
 * Every `opena2a ...` and `npx opena2a-cli ...` command the CLI's own text
 * tells a person to run names a command, a subcommand and flags the CLI built
 * from this tree has: the `Fix:` line of a finding, a hint, a usage line, an
 * example of a help page, a next step.
 *
 * WHAT IS READ. Every string literal and every piece of a template literal
 * under packages/cli/src (the TypeScript, the scripts of the HTML report and
 * the search index), taken from the syntax tree, so a comment is never read.
 * A suggestion starts where the program name stands as a word of its own, as
 * readme-commands.ts defines it: not in `opena2a-cli`, `opena2a.org`,
 * `~/.opena2a/` or `opena2a-guard`. It ends at the first of:
 *
 * - the end of the line, or of the piece: a literal cut by an interpolation is
 *   checked up to the interpolation, and a word the interpolation cuts in two
 *   is not read;
 * - the next program name on the line (`opena2a init && opena2a harden-soul`);
 * - the closing mark, when the program name stands right after an opening
 *   one: a quote, a backtick or a bracket (`run "opena2a login" again`);
 * - a closing HTML tag (`<code>opena2a review</code>`);
 * - two spaces, which set the description of an example or a comment apart
 *   (`opena2a init      Security assessment`);
 * - the mark that ends a clause, written onto a word (`opena2a setup).`,
 *   `opena2a comply: classification failed`). A `.` that stands alone is the
 *   current directory.
 *
 * What is left is one line of a fenced block to readme-commands.ts, which
 * splits it into words the way a shell does, drops a `# comment` and reads
 * nothing after a bare `--`.
 *
 * WHAT IT IS COMPARED WITH. The help the built CLI prints, through the module
 * the tests of the READMEs and of docs/commands.md use. This file holds no
 * list of commands, subcommands or flags. A word after a command that takes a
 * directory, a package or a file is an argument, so the prose that follows a
 * command in a sentence (`opena2a protect moves them to ...`) names nothing;
 * after a command that takes a subcommand, the next word must be one.
 *
 * The first word must be a command of `opena2a --help`. The CLI would take
 * a misspelled one for a phrase and answer it, so only the forms of input
 * the root help names are asked of the CLI: `?`, `~query`, a quoted phrase,
 * and the example phrases listed in PHRASES.
 *
 * HANDED ON. A command src/adapters/registry.ts hands to HackMyAgent,
 * Secretless, ai-trust, a Docker image or a Python tool takes the words and
 * flags of that tool, and the CLI's own parser lists none of them. Its
 * command word is checked. A flag written with it counts as checked only
 * where the help the CLI prints for the command lists it; any other is
 * counted as NOT CHECKED, never as wrong. The word after the command is
 * looked up where that help lists the subcommands (`opena2a secrets init`,
 * `opena2a broker start`); where it lists none, the word is a subcommand of
 * the tool or an argument, and is counted as not checked too
 * (`opena2a scan attack`, `opena2a registry express`). The suite prints both
 * counts and names each flag and word.
 *
 * NOT A SUGGESTION. The program name alone (`opena2a`, or `opena2a ` before
 * an interpolation) names no command, and nothing is read after `--help`.
 * The few texts where a word follows the program name and no command is
 * meant are listed in NOT_A_SUGGESTION, each with the reason; an entry that
 * matches nothing fails the suite.
 *
 * KNOWN FAULTS. A suggestion that names a command or flag the CLI lacks is
 * listed in KNOWN_FAULTS with its file, its text and what is wrong. The suite
 * fails on a wrong suggestion that is not listed, and on a listed one that is
 * no longer found wrong, so the list can only shrink.
 *
 * Nothing is downloaded: every run of the CLI is a `--help`, or one of the
 * phrases its help gives as an example, in the sandbox of readme-commands.ts.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import ts from 'typescript';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.js';
import { rebrandBundledCommands } from '../../src/util/rebrand.js';
import {
  CLI_PATH, CLI_ROOT, LAUNCHER,
  help, isFlag, isPlaceholder, logLines, operandNames, problemsOf, readMarkdown, removeSandbox, resolveOperand, sandbox,
  type Invocation,
} from './readme-commands.js';

const SRC = path.join(CLI_ROOT, 'src');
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
// The two lists
// ---------------------------------------------------------------------------

interface KnownFault {
  /** The source file, from packages/cli. */
  file: string;
  /** The suggestion as the file writes it, cut as the header says. */
  text: string;
  /** The words of this suite's finding that name what the CLI lacks. */
  missing: string;
  /** What is wrong, in one line. */
  wrong: string;
}

/**
 * Suggestions the CLI prints today that name something it does not have. Each
 * waits for a change of its source file; when that lands, the entry must go.
 */
const KNOWN_FAULTS: KnownFault[] = [
  {
    file: 'src/commands/create/index.ts',
    text: 'opena2a create skill my-skill',
    missing: 'no command `create`',
    wrong: 'the example of the "unknown type" error names `create`, a hidden command `opena2a --help` does not list; the listed form is `opena2a skill create my-skill`',
  },
  {
    file: 'src/commands/identity.ts',
    text: 'opena2a runtime --init',
    missing: 'no flag `--init`',
    wrong: 'the suggestion for ARP, in the trust score and after attach, passes `--init`, which `runtime` answers with "Unknown runtime subcommand: --init"; the subcommand is `opena2a runtime init`',
  },
  {
    file: 'src/shield/report-html.ts',
    text: 'opena2a shield policy --enforce',
    missing: 'no flag `--enforce`',
    wrong: 'the Shield report offers it to copy under its policy check; `shield policy` has no `--enforce` (the flag belongs to `guard`) and takes only `diff` and `accept <hash>`',
  },
];

interface NotASuggestion {
  file: string;
  /** What follows the program name, cut as the header says. */
  text: string;
  why: string;
}

/** Texts where a word follows the program name and no command is meant. */
const NOT_A_SUGGESTION: NotASuggestion[] = [
  { file: 'src/commands/init.ts', text: 'command can', why: '"no opena2a command can": the sentence says no command does this' },
  { file: 'src/util/crypto-key-files.ts', text: 'command rewrites it', why: '"no opena2a command rewrites it": the same' },
  { file: 'src/util/crypto-key-files.ts', text: 'command can do', why: '"which no opena2a command can do": the same' },
  { file: 'src/shield/integrity.ts', text: 'shield hook >>>', why: 'the line that opens the block Shield writes to a shell profile' },
  { file: 'src/shield/integrity.ts', text: 'shield hook <<<', why: 'the line that closes that block' },
];

/**
 * The examples of natural-language input the root help gives. They are run
 * with the built CLI, which must answer with a command it has. Any other
 * first word that is no command is a fault.
 */
const PHRASES: Array<{ file: string; text: string }> = [
  { file: 'src/index.ts', text: 'find secrets' },
  { file: 'src/index.ts', text: 'audit my project' },
];

// ---------------------------------------------------------------------------
// Reading the source
// ---------------------------------------------------------------------------

interface Piece {
  file: string;
  /** 1-based line of the source file the text stands on. */
  line: number;
  text: string;
  /** An interpolation follows: the last word may be cut in two. */
  cut: boolean;
}

function sourceFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(full);
    return /\.(?:[cm]?[jt]sx?|json)$/.test(entry.name) && !entry.name.endsWith('.d.ts') ? [full] : [];
  }).sort();
}

/** The text of every string literal and template piece of one file, line by line. */
export function piecesOf(code: string, file: string): Piece[] {
  const kind = file.endsWith('.json') ? ts.ScriptKind.JSON : /\.[cm]?jsx?$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const source = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true, kind);
  const out: Piece[] = [];
  const add = (node: ts.Node, text: string, cut: boolean): void => {
    // The line of a piece that spans several is counted from where it starts.
    const first = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
    const lines = text.split('\n');
    lines.forEach((line, index) => out.push({ file, line: first + index, text: line, cut: cut && index === lines.length - 1 }));
  };
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) add(node, node.text, false);
    else if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node)) add(node, node.text, true);
    else if (ts.isTemplateTail(node)) add(node, node.text, false);
    ts.forEachChild(node, visit);
  };
  visit(source);
  return out;
}

const CLOSER: Record<string, string> = { '"': '"', "'": "'", '`': '`', '(': ')', '[': ']' };
const EVERY_LAUNCHER = new RegExp(LAUNCHER.source, 'g');

interface Suggestion extends Invocation {
  /** What follows the program name, as it is handed to the shared reader. */
  after: string;
}

/** The suggestions of one piece: each program name with the words that belong to it. */
export function suggestionsOf(piece: Piece): Suggestion[] {
  const matches = [...piece.text.matchAll(EVERY_LAUNCHER)];
  return matches.flatMap((match, index) => {
    const start = match.index + match[0].length;
    const last = index === matches.length - 1;
    let after = piece.text.slice(start, last ? undefined : matches[index + 1].index);
    // `(discovered by opena2a)`, `"opena2a"`: the program name alone.
    if (!/^\s/.test(after)) return [];
    // A word the interpolation cuts in two is no word yet.
    if (last && piece.cut) after = after.replace(/\S+$/, '');
    const closer = CLOSER[piece.text[match.index - 1] ?? ''];
    if (closer !== undefined && after.includes(closer)) after = after.slice(0, after.indexOf(closer));
    after = after
      .replace(/^\s+/, '')
      .replace(/<\/.*$/, '')
      .replace(/\s{2,}.*$/, '')
      .replace(/(?<=\S)[.,;:!?)]+(?=\s|$).*$/, '')
      // `opena2a init && ${next}`: the operator belongs to no command.
      .replace(/\s+(?:&&|\|\||\||;)\s*$/, '')
      // `[--limit N]`: an optional flag is a flag.
      .replace(/\[(--?[a-z][^\][`\n]*)\]/g, '$1')
      // `on|off|--enable|--disable`: the flags among the alternatives are flags.
      .replace(/\S*\|--\S*/g, (word) => word.split('|').filter((part) => part.startsWith('--')).join(' '))
      .trim();
    const read = readMarkdown(`\`\`\`\n${match[0]} ${after}\n\`\`\``, piece.file).invocations[0];
    if (read === undefined || read.args.length === 0) return [];
    // `opena2a --help for available commands`: the help is printed whatever follows.
    const helpAt = read.args.findIndex((t) => !t.quoted && (t.text === '--help' || t.text === '-h'));
    const args = helpAt === -1 ? read.args : read.args.slice(0, helpAt + 1);
    return [{ ...read, args, line: piece.line, after }];
  });
}

// ---------------------------------------------------------------------------
// Checking a suggestion
// ---------------------------------------------------------------------------

interface Result {
  /** What the CLI does not have, each by name. */
  problems: string[];
  /** Flags of a tool the command is handed to, which the help the CLI prints does not list. */
  uncheckedFlags: string[];
  /** Words after a handed-on command whose help lists no subcommands: a subcommand of the tool, or an argument. */
  uncheckedWords: string[];
}

/** The adapter a command word is handed to, by its name or an alias. */
function adapterOf(command: string) {
  return ADAPTER_REGISTRY[command] ?? Object.values(ADAPTER_REGISTRY).find((a) => a.aliases?.includes(command));
}

/** A word that can name a command or a subcommand: not quoted, no placeholder, no path. */
const isName = (t: Invocation['args'][number] | undefined): boolean =>
  t !== undefined && !t.quoted && !isFlag(t) && !isPlaceholder(t) && /^[\w-]+$/.test(t.text);

/**
 * The words `opena2a <command>` takes next, where its help lists them and the
 * shared module does not read them; as docs-commands-md-flags-exist.test.ts
 * reads them: `<start|stop|status>`, the rows under `Valid actions:`,
 * `scenarios: aim, dvaa`, the Commands of a command that also takes a directory.
 */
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

/** The two forms of smart input the root help names: `?` and `~query`. */
const isSmartInput = (t: Invocation['args'][number]): boolean => t.text === '?' || t.text.startsWith('~');

export function check(inv: Invocation, phrases: string[] = []): Result {
  const where = `${inv.file} line ${inv.line}: \`${inv.text}\``;
  const root = help([]);
  const ok = (problems: string[]): Result => ({ problems, uncheckedFlags: [], uncheckedWords: [] });

  // The program's own options may stand before the command: `opena2a --format json benchmark`.
  let at = 0;
  while (at < inv.args.length && isFlag(inv.args[at])) {
    at += root.flags.get(inv.args[at].text) === true ? 2 : 1;
  }
  const [first, second, third] = inv.args.slice(at);
  if (first === undefined) return ok(problemsOf(inv));
  const command = first.text;

  if (!root.commands.has(command) || first.quoted) {
    // A search, the advisor or a phrase is asked of the CLI. Any other word
    // here must be a command: the CLI would take a misspelled one for a phrase.
    const input = first.quoted || isSmartInput(first) || phrases.includes(inv.args.map((t) => t.text).join(' '));
    return ok(input ? problemsOf(inv) : [`${where}: the CLI has no command \`${command}\`: it is not in the Commands of \`${root.asked}\``]);
  }

  const adapter = adapterOf(command);
  if (adapter === undefined) {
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
    // shared module asks only about the flags; a subcommand with a help page
    // of its own stays, for the flags that page lists.
    const settled = words !== null && !help([command]).commands.has(second.text);
    const args = settled ? [...inv.args.slice(0, at + 1), { ...second, quoted: true }, ...inv.args.slice(at + 2)] : inv.args;
    return ok([...problems, ...problemsOf({ ...inv, args })]);
  }

  // Handed on. The word after the command is looked up where the help the CLI
  // prints lists the subcommands; the flags are looked up in that help, and
  // nothing after the first flag is read as a word.
  const problems: string[] = [];
  const uncheckedWords: string[] = [];
  const known = [root];
  const word = isName(second) ? second.text : null;
  if (adapter.ownHelp === undefined && (adapter.method === 'docker' || adapter.method === 'python')) {
    // The CLI prints no help of this tool. The one thing more it knows is the
    // verbs of the Python tool that src/util/rebrand.ts rewrites.
    const module = adapter.pythonModule;
    if (word !== null && module !== undefined && rebrandBundledCommands(`${module} ${word}`) !== `opena2a ${command} ${word}`) {
      problems.push(`${where}: the CLI has no record of \`${command} ${word}\`: src/util/rebrand.ts lists no such verb of ${module}`);
    } else if (word !== null && module === undefined) {
      uncheckedWords.push(word);
    }
  } else {
    const page = help([command]);
    known.push(page);
    if (page.status !== 0) problems.push(`${where}: \`${page.asked}\` exited ${page.status}`);
    const words = word === null ? null : listedWords(command);
    if (word === null || word === adapter.subcommand) {
      // `opena2a scan secure`: the router takes the tool's own verb off again.
    } else if (words !== null) {
      if (!words.includes(word)) problems.push(`${where}: the CLI has no \`${command} ${word}\`: \`${page.asked}\` lists ${words.join(', ')}`);
    } else {
      const said: string[] = [];
      const sub = resolveOperand(command, word, where, said);
      if (sub) known.push(sub);
      if (said.some((problem) => problem.includes('this test cannot tell'))) uncheckedWords.push(word);
      else problems.push(...said);
    }
  }
  const flags = [...new Set(inv.args.slice(at + 1).filter(isFlag).map((t) => t.text.split('=')[0]))];
  return { problems, uncheckedWords, uncheckedFlags: flags.filter((flag) => !known.some((page) => page.flags.has(flag))) };
}

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

const relative = (file: string): string => path.relative(CLI_ROOT, file).split(path.sep).join('/');
const ALL = sourceFiles(SRC).flatMap((file) => piecesOf(fs.readFileSync(file, 'utf-8'), relative(file)).flatMap(suggestionsOf));
const isExcluded = (s: Suggestion): boolean => NOT_A_SUGGESTION.some((n) => n.file === s.file && n.text === s.after);
const SUGGESTIONS = ALL.filter((s) => !isExcluded(s));
const phrasesOf = (file: string): string[] => PHRASES.filter((p) => p.file === file).map((p) => p.text);

/** One check per distinct suggestion of a file. */
const DISTINCT = [...new Map([...SUGGESTIONS].reverse().map((s) => [`${s.file}\n${s.text}`, s])).values()].reverse();

describe('what this suite reads of packages/cli/src', () => {
  it('dist/index.js exists: run `npm run build` first', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it('it finds suggestions in many files, with subcommands and flags', () => {
    expect(new Set(SUGGESTIONS.map((s) => s.file)).size).toBeGreaterThan(40);
    expect(SUGGESTIONS.length).toBeGreaterThan(400);
    expect(SUGGESTIONS.some((s) => s.args.some(isFlag))).toBe(true);
    // The README's quick start shows init printing this one.
    expect(SUGGESTIONS.some((s) => s.file === 'src/commands/init.ts' && s.text === 'opena2a protect')).toBe(true);
  });

  it('every entry of NOT_A_SUGGESTION and of PHRASES still stands in its file', () => {
    expect(NOT_A_SUGGESTION.filter((n) => !ALL.some((s) => s.file === n.file && s.after === n.text))).toEqual([]);
    expect(PHRASES.filter((p) => !ALL.some((s) => s.file === p.file && s.after === p.text))).toEqual([]);
  });
});

describe('every command the CLI\'s own text suggests is one the CLI has', () => {
  it('no suggestion names a command, subcommand or flag the CLI lacks, but the known faults; and each known fault is still one', () => {
    const results = DISTINCT.map((s) => ({ s, ...check(s, phrasesOf(s.file)) }));
    const found = results.flatMap((r) => r.problems.map((problem) => ({ file: r.s.file, text: r.s.text, problem })));
    const isThis = (k: KnownFault, f: (typeof found)[number]): boolean =>
      k.file === f.file && k.text === f.text && f.problem.includes(k.missing);
    const unlisted = found.filter((f) => !KNOWN_FAULTS.some((k) => isThis(k, f))).map((f) => f.problem);
    const mended = KNOWN_FAULTS
      .filter((k) => !found.some((f) => isThis(k, f)))
      .map((k) => `${k.file}: \`${k.text}\` is no longer found wrong (${k.missing}): take it out of KNOWN_FAULTS`);

    const named = (r: (typeof results)[number], what: string): string => `  ${r.s.file} line ${r.s.line}: \`${r.s.text}\`: ${what}`;
    const flags = results.flatMap((r) => r.uncheckedFlags.map((flag) => named(r, flag)));
    const words = results.flatMap((r) => r.uncheckedWords.map((word) => named(r, word)));
    const faulty = results.filter((r) => r.problems.length > 0).length;
    // Written to the stream itself: the runner shows it for a passing file too.
    process.stdout.write([
      `cli-output-commands: ${DISTINCT.length} suggestions checked (${SUGGESTIONS.length} written in ${new Set(SUGGESTIONS.map((s) => s.file)).size} files; one check for each text of a file); ${DISTINCT.length - faulty} name only what the CLI has.`,
      `${flags.length} flags left unchecked as handed on to another tool:`,
      ...flags,
      `${words.length} words after a handed-on command left unchecked, a subcommand of the tool or an argument:`,
      ...words,
      `${KNOWN_FAULTS.length} known faults listed:`,
      ...KNOWN_FAULTS.map((k) => `  ${k.file}: \`${k.text}\`: ${k.wrong}`),
      '',
    ].join('\n'));

    expect(unlisted, unlisted.join('\n')).toEqual([]);
    expect(mended, mended.join('\n')).toEqual([]);
  }, 10 * TEST_TIMEOUT);
});

describe('the reader and the checker, on sample source', () => {
  const read = (code: string): Suggestion[] => piecesOf(code, 'src/sample.ts').flatMap(suggestionsOf);
  const results = (code: string): Result[] => read(code).map((s) => check(s));
  const FINE: Result = { problems: [], uncheckedFlags: [], uncheckedWords: [] };

  it.each([
    ['a command', `const fix = 'opena2a protectzz';`, 'no command `protectzz`'],
    ['a command in a Fix line', `out.write('  Fix:    opena2a reviewzz .\\n');`, 'no command `reviewzz`'],
    ['a command in the npx form', `const hint = "  npx opena2a-cli protectzz";`, 'no command `protectzz`'],
    ['a command the CLI would answer as a phrase', `const hint = 'Run: opena2a demozz aim';`, 'no command `demozz`'],
    ['a subcommand', `const hint = 'No policy loaded. Run: opena2a shield initzz';`, 'no subcommand `shield initzz`'],
    ['a subcommand in backticks, in a sentence', 'const hint = "Review it with `opena2a guard diffzz`; then sign.";', 'no subcommand `guard diffzz`'],
    ['a subcommand in a template', 'const hint = `Run: opena2a guard signzz ${dir}`;', 'no subcommand `guard signzz`'],
    ['an action', `const hint = 'Enable with: opena2a config contributezz on';`, 'no `config contributezz`'],
    ['the word after a subcommand', `const hint = 'approve: opena2a admin sensors approvezz ';`, 'no `admin sensors approvezz`'],
    ['a flag', `const fix = 'opena2a protect --dry-runzz';`, 'no flag `--dry-runzz` for `opena2a protect`'],
    ['a flag of another command', `const fix = 'opena2a init --dry-run';`, 'no flag `--dry-run` for `opena2a init`'],
    ['a flag of a subcommand', `const fix = 'opena2a shield recover --archive-logzz';`, 'no flag `--archive-logzz`'],
    ['a flag before an interpolation', 'const fix = `opena2a identity create --namezz ${name}`;', 'no flag `--namezz`'],
    ['an optional flag of a usage line', `const usage = 'Usage: opena2a trust <package-name> [--sourcezz npm|pypi|github]';`, 'no flag `--sourcezz`'],
    ['a flag in a sentence', `const error = 'opena2a review cannot use --quiet and --verbosezz together.';`, 'no flag `--verbosezz`'],
    ['a command in HTML', `const html = '<code class="cmd">opena2a reviewzz</code><button data-cmd="opena2a review">Copy</button>';`, 'no command `reviewzz`'],
    ['the second command of a line', `const fix = 'opena2a init && opena2a harden-soulzz';`, 'no command `harden-soulzz`'],
    ['a subcommand of a handed-on command whose help lists them', `const fix = 'opena2a secrets initzz';`, 'no subcommand `secrets initzz`'],
    ['a verb of the broker', `const fix = 'opena2a broker startzz';`, 'no `broker startzz`'],
  ])('reports by name what the CLI does not have: %s', (_what, code, missing) => {
    const problems = results(code).flatMap((r) => r.problems);
    expect(problems, problems.join('\n')).toHaveLength(1);
    expect(problems[0]).toContain('src/sample.ts line 1');
    expect(problems[0]).toContain(missing);
  }, TEST_TIMEOUT);

  it.each([
    `const fix = 'opena2a protect';`,
    `const fix = 'opena2a protect . --dry-run';`,
    `out.write('  Fix:    opena2a shield init --shell-hook\\n');`,
    'const hint = `Run "opena2a login --server ${url}" first, then ${next}.`;',
    `const hint = 'Check the login (opena2a login) and the agent (opena2a setup).';`,
    `const row = '  $ opena2a check <package>         Is this safe to install?';`,
    `const prose = 'opena2a protect moves them to Secretless AI and rewrites the source.';`,
    `const hint = 'Run opena2a --help for available commands.';`,
    `const usage = 'Usage: opena2a guard hook <install|uninstall|status>';`,
    `const fix = 'opena2a --format json benchmark ./my-agent';`,
    `const fix = 'opena2a scan secure';`,
  ])('nothing is reported for %s', (code) => {
    const all = results(code);
    expect(all.length).toBeGreaterThan(0);
    for (const result of all) expect(result).toEqual(FINE);
  }, TEST_TIMEOUT);

  it.each([
    ['the package name', `const pkg = 'npm install -g opena2a-cli protectzz';`],
    ['a URL', `const url = 'https://opena2a.org/docs protectzz';`],
    ['a folder of the home directory', `const dir = '~/.opena2a/shield protectzz';`],
    ['a file name', `const marker = 'opena2a-guard protectzz';`],
    ['the program name alone', `const name = 'opena2a'; const shown = "(discovered by opena2a)";`],
    ['the program name before an interpolation', 'const usage = `Usage: opena2a ${command} protectzz`;'],
    ['a word the interpolation cuts in two', 'const version = `opena2a v${version}`;'],
    ['a comment', `// Run: opena2a protectzz\n/* opena2a reviewzz */ const n = 1;`],
  ])('reads no suggestion in %s', (_what, code) => {
    expect(read(code)).toEqual([]);
  });

  it('a literal cut by an interpolation is checked up to the interpolation', () => {
    expect(read('const fix = `opena2a shield policy accept ${hash} --yeszz`;').map((s) => s.text)).toEqual(['opena2a shield policy accept']);
  });

  it('a flag of a handed-on command that its help does not list is returned as unchecked, not as wrong', () => {
    expect(results(`const a = 'opena2a broker start --theirs 1'; const b = 'opena2a train --theirs'; const c = 'opena2a fix-all --dry-run';`)).toEqual([
      { ...FINE, uncheckedFlags: ['--theirs'] },
      { ...FINE, uncheckedFlags: ['--theirs'] },
      FINE,
    ]);
  }, TEST_TIMEOUT);

  it('a phrase is asked of the CLI only when it is listed as one', () => {
    const [phrase] = read(`const example = '$ opena2a find secrets';`);
    expect(check(phrase, ['find secrets'])).toEqual(FINE);
    expect(check(phrase).problems.join('\n')).toContain('no command `find`');
  }, TEST_TIMEOUT);
});

describe('no run left this machine or fetched a package', () => {
  it('no connection to another host was tried, and `npx` was asked for nothing', () => {
    // Every run above has ended by now: the suites of a file run in order.
    expect(logLines('refused')).toEqual([]);
    expect(logLines('npx')).toEqual([]);
  });
});
