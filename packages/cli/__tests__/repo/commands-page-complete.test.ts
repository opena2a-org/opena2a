/**
 * docs/commands.md, which the root README describes as "every command by job",
 * names every top-level command the CLI has, and no command, subcommand or
 * flag the CLI lacks.
 *
 * Every command is on the page:
 *
 * - The commands are read from the CLI's own sources: each name src/index.ts
 *   registers with `.command('<name>')`, read the way
 *   natural/known-commands.test.ts reads it, and each key of ADAPTER_REGISTRY
 *   in src/adapters/registry.ts, which src/index.ts registers in a loop. An
 *   alias (`secure` for `scan`) is a second name of a command, not a command.
 *   The set is compared with the Commands of `opena2a --help`, so a way of
 *   registering a command that this reading misses fails here.
 * - A command is on the page when an invocation of it, `opena2a <command>`, is
 *   in a code span or in a fenced block of commands. The consent text in the
 *   ```text block is what the CLI prints: a command only that text names is
 *   not written up, and does not count.
 * - A command the CLI hides from its help may be left out through HIDDEN.
 *
 * The page names nothing the CLI lacks: no other test holds that for the whole
 * page. docs/secrets-subcommands.test.ts holds its `opena2a secrets`
 * subcommands. The invocations are read and looked up by readme-commands.ts,
 * the module the tests of the two READMEs use. What this page writes and the
 * READMEs do not is settled here:
 *
 * - `opena2a mcp ...`: the `...` stands for the subcommands the row describes.
 * - `[--limit N]`: an optional flag, looked up like any other. So is each flag
 *   on the lines a trailing `\` continues.
 * - A flag in a code span of its own (`--no-open`, `--level L1`) belongs to the
 *   invocation that opens its table row; elsewhere to the command its paragraph
 *   names, or else to the last command named above it under the same heading.
 * - `opena2a config contribute`: the help lists the actions of `config` under
 *   `Valid actions:`, which the shared module does not read.
 * - `opena2a crypto scan`: the CLI does not ask a Python tool for its help. The
 *   verbs it knows of that tool are the ones src/util/rebrand.ts rewrites.
 * - `opena2a registry <pkg>`: its help is printed by `ai-trust`, so the folder
 *   npm links the CLI's dependencies in is put on the PATH of the runs.
 * - The sentences of the ```text block are wrapped prose. The word after each
 *   `opena2a` must be a command, and each flag one of a command it names.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.js';
import { rebrandBundledCommands } from '../../src/util/rebrand.js';
import {
  CLI_PATH, CLI_ROOT, FENCE, LAUNCHER,
  help, isFlag, logLines, operandNames, problemsOf, problemsOfFlag, readMarkdown, removeSandbox, sandbox,
  type FlagMention, type Invocation,
} from './readme-commands.js';

const FILE = 'docs/commands.md';
const PAGE = fs.readFileSync(path.resolve(CLI_ROOT, '..', '..', FILE), 'utf-8');
const INDEX_SOURCE = fs.readFileSync(path.join(CLI_ROOT, 'src', 'index.ts'), 'utf-8');
const TEST_TIMEOUT = 120_000;

/** The commands the CLI hides from `opena2a --help`, and why the page may leave each out. */
const HIDDEN: Readonly<Record<string, string>> = {
  create: 'the older spelling of `opena2a skill create`, kept so scripts that use it still run',
};

beforeAll(() => {
  // `opena2a registry --help` starts `ai-trust`, a dependency of the CLI, from
  // the PATH. An npm install puts it there; without it the CLI asks `npx`.
  const { env } = sandbox();
  const manifest = createRequire(path.join(CLI_ROOT, 'package.json')).resolve('ai-trust/package.json');
  env.PATH += `${path.delimiter}${path.resolve(manifest, '..', '..', '.bin')}`;
});
afterAll(removeSandbox);

// ---------------------------------------------------------------------------
// The commands, from the sources
// ---------------------------------------------------------------------------

const REGISTERED = [...INDEX_SOURCE.matchAll(/\.command\('([a-z][a-z0-9-]*)/g)].map((m) => m[1]);
const COMMANDS = [...new Set([...REGISTERED, ...Object.keys(ADAPTER_REGISTRY)])].sort();
const REQUIRED = COMMANDS.filter((name) => !(name in HIDDEN));

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/** The page with the forms the shared module does not read rewritten to ones it does; no line moves. */
function rewritten(markdown: string): string {
  return markdown
    .replace(/(?:[^\n]*\\\n)+[^\n]*/g, (lines) =>
      lines.replace(/\s*\\\n\s*/g, ' ') + '\n'.repeat(lines.split('\n').length - 1))
    .replace(/\[(--?[a-z][^\][`\n]*)\]/g, '$1')
    .replace(/`(--[a-z][a-z0-9-]*)[ =][^`\n]+`/g, '`$1`');
}

interface Reading {
  /** The page's lines, with the lines of each block of output left empty. */
  lines: string[];
  /** Each block of output, with the line it starts on. */
  output: Array<{ line: number; text: string }>;
  invocations: Invocation[];
  flags: FlagMention[];
}

function readPage(markdown: string): Reading {
  const output: Reading['output'] = [];
  let fence: 'commands' | 'output' | null = null;
  const lines = rewritten(markdown).split('\n').map((raw, index) => {
    if (FENCE.test(raw)) {
      if (fence !== null) fence = null;
      else {
        fence = /^\s*[`~]+\s*(?:te?xt|output)?\s*$/.test(raw) ? 'output' : 'commands';
        if (fence === 'output') output.push({ line: index + 1, text: '' });
      }
      return raw;
    }
    if (fence !== 'output') return raw;
    output[output.length - 1].text += `${raw}\n`;
    return '';
  });
  const { invocations, flags } = readMarkdown(lines.join('\n'), FILE);
  return {
    lines,
    output,
    flags,
    invocations: invocations.map((inv) => ({ ...inv, args: inv.args.filter((t) => t.text !== '...') })),
  };
}

/** The required commands the page has no invocation of. */
function missingFrom(markdown: string): string[] {
  const named = new Set(readPage(markdown).invocations.map((inv) => inv.args.find((t) => !isFlag(t))?.text));
  return REQUIRED.filter((name) => !named.has(name));
}

// ---------------------------------------------------------------------------
// Looking up what the page names
// ---------------------------------------------------------------------------

/** Whether the CLI has `command word` by a source the shared module does not read. */
function hasWord(command: string, word: string): boolean {
  if (operandNames(help([command]))[0] === 'action') {
    const actions = help([command]).text.split(/^Valid actions:$/m)[1] ?? '';
    return actions.split('\n').some((row) => row.startsWith(`  ${word} `));
  }
  const module = ADAPTER_REGISTRY[command]?.pythonModule;
  return module !== undefined && rebrandBundledCommands(`${module} ${word}`) === `opena2a ${command} ${word}`;
}

function invocationProblems(inv: Invocation): string[] {
  const [command, word] = inv.args;
  if (command && word && !isFlag(command) && !isFlag(word) && help([]).commands.has(command.text) && hasWord(command.text, word.text)) {
    return problemsOf({ ...inv, args: [command, ...inv.args.slice(2)] });
  }
  return problemsOf(inv);
}

/** The words of the command an invocation names, up to its first flag. */
function commandWords(inv: Invocation): Invocation['args'] {
  const end = inv.args.findIndex(isFlag);
  return end === -1 ? inv.args : inv.args.slice(0, end);
}

/** The invocation or command a flag standing alone belongs to; null leaves it to the shared module. */
function ownerOf(mention: FlagMention, page: Reading): Invocation['args'] | null {
  const { commands } = help([]);
  const on = (line: number): Array<Invocation['args']> =>
    page.invocations.filter((inv) => inv.line === line).map(commandWords).filter((args) => args.length > 0);
  if (page.lines[mention.line - 1].startsWith('|')) return on(mention.line)[0] ?? null;
  if ([...mention.earlier, ...mention.later].some((named) => commands.has(named.word))) return null;
  for (let line = mention.line; line > 0; line--) {
    const raw = page.lines[line - 1];
    const words = [...raw.matchAll(/`([a-z][a-z0-9-]*)`/g)].map((m) => m[1]).filter((word) => commands.has(word));
    const owner = on(line).pop() ?? (words.length > 0 ? [{ text: words[words.length - 1], quoted: false }] : null);
    if (owner !== null) return owner;
    if (/^#{1,6}\s/.test(raw)) return null;
  }
  return null;
}

function flagProblems(mention: FlagMention, page: Reading): string[] {
  const owner = ownerOf(mention, page);
  if (owner === null) return problemsOfFlag(mention);
  const args = [...owner, { text: mention.flag, quoted: false }];
  const text = `opena2a ${args.map((t) => t.text).join(' ')}`;
  return invocationProblems({ file: FILE, line: mention.line, where: 'code span', text, args });
}

function outputProblems({ line, text }: Reading['output'][number]): string[] {
  const where = `${FILE}, the output block at line ${line}`;
  const root = help([]);
  const named = [...text.matchAll(new RegExp(`${LAUNCHER.source}\\s+([a-z][a-z0-9-]*)`, 'g'))].map((m) => m[1]);
  const known = named.filter((name) => root.commands.has(name));
  const flags = [...text.matchAll(/(?<![\w-])--[a-z][a-z0-9-]*/g)].map((m) => m[0]);
  return [
    ...named.filter((name) => !root.commands.has(name)).map((name) => `${where}: the CLI has no command \`${name}\``),
    ...flags
      .filter((flag) => !root.flags.has(flag) && !known.some((name) => help([name]).flags.has(flag)))
      .map((flag) => `${where}: the CLI has no flag \`${flag}\` for the commands the block names`),
  ];
}

/** Everything the page names and the CLI does not have. */
function problemsIn(page: Reading): string[] {
  return [
    ...page.invocations.flatMap(invocationProblems),
    ...page.flags.flatMap((mention) => flagProblems(mention, page)),
    ...page.output.flatMap(outputProblems),
  ];
}

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

describe('the commands this suite reads from the sources', () => {
  it('dist/index.js exists: run `npm run build` first', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it('are the commands `opena2a --help` lists, and the hidden ones', () => {
    const aliases = Object.values(ADAPTER_REGISTRY).flatMap((adapter) => adapter.aliases ?? []);
    // commander adds `help` itself.
    const listed = [...help([]).commands].filter((name) => name !== 'help' && !aliases.includes(name));
    expect(listed.length).toBeGreaterThan(0);
    // A name in HIDDEN that the help lists, or that is not registered, fails here.
    expect([...listed, ...Object.keys(HIDDEN)].sort()).toEqual(COMMANDS);
  }, TEST_TIMEOUT);
});

describe(`${FILE} names every top-level command of the CLI`, () => {
  it.each(REQUIRED)('opena2a %s', (name) => {
    expect(missingFrom(PAGE), `${FILE} has no \`opena2a ${name}\` in a code span or a block of commands`).not.toContain(name);
  });

  it('and a command taken off the page is reported by name', () => {
    for (const name of REQUIRED) {
      const without = PAGE.replace(new RegExp(`\\bopena2a ${name}(?![\\w-])`, 'g'), 'opena2a');
      expect(without, name).not.toBe(PAGE);
      expect(missingFrom(without)).toEqual([name]);
    }
  });

  it('and a command only the sample output names is reported', () => {
    const [name] = REQUIRED;
    const without = PAGE.replace(new RegExp(`\\bopena2a ${name}(?![\\w-])`, 'g'), 'opena2a');
    expect(missingFrom(`${without}\n\`\`\`text\nopena2a ${name}\n\`\`\`\n`)).toEqual([name]);
    expect(missingFrom(`${without}\n\`\`\`bash\nopena2a ${name}\n\`\`\`\n`)).toEqual([]);
  });
});

describe(`${FILE} names no command, subcommand or flag the CLI lacks`, () => {
  const page = readPage(PAGE);

  it('it has invocations, flags that stand alone and a block of output, and every fence is closed', () => {
    expect(page.invocations.length).toBeGreaterThan(0);
    expect(page.flags.length).toBeGreaterThan(0);
    expect(page.output.length).toBeGreaterThan(0);
    expect(page.lines).toHaveLength(PAGE.split('\n').length);
    expect(page.lines.filter((l) => FENCE.test(l)).length % 2).toBe(0);
  });

  it('every invocation, flag and line of output', () => {
    expect(problemsIn(page)).toEqual([]);
  }, TEST_TIMEOUT);

  const lineCount = PAGE.split('\n').length;
  /** What is found in the page with a section added at its end. */
  function foundWith(section: string): string[] {
    const { lines, invocations, flags, output } = readPage(`${PAGE}\n${section}\n`);
    const added = ({ line }: { line: number }): boolean => line > lineCount;
    return problemsIn({ lines, invocations: invocations.filter(added), flags: flags.filter(added), output: output.filter(added) });
  }

  it.each([
    ['a command', 'Run `opena2a reviewzz my-agent`.', 'no command `reviewzz`'],
    ['a subcommand', 'Run `opena2a mcp auditzz`.', 'no subcommand `mcp auditzz`'],
    ['an action of config', 'Run `opena2a config contributezz on`.', '`config contributezz`'],
    ['a verb of the Python tool', 'Run `opena2a crypto scanzz`.', '`crypto scanzz`'],
    ['a flag', 'Run `opena2a detect --reportzz`.', 'no flag `--reportzz`'],
    ['an optional flag', 'Run `opena2a identity audit [--limitzz N]`.', 'no flag `--limitzz`'],
    ['a flag on a continued line', '```bash\nopena2a protect \\\n  --dry-run \\\n  --grantzz X\n```', 'no flag `--grantzz`'],
    ['a flag alone in a row', '| `opena2a review` | With `--registry X`, unlike `opena2a detect`. |', 'no flag `--registry` for `opena2a review`'],
    ['a flag alone below its command', '## `init`\n\nIt takes `--no-open`.', 'no flag `--no-open` for `opena2a init`'],
    ['a flag alone after its command', 'On `init`, `--registry` is read.', 'no flag `--registry` for `opena2a init`'],
    ['a command in output', '```text\nSent by opena2a\ndetectzz, for a server\n```', 'no command `detectzz`'],
    ['a flag in output', '```text\nShown by opena2a detect --registryzz.\n```', 'no flag `--registryzz`'],
  ])('%s the CLI does not have is found', (_what, section, missing) => {
    const found = foundWith(section);
    expect(found, found.join('\n')).toHaveLength(1);
    expect(found[0]).toContain(missing);
  }, TEST_TIMEOUT);

  it('no run tried another host or fetched a package', () => {
    // Every run above has ended by now: the suites of a file run in order.
    expect(logLines('refused')).toEqual([]);
    expect(logLines('npx')).toEqual([]);
  });
});
