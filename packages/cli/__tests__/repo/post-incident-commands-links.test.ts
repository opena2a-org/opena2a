/**
 * docs/post-incident-review.md: every opena2a command, subcommand and flag it
 * names is one the CLI built from this tree has, and every relative link and
 * heading anchor on it resolves.
 *
 * The README sends a reader to this page after an incident. What the page says
 * about the log file and its fields is held by post-incident-review-doc.test.ts;
 * that an `npx opena2a-cli` command on it stands in a block or a code span, by
 * docs-invocation-code-span.test.ts. Neither asks what is asked here.
 *
 * Commands and flags: readme-commands.ts finds the invocations in code blocks
 * and code spans and looks them up in the help the built CLI prints, as it does
 * for the READMEs and docs/commands.md. Four things are added for this page:
 *
 * - An unquoted first word must be a command. The CLI answers some misspelled
 *   ones as a phrase, and this page writes no phrase.
 * - A flag must be in the help of the subcommand it is written with. The help
 *   of `opena2a identity` lists the flags of all its subcommands together.
 * - A command continued with a trailing `\` is read as one line, and an optional
 *   flag (`[--limit N]`) as a flag.
 * - A code span that starts with a `--flag` belongs to the commands of this
 *   page: one of them, or the program itself, must have each flag in it.
 *
 * Not read: a `# comment` in a code block, and a command named without the
 * program name (`identity audit`), which is a phrase like any other here.
 *
 * Links: markdown-links.ts, whose rules docs-pages-links.test.ts states. The
 * page may hold no link at all, so broken ones are also put into it below.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { brokenLinks, proseLines, repository } from './markdown-links.js';
import {
  CLI_PATH, FENCE,
  help, isFlag, isPlaceholder, logLines, operandNames, problemsOf, readMarkdown, removeSandbox, sandbox,
  type Invocation,
} from './readme-commands.js';

const FILE = 'docs/post-incident-review.md';
const PAGE = repository.read(FILE);
const TEST_TIMEOUT = 120_000;

/** What `check` reports of the page with `line` put at its end, beyond what it reports of the page as it is. */
function broughtBy(line: string, check: (markdown: string) => string[]): string[] {
  const before = check(PAGE);
  return check(`${PAGE}\n${line}\n`).filter((problem) => !before.includes(problem));
}

beforeAll(() => {
  sandbox();
});
afterAll(removeSandbox);

// ---------------------------------------------------------------------------
// Commands and flags
// ---------------------------------------------------------------------------

/** The invocations of a page, each on the line it starts on; the program name alone names nothing. */
function invocationsOf(markdown: string): Invocation[] {
  const text = markdown
    // Joined lines leave their line ends behind, so no later line moves.
    .replace(/(?:[^\n]*\\\n)+[^\n]*/g, (lines) =>
      lines.replace(/\s*\\\n\s*/g, ' ') + '\n'.repeat(lines.split('\n').length - 1))
    .replace(/\[(--?[a-z][^\][`\n]*)\]/g, '$1');
  return readMarkdown(text, FILE).invocations.filter((inv) => inv.args.length > 0);
}

function invocationProblems(inv: Invocation): string[] {
  const [first] = inv.args;
  const root = help([]);
  if (!first.quoted && !isFlag(first) && !isPlaceholder(first) && !root.commands.has(first.text)) {
    return [`${FILE} line ${inv.line}: \`${inv.text}\`: the CLI has no command \`${first.text}\`: it is not in the Commands of \`${root.asked}\``];
  }
  const problems = problemsOf(inv);
  const [, second] = inv.args;
  if (problems.length > 0 || second === undefined || second.quoted || isFlag(second) || isPlaceholder(second)) return problems;
  const command = help([first.text]);
  if (operandNames(command)[0] !== 'subcommand' && !command.commands.has(second.text)) return problems;
  const own = help([first.text, second.text]);
  return inv.args
    .filter(isFlag)
    .map((token) => token.text.split('=')[0])
    .filter((flag) => !own.flags.has(flag) && !root.flags.has(flag))
    .map((flag) => `${FILE} line ${inv.line}: \`${inv.text}\`: the CLI has no flag \`${flag}\` in \`${own.asked}\``);
}

/** The flags of each code span that starts with one: `--limit`, `--limit 200`. */
function flagsAlone(markdown: string): Array<{ line: number; flag: string }> {
  return proseLines(markdown).flatMap(({ line, text }) =>
    [...text.matchAll(/`\s*(--[a-z][^`]*)`/gi)].flatMap((span) =>
      [...span[1].matchAll(/(?<!\S)--?[a-z][\w-]*/gi)].map((m) => ({ line, flag: m[0] }))));
}

/** Everything a page names that the CLI does not have. */
function commandProblems(markdown: string): string[] {
  const invocations = invocationsOf(markdown);
  const problems = invocations.flatMap(invocationProblems);
  for (const { line, flag } of flagsAlone(markdown)) {
    const has = (inv: Invocation): boolean =>
      invocationProblems({ ...inv, args: [...inv.args.filter((t) => !isFlag(t)), { text: flag, quoted: false }] }).length === 0;
    if (help([]).flags.has(flag) || invocations.some(has)) continue;
    problems.push(`${FILE} line ${line}: no command this page names has the flag \`${flag}\``);
  }
  return problems;
}

describe(`the commands and flags ${FILE} names`, () => {
  it('dist/index.js exists: run `npm run build` first', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it('are found in a code block and in a code span, one with a flag, and every fence is closed', () => {
    const found = invocationsOf(PAGE);
    expect(found.some((inv) => inv.where === 'fenced block')).toBe(true);
    expect(found.some((inv) => inv.where === 'code span')).toBe(true);
    expect(found.some((inv) => inv.args.some(isFlag))).toBe(true);
    expect(PAGE.split('\n').filter((line) => FENCE.test(line)).length % 2).toBe(0);
  });

  it('are ones the CLI has', () => {
    const problems = commandProblems(PAGE);
    expect(problems, problems.join('\n')).toEqual([]);
  }, TEST_TIMEOUT);

  it.each([
    ['a command', '```bash\nopena2a identityzz audit\n```', 'no command `identityzz`'],
    ['a command the CLI would answer as a phrase', 'Run `opena2a demozz aim`.', 'no command `demozz`'],
    ['a subcommand', 'Run `opena2a identity auditzz`.', 'no subcommand `identity auditzz`'],
    ['a flag in a code block', '```bash\nopena2a identity audit --limitzz 200\n```', 'no flag `--limitzz`'],
    ['a flag in a code span', 'Run `npx opena2a-cli identity audit --sincezz`.', 'no flag `--sincezz`'],
    ['a flag of another subcommand', 'Run `opena2a identity integrate --limit 5`.', 'no flag `--limit`'],
    ['a flag on a continued line', '```bash\nopena2a identity audit \\\n  --limitzz 200\n```', 'no flag `--limitzz`'],
    ['an optional flag', 'Run `opena2a identity audit [--limitzz N]`.', 'no flag `--limitzz`'],
    ['a flag alone', 'Pass `--limitzz` for more.', 'has the flag `--limitzz`'],
    ['a flag alone with a value', 'Pass `--limitzz 500` for more.', 'has the flag `--limitzz`'],
  ])('a wrong one put into the page is reported: %s', (_what, added, missing) => {
    const problems = broughtBy(added, commandProblems);
    expect(problems, problems.join('\n')).toHaveLength(1);
    expect(problems[0]).toContain(`${FILE} line `);
    expect(problems[0]).toContain(missing);
  }, TEST_TIMEOUT);

  it('a right one put into the page is not', () => {
    const added = 'Run `opena2a identity audit [--limit N]`, with `--limit 500` for more and `--json` for a program.';
    expect(broughtBy(added, commandProblems)).toEqual([]);
  }, TEST_TIMEOUT);

  it('no run tried to reach another host or asked `npx` for a package', () => {
    // Every run above has ended by now: the cases of a file run in order.
    expect(logLines('refused')).toEqual([]);
    expect(logLines('npx')).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Links and anchors
// ---------------------------------------------------------------------------

describe(`the relative links and heading anchors of ${FILE}`, () => {
  const linkProblems = (markdown: string): string[] => brokenLinks(repository, FILE, markdown);

  it('resolve', () => {
    const problems = linkProblems(PAGE);
    expect(problems, problems.join('\n')).toEqual([]);
  });

  it.each([
    ['a file', 'no-such-page.md', 'which the repository does not hold'],
    ['a heading of this page', '#no-such-heading', `no heading of ${FILE}`],
    ['a heading of another page', 'commands.md#no-such-heading', 'no heading of docs/commands.md'],
  ])('a link put into the page that leads to no such thing is reported: %s', (_what, target, missing) => {
    const problems = broughtBy(`See [there](${target}).`, linkProblems);
    expect(problems, problems.join('\n')).toHaveLength(1);
    expect(problems[0]).toContain(`: ${target} `);
    expect(problems[0]).toContain(missing);
  });

  it('a link put into the page that resolves is not', () => {
    const own = /^## (.+)$/m.exec(PAGE)?.[1] ?? '';
    const anchor = own.toLowerCase().replace(/ /g, '-');
    const added = `See [the fields](#${anchor}), [this page](${path.basename(FILE)}#${anchor}) and [the README](../README.md).`;
    expect(broughtBy(added, linkProblems)).toEqual([]);
  });
});
