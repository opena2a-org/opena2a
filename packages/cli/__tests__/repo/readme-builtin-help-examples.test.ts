/**
 * The root README.md shows, under "Built-in help", the inputs a new user is
 * likely to try first: a search by keyword (`opena2a "~credentials"`) and a
 * phrase in natural language. readme-commands.test.ts holds that every command
 * and flag the README names exists, and cli-output-commands.test.ts that every
 * command the CLI's own text suggests exists. This suite holds that each of
 * these example inputs produces a result: the CLI answers a search that finds
 * nothing, and a phrase it does not understand, with exit code 0 too, so the
 * exit code alone says nothing about an example.
 *
 * WHAT IS READ. README.md itself: the fenced block under the heading
 * "Built-in help", read line by line with readme-commands.ts, which splits a
 * line into words the way a shell does and drops its `# comment`. An input is
 * a line whose first word after the program name is written in quotes, or is
 * no command of `opena2a --help`. The page writes its search in quotes and its
 * phrase as plain words; either may be written the other way, and the shell
 * hands the CLI the same words. The program name alone (the guided mode) and a
 * line that names a command are no input. The suite fails when the block holds
 * no search or no phrase, so it cannot pass on an empty list. This file holds
 * no copy of the examples.
 *
 * WHAT IS ASKED OF EACH INPUT. It is run with the built CLI, and
 *
 * - the run ends with exit code 0;
 * - its output names at least one command, and every command it names is a row
 *   of the Commands section of `opena2a --help`: this file holds no list of
 *   commands;
 * - a search (`~keyword`) prints at least one numbered result under
 *   `Commands matching "keyword":`;
 * - a phrase prints `Matched: opena2a <command>`, and `Run with:` the same.
 *
 * HOW IT IS RUN. In the scratch folder of readme-commands.ts: a home, a
 * temporary directory and a working directory of its own, an environment
 * built from nothing with usage events off (`OPENA2A_TELEMETRY=off`) and the
 * classifier check left at its default (`OPENA2A_NANOMIND_BLOCK` unset), a
 * preload that refuses and records a connection to any other host, and an
 * `npx` that records what it was asked for and exits 1. Both records must be
 * empty at the end. spawnSync gives the child no terminal, so the CLI prints
 * the command a phrase matched and does not run it.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  CLI_PATH, CLI_ROOT, FENCE, RUN_TIMEOUT,
  help, isFlag, isPlaceholder, logLines, readMarkdown, removeSandbox, sandbox,
  type Invocation,
} from './readme-commands.js';

const FILE = 'README.md';
const HEADING = 'Built-in help';
const TEST_TIMEOUT = 120_000;
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;

const README = fs.readFileSync(path.resolve(CLI_ROOT, '..', '..', FILE), 'utf-8').replace(/\r\n/g, '\n');

afterAll(removeSandbox);

// ---------------------------------------------------------------------------
// Reading the README
// ---------------------------------------------------------------------------

/** The 1-based lines inside the first fenced block under `heading`, or null when there is none before the next heading. */
export function blockUnder(markdown: string, heading: string): { first: number; last: number } | null {
  const lines = markdown.split('\n');
  const isHeading = (line: string): boolean => /^#{1,6}\s/.test(line);
  const at = lines.findIndex((line) => isHeading(line) && line.replace(/^#+\s+/, '').trim() === heading);
  if (at === -1) return null;
  let open = -1;
  for (let i = at + 1; i < lines.length; i++) {
    if (FENCE.test(lines[i])) {
      if (open !== -1) return { first: open + 2, last: i };
      open = i;
    } else if (open === -1 && isHeading(lines[i])) {
      return null;
    }
  }
  return null;
}

/** Every invocation of the fenced block under `heading`, in reading order. */
export function invocationsUnder(markdown: string, heading: string, file: string): Invocation[] {
  const block = blockUnder(markdown, heading);
  if (block === null) return [];
  return readMarkdown(markdown, file).invocations.filter(
    (inv) => inv.where === 'fenced block' && inv.line >= block.first && inv.line <= block.last,
  );
}

type Kind = 'search' | 'phrase';

/** The form of input the first word gives: `~keyword` is a search, anything else a phrase. */
const kindOf = (inv: Invocation): Kind => (inv.args[0].text.startsWith('~') ? 'search' : 'phrase');

/**
 * The inputs among the invocations: words for the CLI to interpret, none of
 * them a flag or a placeholder, the first in quotes or no command of
 * `opena2a --help`.
 */
export function inputsOf(invocations: Invocation[]): Invocation[] {
  const commands = help([]).commands;
  return invocations.filter((inv) => {
    const [first] = inv.args;
    if (first === undefined || inv.args.some((t) => isFlag(t) || isPlaceholder(t))) return false;
    return first.quoted || !commands.has(first.text);
  });
}

const BLOCK = invocationsUnder(README, HEADING, FILE);
const where = (inv: Invocation): string => `${inv.file} line ${inv.line}: \`${inv.text}\``;

// ---------------------------------------------------------------------------
// Asking the built CLI
// ---------------------------------------------------------------------------

interface Answer {
  status: number | null;
  stdout: string;
  stderr: string;
  /** Each `opena2a <command>` the output names, once. */
  named: string[];
  /** The command of each numbered row of a search, in order. */
  results: string[];
  /** The command of the `Matched:` line, or null. */
  matched: string | null;
  /** The command of the `Run with:` line, or null. */
  offered: string | null;
}

/** What the output of a run says, read the same way for an example and for a sample. */
export function readAnswer(status: number | null, stdout: string, stderr: string): Answer {
  const first = (pattern: RegExp): string | null => pattern.exec(stdout)?.[1] ?? null;
  return {
    status,
    stdout,
    stderr,
    named: [...new Set([...stdout.matchAll(/\bopena2a ([a-z][\w-]*)/g)].map((m) => m[1]))],
    results: [...stdout.matchAll(/^\s*\d+\.\s+opena2a ([a-z][\w-]*)/gm)].map((m) => m[1]),
    matched: first(/^Matched: opena2a ([a-z][\w-]*)/m),
    offered: first(/^Run with: opena2a ([a-z][\w-]*)/m),
  };
}

/** Runs the CLI with the words a shell hands it, with no terminal. */
function ask(words: string[]): Answer {
  const { cwd, env } = sandbox();
  const res = spawnSync(process.execPath, [CLI_PATH, ...words], { cwd, env, encoding: 'utf8', timeout: RUN_TIMEOUT });
  return readAnswer(res.status, (res.stdout ?? '').replace(STRIP_ANSI, ''), (res.stderr ?? '').replace(STRIP_ANSI, ''));
}

const askInput = (inv: Invocation): Answer => ask(inv.args.map((t) => t.text));

/** What an input's answer lacks; empty when the example delivers. */
export function problemsOfAnswer(inv: Invocation, answer: Answer, commands: Set<string>): string[] {
  const problems: string[] = [];
  const printed = `${answer.stdout}${answer.stderr}`.trim() || '(it printed nothing)';
  if (answer.status !== 0) problems.push(`${where(inv)}: exited ${answer.status}, not 0:\n${printed}`);
  if (answer.named.length === 0) problems.push(`${where(inv)}: the output names no command:\n${printed}`);
  for (const name of answer.named.filter((n) => !commands.has(n))) {
    problems.push(`${where(inv)}: the output names \`opena2a ${name}\`, a command \`opena2a --help\` does not list`);
  }
  if (kindOf(inv) === 'search') {
    const query = inv.args[0].text.slice(1);
    if (!answer.stdout.includes(`Commands matching "${query}":`) || answer.results.length === 0) {
      problems.push(`${where(inv)}: the search for "${query}" printed no result:\n${printed}`);
    }
  } else if (answer.matched === null) {
    problems.push(`${where(inv)}: the phrase matched no command: the output has no \`Matched: opena2a <command>\` line:\n${printed}`);
  } else if (answer.offered !== answer.matched) {
    problems.push(`${where(inv)}: matched \`opena2a ${answer.matched}\` but \`Run with:\` names ${answer.offered === null ? 'nothing' : `\`opena2a ${answer.offered}\``}`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

describe(`what this suite reads of ${FILE}`, () => {
  it('dist/index.js exists: run `npm run build` first', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it(`the page has a fenced block under "${HEADING}" that starts the CLI`, () => {
    expect(blockUnder(README, HEADING), `${FILE} has no fenced block under a heading "${HEADING}"`).not.toBeNull();
    expect(BLOCK.length).toBeGreaterThan(0);
  });

  it('the block holds at least one search and at least one phrase', () => {
    const inputs = inputsOf(BLOCK);
    expect(inputs.filter((inv) => kindOf(inv) === 'search').map((inv) => inv.text)).not.toEqual([]);
    expect(inputs.filter((inv) => kindOf(inv) === 'phrase').map((inv) => inv.text)).not.toEqual([]);
    // The search is written in quotes, as the page tells the reader to keep it.
    expect(inputs.filter((inv) => inv.args[0].quoted).map((inv) => inv.text)).not.toEqual([]);
  }, TEST_TIMEOUT);

  it('the program\'s own command list is there to compare with', () => {
    const root = help([]);
    expect(root.status).toBe(0);
    expect(root.commands.size).toBeGreaterThan(10);
  }, TEST_TIMEOUT);

  it('the runs have usage events off and the classifier check at its default', () => {
    const { env } = sandbox();
    expect(env.OPENA2A_TELEMETRY).toBe('off');
    expect(env.OPENA2A_NANOMIND_BLOCK).toBeUndefined();
  });
});

describe(`each input under "${HEADING}" in ${FILE} leads to a command the CLI has`, () => {
  it.each<Kind>(['search', 'phrase'])('every %s exits 0 and names a command of `opena2a --help`, with a result of its kind', (kind) => {
    const inputs = inputsOf(BLOCK).filter((inv) => kindOf(inv) === kind);
    expect(inputs.length).toBeGreaterThan(0);
    const commands = help([]).commands;
    const problems = inputs.flatMap((inv) => problemsOfAnswer(inv, askInput(inv), commands));
    expect(problems, problems.join('\n')).toEqual([]);
  }, TEST_TIMEOUT);
});

describe('the reader and the checks, on samples', () => {
  const read = (block: string): Invocation[] =>
    invocationsUnder(`# Page\n\n## ${HEADING}\n\n\`\`\`bash\n${block}\n\`\`\`\n\n## Install\n\n\`\`\`bash\nopena2a "~later"\n\`\`\`\n`, HEADING, 'sample.md');

  it('reads the inputs of the block under the heading, and of no other block', () => {
    const inputs = inputsOf(read('opena2a "~keys"   # search\nopena2a "scan for secrets"\nopena2a look for secrets  # phrase\nopena2a\nopena2a init\nopena2a frobnicate --now'));
    expect(inputs.map((inv) => [inv.line, kindOf(inv), inv.args.map((t) => t.text)])).toEqual([
      [6, 'search', ['~keys']],
      [7, 'phrase', ['scan for secrets']],
      [8, 'phrase', ['look', 'for', 'secrets']],
    ]);
  }, TEST_TIMEOUT);

  it('reads nothing where the heading or its block is missing', () => {
    expect(invocationsUnder('## Other\n\n```bash\nopena2a "~keys"\n```\n', HEADING, 'sample.md')).toEqual([]);
    expect(invocationsUnder(`## ${HEADING}\n\nNo block here.\n\n## Install\n\n\`\`\`bash\nopena2a "~keys"\n\`\`\`\n`, HEADING, 'sample.md')).toEqual([]);
  });

  it('a search that finds nothing exits 0 and is reported', () => {
    const [search] = read('opena2a "~zzqqxxv"');
    const answer = askInput(search);
    expect(answer.status).toBe(0);
    expect(answer.results).toEqual([]);
    const problems = problemsOfAnswer(search, answer, help([]).commands).join('\n');
    expect(problems).toContain('sample.md line 6');
    expect(problems).toContain('the output names no command');
    expect(problems).toContain('the search for "zzqqxxv" printed no result');
  }, TEST_TIMEOUT);

  it('a phrase the CLI does not understand exits 0 and is reported', () => {
    const [phrase] = read('opena2a "zzqqxxv plugh xyzzy"');
    const answer = askInput(phrase);
    expect(answer.status).toBe(0);
    expect(answer.matched).toBeNull();
    const problems = problemsOfAnswer(phrase, answer, help([]).commands).join('\n');
    expect(problems).toContain('the output names no command');
    expect(problems).toContain('the phrase matched no command');
  }, TEST_TIMEOUT);

  it('an answer that names a command the CLI lacks, or exits 1, is reported', () => {
    const [search] = read('opena2a "~keys"');
    const commands = help([]).commands;
    const lacking = readAnswer(0, '\nCommands matching "keys":\n\n  1. opena2a protectzz\n     Sample\n', '');
    expect(problemsOfAnswer(search, lacking, commands).join('\n')).toContain('names `opena2a protectzz`, a command `opena2a --help` does not list');
    const failed = readAnswer(1, '', "error: unknown command 'keys'\n");
    expect(problemsOfAnswer(search, failed, commands).join('\n')).toContain('exited 1, not 0');
    const [phrase] = read('opena2a "scan for secrets"');
    const other = readAnswer(0, '\nMatched: opena2a protect\nSample\n\nRun with: opena2a init\n', '');
    expect(problemsOfAnswer(phrase, other, commands).join('\n')).toContain('matched `opena2a protect` but `Run with:` names `opena2a init`');
  }, TEST_TIMEOUT);
});

describe('no run left this machine or fetched a package', () => {
  it('no connection to another host was tried, and `npx` was asked for nothing', () => {
    // Every run above has ended by now: the suites of a file run in order.
    expect(logLines('refused')).toEqual([]);
    expect(logLines('npx')).toEqual([]);
  });
});
