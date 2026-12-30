/**
 * Every `opena2a` and `npx opena2a-cli` invocation the root README.md writes
 * is one the CLI built from this tree has: its command, its subcommand and
 * every flag written with it.
 *
 * What is read from the README, and how the built CLI is asked, is written in
 * readme-commands.ts, which cli-package-readme.test.ts uses for the README npm
 * shows. A failure names the README line, the invocation and the command or
 * flag the CLI does not have.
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
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  BIN_NAMES, CLI_PATH, CLI_ROOT, FENCE, LAUNCHER, PACKAGE, RUN_TIMEOUT,
  help, isFlag, isPlaceholder, logLines, logPath, operandNames, problemsOf, problemsOfFlag,
  readMarkdown, removeSandbox, resolveOperand, sandbox,
  type Invocation,
} from './readme-commands.js';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(CLI_ROOT, '..', '..');
const README = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf-8');
const TEST_TIMEOUT = 120_000;

afterAll(removeSandbox);

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

const { invocations: INVOCATIONS, flags: FLAGS } = readMarkdown(README, 'README.md');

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
    const { cwd, env } = sandbox();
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
      const changed = readMarkdown(readmeWith(inv.line, (text) => text.replace(inv.text, afterCommand(inv, (command) => `${command} ${NO_SUCH_FLAG}`))), 'README.md');
      const found = changed.invocations.filter((c) => c.line === inv.line).flatMap(problemsOf);
      expect(found.some((p) => p.includes(`README.md line ${inv.line}:`) && p.includes(`no flag \`${NO_SUCH_FLAG}\``)), `${inv.text}\n${found.join('\n')}`).toBe(true);
    }
  }, TEST_TIMEOUT);

  it('a command the CLI does not have, in place of each command', () => {
    for (const inv of commandInvocations()) {
      const command = inv.args[0].text;
      const wrong = `${command}zz`;
      const changed = readMarkdown(readmeWith(inv.line, (text) => text.replace(inv.text, afterCommand(inv, () => wrong))), 'README.md');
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
