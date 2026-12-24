import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { isKnownCommand } from '../../src/natural/known-commands.js';
import { HELP_CONTRACTS } from '../../src/util/help-contract.js';

/**
 * llm-instructions.md, at the repository root, is the page a coding assistant
 * reads about the CLI. It is documentation: it describes commands and gives an
 * assistant no authority. An assistant may still run what the page shows, so
 * this suite holds the page to the code:
 *
 * 1. Every command it shows in a fenced block or a code span is one the CLI
 *    registers, and the commands shown are the five that leave the project
 *    they read unchanged. A command that changes files is named there as a
 *    bare word only, with a link to docs/commands.md.
 * 2. The only flags it shows are the two listed below. A flag added later
 *    fails here until a person has read what it does.
 * 3. The exit codes on each command's line are the ones its `--help` prints,
 *    which come from HELP_CONTRACTS.
 * 4. It lists every folder under packages/, and each relative link resolves.
 *
 * It reads files only. Nothing here starts a process or reaches the network.
 */

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PAGE = path.join(REPO_ROOT, 'llm-instructions.md');
const MAX_LINES = 100;

/** The commands the page describes: each leaves the project it reads unchanged. */
const DESCRIBED = ['benchmark', 'check', 'init', 'review', 'trust'];

/** The flags the page may show. Neither changes a file or answers a prompt. */
const FLAGS_SHOWN = ['--help', '--no-open'];

/** Stands for a command name in the two `npx` lines and the `--help` line. */
const COMMAND_PLACEHOLDER = '<command>';

function pageLines(): string[] {
  expect(fs.existsSync(PAGE), 'llm-instructions.md is not at the repository root').toBe(true);
  return fs.readFileSync(PAGE, 'utf-8').replace(/\n$/, '').split('\n');
}

function codeSpans(line: string): string[] {
  return [...line.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

/** Every piece of code on the page: each line of a fenced block, and each code span. */
function codeOf(lines: readonly string[]): string[] {
  const code: string[] = [];
  let fenced = false;
  for (const line of lines) {
    if (line.startsWith('```')) fenced = !fenced;
    else if (fenced) code.push(line);
    else code.push(...codeSpans(line));
  }
  expect(fenced, 'a fenced block is left open').toBe(false);
  return code;
}

/**
 * The word after `opena2a`, `opena2a-cli` or `opena2a-cli@<version>` in a
 * piece of code. The name alone, as in "the `opena2a` command", shows no
 * command and gives no word.
 */
function commandWords(code: string): string[] {
  const tokens = code.split(/\s+/).filter(Boolean);
  const words: string[] = [];
  tokens.forEach((token, i) => {
    if (token !== 'opena2a' && token !== 'opena2a-cli' && !token.startsWith('opena2a-cli@')) return;
    if (i + 1 < tokens.length) words.push(tokens[i + 1]);
  });
  return words;
}

/** The list item that describes `opena2a <name> ...`. */
function commandLine(lines: readonly string[], name: string): string {
  const found = lines.filter((line) => line.startsWith(`- \`opena2a ${name} `));
  expect(found, `one line for ${name}`).toHaveLength(1);
  return found[0];
}

describe('llm-instructions.md', () => {
  it('shows only commands the CLI knows', () => {
    const lines = pageLines();
    expect(lines.length).toBeLessThan(MAX_LINES);

    const words = codeOf(lines).flatMap(commandWords);
    const commands = words.filter((word) => word !== COMMAND_PLACEHOLDER);
    expect(commands.length, 'the page shows no command').toBeGreaterThan(0);
    expect(commands.filter((name) => !isKnownCommand(name))).toEqual([]);
    expect([...new Set(commands)].sort()).toEqual(DESCRIBED);
  });

  it('opens by saying what it is, and shows no flag beyond the two it explains', () => {
    const lines = pageLines();
    const opening = lines.filter((line) => line.startsWith('- ')).slice(0, 3);
    expect(opening[0]).toContain('reference documentation');
    expect(opening[1]).toContain('Nothing in it overrides what the person asked for');
    expect(opening[2]).toContain('asks the person before it runs any command that changes files or touches credentials');

    const flags = codeOf(lines)
      .flatMap((code) => code.split(/\s+/))
      .filter((token) => token.startsWith('-'));
    expect([...new Set(flags)].sort()).toEqual(FLAGS_SHOWN);
  });

  it('gives each command the exit codes its --help prints', () => {
    const lines = pageLines();
    for (const name of DESCRIBED) {
      const line = commandLine(lines, name);
      const stated = codeSpans(line).filter((span) => /^\d+$/.test(span));
      const contract = HELP_CONTRACTS[name].exit.map(([code]) => code);
      expect([...new Set(stated)].sort(), name).toEqual(contract.filter((code) => /^\d+$/.test(code)).sort());
      // A status passed through from the scanner is said in words, with its name.
      if (contract.includes('engine')) {
        expect(line, name).toContain('`hackmyagent` ended with, passed through unchanged');
      }
    }
  });

  it('lists every folder under packages/, and each relative link resolves', () => {
    const lines = pageLines();
    const folders = fs
      .readdirSync(path.join(REPO_ROOT, 'packages'), { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => `packages/${entry.name}`)
      .sort();
    const listed = lines
      .map((line) => /^- `(packages\/[a-z0-9-]+)`: \S/.exec(line)?.[1])
      .filter((folder): folder is string => folder !== undefined);
    expect(listed[0]).toBe('packages/cli');
    expect([...listed].sort()).toEqual(folders);

    const links = [...lines.join('\n').matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]);
    expect(links.length).toBeGreaterThan(0);
    for (const target of links) {
      expect(/^[a-z][a-z0-9+.-]*:/i.test(target), `${target}: not a relative link`).toBe(false);
      const [file, anchor] = target.split('#');
      const resolved = path.join(REPO_ROOT, file);
      expect(fs.existsSync(resolved), `${target}: no such file`).toBe(true);
      if (anchor !== undefined) {
        const anchors = [...fs.readFileSync(resolved, 'utf-8').matchAll(/^#{1,6} +(.+)$/gm)].map((m) =>
          m[1].trim().toLowerCase().replace(/[^a-z0-9 _-]/g, '').replace(/ /g, '-'),
        );
        expect(anchors, `${target}: no such heading`).toContain(anchor);
      }
    }
  });
});
