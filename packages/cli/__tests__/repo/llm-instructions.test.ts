import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.js';

/**
 * `llm-instructions.md`, at the repository root, tells an LLM how to run the
 * CLI and where things are in a clone. An LLM acts on what it reads, so a
 * command that is not registered, a path that is not there or a link that
 * leads nowhere is worse here than in a page a person skims. This suite
 * holds the file to the tree:
 *
 *   - every `opena2a <command>` it names is registered by the CLI's source;
 *   - every repository path it names exists;
 *   - every relative link resolves, heading anchor included;
 *   - README.md links to the file from its Documentation list.
 *
 * Each rule is a function over text, so the negative cases below run it on a
 * planted copy held in memory. Nothing here writes to the tree.
 */

// packages/cli/__tests__/repo/ -> four levels up is the repository root. The
// suite runs with packages/cli as its working directory, so the root is
// resolved from this file's own location.
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const DOC = 'llm-instructions.md';
const CLI_ENTRY = 'packages/cli/src/index.ts';

function read(rel: string): string {
  return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
}

interface Registered {
  /** The declared arguments, e.g. `[subcommand] [args...]`; empty when none. */
  readonly args: string;
  /** The `.description(...)` of the command; empty for an alias. */
  readonly description: string;
  /** Registered from the adapter registry: its arguments pass through to another tool. */
  readonly adapter: boolean;
}

/**
 * The commands the CLI's source registers: each `.command('<name> ...')` in
 * the entry file, plus each key and alias of the adapter registry, which the
 * entry file registers in a loop (`program.command(name)`).
 */
function registeredCommands(): Map<string, Registered> {
  const source = read(CLI_ENTRY);
  const commands = new Map<string, Registered>();
  const declarations = [...source.matchAll(/\.command\('([a-z][a-z0-9-]*)([^']*)'/g)];
  declarations.forEach((match, i) => {
    const end = i + 1 < declarations.length ? declarations[i + 1].index : source.length;
    const body = source.slice(match.index, end);
    const description = /\.description\('((?:[^'\\]|\\.)*)'\)/.exec(body);
    commands.set(match[1], {
      args: match[2].trim(),
      description: description ? description[1] : '',
      adapter: false,
    });
  });
  for (const [name, config] of Object.entries(ADAPTER_REGISTRY)) {
    const entry: Registered = { args: '[args...]', description: config.description, adapter: true };
    commands.set(name, entry);
    for (const alias of config.aliases ?? []) commands.set(alias, entry);
  }
  return commands;
}

/**
 * `opena2a <word>` or `npx opena2a-cli <word>`, anywhere in the text, with
 * the word after it when there is one. A flag, a `<placeholder>` or a quoted
 * argument is not a word, so `opena2a --help` names no command. The name on
 * its own in a code span (the backtick closes right after it) names none
 * either, which is how the file writes the binary's name in a sentence.
 */
const NAMED_COMMAND =
  /(?<![\w@/.-])(?:npx (?:-y )?opena2a-cli|opena2a)[ \t]+([a-z][a-z0-9-]*)(?:[ \t]+([a-z][a-z0-9-]*))?/g;

interface Named {
  readonly command: string;
  readonly next: string | undefined;
  readonly line: number;
}

function namedCommands(markdown: string): Named[] {
  const named: Named[] = [];
  markdown.split(/\r?\n/).forEach((text, i) => {
    for (const match of text.matchAll(NAMED_COMMAND)) {
      named.push({ command: match[1], next: match[2], line: i + 1 });
    }
  });
  return named;
}

/**
 * Commands the text names and the source does not register, as `line: name`.
 *
 * A command declared as `<name> [subcommand] ...` or `<name> [action] ...`
 * takes its second word as a subcommand. That word must be one the command's
 * own description lists, since the description is where the entry file names
 * them (`'MCP server identity management (audit|sign|verify)'`). The second
 * word of any other command is an argument and is not checked, and an
 * adapter command passes its arguments to a tool outside this repository.
 */
function unregistered(markdown: string, registered: ReadonlyMap<string, Registered>): string[] {
  const problems: string[] = [];
  for (const { command, next, line } of namedCommands(markdown)) {
    const entry = registered.get(command);
    if (!entry) {
      problems.push(`${line}: opena2a ${command}`);
      continue;
    }
    if (next === undefined || entry.adapter) continue;
    if (!/^\[(?:subcommand|action)\]/.test(entry.args)) continue;
    const listed = entry.description.split(/[^a-z0-9-]+/i).includes(next);
    if (!listed) problems.push(`${line}: opena2a ${command} ${next}`);
  }
  return problems;
}

/** The top-level folders of the tree, the ones a path in the file can start with. */
function topLevelFolders(): string[] {
  return fs
    .readdirSync(REPO_ROOT, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.') && entry.name !== 'node_modules')
    .map((entry) => entry.name);
}

/**
 * The repository paths the text names: every token that starts with a
 * top-level folder and a slash, wherever it stands, and every code span that
 * reads as a file name (`README.md`). A path under the home directory, a
 * scoped package name and a URL are not repository paths.
 */
function namedPaths(markdown: string, folders: readonly string[]): string[] {
  const paths = new Set<string>();
  const rooted = new RegExp(`(?<![\\w@~/.:-])(?:${folders.join('|')})/[\\w./-]*`, 'g');
  for (const match of markdown.matchAll(rooted)) paths.add(match[0].replace(/\.+$/, ''));
  for (const match of markdown.matchAll(/`([^`\s]+)`/g)) {
    if (/^[\w.-]+\.(?:md|json|ts|mjs|js|sh|txt|yml|yaml)$/.test(match[1])) paths.add(match[1]);
  }
  return [...paths].sort();
}

function missingPaths(markdown: string, folders: readonly string[]): string[] {
  return namedPaths(markdown, folders).filter((rel) => !fs.existsSync(path.join(REPO_ROOT, rel)));
}

/** Link targets that are not web or mail links, as written. */
function relativeLinks(markdown: string): string[] {
  return [...markdown.matchAll(/\]\(([^)\s]+)\)/g)]
    .map((match) => match[1])
    .filter((target) => !/^(?:https?:|mailto:)/.test(target));
}

/** The anchor GitHub gives a heading: lower case, punctuation dropped, spaces to hyphens. */
function headingAnchors(markdown: string): Set<string> {
  const anchors = new Set<string>();
  let inFence = false;
  for (const line of markdown.split(/\r?\n/)) {
    if (/^\s*(?:`{3}|~{3})/.test(line)) {
      inFence = !inFence;
      continue;
    }
    const heading = inFence ? null : /^#{1,6}\s+(.*?)\s*$/.exec(line);
    if (!heading) continue;
    anchors.add(
      heading[1]
        .toLowerCase()
        .replace(/[^\w\- ]/g, '')
        .replace(/ /g, '-'),
    );
  }
  return anchors;
}

/**
 * Relative links that do not resolve. The file sits at the root, so a target
 * resolves against the root; `self` is the text an anchor-only link points
 * into. A target outside the tree does not resolve.
 */
function brokenLinks(markdown: string): string[] {
  return relativeLinks(markdown).filter((target) => {
    const [file, anchor = ''] = target.split('#');
    const full = file === '' ? path.join(REPO_ROOT, DOC) : path.resolve(REPO_ROOT, file);
    if (full !== REPO_ROOT && !full.startsWith(REPO_ROOT + path.sep)) return true;
    if (!fs.existsSync(full)) return true;
    if (anchor === '') return false;
    if (!full.endsWith('.md')) return true;
    const text = file === '' ? markdown : fs.readFileSync(full, 'utf-8');
    return !headingAnchors(text).has(anchor);
  });
}

/** The link targets of the "In this repository" list under "## Documentation". */
function documentationListLinks(readme: string): string[] {
  const lines = readme.split(/\r?\n/);
  const start = lines.findIndex((line) => line === '## Documentation');
  if (start === -1) return [];
  const end = lines.findIndex((line, i) => i > start && line.startsWith('## '));
  const section = lines.slice(start + 1, end === -1 ? undefined : end);
  const label = section.findIndex((line) => line === 'In this repository:');
  if (label === -1) return [];
  const items: string[] = [];
  // The list is the run of `- ` lines after the label; the blank line or the
  // sentence that follows it ends it.
  for (const line of section.slice(label + 1)) {
    if (line.startsWith('- ')) items.push(line);
    else if (items.length > 0) break;
  }
  return relativeLinks(items.join('\n'));
}

describe('llm-instructions.md is held to the tree', () => {
  const doc = read(DOC);
  const readme = read('README.md');
  const registered = registeredCommands();
  const folders = topLevelFolders();

  // --- The instruments read what they claim to read ----------------------

  it('reads the registered commands from the entry file and the adapter registry', () => {
    // A parser that found nothing would pass every command check below.
    for (const name of ['init', 'protect', 'review', 'check', 'identity', 'shield', 'telemetry']) {
      expect(registered.has(name), name).toBe(true);
      expect(registered.get(name)?.adapter, name).toBe(false);
    }
    for (const name of ['scan', 'secrets', 'train']) {
      expect(registered.get(name)?.adapter, name).toBe(true);
    }
    expect(registered.get('mcp')).toEqual({
      args: '[subcommand] [server]',
      description: 'MCP server identity management (audit|sign|verify)',
      adapter: false,
    });
    expect(registered.get('init')?.args).toBe('[directory]');
  });

  it('finds the commands, paths and links the file names', () => {
    const commands = new Set(namedCommands(doc).map((named) => named.command));
    expect(commands.size).toBeGreaterThanOrEqual(20);
    expect(namedPaths(doc, folders).length).toBeGreaterThanOrEqual(15);
    expect(relativeLinks(doc)).toContain('docs/commands.md');
    expect(relativeLinks(doc)).toContain('CONTRIBUTING.md');
  });

  // --- The file ----------------------------------------------------------

  it('names only commands the CLI source registers', () => {
    expect(unregistered(doc, registered)).toEqual([]);
  });

  it('gives the quick-start order: init, protect, review', () => {
    const order = namedCommands(doc)
      .map((named) => named.command)
      .filter((command) => ['init', 'protect', 'review'].includes(command));
    const first = (command: string): number => order.indexOf(command);
    expect(first('init')).toBe(0);
    expect(first('protect')).toBeGreaterThan(first('init'));
    expect(first('review')).toBeGreaterThan(first('protect'));
  });

  it('names only repository paths that exist', () => {
    expect(missingPaths(doc, folders)).toEqual([]);
  });

  it('carries no relative link that does not resolve', () => {
    expect(brokenLinks(doc)).toEqual([]);
  });

  it('is linked from the "In this repository" list of the README', () => {
    expect(documentationListLinks(readme)).toContain(DOC);
  });

  // --- The negative cases ------------------------------------------------

  it('reports a command the source does not register', () => {
    // The file ends with a newline, so the planted sentence is its next line.
    expect(doc.endsWith('\n')).toBe(true);
    const planted = `${doc}Run \`opena2a frobnicate\` first, or npx opena2a-cli quux my-agent.\n`;
    const line = doc.split(/\r?\n/).length;
    expect(unregistered(planted, registered)).toEqual([
      `${line}: opena2a frobnicate`,
      `${line}: opena2a quux`,
    ]);
  });

  it('reports a subcommand the command does not list, and leaves an argument alone', () => {
    expect(unregistered('`opena2a shield frobnicate`', registered)).toEqual(['1: opena2a shield frobnicate']);
    expect(unregistered('`opena2a telemetry sideways`', registered)).toEqual(['1: opena2a telemetry sideways']);
    expect(unregistered('`opena2a shield init` and `opena2a telemetry off`', registered)).toEqual([]);
    // `init` takes a directory, and `secrets` hands its words to Secretless.
    expect(unregistered('`opena2a init my-agent` and `opena2a secrets run`', registered)).toEqual([]);
  });

  it('does not take the bare name, a flag or a placeholder for a command', () => {
    const text = '`opena2a` is the binary. `opena2a --help`, `opena2a <command>`, `@opena2a/shared`, opena2a-cli here.';
    expect(namedCommands(text)).toEqual([]);
  });

  it('reports a repository path that does not exist', () => {
    const planted = `${doc}\n- \`packages/no-such-package/\`: gone. See docs/no-such-page.md and \`NO-SUCH-FILE.md\`.\n`;
    expect(missingPaths(planted, folders)).toEqual([
      'NO-SUCH-FILE.md',
      'docs/no-such-page.md',
      'packages/no-such-package/',
    ]);
  });

  it('does not take a home path, a package name or a URL for a repository path', () => {
    const text = '`~/.opena2a/docs/x.json`, `@opena2a/docs/x`, https://opena2a.org/docs/x and opena2a.org/docs/x';
    expect(namedPaths(text, folders)).toEqual([]);
  });

  it('reports a relative link that does not resolve, by file or by anchor', () => {
    const planted =
      `${doc}\n[gone](docs/no-such-page.md), [no heading](README.md#no-such-heading), ` +
      '[outside](../outside.md), [here](#no-such-section), [web](https://opena2a.org/docs).\n';
    expect(brokenLinks(planted)).toEqual([
      'docs/no-such-page.md',
      'README.md#no-such-heading',
      '../outside.md',
      '#no-such-section',
    ]);
    expect(brokenLinks('[ok](README.md#telemetry) and [here](#top)\n\n# Top\n')).toEqual([]);
  });

  it('reports a README whose Documentation list does not link to the file', () => {
    const without = readme
      .split('\n')
      .filter((line) => !line.includes(`(${DOC})`))
      .join('\n');
    expect(without).not.toBe(readme);
    expect(documentationListLinks(without)).not.toContain(DOC);
    // A link elsewhere in the README does not stand in for the list entry.
    expect(documentationListLinks(`${without}\nSee [the file](${DOC}).\n`)).not.toContain(DOC);
  });
});
