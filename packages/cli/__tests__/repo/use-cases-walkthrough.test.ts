/**
 * docs/USE-CASES.md is the page the README names as the walkthroughs for
 * developers, security teams, MCP server authors and CI. This suite keeps two
 * things on it from drifting:
 *
 * 1. Every `opena2a` / `npx opena2a-cli` command line it shows, in a fenced
 *    block or in a code span, names a command and subcommands the built CLI
 *    registers, and every flag on the line is one that command (or a command
 *    above it) accepts.
 * 2. Every relative link resolves to a file in the repository, and every
 *    anchor to a heading (or explicit id) that exists in the target file.
 *
 * The command tree is read from the built CLI itself, never from a list
 * written here: dist/index.js is loaded as the main module of a worker
 * thread, with commander's parse replaced by a walk of the registered
 * program, so no command runs and no process is spawned. The worker gets a
 * scratch HOME / XDG_CONFIG_HOME and OPENA2A_TELEMETRY=off.
 *
 * Quoted output samples are deliberately not pinned here: they are corrected
 * by hand, and their wording belongs to the commands that print them.
 *
 * Today the page is an index of links with no command lines; the command
 * check still runs over it, so a command line added later is checked, and the
 * checker itself is exercised below on synthetic markdown so it cannot pass
 * by measuring nothing.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Worker } from 'node:worker_threads';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PAGE_REL = 'docs/USE-CASES.md';
const PAGE = path.join(REPO_ROOT, PAGE_REL);
const CLI_PATH = path.resolve(__dirname, '..', '..', 'dist', 'index.js');

interface OptionNode {
  names: string[];
  takesValue: boolean;
}

interface CommandNode {
  name: string;
  aliases: string[];
  description: string;
  options: OptionNode[];
  allowUnknownOption: boolean;
  argumentNames: string[];
  commands: CommandNode[];
}

/**
 * Loads dist/index.js as the main module of the worker with the given argv.
 * Plain JavaScript, evaluated as CommonJS.
 */
const LOAD_CLI = `
process.argv = [process.execPath, workerData.cli, ...workerData.args];
Module._load(workerData.cli, null, true);
`;

/**
 * Hands back the registered program instead of parsing argv: commander's
 * parse is replaced, in the commander instance dist/index.js itself resolves,
 * by a walk of the tree it was called on.
 */
const TREE_SOURCE = `
const { parentPort, workerData } = require('node:worker_threads');
const Module = require('node:module');
const { Command } = Module.createRequire(workerData.cli)('commander');
const walk = (c) => ({
  name: c.name(),
  aliases: c.aliases(),
  description: c.description(),
  options: c.options.map((o) => ({
    names: [o.long, o.short].filter(Boolean),
    takesValue: Boolean(o.required || o.optional),
  })),
  allowUnknownOption: Boolean(c._allowUnknownOption),
  argumentNames: (c.registeredArguments || c._args || []).map((a) => a.name()),
  commands: c.commands.map(walk),
});
const capture = function () {
  parentPort.postMessage(walk(this));
  process.exit(0);
  return new Promise(() => {});
};
Command.prototype.parseAsync = capture;
Command.prototype.parse = capture;
${LOAD_CLI}`;

/** Runs the CLI for real (used for `<group> <subcommand> --help` only). */
const RUN_SOURCE = `
const { workerData } = require('node:worker_threads');
const Module = require('node:module');
${LOAD_CLI}`;

interface WorkerResult {
  stdout: string;
  stderr: string;
  message: unknown;
}

function runCliWorker(source: string, args: string[], home: string): Promise<WorkerResult> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(source, {
      eval: true,
      workerData: { cli: CLI_PATH, args },
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        XDG_CONFIG_HOME: path.join(home, '.config'),
        OPENA2A_TELEMETRY: 'off',
        NO_COLOR: '1',
      },
      stdout: true,
      stderr: true,
    });
    let stdout = '';
    let stderr = '';
    let message: unknown;
    worker.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    worker.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    worker.once('message', (m: unknown) => {
      message = m;
    });
    const timer = setTimeout(() => {
      void worker.terminate();
      reject(new Error(`opena2a ${args.join(' ')} did not finish within 30s. stderr:\n${stderr}`));
    }, 30_000);
    worker.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    worker.once('exit', () => {
      clearTimeout(timer);
      resolve({ stdout, stderr, message });
    });
  });
}

async function loadCommandTree(home: string): Promise<CommandNode> {
  const { message, stderr } = await runCliWorker(TREE_SOURCE, ['--help'], home);
  if (message === undefined) throw new Error(`the CLI never reached its parse step. stderr:\n${stderr}`);
  return message as CommandNode;
}

/**
 * A group such as `identity` or `shield` registers one commander command whose
 * first argument is `<subcommand>` and routes the subcommand itself, so the
 * registered tree does not list its subcommands. The CLI's own help does:
 * `opena2a <group> <sub> --help` prints `Usage: opena2a <group> <sub>` for a
 * subcommand it has and falls back to the group's help for one it has not.
 */
function isGroup(cmd: CommandNode): boolean {
  return cmd.argumentNames[0] === 'subcommand';
}

/** What `opena2a <group> <sub> --help` says: whether the subcommand exists, and the flags it lists. */
interface SubcommandHelp {
  exists: boolean;
  flags: Set<string>;
}

type SubcommandHelpLookup = (group: string, sub: string) => Promise<SubcommandHelp>;

function subcommandHelpLookup(home: string): SubcommandHelpLookup {
  const cache = new Map<string, Promise<SubcommandHelp>>();
  return (group, sub) => {
    const key = `${group} ${sub}`;
    let entry = cache.get(key);
    if (entry === undefined) {
      entry = runCliWorker(RUN_SOURCE, [group, sub, '--help'], home).then(({ stdout }) => {
        const exists = new RegExp(`^Usage: opena2a ${group} ${sub.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(\\s|$)`).test(
          stdout.trimStart(),
        );
        const flags = new Set<string>();
        for (const line of stdout.split('\n')) {
          const row = /^\s+(-[^\s].*?)(?:\s{2,}|$)/.exec(line);
          if (row === null) continue;
          for (const f of row[1].matchAll(/(?:^|[\s,|])(--?[A-Za-z][\w-]*)/g)) flags.add(f[1]);
        }
        return { exists, flags };
      });
      cache.set(key, entry);
    }
    return entry;
  };
}

// ---------------------------------------------------------------------------
// Command lines
// ---------------------------------------------------------------------------

const FENCE_LINE = /^\s*(?:`{3,}|~{3,})/;

/** Where an invocation starts: `opena2a`, or `npx [-y] opena2a-cli[@tag]`. */
const INVOCATION = /^(?:npx\s+(?:(?:-y|--yes)\s+)?opena2a-cli(?:@\S+)?|opena2a)(?=\s|$)/;

/** Tokens that end the command on a shell line. */
const SHELL_BREAK = new Set(['|', '||', '&&', ';', '&', '>', '>>', '2>', '2>&1', '<', '\\']);

interface CommandLine {
  line: number;
  text: string;
}

/**
 * Every command line the markdown shows: inside a fence, a line whose first
 * word (after an optional `$ ` prompt) starts an invocation; outside a fence,
 * a code span whose content starts with one.
 */
function extractCommandLines(markdown: string): CommandLine[] {
  const found: CommandLine[] = [];
  let inFence = false;
  markdown.split('\n').forEach((raw, index) => {
    if (FENCE_LINE.test(raw)) {
      inFence = !inFence;
      return;
    }
    if (inFence) {
      const text = raw.trim().replace(/^\$\s+/, '');
      if (INVOCATION.test(text)) found.push({ line: index + 1, text });
      return;
    }
    for (const span of raw.matchAll(/(`+)([^`]+?)\1/g)) {
      const text = span[2].trim().replace(/^\$\s+/, '');
      if (INVOCATION.test(text)) found.push({ line: index + 1, text });
    }
  });
  return found;
}

/** Shell-ish words: quotes group, and a quoted word is marked as such. */
function words(text: string): Array<{ word: string; quoted: boolean }> {
  const out: Array<{ word: string; quoted: boolean }> = [];
  for (const m of text.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)) {
    if (m[3] !== undefined) out.push({ word: m[3], quoted: false });
    else out.push({ word: m[1] ?? m[2] ?? '', quoted: true });
  }
  return out;
}

function findSub(cmd: CommandNode, word: string): CommandNode | undefined {
  return cmd.commands.find((c) => c.name === word || c.aliases.includes(word));
}

function findOption(chain: CommandNode[], flag: string): OptionNode | undefined {
  for (let i = chain.length - 1; i >= 0; i--) {
    const option = chain[i].options.find((o) => o.names.includes(flag));
    if (option !== undefined) return option;
  }
  return undefined;
}

/** The flags a word names: `--x=1` -> `--x`, `-abc` -> `-a -b -c`. */
function flagsOf(word: string): string[] {
  if (word.startsWith('--')) return [word.split('=')[0]];
  if (word.length > 2 && !word.includes('=')) return [...word.slice(1)].map((ch) => `-${ch}`);
  return [word.split('=')[0]];
}

/**
 * The problems with one command line, empty when the built CLI accepts every
 * command, subcommand and flag it names.
 *
 * A flag is accepted when the command or a command above it registers it, or,
 * for a group's subcommand, when that subcommand's help lists it. A command
 * that passes unknown options through and is not a group (the adapters for
 * bundled tools: `scan`, `secrets`, `registry`, ...) hands its flags to the
 * tool it runs, which this CLI cannot vouch for, so only its name is checked.
 */
async function checkCommandLine(
  root: CommandNode,
  text: string,
  subHelp: SubcommandHelpLookup,
): Promise<string[]> {
  const all = words(text);
  // Drop the binary: `opena2a`, or `npx [-y] opena2a-cli[@tag]`.
  let i = all[0]?.word === 'npx' ? 1 : 0;
  while (i < all.length && (all[i].word === '-y' || all[i].word === '--yes')) i++;
  i++;

  const problems: string[] = [];
  const chain: CommandNode[] = [root];
  const flags: string[] = [];
  let groupSub: string | undefined;
  let descending = true;
  for (; i < all.length; i++) {
    const { word, quoted } = all[i];
    if (!quoted && (SHELL_BREAK.has(word) || word.startsWith('#'))) break;
    const current = chain[chain.length - 1];

    if (!quoted && /^-[^\d]/.test(word)) {
      const named = flagsOf(word);
      flags.push(...named);
      const option = named.length === 1 ? findOption(chain, named[0]) : undefined;
      if (option?.takesValue && !word.includes('=')) i++; // the next word is its value
      continue;
    }

    if (!descending) continue;
    const sub = quoted ? undefined : findSub(current, word);
    if (sub !== undefined) {
      chain.push(sub);
      continue;
    }
    descending = false;
    if (chain.length === 1) {
      // Root smart input: `opena2a ~query`, `opena2a ?`, `opena2a "phrase"`.
      if (quoted || word.startsWith('~') || word === '?') continue;
      problems.push(`\`opena2a ${word}\` is not a registered command`);
    } else if (isGroup(current) && !quoted && !word.startsWith('<')) {
      groupSub = word;
    } else if (current.commands.length > 0 && current.argumentNames.length === 0) {
      problems.push(`\`${chain.map((c) => c.name).join(' ')}\` has no subcommand \`${word}\``);
    }
  }

  const leaf = chain[chain.length - 1];
  const where = chain.map((c) => c.name).join(' ');
  let helpFlags = new Set<string>();
  if (groupSub !== undefined) {
    const help = await subHelp(leaf.name, groupSub);
    if (!help.exists) {
      problems.push(`\`${where}\` has no subcommand \`${groupSub}\``);
      return problems;
    }
    helpFlags = help.flags;
  }
  if (chain.some((c) => c.allowUnknownOption && !isGroup(c))) return problems;
  for (const flag of flags) {
    if (flag === '--help' || flag === '-h') continue;
    if (findOption(chain, flag) !== undefined || helpFlags.has(flag)) continue;
    problems.push(`\`${groupSub === undefined ? where : `${where} ${groupSub}`}\` does not accept ${flag}`);
  }
  return problems;
}

async function commandProblems(
  root: CommandNode,
  markdown: string,
  subHelp: SubcommandHelpLookup,
): Promise<string[]> {
  const problems: string[] = [];
  for (const { line, text } of extractCommandLines(markdown)) {
    for (const p of await checkCommandLine(root, text, subHelp)) {
      problems.push(`line ${line}: ${text}\n    ${p}`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Links and anchors
// ---------------------------------------------------------------------------

/** GitHub's heading slug: lowercased, punctuation dropped, spaces to hyphens. */
function slug(heading: string): string {
  return heading
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/[`*]/g, '')
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

/** Every anchor a markdown file offers: heading slugs (deduplicated as GitHub does) and explicit ids. */
function anchorsOf(markdown: string): Set<string> {
  const anchors = new Set<string>();
  const seen = new Map<string, number>();
  let inFence = false;
  for (const raw of markdown.split('\n')) {
    if (FENCE_LINE.test(raw)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const heading = /^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$/.exec(raw);
    if (heading !== null) {
      const base = slug(heading[1]);
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      anchors.add(n === 0 ? base : `${base}-${n}`);
    }
    for (const id of raw.matchAll(/<a\s+[^>]*(?:name|id)=["']([^"']+)["']/gi)) anchors.add(id[1]);
  }
  return anchors;
}

/** Inline links/images `[x](target)` and reference definitions `[x]: target`, outside fences and code spans. */
function extractLinks(markdown: string): Array<{ line: number; target: string }> {
  const links: Array<{ line: number; target: string }> = [];
  let inFence = false;
  markdown.split('\n').forEach((raw, index) => {
    if (FENCE_LINE.test(raw)) {
      inFence = !inFence;
      return;
    }
    if (inFence) return;
    const prose = raw.replace(/(`+)[^`]*?\1/g, '');
    for (const m of prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)) {
      links.push({ line: index + 1, target: m[1] });
    }
    const def = /^ {0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$/.exec(prose);
    if (def !== null) links.push({ line: index + 1, target: def[1] });
  });
  return links;
}

function linkProblems(fileRel: string, markdown: string): string[] {
  const problems: string[] = [];
  const fileAbs = path.join(REPO_ROOT, fileRel);
  for (const { line, target } of extractLinks(markdown)) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) continue; // has a scheme
    const hash = target.indexOf('#');
    const filePart = decodeURIComponent(hash === -1 ? target : target.slice(0, hash));
    const anchor = hash === -1 ? '' : decodeURIComponent(target.slice(hash + 1));
    const resolved =
      filePart === ''
        ? fileAbs
        : filePart.startsWith('/')
          ? path.join(REPO_ROOT, filePart)
          : path.resolve(path.dirname(fileAbs), filePart);
    const rel = path.relative(REPO_ROOT, resolved);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      problems.push(`line ${line}: ${target} points outside the repository`);
      continue;
    }
    if (/(^|[\\/])(node_modules|dist)([\\/]|$)/.test(rel)) {
      problems.push(`line ${line}: ${target} points at build output, not a tracked file`);
      continue;
    }
    if (filePart === '') {
      // An anchor into the page itself: judged against the markdown in hand.
      if (anchor !== '' && !anchorsOf(markdown).has(anchor.toLowerCase())) {
        problems.push(`line ${line}: ${target} has no heading #${anchor} in this page`);
      }
      continue;
    }
    if (!fs.existsSync(resolved)) {
      problems.push(`line ${line}: ${target} resolves to ${rel}, which does not exist`);
      continue;
    }
    if (anchor === '') continue;
    if (!resolved.endsWith('.md') || fs.statSync(resolved).isDirectory()) {
      problems.push(`line ${line}: ${target} carries an anchor into a file that is not markdown`);
      continue;
    }
    const anchors = anchorsOf(fs.readFileSync(resolved, 'utf-8'));
    if (!anchors.has(anchor.toLowerCase()) && !anchors.has(anchor)) {
      problems.push(`line ${line}: ${target} has no heading #${anchor} in ${rel}`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------

describe('docs/USE-CASES.md walkthrough', () => {
  let home: string;
  let root: CommandNode;
  let page: string;
  let subHelp: SubcommandHelpLookup;

  beforeAll(async () => {
    expect(fs.existsSync(CLI_PATH), `${CLI_PATH} is missing: run npm run build first`).toBe(true);
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-use-cases-'));
    root = await loadCommandTree(home);
    subHelp = subcommandHelpLookup(home);
    page = fs.readFileSync(PAGE, 'utf-8');
  }, 60_000);

  afterAll(() => {
    if (home !== undefined) fs.rmSync(home, { recursive: true, force: true });
  });

  it('reads a real command tree from the built CLI', () => {
    expect(root.name).toBe('opena2a');
    const names = root.commands.map((c) => c.name);
    // A loader that broke would hand back an empty tree and every command line
    // would then fail; one that half-broke could hand back too little to judge.
    expect(names.length).toBeGreaterThan(10);
    expect(root.options.some((o) => o.names.includes('--json'))).toBe(true);
    expect(root.commands.some((c) => c.options.length > 0)).toBe(true);
  });

  it('shows no command, subcommand or flag the built CLI does not accept', async () => {
    const problems = await commandProblems(root, page, subHelp);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('has no relative link or anchor that resolves to nothing', () => {
    const links = extractLinks(page).filter((l) => !/^[a-z][a-z0-9+.-]*:/i.test(l.target));
    // The page is an index of guides; a parser that found none measured nothing.
    expect(links.length).toBeGreaterThan(0);
    const problems = linkProblems(PAGE_REL, page);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  describe('the checker itself, on synthetic markdown', () => {
    /** A registered command with an option, read from the tree, never named here. */
    function sampleCommand(): { cmd: CommandNode; flag: string; valueFlag?: string } {
      for (const cmd of root.commands) {
        if (cmd.allowUnknownOption || cmd.commands.length > 0) continue;
        const own = cmd.options.flatMap((o) => o.names).filter((n) => n.startsWith('--'));
        if (own.length === 0) continue;
        const valueFlag = cmd.options.find((o) => o.takesValue && o.names.some((n) => n.startsWith('--')));
        return { cmd, flag: own[0], valueFlag: valueFlag?.names.find((n) => n.startsWith('--')) };
      }
      throw new Error('no registered leaf command with a long option to sample');
    }

    /** A group and one subcommand it names in its own description, e.g. `(list, init, ...)`. */
    function sampleGroup(): { group: CommandNode; sub: string } {
      for (const group of root.commands.filter(isGroup)) {
        const listed = /\(([a-z][\w-]*)[,)]/.exec(group.description);
        if (listed !== null) return { group, sub: listed[1] };
      }
      throw new Error('no registered group names a subcommand in its description');
    }

    it('accepts a registered command and flag in a fence and in a code span', async () => {
      const { cmd, flag, valueFlag } = sampleCommand();
      const valuePart = valueFlag === undefined ? '' : ` ${valueFlag} some-value`;
      const md = [
        '```bash',
        `$ opena2a ${cmd.name} ${flag}${valuePart} --json | jq .`,
        `npx -y opena2a-cli ${cmd.name} --help`,
        '```',
        `Run \`opena2a ${cmd.name} ${flag}\` or \`opena2a "find leaked keys"\`.`,
      ].join('\n');
      expect(extractCommandLines(md)).toHaveLength(4);
      expect(await commandProblems(root, md, subHelp)).toEqual([]);
    });

    it("accepts a group's subcommand with the group's flags, as the CLI's own help confirms", async () => {
      const { group, sub } = sampleGroup();
      const flag = group.options.flatMap((o) => o.names).find((n) => n.startsWith('--'));
      const md = `\`opena2a ${group.name} ${sub}${flag === undefined ? '' : ` ${flag}=x`} --json\``;
      expect(await commandProblems(root, md, subHelp)).toEqual([]);
    });

    it('refuses an unregistered command, subcommand or flag', async () => {
      const { cmd } = sampleCommand();
      const { group, sub } = sampleGroup();
      const md = [
        '```',
        'opena2a no-such-command-xyz',
        `opena2a ${cmd.name} --no-such-flag-xyz`,
        `opena2a ${group.name} no-such-subcommand-xyz`,
        `opena2a ${group.name} ${sub} --no-such-flag-xyz`,
        '```',
        'Prose that mentions opena2a in passing is not a command line.',
      ].join('\n');
      const problems = await commandProblems(root, md, subHelp);
      expect(problems).toHaveLength(4);
      expect(problems[0]).toContain('no-such-command-xyz');
      expect(problems[1]).toContain('--no-such-flag-xyz');
      expect(problems[2]).toContain('no-such-subcommand-xyz');
      expect(problems[3]).toContain(`\`opena2a ${group.name} ${sub}\` does not accept --no-such-flag-xyz`);
    });

    it('refuses a dead relative link and a dead anchor, and accepts live ones', () => {
      const fake = 'docs/__use-cases-walkthrough-probe__.md';
      const md = [
        '# A heading',
        '## Second `heading`, here',
        '[ok](use-cases/developer.md)',
        '[ok anchor](#second-heading-here)',
        '[ok external](https://opena2a.org/docs)',
        '[dead](use-cases/no-such-guide.md)',
        '[dead anchor](#no-such-heading)',
        '[dead anchor elsewhere](../README.md#no-such-readme-heading)',
        '`[not a link](nowhere.md)`',
      ].join('\n');
      const problems = linkProblems(fake, md);
      expect(problems).toHaveLength(3);
      expect(problems[0]).toContain('no-such-guide.md');
      expect(problems[1]).toContain('#no-such-heading');
      expect(problems[2]).toContain('#no-such-readme-heading');
    });
  });
});
