/**
 * docs/getting-started.md walks a first run: check Node.js, assess with
 * `init`, fix with `protect`, assess again, then `review`. Each step promises
 * three things: a command to copy, an excerpt of what it prints, and a
 * "Confirm" line that says how to see the step worked. This suite holds the
 * page to those promises:
 *
 * 1. Every `opena2a` / `npx opena2a-cli` command line the page shows names a
 *    command the built CLI registers, and every flag on it is one that command
 *    (or a command above it) accepts. The command tree is read from the built
 *    CLI in a worker thread with commander's parse replaced by a walk of the
 *    program, so no command runs.
 * 2. Every relative link resolves to a file in the repository, and every
 *    anchor to a heading in the target.
 * 3. Every numbered step has a command block and a "Confirm" line, and the
 *    steps are the ones the page exists for, in order.
 * 4. Every output line the page quotes is a line of the capture it names under
 *    docs/captures, in the capture's order; the capture's sidecar names the
 *    page, the step's command and the capture's digest; and the exit code the
 *    Confirm line states is the one the sidecar recorded.
 * 5. `init` runs offline and changes nothing in the project, so the built CLI
 *    is run on a temporary copy of the sample project and must print the
 *    capture again, but for the elapsed time and the absolute directory.
 *
 * Nothing here runs `protect` or `review`, and nothing reads the real home
 * directory: every CLI process gets a scratch HOME, OPENA2A_TELEMETRY=off and
 * OPENA2A_ADVISORIES=off, so it reaches neither the network nor the keychain.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Worker } from 'node:worker_threads';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PAGE_REL = 'docs/getting-started.md';
const PAGE = path.join(REPO_ROOT, PAGE_REL);
const CLI_PACKAGE = path.resolve(__dirname, '..', '..');
const CLI_PATH = path.join(CLI_PACKAGE, 'dist', 'index.js');
const CAPTURES_REL = 'docs/captures';

/** The environment every CLI process in this suite runs with, over a scratch HOME. */
function cliEnv(home: string): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH,
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    TMPDIR: path.join(home, 'tmp'),
    OPENA2A_TELEMETRY: 'off',
    OPENA2A_ADVISORIES: 'off',
    CI: 'true',
    TERM: 'dumb',
    LANG: 'en_US.UTF-8',
  };
}

// ---------------------------------------------------------------------------
// The command tree of the built CLI
// ---------------------------------------------------------------------------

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

const LOAD_CLI = `
process.argv = [process.execPath, workerData.cli, ...workerData.args];
Module._load(workerData.cli, null, true);
`;

/** Hands back the registered program instead of parsing argv. */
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
      env: { ...process.env, ...cliEnv(home), NO_COLOR: '1' },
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

/** A group (`identity`, `shield`, ...) routes its own subcommands from a `<subcommand>` argument. */
function isGroup(cmd: CommandNode): boolean {
  return cmd.argumentNames[0] === 'subcommand';
}

interface SubcommandHelp {
  exists: boolean;
  flags: Set<string>;
}

type SubcommandHelpLookup = (group: string, sub: string) => Promise<SubcommandHelp>;

/** What `opena2a <group> <sub> --help` says: whether the subcommand exists, and the flags it lists. */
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
 * Every command line the markdown shows: in a fence that is not quoted output
 * (```text), a line whose first word starts an invocation; outside a fence, a
 * code span whose content starts with one. Output blocks quote what the CLI
 * printed, which can include a command it suggests (`Fix:    opena2a protect`);
 * those lines are pinned to their capture instead.
 */
function extractCommandLines(markdown: string): CommandLine[] {
  const found: CommandLine[] = [];
  let fence: string | null = null;
  markdown.split('\n').forEach((raw, index) => {
    if (FENCE_LINE.test(raw)) {
      fence = fence === null ? raw.trim().replace(/^[`~]+/, '').trim() : null;
      return;
    }
    if (fence !== null) {
      if (fence === 'text') return;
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

function flagsOf(word: string): string[] {
  if (word.startsWith('--')) return [word.split('=')[0]];
  if (word.length > 2 && !word.includes('=')) return [...word.slice(1)].map((ch) => `-${ch}`);
  return [word.split('=')[0]];
}

/** The problems with one command line, empty when the built CLI accepts every command and flag it names. */
async function checkCommandLine(root: CommandNode, text: string, subHelp: SubcommandHelpLookup): Promise<string[]> {
  const all = words(text);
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
      if (option?.takesValue && !word.includes('=')) i++;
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

async function commandProblems(root: CommandNode, markdown: string, subHelp: SubcommandHelpLookup): Promise<string[]> {
  const problems: string[] = [];
  for (const { line, text } of extractCommandLines(markdown)) {
    for (const p of await checkCommandLine(root, text, subHelp)) problems.push(`line ${line}: ${text}\n    ${p}`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Links and anchors
// ---------------------------------------------------------------------------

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

function isExternal(target: string): boolean {
  return /^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//');
}

function linkProblems(fileRel: string, markdown: string): string[] {
  const problems: string[] = [];
  const fileAbs = path.join(REPO_ROOT, fileRel);
  for (const { line, target } of extractLinks(markdown)) {
    if (isExternal(target)) continue;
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
// Steps, output blocks and captures
// ---------------------------------------------------------------------------

/** A fenced block: its info string, the line of its opening fence and its body lines. */
interface Fence {
  info: string;
  line: number;
  body: string[];
  /** The last non-blank prose line above the fence. */
  label: string;
}

interface Step {
  number: number;
  title: string;
  line: number;
  fences: Fence[];
  prose: string[];
}

/** The numbered `## N. Title` sections, each with its fences and its prose lines. */
function stepsOf(markdown: string): Step[] {
  const steps: Step[] = [];
  let step: Step | undefined;
  let fence: Fence | undefined;
  let lastProse = '';
  markdown.split('\n').forEach((raw, index) => {
    if (fence !== undefined) {
      if (FENCE_LINE.test(raw)) {
        step?.fences.push(fence);
        fence = undefined;
      } else {
        fence.body.push(raw);
      }
      return;
    }
    if (FENCE_LINE.test(raw)) {
      fence = { info: raw.trim().replace(/^[`~]+/, '').trim(), line: index + 1, body: [], label: lastProse };
      return;
    }
    const heading = /^##\s+(.*)$/.exec(raw);
    if (heading !== null) {
      const numbered = /^(\d+)\.\s+(.*)$/.exec(heading[1]);
      step = numbered === null ? undefined : { number: Number(numbered[1]), title: numbered[2], line: index + 1, fences: [], prose: [] };
      if (step !== undefined) steps.push(step);
      lastProse = '';
      return;
    }
    if (raw.trim() !== '') {
      lastProse = raw;
      step?.prose.push(raw);
    }
  });
  return steps;
}

const CONFIRM_LINE = /^\*\*Confirm:\*\*\s+\S/;

/** A quoted output line that stands for lines left out. */
function isElision(line: string): boolean {
  return line.trim() === '...' || line.trim() === '…';
}

/** The capture an output block names in the line above it: `[...](captures/<name>.txt)`. */
function captureNamed(label: string): string | undefined {
  return /\]\(captures\/([\w.-]+)\.txt\)/.exec(label)?.[1];
}

interface Sidecar {
  capture: string;
  doc: string;
  command: string;
  version: string;
  exitCode: number;
  outputSha256: string;
}

function readCapture(name: string): { text: string; lines: string[]; meta: Sidecar } {
  const text = fs.readFileSync(path.join(REPO_ROOT, CAPTURES_REL, `${name}.txt`), 'utf-8');
  const meta = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, CAPTURES_REL, `${name}.json`), 'utf-8')) as Sidecar;
  return { text, lines: text.split('\n').map((l) => l.trimEnd()), meta };
}

/**
 * The quoted lines that are not lines of the capture, in the capture's order:
 * each quoted line must be found after the one before it, so a block cannot
 * reorder the output or splice two runs together.
 */
function quotedLinesMissing(quoted: string[], captured: string[]): string[] {
  const missing: string[] = [];
  let from = 0;
  for (const raw of quoted) {
    const line = raw.trimEnd();
    if (line === '' || isElision(line)) continue;
    const at = captured.indexOf(line, from);
    if (at === -1) missing.push(line);
    else from = at + 1;
  }
  return missing;
}

/** The exit code a Confirm line states first: `exit code N`. */
function statedExitCode(confirm: string): number | undefined {
  const m = /exit code (\d+)/.exec(confirm);
  return m === null ? undefined : Number(m[1]);
}

/** The command a step's command block runs: its first non-blank, non-comment line. */
function commandOf(fence: Fence): string | undefined {
  return fence.body.map((l) => l.trim().replace(/^\$\s+/, '')).find((l) => l !== '' && !l.startsWith('#'));
}

/** The sample project the captures were recorded on, as the page and their sidecars describe it. */
function writeSampleProject(dir: string): void {
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify(
      { name: 'my-agent', version: '1.0.0', main: 'src/agent.js', dependencies: { '@anthropic-ai/sdk': '^0.25.0' } },
      null,
      2,
    ) + '\n',
  );
  fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules/\n');
  fs.writeFileSync(
    path.join(dir, 'src', 'agent.js'),
    [
      'const Anthropic = require("@anthropic-ai/sdk");',
      '',
      'const client = new Anthropic({',
      '  apiKey: "sk-ant-api03-FAKE-EXAMPLE-KEY-0000000000",',
      '});',
      '',
      'module.exports = { client };',
      '',
    ].join('\n'),
  );
}

function snapshot(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string): void => {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, entry.name);
      if (entry.isDirectory()) walk(p);
      else out[path.relative(dir, p)] = fs.readFileSync(p, 'utf-8');
    }
  };
  walk(dir);
  return out;
}

function runNode(args: string[], cwd: string, env: NodeJS.ProcessEnv): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c: Buffer) => {
      stdout += c.toString();
    });
    child.stderr.on('data', (c: Buffer) => {
      stderr += c.toString();
    });
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`node ${args.join(' ')} did not finish within 60s. stderr:\n${stderr}`));
    }, 60_000);
    child.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });
}

// ---------------------------------------------------------------------------

describe('docs/getting-started.md first-run walkthrough', () => {
  let home: string;
  let root: CommandNode;
  let page: string;
  let steps: Step[];
  let subHelp: SubcommandHelpLookup;

  beforeAll(async () => {
    expect(fs.existsSync(CLI_PATH), `${CLI_PATH} is missing: run npm run build first`).toBe(true);
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-getting-started-'));
    fs.mkdirSync(path.join(home, 'tmp'));
    root = await loadCommandTree(home);
    subHelp = subcommandHelpLookup(home);
    page = fs.readFileSync(PAGE, 'utf-8');
    steps = stepsOf(page);
  }, 60_000);

  afterAll(() => {
    if (home !== undefined) fs.rmSync(home, { recursive: true, force: true });
  });

  it('reads a real command tree from the built CLI', () => {
    expect(root.name).toBe('opena2a');
    expect(root.commands.length).toBeGreaterThan(10);
    for (const name of ['init', 'protect', 'review']) expect(findSub(root, name), name).toBeDefined();
  });

  it('is linked from docs/USE-CASES.md', () => {
    const useCases = fs.readFileSync(path.join(REPO_ROOT, 'docs', 'USE-CASES.md'), 'utf-8');
    expect(extractLinks(useCases).map((l) => l.target)).toContain('getting-started.md');
  });

  it('shows no command, subcommand or flag the built CLI does not accept', async () => {
    const lines = extractCommandLines(page);
    // init, protect, init again and review: a parser that found fewer measured too little.
    expect(lines.length).toBeGreaterThanOrEqual(4);
    const problems = await commandProblems(root, page, subHelp);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('has no relative link or anchor that resolves to nothing', () => {
    const links = extractLinks(page).filter((l) => !isExternal(l.target));
    for (const doc of ['commands.md', 'USE-CASES.md']) expect(links.map((l) => l.target)).toContain(doc);
    const problems = linkProblems(PAGE_REL, page);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('walks the first run in order: Node.js, init, protect, init again, review --no-open', () => {
    expect(steps.map((s) => s.number)).toEqual(steps.map((_, i) => i + 1));
    const commands = steps.map((s) => {
      const block = s.fences.find((f) => f.info === 'bash');
      return block === undefined ? undefined : commandOf(block);
    });
    expect(commands).toEqual([
      'node --version',
      'npx opena2a-cli init my-agent',
      'npx opena2a-cli protect my-agent',
      'npx opena2a-cli init my-agent',
      'npx opena2a-cli review my-agent --no-open',
    ]);
    expect(page).toContain('Node.js 20.19 or later');
  });

  it('gives every step a command block and a Confirm line', () => {
    const problems: string[] = [];
    for (const s of steps) {
      const where = `step ${s.number} (${s.title}, line ${s.line})`;
      const commandBlocks = s.fences.filter((f) => f.info === 'bash' && commandOf(f) !== undefined);
      if (commandBlocks.length === 0) problems.push(`${where} has no \`\`\`bash block with a command`);
      if (s.fences.some((f) => f.info === '')) problems.push(`${where} has a fence with no info string (bash or text)`);
      const confirms = s.prose.filter((l) => CONFIRM_LINE.test(l));
      if (confirms.length !== 1) problems.push(`${where} has ${confirms.length} "**Confirm:**" lines, not 1`);
    }
    expect(steps.length).toBe(5);
    expect(problems, problems.join('\n')).toEqual([]);
  });

  it('quotes only lines of the capture each output block names, in the capture order', () => {
    const problems: string[] = [];
    let blocks = 0;
    for (const s of steps) {
      for (const f of s.fences.filter((x) => x.info === 'text')) {
        blocks++;
        const name = captureNamed(f.label);
        const at = `${PAGE_REL}:${f.line}`;
        if (name === undefined) {
          problems.push(`${at}: the line above the output block links no capture under ${CAPTURES_REL}`);
          continue;
        }
        if (!fs.existsSync(path.join(REPO_ROOT, CAPTURES_REL, `${name}.txt`))) {
          problems.push(`${at}: ${CAPTURES_REL}/${name}.txt does not exist`);
          continue;
        }
        const quoted = f.body.filter((l) => l.trim() !== '' && !isElision(l));
        if (quoted.length === 0) problems.push(`${at}: the output block quotes nothing`);
        for (const line of quotedLinesMissing(f.body, readCapture(name).lines)) {
          problems.push(`${at}: not a line of ${name}.txt (or out of its order): ${JSON.stringify(line)}`);
        }
      }
    }
    // Every step quotes its output.
    expect(blocks).toBe(steps.length);
    expect(problems, problems.join('\n')).toEqual([]);
  });

  it("matches each step to its capture's sidecar: page, command, digest and the exit code Confirm states", () => {
    const problems: string[] = [];
    const version = (JSON.parse(fs.readFileSync(path.join(CLI_PACKAGE, 'package.json'), 'utf-8')) as { version: string }).version;
    for (const s of steps) {
      const where = `step ${s.number} (${s.title})`;
      const output = s.fences.find((f) => f.info === 'text');
      const block = s.fences.find((f) => f.info === 'bash');
      const name = output === undefined ? undefined : captureNamed(output.label);
      if (name === undefined || block === undefined) continue; // reported by the shape tests above
      const { text, meta } = readCapture(name);
      if (meta.capture !== `${name}.txt`) problems.push(`${where}: ${name}.json names ${meta.capture}`);
      if (meta.doc !== PAGE_REL) problems.push(`${where}: ${name}.json names ${meta.doc}, not ${PAGE_REL}`);
      if (meta.command !== commandOf(block)) problems.push(`${where}: ${name}.json ran \`${meta.command}\`, the step shows \`${commandOf(block)}\``);
      if (meta.command.startsWith('npx opena2a-cli') && meta.version !== version) {
        problems.push(`${where}: ${name} was captured from opena2a-cli ${meta.version}; the package is ${version}`);
      }
      const digest = createHash('sha256').update(text, 'utf8').digest('hex');
      if (meta.outputSha256 !== digest) problems.push(`${where}: ${name}.txt is not the output its sidecar's digest names`);
      const confirm = s.prose.find((l) => CONFIRM_LINE.test(l)) ?? '';
      const stated = statedExitCode(confirm);
      if (stated !== meta.exitCode) {
        problems.push(`${where}: Confirm states exit code ${stated ?? '(none)'}, the capture exited ${meta.exitCode}`);
      }
    }
    expect(problems, problems.join('\n')).toEqual([]);
  });

  it('the version the page names is the version the captures were taken from', () => {
    const version = (JSON.parse(fs.readFileSync(path.join(CLI_PACKAGE, 'package.json'), 'utf-8')) as { version: string }).version;
    expect(page).toContain(`opena2a-cli v${version}`);
  });

  it('the built CLI prints the init capture again on the sample project, and changes nothing in it', async () => {
    const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-getting-started-init-'));
    try {
      const scratchHome = path.join(scratch, 'home');
      fs.mkdirSync(path.join(scratchHome, 'tmp'), { recursive: true });
      // The captures ran the build through an _npx path, as `npx opena2a-cli` does,
      // which is what makes init print its "Install globally" tip.
      const npxDir = path.join(scratch, '_npx', 'node_modules');
      fs.mkdirSync(npxDir, { recursive: true });
      fs.symlinkSync(CLI_PACKAGE, path.join(npxDir, 'opena2a-cli'), 'junction');
      const work = path.join(scratch, 'work');
      const project = path.join(work, 'my-agent');
      writeSampleProject(project);
      const before = snapshot(project);

      const cli = path.join(npxDir, 'opena2a-cli', 'dist', 'index.js');
      const { code, stdout, stderr } = await runNode([cli, 'init', 'my-agent'], work, cliEnv(scratchHome));

      const { text, meta } = readCapture('getting-started-init');
      expect(code, `stderr:\n${stderr}`).toBe(meta.exitCode);
      // The elapsed time and the absolute directory are the only lines a run can differ in.
      const normalise = (s: string): string =>
        s
          .split('\n')
          .map((l) => l.replace(/(OpenA2A Security Assessment\s+v\S+\s+)\d+(?:\.\d+)?m?s$/, '$1<time>'))
          .map((l) => l.replace(/^(\s+Directory\s+).*$/, '$1<dir>'))
          .join('\n');
      expect(normalise(stdout)).toBe(normalise(text));

      const step = steps.find((s) => s.fences.some((f) => f.info === 'text' && captureNamed(f.label) === 'getting-started-init'));
      expect(step, 'no step quotes getting-started-init.txt').toBeDefined();
      const quoted = step!.fences.find((f) => f.info === 'text')!.body;
      expect(quotedLinesMissing(quoted, stdout.split('\n').map((l) => l.trimEnd()))).toEqual([]);

      expect(snapshot(project)).toEqual(before);
    } finally {
      fs.rmSync(scratch, { recursive: true, force: true });
    }
  }, 120_000);

  describe('the checkers themselves, on synthetic markdown', () => {
    it('finds command lines in bash fences and code spans, not in quoted output', () => {
      const md = [
        '```bash',
        'npx opena2a-cli init my-agent',
        '```',
        '```text',
        '            Fix:    opena2a protect my-agent',
        'opena2a no-such-command-xyz',
        '```',
        'Run `opena2a review my-agent --no-open` next.',
      ].join('\n');
      expect(extractCommandLines(md).map((c) => c.text)).toEqual([
        'npx opena2a-cli init my-agent',
        'opena2a review my-agent --no-open',
      ]);
    });

    it('refuses an unregistered command and an unregistered flag', async () => {
      const md = ['```bash', 'npx opena2a-cli no-such-command-xyz', 'npx opena2a-cli review my-agent --no-such-flag-xyz', '```'].join('\n');
      const problems = await commandProblems(root, md, subHelp);
      expect(problems).toHaveLength(2);
      expect(problems[0]).toContain('no-such-command-xyz');
      expect(problems[1]).toContain('--no-such-flag-xyz');
    });

    it('refuses a step with no command block or no Confirm line', () => {
      const md = [
        '## 1. Has both',
        '```bash',
        'node --version',
        '```',
        '**Confirm:** it prints a version.',
        '## 2. No command',
        '**Confirm:** nothing to run.',
        '## 3. No confirm',
        '```bash',
        'npx opena2a-cli init my-agent',
        '```',
        'Confirm it worked.',
      ].join('\n');
      const parsed = stepsOf(md);
      expect(parsed.map((s) => s.number)).toEqual([1, 2, 3]);
      expect(parsed.map((s) => s.fences.some((f) => f.info === 'bash'))).toEqual([true, false, true]);
      expect(parsed.map((s) => s.prose.some((l) => CONFIRM_LINE.test(l)))).toEqual([true, true, false]);
    });

    it('refuses a quoted line the capture does not hold, or holds in another order', () => {
      const captured = ['a', '  b', 'c', ''];
      expect(quotedLinesMissing(['a', '...', 'c'], captured)).toEqual([]);
      expect(quotedLinesMissing(['  b', 'z'], captured)).toEqual(['z']);
      expect(quotedLinesMissing(['c', 'a'], captured)).toEqual(['a']);
      expect(quotedLinesMissing(['b'], captured)).toEqual(['b']);
    });

    it('reads the exit code a Confirm line states first', () => {
      expect(statedExitCode('**Confirm:** it exits with exit code 1 while ..., and 0 otherwise')).toBe(1);
      expect(statedExitCode('**Confirm:** no code here')).toBeUndefined();
      expect(captureNamed('Output, trimmed ([capture](captures/getting-started-init.txt)):')).toBe('getting-started-init');
    });

    it('refuses a dead relative link', () => {
      const problems = linkProblems('docs/__getting-started-probe__.md', '[ok](commands.md)\n[dead](no-such-page.md)\n');
      expect(problems).toHaveLength(1);
      expect(problems[0]).toContain('no-such-page.md');
    });
  });
});
