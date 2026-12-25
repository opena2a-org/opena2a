import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { table } from '../../src/util/format.js';
import {
  cliVersionRange,
  describeRange,
  isAdmitted,
  labelMentions,
  mixedVersions,
  type CliVersionRange,
  type VersionMention,
} from '../../scripts/capture-versions.js';

/**
 * The "Expected output" blocks in docs/use-cases/ were not captures. They were
 * prose written to look like output: a four-line `Shadow AI Detection v0.7.2`
 * header `formatText` has no code path to print, a `Governance Score  n / 100`
 * line `buildGovernanceSummary` never emits, a CSV header whose ten column names
 * are all different from `generateAssetCsv`'s, and a `self-register` block built
 * out of six strings that occur zero times in the command's source.
 *
 * A stale version number was the visible symptom -- `v0.7.2` in ten places, four
 * minor releases behind packages/cli/package.json -- but re-capturing alone does
 * not stop the drift coming back. So this file pins the RELATION rather than the
 * text: the doc's header line is compared against the string literal the CLI
 * pushes, the CSV header against the literal `generateAssetCsv` writes, the
 * self-register column row against that call site's own header array rendered by
 * the same `table()` the command calls, and every version inside a capture
 * against the range scripts/capture-versions.ts reads at run time: the version
 * in packages/cli/package.json, or the release before it in the root
 * CHANGELOG.md. The version has to rise before a release can be published, and
 * until that release is out the one before it is the newest build a reader can
 * install, so its captures stay. A capture two releases back, or of a version
 * above the manifest's, turns this file red, and so does a guide that shows
 * captures of two releases; nothing here hard-codes a version.
 *
 * The blocks themselves were produced by running the CLI. What is verified here
 * is the committed text, which is the only half of that a test can see.
 *
 * The other "Expected output" blocks -- `identity create`, `harden-soul`,
 * `scan-soul`, `mcp sign`, `review`, `secretless-ai init` and `hackmyagent
 * secure` -- were written too: an identity "Stored in .aim/identity.json" where
 * the CLI prints `~/.opena2a/aim-core`, and a sign summary whose "Users can
 * verify with" line ran `opena2a-cli verify @myorg/...`, which exits on "too
 * many arguments". Each is now a run kept under docs/captures, a `.txt` of what
 * the command printed and a `.json` sidecar of how it was run. For those the
 * text itself is pinned: the doc block is the capture, byte for byte, after the
 * path replacements the sidecar lists, and the capture is the file the sidecar's
 * digest names.
 */

const DEV = 'docs/use-cases/developer.md';
const SEC = 'docs/use-cases/security-team.md';
const MCP = 'docs/use-cases/mcp-server-author.md';
const TAPE = 'docs/images/review-demo.tape';
const DOCS = [DEV, SEC, MCP];
const WALKED = [...DOCS, TAPE];

/**
 * Strings that only exist because a block was written rather than captured.
 * Each was measured at zero occurrences in the code that would have to print
 * it: `Shadow AI Detection` and `Governance Score` against detect.ts,
 * `Users can now discover` and `Checking npm ownership` against
 * self-register.ts, `scanDirectory` against generateAssetCsv's header.
 */
const FABRICATIONS = [
  'Shadow AI Detection',
  'Governance Score',
  'scanDirectory',
  'Users can now discover',
  'Checking npm ownership',
];

/** The six literals the old self-register block showed, none of which the command holds. */
const SELF_REGISTER_FABRICATIONS = [
  'Trust Registry Self-Registration',
  'Verification Method',
  'Checking npm ownership',
  'Users can now discover',
  'Profile URL',
  'Trust Score',
];

/** `Captured from opena2a-cli v<version> on <YYYY-MM-DD>`, anywhere in the label line. */
const CAPTURE_LABEL = /Captured from opena2a-cli v(\d+\.\d+\.\d+) on (\d{4}-\d{2}-\d{2})/;

/** A semantic version as a doc would print one, `v` prefix and all. */
const VERSION_IN_TEXT = /v\d+\.\d+\.\d+/g;

/** Info strings that mark a fence as input the reader types, not output they see. */
const SHELL_INFOS = new Set(['bash', 'sh', 'shell', 'console', 'zsh']);
const NON_OUTPUT_INFOS = new Set([
  ...SHELL_INFOS,
  'yaml', 'yml', 'json', 'js', 'javascript', 'ts', 'typescript', 'tsx',
  'diff', 'toml', 'ini', 'python', 'md', 'markdown',
]);

/** Repo root: the nearest ancestor whose package.json declares workspaces. */
function repoRoot(): string {
  let dir = __dirname;
  while (dir !== path.parse(dir).root) {
    const manifest = path.join(dir, 'package.json');
    if (fs.existsSync(manifest)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(manifest, 'utf-8'));
        if (Array.isArray(parsed.workspaces)) return dir;
      } catch {
        // Unparseable manifest on the way up: keep walking.
      }
    }
    dir = path.dirname(dir);
  }
  throw new Error('repository root not found (no package.json with "workspaces" above this test)');
}

function read(rel: string): string {
  return fs.readFileSync(path.join(repoRoot(), rel), 'utf-8');
}

/**
 * The CLI versions a capture may come from, read at run time.
 *
 * `current` is the version the CLI can print: getVersion()
 * (src/util/version.ts:9-20) resolves package.json relative to its own
 * directory and returns `pkg.version`, so the manifest is the single source of
 * the number -- which is exactly why it is read here instead of written down.
 * `previous` is the release before it, the highest dated heading of the root
 * CHANGELOG.md below `current`. Having no such heading is an error that names
 * the changelog.
 */
function cliRange(): CliVersionRange {
  return cliVersionRange(repoRoot());
}

/** What to say when `version`, stated at `where`, is outside the range. */
function outsideRange(where: string, version: string, range: CliVersionRange): string {
  return `${where}: opena2a-cli ${version} is outside ${describeRange(range)}`;
}

interface Fence {
  file: string;
  info: string;
  /** 1-based line of the opening ``` */
  fenceLine: number;
  /** Block body, one entry per line, with its 1-based line number in the file. */
  body: { line: number; text: string }[];
  /** The non-empty line immediately above the opening fence, if any. */
  label: string | null;
  /** Lines of the nearest preceding shell fence -- the command this block answers. */
  invocation: string[];
}

/** Every fenced block in a markdown file, each tagged with the command above it. */
function fences(file: string): Fence[] {
  const lines = read(file).split('\n');
  const out: Fence[] = [];
  let open: { info: string; start: number } | null = null;
  let lastShell: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const m = /^```(.*)$/.exec(lines[i]);
    if (!m) continue;
    if (open === null) {
      open = { info: m[1].trim().toLowerCase(), start: i };
      continue;
    }
    const body = lines.slice(open.start + 1, i).map((text, k) => ({ line: open!.start + 2 + k, text }));
    const above = open.start > 0 ? lines[open.start - 1] : '';
    out.push({
      file,
      info: open.info,
      fenceLine: open.start + 1,
      body,
      label: above.trim() === '' ? null : above,
      invocation: lastShell,
    });
    if (SHELL_INFOS.has(open.info)) lastShell = body.map((b) => b.text);
    open = null;
  }
  if (open !== null) throw new Error(`${file}: unclosed fence opened at line ${open.start + 1}`);
  return out;
}

/** Fences that show what a command printed, rather than what the reader types. */
function outputBlocks(file: string): Fence[] {
  return fences(file).filter((f) => !NON_OUTPUT_INFOS.has(f.info));
}

/** Output blocks whose invocation is an `opena2a-cli` command line. */
function cliOutputBlocks(file: string): Fence[] {
  return outputBlocks(file).filter((f) => f.invocation.some((l) => /\bopena2a-cli\b/.test(l)));
}

/** Output blocks answering an invocation line that matches `pattern` exactly. */
function blocksFor(file: string, pattern: RegExp): Fence[] {
  return outputBlocks(file).filter((f) => f.invocation.some((l) => pattern.test(l.trim())));
}

/** The block's first non-empty line -- where a banner would be if one were printed. */
function bannerLine(block: Fence): { line: number; text: string } | undefined {
  return block.body.find((b) => b.text.trim() !== '');
}

function labelOf(block: Fence): { version: string; date: string } | null {
  const m = block.label ? CAPTURE_LABEL.exec(block.label) : null;
  return m ? { version: m[1], date: m[2] } : null;
}

/** True when `YYYY-MM-DD` is a date that exists (2026-02-30 is not). */
function isRealDate(iso: string): boolean {
  const [y, m, d] = iso.split('-').map(Number);
  const parsed = new Date(Date.UTC(y, m - 1, d));
  return parsed.getUTCFullYear() === y && parsed.getUTCMonth() === m - 1 && parsed.getUTCDate() === d;
}

/**
 * The five blocks this contract re-captured, located by the command above them
 * rather than by line number -- a line-addressed locator follows the wrong block
 * the first time a paragraph above it grows.
 */
function requiredCaptures(): { what: string; block: Fence | undefined }[] {
  const bareDetect = /^npx opena2a-cli detect "\$HOME"$/;
  const dev = blocksFor(DEV, bareDetect);
  const sec = blocksFor(SEC, bareDetect);
  const csv = fences(SEC).filter((f) => f.info === 'csv');
  const reg = blocksFor(MCP, /^npx opena2a-cli self-register\b/);
  return [
    { what: `${DEV} first \`opena2a-cli detect\` audit`, block: dev[0] },
    { what: `${DEV} second \`opena2a-cli detect\` audit`, block: dev[1] },
    { what: `${SEC} \`opena2a-cli detect\` audit`, block: sec[0] },
    { what: `${SEC} asset-inventory CSV`, block: csv[0] },
    { what: `${MCP} \`opena2a-cli self-register\` summary`, block: reg[0] },
  ];
}

/** The directory operand of an `npx opena2a-cli detect <dir> [flags]` line, surrounding quotes removed. */
function detectOperand(invocation: string[]): string | undefined {
  for (const line of invocation) {
    const m = /^npx opena2a-cli detect\s+(\S+)/.exec(line.trim());
    if (m && !m[1].startsWith('-')) return m[1].replace(/^"(.*)"$/, '$1');
  }
  return undefined;
}

/**
 * The directory `operand` names for `user`. The captures replace the machine
 * identity with a Linux-style placeholder, so `~` and `$HOME` resolve to
 * `/home/<user>` there. A relative operand depends on where the reader stands
 * and resolves to null.
 */
function resolveOperand(operand: string, user: string): string | null {
  const home = `/home/${user}`;
  const m = /^(?:~|\$HOME|\$\{HOME\})(\/.*)?$/.exec(operand);
  if (m) return path.posix.join(home, m[1] ?? '');
  if (operand.startsWith('/')) return path.posix.normalize(operand);
  return null;
}

/** Split one CSV record into fields, honouring csvEscape's `""` quoting. */
function csvFields(line: string): string[] {
  const fields: string[] = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"') {
      quoted = true;
    } else if (c === ',') {
      fields.push(field);
      field = '';
    } else {
      field += c;
    }
  }
  fields.push(field);
  return fields;
}

/**
 * Every version shown inside a capture of the CLI in `file`: all of a labelled
 * block's lines, and the banner line of any other `opena2a-cli` output block.
 */
function versionsInCaptures(file: string): VersionMention[] {
  const out: VersionMention[] = [];
  for (const block of cliOutputBlocks(file)) {
    const labelled = labelOf(block) !== null;
    const banner = bannerLine(block);
    for (const { line, text } of block.body) {
      if (!labelled && line !== banner?.line) continue;
      for (const found of text.match(VERSION_IN_TEXT) ?? []) {
        out.push({ where: `${file}:${line}`, version: found.slice(1) });
      }
    }
  }
  return out;
}

// --- Source-side measurements ---------------------------------------------

const DETECT_SRC = 'packages/cli/src/commands/detect.ts';
const SELF_REGISTER_SRC = 'packages/cli/src/commands/self-register.ts';
const INDEX_SRC = 'packages/cli/src/index.ts';

/** The single header row `generateAssetCsv` pushes, read out of its source. */
function csvHeaderLiteral(): string {
  const src = read(DETECT_SRC);
  const body = /function generateAssetCsv\b[\s\S]*?\n}/.exec(src);
  if (!body) throw new Error(`${DETECT_SRC}: no generateAssetCsv function found`);
  const pushes = [...body[0].matchAll(/rows\.push\('([^']*)'\)/g)].map((m) => m[1]);
  if (pushes.length !== 1) {
    throw new Error(`${DETECT_SRC}: expected generateAssetCsv to push exactly one literal row, found ${pushes.length}`);
  }
  return pushes[0];
}

/** The column headers `printSummary` hands to `table()`, read out of its source. */
function selfRegisterTableHeaders(): string[] {
  const src = read(SELF_REGISTER_SRC);
  const m = /table\(\s*rows\s*,\s*\[([^\]]*)\]\s*\)/.exec(src);
  if (!m) throw new Error(`${SELF_REGISTER_SRC}: no table(rows, [...]) call found`);
  return [...m[1].matchAll(/'([^']*)'/g)].map((h) => h[1]);
}

// --- Captures kept under docs/captures --------------------------------------

const CAPTURES_DIR = 'docs/captures';

/** Every capture a use-case guide shows, by the guide that shows it. */
const FILE_CAPTURES: ReadonlyArray<{ doc: string; name: string }> = [
  { doc: DEV, name: 'developer-identity-create' },
  { doc: DEV, name: 'developer-harden-soul' },
  { doc: DEV, name: 'developer-scan-soul' },
  { doc: DEV, name: 'developer-secretless-ai-init' },
  { doc: DEV, name: 'developer-hackmyagent-secure' },
  { doc: MCP, name: 'mcp-server-author-mcp-audit' },
  { doc: MCP, name: 'mcp-server-author-identity-create' },
  { doc: MCP, name: 'mcp-server-author-mcp-sign' },
  { doc: MCP, name: 'mcp-server-author-hackmyagent-secure' },
  { doc: SEC, name: 'security-team-review' },
];

interface Sidecar {
  capture: string;
  doc: string;
  command: string;
  package: string;
  version: string;
  capturedAt: string;
  exitCode: number;
  outputSha256: string;
  docReplacements?: { from: string; to: string }[];
}

function sidecar(name: string): Sidecar {
  return JSON.parse(read(`${CAPTURES_DIR}/${name}.json`)) as Sidecar;
}

/**
 * The version a capture of `pkg`, a tool the CLI depends on, has to come from:
 * the exact version packages/cli/package.json pins. A bump of the pin without a
 * new capture turns this file red. The CLI's own captures are held to
 * cliRange() instead.
 */
function expectedVersion(pkg: string): string {
  const manifest = JSON.parse(read('packages/cli/package.json')) as { dependencies?: Record<string, string> };
  const pinned = manifest.dependencies?.[pkg];
  if (pinned === undefined) throw new Error(`packages/cli/package.json does not depend on ${pkg}`);
  return pinned;
}

/** What the doc shows for a capture: its text with the sidecar's replacements made, blank lines at either end dropped. */
function shownText(captureText: string, replacements: { from: string; to: string }[]): string[] {
  let text = captureText;
  for (const { from, to } of replacements) text = text.split(from).join(to);
  const lines = text.split('\n');
  while (lines.length > 0 && lines[0].trim() === '') lines.shift();
  while (lines.length > 0 && lines[lines.length - 1].trim() === '') lines.pop();
  return lines;
}

/** README.md, packages/cli/README.md and every markdown file under docs/. */
function documentedFiles(): string[] {
  const out = ['README.md', 'packages/cli/README.md'];
  const walk = (rel: string): void => {
    for (const entry of fs.readdirSync(path.join(repoRoot(), rel), { withFileTypes: true })) {
      const child = `${rel}/${entry.name}`;
      if (entry.isDirectory()) walk(child);
      else if (entry.name.endsWith('.md')) out.push(child);
    }
  };
  walk('docs');
  return out;
}

// --- Operand counts --------------------------------------------------------

/** How many operands each literally declared command takes, read from its `.command('name [a] <b>')` line. */
function declaredOperandCounts(): Map<string, number> {
  const counts = new Map<string, number>();
  for (const m of read(INDEX_SRC).matchAll(/\.command\('([a-z][\w-]*)((?: [<[][^'>\]]+[>\]])*)'/g)) {
    const operands = m[2].trim() === '' ? [] : m[2].trim().split(/\s+/);
    counts.set(m[1], operands.some((o) => o.includes('...')) ? Infinity : operands.length);
  }
  return counts;
}

/** Every option declared with a value (`--name <name>`, `--report [path]`), all its spellings. */
function valuedOptions(): Set<string> {
  const valued = new Set<string>();
  for (const m of read(INDEX_SRC).matchAll(/\.option\('([^']*)'/g)) {
    if (!/[<[]/.test(m[1])) continue;
    for (const flag of m[1].match(/--?[\w-]+/g) ?? []) valued.add(flag);
  }
  return valued;
}

/** An `opena2a` invocation: `npx opena2a-cli`, `npx -y opena2a-cli`, or the installed `opena2a`. */
const OPENA2A_INVOCATION = /(?:npx (?:-y )?opena2a-cli|(?<![\w./@-])opena2a)(?=[ \t])/g;

/** A token that ends the command: a shell operator, a redirection, a comment or a usage synopsis. */
const ENDS_COMMAND = /^(?:\||&&|;|#|\)|\d*[<>]|\[)/;

/**
 * The operands an invocation passes after its subcommand, with the values of
 * value-taking options skipped. Null when the first word is not a declared
 * command (a natural-language line, `?`, a flag).
 */
function operandsPassed(
  rest: string,
  counts: Map<string, number>,
  valued: Set<string>,
): { command: string; operands: string[] } | null {
  const words: string[] = [];
  for (const raw of rest.trim().split(/\s+/)) {
    if (raw === '') continue;
    if (ENDS_COMMAND.test(raw)) break;
    words.push(raw.replace(/^["']+|["']+$/g, ''));
  }
  if (words.length === 0 || !counts.has(words[0])) return null;
  const operands: string[] = [];
  for (let i = 1; i < words.length; i++) {
    const word = words[i];
    if (word.startsWith('-')) {
      if (valued.has(word) && !word.includes('=')) i++;
      continue;
    }
    operands.push(word);
  }
  return { command: words[0], operands };
}

/**
 * Every invocation a reader would type: the lines of shell fences, and code
 * spans in prose and tables. Output fences are skipped: a `Run: opena2a ...
 * (annotation)` line there is what a command printed, not a command line.
 */
function typedInvocations(file: string): { line: number; text: string; rest: string }[] {
  const out: { line: number; text: string; rest: string }[] = [];
  let fence: string | null = null;
  read(file).split('\n').forEach((text, i) => {
    const f = /^\s*```(.*)$/.exec(text);
    if (f) {
      fence = fence === null ? f[1].trim().toLowerCase() : null;
      return;
    }
    for (const m of text.matchAll(OPENA2A_INVOCATION)) {
      const before = text.slice(0, m.index);
      const inSpan = (before.split('`').length - 1) % 2 === 1;
      if (fence !== null ? !SHELL_INFOS.has(fence) : !inSpan) continue;
      let rest = text.slice(m.index! + m[0].length);
      if (inSpan) {
        const close = rest.indexOf('`');
        if (close !== -1) rest = rest.slice(0, close);
      }
      out.push({ line: i + 1, text, rest });
    }
  });
  return out;
}

describe('docs/use-cases -- the "Expected output" blocks are captures of the current release or the one before it', () => {
  it('no guide shows an "Expected output" block: each one is a labelled capture', () => {
    const left: string[] = [];
    for (const file of documentedFiles()) {
      read(file).split('\n').forEach((text, i) => {
        if (/^\s*Expected output\b/i.test(text)) left.push(`${file}:${i + 1}: ${text}`);
      });
    }
    expect(left, 'replace each with a capture under docs/captures, registered in FILE_CAPTURES').toEqual([]);
  });

  it('every use-case capture under docs/captures is registered here', () => {
    const onDisk = fs
      .readdirSync(path.join(repoRoot(), CAPTURES_DIR))
      .filter((f) => f.endsWith('.json'))
      .map((f) => f.slice(0, -'.json'.length))
      .filter((name) => DOCS.includes(sidecar(name).doc))
      .sort();
    expect(onDisk).toEqual(FILE_CAPTURES.map((c) => c.name).sort());
  });

  for (const { doc, name } of FILE_CAPTURES) {
    it(`${doc} shows ${CAPTURES_DIR}/${name}.txt as it was captured`, () => {
      const meta = sidecar(name);
      const captured = read(`${CAPTURES_DIR}/${name}.txt`);

      expect(meta.capture).toBe(`${name}.txt`);
      expect(meta.doc).toBe(doc);
      expect(meta.outputSha256, `${name}.txt is not the output the sidecar's digest names`).toBe(
        createHash('sha256').update(captured, 'utf8').digest('hex'),
      );
      if (meta.package === 'opena2a-cli') {
        const range = cliRange();
        expect(
          isAdmitted(meta.version, range),
          outsideRange(`${CAPTURES_DIR}/${name}.json`, String(meta.version), range),
        ).toBe(true);
      } else {
        expect(meta.version, `${name} was captured from ${meta.package} ${meta.version}`).toBe(expectedVersion(meta.package));
      }
      expect(typeof meta.exitCode).toBe('number');
      expect(isRealDate(meta.capturedAt.slice(0, 10)), meta.capturedAt).toBe(true);
      for (const { from } of meta.docReplacements ?? []) {
        expect(captured, `${name}: a replacement for text the capture does not hold`).toContain(from);
      }

      // The command line the sidecar names is the one the guide shows, and
      // exactly one output block answers it.
      const blocks = outputBlocks(doc).filter((b) => b.invocation.some((l) => l.trim() === meta.command));
      expect(blocks, `${doc}: expected one output block under \`${meta.command}\``).toHaveLength(1);
      const block = blocks[0];
      const at = `${doc}:${block.fenceLine}`;

      const label = `Captured from ${meta.package} v${meta.version} on ${meta.capturedAt.slice(0, 10)} ([capture](../captures/${name}.txt))`;
      expect(block.label ?? '', `${at}: the label above the fence`).toContain(label);

      const shown = block.body.map((b) => b.text);
      expect(shown, `${at}: not ${name}.txt as captured`).toEqual(shownText(captured, meta.docReplacements ?? []));
    });
  }

  it('no documented opena2a command passes more operands than the command declares', () => {
    const counts = declaredOperandCounts();
    const valued = valuedOptions();
    // Measured against the source first: verify takes no operand, so the
    // `verify @myorg/mcp-server-tools` line exited on "too many arguments".
    expect(counts.get('verify')).toBe(0);
    expect(operandsPassed(' verify @myorg/mcp-server-tools', counts, valued)?.operands).toEqual(['@myorg/mcp-server-tools']);
    expect(operandsPassed(' review my-agent --report security-review.html --no-open', counts, valued)?.operands).toEqual(['my-agent']);
    expect(operandsPassed(' find hardcoded credentials', counts, valued)).toBe(null);

    const tooMany: string[] = [];
    for (const file of documentedFiles()) {
      for (const { line, text, rest } of typedInvocations(file)) {
        const parsed = operandsPassed(rest, counts, valued);
        if (parsed === null) continue;
        const max = counts.get(parsed.command)!;
        if (parsed.operands.length > max) {
          tooMany.push(`${file}:${line}: \`${parsed.command}\` takes ${max} operand(s), given ${parsed.operands.join(' ')}: ${text.trim()}`);
        }
      }
    }
    expect(tooMany).toEqual([]);
  });

  it('the three detect audits are captures of formatText, not of a header it cannot print', () => {
    const range = cliRange();
    const detectSrc = read(DETECT_SRC);

    // Measured against the source first: a doc that agreed with a constant in
    // this file while both disagreed with the CLI is the failure being fixed.
    expect(detectSrc).toContain("lines.push(bold('Shadow AI Agent Audit'));");
    expect(detectSrc).not.toContain('Shadow AI Detection');
    expect(detectSrc).not.toContain('Governance Score');

    const audits = [...blocksFor(DEV, /^npx opena2a-cli detect "\$HOME"$/), ...blocksFor(SEC, /^npx opena2a-cli detect "\$HOME"$/)];
    expect(audits, 'expected two detect audits in developer.md and one in security-team.md').toHaveLength(3);

    for (const block of audits) {
      const at = `${block.file}:${block.fenceLine}`;
      const banner = bannerLine(block);
      expect(banner?.text, `${at}: first content line of a detect capture`).toBe('Shadow AI Agent Audit');

      for (const { line, text } of block.body) {
        const where = `${block.file}:${line}`;
        expect(text, `${where}: a header formatText has no code path to print`).not.toMatch(/Shadow AI Detection/);
        expect(text, `${where}: the fabricated four-line device header`).not.toMatch(/^ {2}Machine {4}/);
        expect(text, `${where}: the fabricated four-line device header`).not.toMatch(/^ {2}User {7}/);
        expect(text, `${where}: buildGovernanceSummary emits "Governance: n/100"`).not.toMatch(/Governance Score/);
      }

      const scoreLines = block.body.filter((b) => b.text.startsWith('Governance'));
      expect(scoreLines, `${at}: exactly one governance line`).toHaveLength(1);
      expect(scoreLines[0].text, `${block.file}:${scoreLines[0].line}`).toMatch(/^Governance: [0-9]{1,3}\/100/);

      const label = labelOf(block);
      expect(label, `${at}: no "Captured from opena2a-cli v<version> on <date>" label above the fence`).not.toBe(null);
      expect(isAdmitted(label!.version, range), outsideRange(`${at}: capture label`, label!.version, range)).toBe(true);
    }
  });

  it('the CSV block carries generateAssetCsv\'s header verbatim and rows with that many columns', () => {
    const header = csvHeaderLiteral();
    const columns = header.split(',').length;

    const csv = fences(SEC).filter((f) => f.info === 'csv');
    expect(csv, `${SEC}: expected exactly one csv fence`).toHaveLength(1);
    const block = csv[0];
    const rows = block.body.filter((b) => b.text.trim() !== '');

    expect(rows[0].text, `${SEC}:${rows[0].line}: not generateAssetCsv's header`).toBe(header);
    expect(rows.length, 'the CSV block carries no data rows').toBeGreaterThan(1);

    const assetTypes = new Set(['AI Agent', 'MCP Server', 'AI Config']);
    for (const type of assetTypes) expect(read(DETECT_SRC)).toContain(`'${type}',`);

    for (const { line, text } of rows.slice(1)) {
      const fields = csvFields(text);
      expect(fields.length, `${SEC}:${line}: ${fields.length} fields, header declares ${columns}`).toBe(columns);
      expect([...assetTypes], `${SEC}:${line}: Asset Type column`).toContain(fields[4]);
    }

    const label = labelOf(block);
    expect(label, `${SEC}:${block.fenceLine}: no capture label above the csv fence`).not.toBe(null);
    const range = cliRange();
    expect(isAdmitted(label!.version, range), outsideRange(`${SEC}:${block.fenceLine}: capture label`, label!.version, range)).toBe(true);

    // The sentence under the block used to name four columns the export does
    // not have; it has to name the ones it does.
    const after = read(SEC).split('\n').slice(block.body[block.body.length - 1].line + 1);
    const prose = after.find((l) => l.trim() !== '') ?? '';
    for (const column of ['Hostname', 'Username', 'Scan Directory', 'Scan Timestamp']) {
      expect(prose, `${SEC}: the prose under the CSV block does not name the ${column} column`).toContain(column);
    }
  });

  it('the self-register block prints only strings the command can produce', () => {
    const selfRegisterSrc = read(SELF_REGISTER_SRC);
    const doc = read(MCP);

    for (const literal of SELF_REGISTER_FABRICATIONS) {
      // Measured, not assumed: each of these is absent from the command's source.
      expect(selfRegisterSrc, `${SELF_REGISTER_SRC} now contains ${literal}`).not.toContain(literal);
      expect(doc, `${MCP} still shows "${literal}", which self-register cannot print`).not.toContain(literal);
    }

    const blocks = blocksFor(MCP, /^npx opena2a-cli self-register\b/);
    expect(blocks, `${MCP}: expected one self-register output block`).toHaveLength(1);
    const block = blocks[0];

    const label = labelOf(block);
    expect(label, `${MCP}:${block.fenceLine}: no capture label above the fence`).not.toBe(null);
    const range = cliRange();
    expect(isAdmitted(label!.version, range), outsideRange(`${MCP}:${block.fenceLine}: capture label`, label!.version, range)).toBe(true);

    // The column row has to be what `table()` renders for printSummary's own
    // header array -- including its padding, which is derived from the rows.
    const headers = selfRegisterTableHeaders();
    const text = block.body.map((b) => b.text.trimEnd());
    const headerIdx = text.findIndex((l) => l.trim() !== '' && arraysEqual(l.split(/\s{2,}/), headers));
    expect(headerIdx, `${MCP}:${block.fenceLine}: no line splits into ${headers.join(', ')}`).toBeGreaterThan(-1);

    let end = headerIdx + 2;
    while (end < text.length && text[end].trim() !== '') end++;
    const dataRows = text.slice(headerIdx + 2, end).map((l) => l.split(/\s{2,}/));
    expect(dataRows.length, `${MCP}:${block.fenceLine}: table has no rows`).toBeGreaterThan(0);

    const rendered = table(dataRows, headers).split('\n').map((l) => l.trimEnd());
    const actual = text.slice(headerIdx, end);
    for (let i = 0; i < rendered.length; i++) {
      const line = block.body[headerIdx + i].line;
      expect(actual[i], `${MCP}:${line}: not what table() renders for self-register.ts's header array`).toBe(rendered[i]);
    }

    // What the command is for, from the one place that declares it.
    expect(read(INDEX_SRC)).toContain("Register OpenA2A tools in the public registry with security scan results");
    expect(doc, `${MCP}: still claims self-register publishes the reader's own server`)
      .not.toContain("Publish your server's trust profile");
    expect(doc, `${MCP}: does not say whose tools self-register publishes`)
      .toContain("OpenA2A project's own tools");
  });

  it('review-demo.tape names an init target instead of cd-ing into one maintainer\'s directory', () => {
    const lines = read(TAPE).split('\n');

    expect(read(INDEX_SRC), 'init no longer takes a directory operand').toContain(".command('init [directory]')");

    const typed = lines
      .map((text, i) => ({ line: i + 1, text }))
      .filter((l) => /^Type\s+"/.test(l.text));

    const initLines = typed.filter((l) => /opena2a-cli\s+init\b/.test(l.text));
    expect(initLines, `${TAPE}: no "npx opena2a-cli init" line`).toHaveLength(1);

    const m = /opena2a-cli\s+init\s+(\S+)/.exec(initLines[0].text);
    expect(m, `${TAPE}:${initLines[0].line}: init is invoked with no target, so it scans whatever the cwd happens to be`)
      .not.toBe(null);
    const target = m![1];
    expect(target, `${TAPE}:${initLines[0].line}: "${target}" is a redirection, not a target`).toMatch(/^[./~]?[\w./-]+$/);

    for (const { line, text } of typed) {
      expect(text, `${TAPE}:${line}: cd into the very directory init is given as its target`)
        .not.toMatch(new RegExp(`cd\\s+${target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(\\s|"|$)`));
    }
    for (const { line, text } of lines.map((text, i) => ({ line: i + 1, text }))) {
      expect(text, `${TAPE}:${line}: a path that exists only on one maintainer's machine`)
        .not.toMatch(/\/Users\/[a-z]/i);
    }

    const header = lines.slice(0, lines.findIndex((l) => l.trim() !== '' && !l.startsWith('#')));
    expect(header.join('\n'), `${TAPE}: the header comment carries no recording date`).toMatch(/\d{4}-\d{2}-\d{2}/);
  });

  it('every capture comes from the current CLI release or the one before it, and no fabrication is back', () => {
    const range = cliRange();
    const violations: string[] = [];

    // (1) A version inside a capture, or on the banner line of any opena2a-cli
    //     output block, has to be one this repo's CLI prints or the release
    //     before it printed. It is the banner line that carried `v0.7.2` in all
    //     ten places, and printBanner -- the only site that prints a version at
    //     all -- is reachable only from the no-argument wizard, never from a
    //     subcommand.
    for (const file of DOCS) {
      for (const { where, version } of versionsInCaptures(file)) {
        if (!isAdmitted(version, range)) violations.push(`${outsideRange(where, version, range)} (shown inside a capture)`);
      }
    }

    // (2) Each re-captured block carries a label naming a version in the range
    //     and a date that exists.
    for (const { what, block } of requiredCaptures()) {
      if (!block) {
        violations.push(`${what}: block not found`);
        continue;
      }
      const label = labelOf(block);
      if (!label) {
        violations.push(`${block.file}:${block.fenceLine} has no "Captured from opena2a-cli v<version> on <YYYY-MM-DD>" label (${what})`);
        continue;
      }
      if (!isAdmitted(label.version, range)) {
        violations.push(outsideRange(`${block.file}:${block.fenceLine}: capture label`, label.version, range));
      }
      if (!isRealDate(label.date)) {
        violations.push(`${block.file}:${block.fenceLine} is labelled with ${label.date}, which is not a calendar date`);
      }
    }

    // (3) None of the strings that only ever existed in the fabricated blocks.
    //     A block that is a registered capture is exempt: it is pinned byte for
    //     byte to a recorded run, and hackmyagent's scan-soul does print
    //     `Governance Score`, which only detect cannot.
    const captured = new Set<string>();
    for (const { doc, name } of FILE_CAPTURES) {
      const command = sidecar(name).command;
      for (const block of outputBlocks(doc).filter((b) => b.invocation.some((l) => l.trim() === command))) {
        for (const { line } of block.body) captured.add(`${doc}:${line}`);
      }
    }
    for (const file of WALKED) {
      read(file).split('\n').forEach((text, i) => {
        if (captured.has(`${file}:${i + 1}`)) return;
        for (const bad of FABRICATIONS) {
          if (text.includes(bad)) violations.push(`${file}:${i + 1} contains "${bad}"`);
        }
      });
    }

    expect(violations).toEqual([]);
  });

  it('each guide shows one CLI release: its captures, labels and in-capture versions all name the same version', () => {
    // A guide that shows a capture of one release beside a capture of another
    // reads as one session and is not one. Each release is admitted on its
    // own; the two together in one guide are not.
    const mixed: string[] = [];
    for (const doc of DOCS) {
      const mentions: VersionMention[] = [
        ...FILE_CAPTURES.filter((c) => c.doc === doc && sidecar(c.name).package === 'opena2a-cli').map((c) => ({
          where: `${CAPTURES_DIR}/${c.name}.json`,
          version: String(sidecar(c.name).version),
        })),
        ...labelMentions(doc, read(doc)),
        ...versionsInCaptures(doc),
      ];
      expect(mentions.length, `${doc}: states no CLI version at all`).toBeGreaterThan(0);
      mixed.push(...mixedVersions(doc, mentions));
    }
    expect(mixed).toEqual([]);
  });

  it('each detect capture prints the directory its own command line names', () => {
    // formatText's device line ends with the directory detect resolved from its
    // operand, and generateAssetCsv repeats it in every row. A capture of one
    // directory pasted under a command that names another is not a capture of
    // that command, however exact the rest of the block is.
    const problems: string[] = [];
    const check = (where: string, operand: string | undefined, user: string, printed: string) => {
      if (operand === undefined) {
        problems.push(`${where}: the command above this capture names no directory`);
        return;
      }
      const scanned = resolveOperand(operand, user);
      if (scanned === null) {
        problems.push(`${where}: \`detect ${operand}\` is relative, so the directory it scans depends on the reader's cwd`);
      } else if (printed !== scanned) {
        problems.push(`${where}: prints ${printed}, but \`detect ${operand}\` scans ${scanned}`);
      }
    };

    const audits: Fence[] = [];
    for (const file of [DEV, SEC]) {
      for (const block of outputBlocks(file)) {
        const banner = bannerLine(block);
        if (banner?.text !== 'Shadow AI Agent Audit') continue;
        audits.push(block);
        const device = block.body.find((b) => b.line > banner.line && b.text.trim() !== '');
        const m = device ? /^(.+) \| (.+) \| (.+)$/.exec(device.text) : null;
        if (!device || !m) {
          problems.push(`${file}:${block.fenceLine}: no "host | user | directory" line under the banner`);
          continue;
        }
        check(`${file}:${device.line}`, detectOperand(block.invocation), m[2], m[3]);
      }
    }
    expect(audits, 'expected two detect audits in developer.md and one in security-team.md').toHaveLength(3);

    const csv = fences(SEC).filter((f) => f.info === 'csv');
    expect(csv, `${SEC}: expected exactly one csv fence`).toHaveLength(1);
    const rows = csv[0].body.filter((b) => b.text.trim() !== '').slice(1);
    expect(rows.length, 'the CSV block carries no data rows').toBeGreaterThan(0);
    for (const { line, text } of rows) {
      const fields = csvFields(text);
      check(`${SEC}:${line}`, detectOperand(csv[0].invocation), fields[1], fields[2]);
    }

    // The one-line captures say the rest of their run is the Step 1 audit, which
    // holds only while their command scans the same directory Step 1's does.
    const step1 = detectOperand(audits.find((b) => b.file === SEC)!.invocation);
    const sameAudit = outputBlocks(SEC).filter((b) => /same audit as Step 1/.test(b.label ?? ''));
    expect(sameAudit, `${SEC}: expected the --report and --export-csv one-line captures`).toHaveLength(2);
    for (const block of sameAudit) {
      const operand = detectOperand(block.invocation);
      if (operand !== step1) {
        problems.push(`${SEC}:${block.fenceLine}: \`detect ${operand}\` is called the same audit as Step 1, which runs \`detect ${step1}\``);
      }
    }

    expect(problems).toEqual([]);
  });

  it('the admitted versions are derived, never written down here', () => {
    const self = fs.readFileSync(__filename, 'utf-8');
    const { previous, current } = cliRange();
    expect(
      self,
      'this file hard-codes the current CLI version, so the range would no longer follow a version bump',
    ).not.toContain(current);
    expect(
      self,
      'this file hard-codes the release before the current one, so the range would no longer follow a release',
    ).not.toContain(previous);
  });
});

function arraysEqual(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}
