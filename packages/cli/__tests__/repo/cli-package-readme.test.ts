/**
 * The README npm shows on the page of opena2a-cli names only commands and
 * flags the CLI has, links only to files the repository holds, and states the
 * Node.js version the package requires.
 *
 * That README is packages/cli/README.md, a tracked file with a text of its
 * own. npm packs the README.md of the package folder, `files` in
 * packages/cli/package.json lists it too, no script of that package writes it,
 * and the release workflow packs the folder as it is checked out. So the root
 * README.md, which readme-commands.test.ts holds, is not what npm shows.
 *
 * - Commands and flags are read from the README and looked up in the built CLI
 *   by readme-commands.ts, the module readme-commands.test.ts uses for the root
 *   README. Its header says what is read and how it is decided.
 * - A relative link or image outside code must name a file of the repository,
 *   resolved from packages/cli and spelled in the same letter case.
 * - Every Node.js version the README states is the floor `engines.node` of
 *   packages/cli/package.json declares, and it states at least one.
 *
 * cli-readme-links.test.ts holds the absolute links to files of this
 * repository, which this file does not read. No command of the README other
 * than a search or a phrase is run; readme-walk.test.ts and
 * readme-walk-commands.test.ts run the two a walk once failed at.
 *
 * Each check is also run on a copy of the README with a fault written into it,
 * so none can pass by finding nothing.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  CLI_PATH, CLI_ROOT, FENCE, RUN_TIMEOUT,
  logLines, logPath, problemsOf, problemsOfFlag, readMarkdown, removeSandbox, sandbox,
} from './readme-commands.js';

const REPO_ROOT = path.resolve(CLI_ROOT, '..', '..');
const FILE = 'packages/cli/README.md';
const README = fs.readFileSync(path.join(REPO_ROOT, FILE), 'utf-8');
const MANIFEST = JSON.parse(fs.readFileSync(path.join(CLI_ROOT, 'package.json'), 'utf-8')) as {
  scripts: Record<string, string>;
  engines: { node: string };
};
const TEST_TIMEOUT = 120_000;

afterAll(removeSandbox);

// ---------------------------------------------------------------------------
// Links and the Node.js version
// ---------------------------------------------------------------------------

/** The relative link targets of a README, outside code, with their lines. */
function relativeLinks(markdown: string): Array<{ line: number; target: string }> {
  const out: Array<{ line: number; target: string }> = [];
  let inFence = false;
  markdown.split('\n').forEach((raw, index) => {
    if (FENCE.test(raw)) {
      inFence = !inFence;
      return;
    }
    if (inFence) return;
    const prose = raw.replace(/(`+)[^`]+\1/g, 'code');
    const targets = [
      ...prose.matchAll(/\]\(\s*<?([^\s<>)]+)/g),
      ...prose.matchAll(/^ {0,3}\[[^\]]+\]:\s*<?([^\s<>]+)/g),
      ...prose.matchAll(/\b(?:href|src)=["']([^"']+)["']/g),
    ].map((m) => m[1]);
    for (const target of targets) {
      // A scheme, `//host` and `#heading` name no file.
      if (!/^(?:[a-z][a-z0-9+.-]*:|\/\/|#)/i.test(target)) out.push({ line: index + 1, target });
    }
  });
  return out;
}

/** True when `target`, from packages/cli, is a file of the repository in this letter case. */
function namesFile(target: string): boolean {
  const full = path.resolve(CLI_ROOT, decodeURIComponent(target.replace(/[?#].*$/, '')));
  if (!full.startsWith(REPO_ROOT + path.sep)) return false;
  let folder = REPO_ROOT;
  for (const segment of path.relative(REPO_ROOT, full).split(path.sep)) {
    // The listing keeps the letter case on a file system that ignores it.
    if (!fs.statSync(folder).isDirectory() || !fs.readdirSync(folder).includes(segment)) return false;
    folder = path.join(folder, segment);
  }
  return fs.statSync(full).isFile();
}

function linkProblems(markdown: string): string[] {
  return relativeLinks(markdown)
    .filter(({ target }) => !namesFile(target))
    .map(({ line, target }) => `${FILE} line ${line}: the link \`${target}\` names no file of the repository`);
}

/** `20.19` and `20.19.0` are the same version. */
const fullVersion = (text: string): string => [...text.split('.'), '0', '0'].slice(0, 3).join('.');

function nodeVersionProblems(markdown: string): string[] {
  const floor = /^>=\s*(\d+(?:\.\d+){0,2})$/.exec(MANIFEST.engines.node.trim());
  if (!floor) return [`engines.node "${MANIFEST.engines.node}" is not of the form >=X.Y.Z`];
  const stated = markdown.split('\n').flatMap((text, index) =>
    [...text.matchAll(/\bNode(?:\.?js)?\s*(?:version\s*)?(?:>=|≥)?\s*v?(\d+(?:\.\d+){0,2})/gi)].map((m) => ({ line: index + 1, version: m[1] })));
  if (stated.length === 0) return [`${FILE} states no Node.js version; the package requires ${MANIFEST.engines.node}`];
  return stated
    .filter(({ version }) => fullVersion(version) !== fullVersion(floor[1]))
    .map(({ line, version }) => `${FILE} line ${line}: Node.js ${version}, but the package requires ${MANIFEST.engines.node}`);
}

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

const { invocations: INVOCATIONS, flags: FLAGS } = readMarkdown(README, FILE);

describe('what this suite reads and asks', () => {
  it('dist/index.js exists: run `npm run build` first', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it('no script of packages/cli/package.json touches a README, so npm shows the tracked file', () => {
    expect(Object.entries(MANIFEST.scripts).filter(([, command]) => /readme/i.test(command))).toEqual([]);
  });

  it('the README has invocations in fenced blocks and in code spans, and flags that stand alone', () => {
    expect(INVOCATIONS.filter((inv) => inv.where === 'fenced block' && inv.args.length > 0).length).toBeGreaterThan(0);
    expect(INVOCATIONS.filter((inv) => inv.where === 'code span' && inv.args.length > 0).length).toBeGreaterThan(0);
    expect(FLAGS.length).toBeGreaterThan(0);
    // Every fence that opens is closed, so no prose is read as a block.
    expect(README.split('\n').filter((l) => FENCE.test(l)).length % 2).toBe(0);
  });

  it('refuses a connection to another host and records it', () => {
    const { cwd, env } = sandbox();
    // 192.0.2.1 is an address reserved for documentation; nothing is sent to it.
    const script =
      "require('node:net').connect(443, '192.0.2.1').on('error', (e) => { console.log(e.code); })" +
      ".on('connect', () => { console.log('connected'); process.exit(0); });";
    const res = spawnSync(process.execPath, ['-e', script], { cwd, env, encoding: 'utf8', timeout: RUN_TIMEOUT });
    expect(res.stdout.trim()).toBe('ENETUNREACH');
    expect(logLines('refused')).toEqual(['192.0.2.1']);
    fs.rmSync(logPath('refused'));
  }, TEST_TIMEOUT);
});

describe(`every invocation in ${FILE} is one the CLI has`, () => {
  for (const inv of INVOCATIONS) {
    if (inv.args.length === 0) continue;
    it(`line ${inv.line}, ${inv.where}: ${inv.text}`, () => {
      expect(problemsOf(inv)).toEqual([]);
    }, TEST_TIMEOUT);
  }
});

describe(`every flag ${FILE} names alone is a flag of the command it is written about`, () => {
  for (const mention of FLAGS) {
    it(`line ${mention.line}: ${mention.flag}`, () => {
      expect(problemsOfFlag(mention)).toEqual([]);
    }, TEST_TIMEOUT);
  }
});

describe(`the links and the Node.js version of ${FILE}`, () => {
  it('every relative link names a file of the repository', () => {
    expect(linkProblems(README)).toEqual([]);
  });

  it('every Node.js version it states is the floor of packages/cli/package.json', () => {
    expect(nodeVersionProblems(README)).toEqual([]);
  });
});

describe('a fault written into the README is found', () => {
  const lineCount = README.split('\n').length;
  /** What is found in the README with a paragraph added at its end, on line `lineCount + 1`. */
  function foundWith(paragraph: string): string[] {
    const { invocations, flags } = readMarkdown(`${README}\n${paragraph}\n`, FILE);
    return [
      ...invocations.filter((inv) => inv.line > lineCount).flatMap(problemsOf),
      ...flags.filter((mention) => mention.line > lineCount).flatMap(problemsOfFlag),
    ];
  }

  it.each([
    ['a command', 'Run `opena2a reviewzz my-agent`.', 'no command `reviewzz`'],
    ['a command in the npx form', 'Run `npx opena2a-cli reviewzz`.', 'no command `reviewzz`'],
    ['a subcommand', 'Run `opena2a mcp auditzz`.', 'no subcommand `mcp auditzz`'],
    ['a flag', 'Run `opena2a detect --reportzz`.', 'no flag `--reportzz`'],
    ['a flag of another command', 'Run `opena2a init --registry`.', 'no flag `--registry`'],
    ['a flag named alone, with no command', 'Shared by `--publish` flags.', 'no flag `--publish`'],
    ['a flag named alone after its command', 'It is read on `detect`, and on `init` with `--registry`.', 'no flag `--registry` for `opena2a init`'],
    ['a flag named alone before its command', 'Pass `--no-advisories` on `init` and `detect`.', 'no flag `--no-advisories` for `opena2a detect`'],
    ['a flag of a command in an earlier sentence', '`init` and `detect` ask the Registry. `--no-advisories` skips it.', 'no flag `--no-advisories` for `opena2a detect`'],
  ])('%s the CLI does not have', (_what, paragraph, missing) => {
    const found = foundWith(paragraph);
    expect(found, found.join('\n')).toHaveLength(1);
    expect(found[0]).toContain(`${FILE} line ${lineCount + 1}:`);
    expect(found[0]).toContain(missing);
  }, TEST_TIMEOUT);

  it('and the same sentences with what the CLI has are not', () => {
    expect(foundWith([
      'Run `opena2a detect --registry` or `npx opena2a-cli mcp audit`.',
      '',
      'It is read on `init`, and on `detect` with `--registry`.',
      '',
      'Pass `--no-advisories` on `init` and `review`.',
    ].join('\n'))).toEqual([]);
  }, TEST_TIMEOUT);

  it('a relative link that names no file, a folder, or a file in another letter case', () => {
    const at = (text: string): string[] => linkProblems(`${README}\n${text}\n`);
    for (const target of ['docs/no-such-page.md', './docs', 'readme.md', '../../../outside.md']) {
      expect(at(`[page](${target})`)).toEqual([`${FILE} line ${lineCount + 1}: the link \`${target}\` names no file of the repository`]);
    }
    expect(at('[page]: docs/no-such-page.md')).toHaveLength(1);
    expect(at('[a](README.md#telemetry) [b](../../docs/commands.md) [c](#docs) [d](https://opena2a.org)')).toEqual([]);
  });

  it('a Node.js version that is not the floor, and none at all', () => {
    const stated = /Node\.js >= [\d.]+/;
    expect(README).toMatch(stated);
    expect(nodeVersionProblems(README.replace(stated, 'Node.js >= 18'))).toHaveLength(1);
    expect(nodeVersionProblems(`${README}\nNode.js 18 or later\n`)).toHaveLength(1);
    expect(nodeVersionProblems(README.replace(stated, 'Node.js'))).toHaveLength(1);
  });
});

describe('no run left this machine or fetched a package', () => {
  it('no connection to another host was tried, and `npx` was asked for nothing', () => {
    // Every run above has ended by now: the suites of a file run in order.
    expect(logLines('refused')).toEqual([]);
    expect(logLines('npx')).toEqual([]);
  });
});
