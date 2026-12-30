import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.js';

/**
 * Holds the names, paths and links in `llm-instructions.md` to the tree:
 *
 *   - a command it names is registered in the CLI's source;
 *   - a package it names is the one in the folder on that line;
 *   - a repository path it names exists;
 *   - a relative link resolves, heading anchor included;
 *   - README.md links to the file.
 *
 * No sentence of the file is pinned here. Each rule is a function over text,
 * so the negative cases run it on a planted copy held in memory.
 */

// The suite runs with packages/cli as its working directory, so the root is
// resolved from this file's own location.
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const DOC = 'llm-instructions.md';

const read = (rel: string): string => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');

/** Every name `opena2a <name>` answers to: index.ts, the adapter registry and its aliases. */
function registeredCommands(): Set<string> {
  const index = read('packages/cli/src/index.ts');
  const direct = [...index.matchAll(/\bprogram\s*\.command\(\s*'([\w-]+)/g)].map((m) => m[1]);
  const adapters = Object.entries(ADAPTER_REGISTRY).flatMap(([name, c]) => [name, ...(c.aliases ?? [])]);
  return new Set([...direct, ...adapters]);
}

const FENCED_BLOCK = /^```[^\n]*\n([\s\S]*?)^```[ \t]*$/gm;

const withoutFences = (markdown: string): string => markdown.replace(FENCED_BLOCK, '');

function codeSpans(markdown: string): string[] {
  return [...withoutFences(markdown).matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

function fencedLines(markdown: string): string[] {
  return [...markdown.matchAll(FENCED_BLOCK)].flatMap((m) => m[1].split('\n'));
}

/** Words that stand alone in a code span and are not commands. */
const NOT_COMMANDS = new Set(['opena2a', 'opena2a-cli', 'my-agent']);

/** The commands named: after `opena2a` or `npx opena2a-cli`, and alone in a code span. */
function namedCommands(markdown: string): string[] {
  const names: string[] = [];
  for (const text of [...codeSpans(markdown), ...fencedLines(markdown)]) {
    const invocation = /^\s*(?:[A-Z_][A-Z0-9_]*=\S*\s+)*(?:npx\s+(?:-\S+\s+)*opena2a-cli|opena2a)\s+(?:-\S+\s+)*([^\s-]\S*)/.exec(text);
    if (invocation) names.push(invocation[1]);
  }
  for (const span of codeSpans(markdown)) {
    if (/^[a-z][a-z-]*$/.test(span) && !NOT_COMMANDS.has(span)) names.push(span);
  }
  return names;
}

function unregisteredCommands(markdown: string): string[] {
  const registered = registeredCommands();
  return namedCommands(markdown).filter((name) => !registered.has(name));
}

/** True when the path exists with this exact case, also on a case-insensitive disk. */
function existsInRepo(rel: string): boolean {
  let dir = REPO_ROOT;
  for (const part of rel.split('/').filter((p) => p !== '' && p !== '.')) {
    if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) return false;
    if (!fs.readdirSync(dir).includes(part)) return false;
    dir = path.join(dir, part);
  }
  return !rel.endsWith('/') || fs.statSync(dir).isDirectory();
}

/** The repository paths named: in code spans, and anywhere under packages/, docs/ or scripts/. */
function namedPaths(markdown: string): string[] {
  const spans = codeSpans(markdown).filter(
    (s) => /^[\w.-]+(?:\/[\w.-]+)*\/$/.test(s) || /^(?:[\w.-]+\/)*[\w.-]+\.(?:md|json|[cm]?[jt]s|sh|ya?ml)$/.test(s) || /^[\w.-]+(?:\/[\w.-]+)+$/.test(s),
  );
  const plain = [...markdown.matchAll(/(?<![\w./@~-])(?:packages|docs|scripts)\/[\w./-]*/g)].map((m) => m[0].replace(/\.$/, ''));
  return [...new Set([...spans, ...plain])];
}

const missingPaths = (markdown: string): string[] => namedPaths(markdown).filter((p) => !existsInRepo(p));

/** The lines that open with a package folder and do not name that folder's package. */
function misnamedPackages(markdown: string): string[] {
  return [...markdown.matchAll(/^- `packages\/([\w-]+)\/`: `([^`]+)`/gm)]
    .filter(([, folder, name]) => {
      const manifest = `packages/${folder}/package.json`;
      return !existsInRepo(manifest) || JSON.parse(read(manifest)).name !== name;
    })
    .map((m) => m[0]);
}

/** GitHub's heading anchors: lower case, punctuation dropped, spaces to hyphens, repeats numbered. */
function anchors(markdown: string): Set<string> {
  const seen = new Map<string, number>();
  const out = new Set<string>();
  for (const [, title] of withoutFences(markdown).matchAll(/^#{1,6}\s+(.+?)\s*$/gm)) {
    const base = title.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-');
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    out.add(n === 0 ? base : `${base}-${n}`);
  }
  return out;
}

const linkTargets = (markdown: string): string[] =>
  [...withoutFences(markdown).matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]);

function brokenLinks(markdown: string): string[] {
  return linkTargets(markdown)
    .filter((target) => !/^[a-z][a-z0-9+.-]*:/i.test(target))
    .filter((target) => {
      const [file, anchor] = target.split('#');
      if (file !== '' && !existsInRepo(file)) return true;
      if (anchor === undefined) return false;
      return !anchors(file === '' ? markdown : read(file)).has(anchor);
    });
}

const linksToDoc = (readme: string): boolean =>
  linkTargets(readme).some((target) => target.replace(/^\.\//, '').split('#')[0] === DOC);

describe('llm-instructions.md', () => {
  const doc = read(DOC);

  it('names only commands the CLI source registers', () => {
    expect(namedCommands(doc)).toEqual(expect.arrayContaining(['init', 'protect', 'review', 'telemetry']));
    expect(unregisteredCommands(doc)).toEqual([]);
  });

  it('names only repository paths that exist', () => {
    expect(namedPaths(doc)).toEqual(expect.arrayContaining(['packages/cli/', 'docs/', 'scripts/']));
    expect(missingPaths(doc)).toEqual([]);
  });

  it('has a line for every folder under packages/, with the name in its package.json', () => {
    const folders = fs
      .readdirSync(path.join(REPO_ROOT, 'packages'))
      .filter((f) => existsInRepo(`packages/${f}/package.json`));
    expect(namedPaths(doc)).toEqual(expect.arrayContaining(folders.map((f) => `packages/${f}/`)));
    expect(misnamedPackages(doc)).toEqual([]);
  });

  it('has only relative links that resolve', () => {
    expect(linkTargets(doc).length).toBeGreaterThan(0);
    expect(brokenLinks(doc)).toEqual([]);
  });

  it('is linked from README.md', () => {
    expect(linksToDoc(read('README.md'))).toBe(true);
  });

  describe('a planted fault is reported', () => {
    it.each([
      ['a code span', '`opena2a frobnicate`'],
      ['a bare code span', '`frobnicate`'],
      ['a span with an assignment and a flag', '`OPENA2A_TELEMETRY=off opena2a --json frobnicate .`'],
      ['a fence', '```bash\nnpx opena2a-cli frobnicate my-agent\n```'],
    ])('an unregistered command in %s', (_where, planted) => {
      expect(unregisteredCommands(`${doc}\n${planted}\n`)).toContain('frobnicate');
    });

    it.each([
      ['`packages/no-such/`', 'packages/no-such/'],
      ['`no-such-dir/`', 'no-such-dir/'],
      ['`NO-SUCH.md`', 'NO-SUCH.md'],
      ['`Docs/commands.md`', 'Docs/commands.md'],
      ['See docs/no-such.md.', 'docs/no-such.md'],
    ])('a path that does not exist: %s', (planted, reported) => {
      expect(missingPaths(`${doc}\n${planted}\n`)).toEqual([reported]);
    });

    it('a package under the wrong folder', () => {
      const line = '- `packages/shared/`: `@opena2a/telemetry`';
      expect(misnamedPackages(`${doc}\n${line}\n`)).toEqual([line]);
    });

    it.each(['docs/no-such.md', 'docs/commands.md#no-such-heading', '#no-such-heading'])(
      'a link that does not resolve: %s',
      (target) => {
        expect(brokenLinks(`${doc}\n[x](${target})\n`)).toEqual([target]);
      },
    );

    it('a README.md without the link', () => {
      const without = read('README.md').split('\n').filter((l) => !l.includes(DOC)).join('\n');
      expect(linksToDoc(without)).toBe(false);
    });
  });
});
