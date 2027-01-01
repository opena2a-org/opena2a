/**
 * packages/<name>/README.md is the page npm and GitHub show for a package.
 * This suite holds every relative link, every relative image source and every
 * heading anchor of each of those pages to something the repository holds, so
 * a reader of a package page does not meet a dead link or a dead anchor.
 *
 * For every link outside fenced code blocks and code spans (inline
 * `[text](target)`, `![alt](target)`, reference definitions `[label]: target`,
 * and the `href` and `src` of an HTML tag) whose target is not a scheme URL
 * (http:, https:, mailto: ...):
 *
 * 1. the path part, resolved from the folder of the README that holds the
 *    link, is a file or folder of the repository, in the same letter case;
 * 2. where the target carries a `#fragment` and points at a Markdown file, or
 *    is only `#fragment` for the README itself, a heading of that file gives
 *    that anchor under GitHub's rule.
 *
 * The checker is markdown-links.ts, which docs-pages-links.test.ts exercises
 * at length. This suite mends no README: a link or anchor that does not
 * resolve is entered in KNOWN_BROKEN below, and the list can only shrink.
 *
 * It reads files of the repository only: no network, no built CLI, no process.
 */
import { describe, it, expect } from 'vitest';
import { brokenLinks, linksOf, listing, memoryTree, repository, type Tree } from './markdown-links.js';

/** A link or anchor of a package README that resolves to nothing. */
interface Broken {
  /** The README, as a path from the repository root. */
  readonly readme: string;
  /** The link, as the README writes it. */
  readonly link: string;
  /** One line on why it fails. */
  readonly why: string;
}

/**
 * The links and anchors of the package READMEs that are known not to resolve.
 * Mending a README is a decision of its own, taken entry by entry: until then
 * an entry stands here, by README path and the link as written.
 *
 * The suite fails on a broken link or anchor that is not listed, and fails on
 * a listed entry that resolves again or is no longer in its README. So an
 * entry is removed when its link is mended, and none is added to let a new
 * dead link pass.
 */
const KNOWN_BROKEN: readonly Broken[] = [];

// ---------------------------------------------------------------------------
// The READMEs, and what the checker finds in one
// ---------------------------------------------------------------------------

/** Every README.md that sits directly in a folder under packages/, sorted. */
function packageReadmes(tree: Tree, folders: Iterable<string>): string[] {
  return [...folders]
    .map((folder) => `packages/${folder}/README.md`)
    .filter((readme) => tree.kind(readme) === 'file')
    .sort();
}

/**
 * A page with the `href` and `src` of its HTML tags written as Markdown links,
 * on the lines they stand on, so the checker reads `<img src="logo.png">` and
 * `<a href="docs/page.md">` as it reads `![](logo.png)` and `[](docs/page.md)`.
 */
function htmlLinksAsMarkdown(markdown: string): string {
  return markdown.replace(/<[a-z][a-z0-9-]*\s[^<>]*>/gi, (tag) =>
    tag.replace(
      /(\s)(href|src)\s*=\s*(?:"([^"<>]*)"|'([^'<>]*)')/gi,
      (_whole, space: string, name: string, double?: string, single?: string) =>
        `${space}${name}=[](<${double ?? single ?? ''}>)`,
    ),
  );
}

/** True for a target that stays in the repository: no scheme, no `//host`. */
function isRelative(target: string): boolean {
  return !/^[a-z][a-z0-9+.-]*:/i.test(target) && !target.startsWith('//');
}

/** The relative links and anchors a README writes, HTML ones included. */
function relativeLinksOf(markdown: string): string[] {
  return linksOf(htmlLinksAsMarkdown(markdown))
    .map(({ target }) => target)
    .filter(isRelative);
}

/** Every relative link and anchor of a README that resolves to nothing. */
function brokenIn(tree: Tree, readme: string): Array<Broken & { readonly line: number }> {
  const page = htmlLinksAsMarkdown(tree.read(readme));
  const links = linksOf(page);
  return brokenLinks(tree, readme, page).map((problem) => {
    // The checker reports `readme:line: link why`; the link is one the page holds.
    const written = links
      .filter(({ line, target }) => problem.startsWith(`${readme}:${line}: ${target} `))
      .sort((a, b) => b.target.length - a.target.length)[0];
    if (written === undefined) throw new Error(`the checker reported a link the page does not hold: ${problem}`);
    const { line, target } = written;
    return { readme, line, link: target, why: problem.slice(`${readme}:${line}: ${target} `.length) };
  });
}

/** What one entry is known by: the README and the link as written. */
function key({ readme, link }: Pick<Broken, 'readme' | 'link'>): string {
  return `${readme} -> ${link}`;
}

/** The broken links the list does not hold, and the listed entries that are not broken. */
function against(
  found: ReadonlyArray<Broken & { readonly line: number }>,
  known: readonly Broken[],
): { unlisted: string[]; resolved: string[] } {
  const listed = new Set(known.map(key));
  const broken = new Set(found.map(key));
  return {
    unlisted: found
      .filter((entry) => !listed.has(key(entry)))
      .map(({ readme, line, link, why }) => `${readme}:${line}: ${link} ${why}`),
    resolved: known.filter((entry) => !broken.has(key(entry))).map(key),
  };
}

// ---------------------------------------------------------------------------

describe('relative links and anchors in the package READMEs', () => {
  const readmes = packageReadmes(repository, listing('packages').keys());

  it('reads the README of every folder under packages that has one, and finds links in them', () => {
    expect(readmes.length, 'no packages/<name>/README.md was found').toBeGreaterThan(0);
    expect(readmes).toContain('packages/cli/README.md');
    for (const readme of readmes) {
      expect(repository.read(readme).trim(), `${readme} is empty`).not.toBe('');
    }

    const relative = readmes.flatMap((readme) => relativeLinksOf(repository.read(readme)));
    expect(relative.length, 'no relative link was found in the package READMEs').toBeGreaterThan(0);
    expect(relative.some((target) => target.startsWith('#')), 'no heading anchor was found').toBe(true);
    expect(relative.some((target) => !target.startsWith('#')), 'no link to a file was found').toBe(true);
  });

  it('every relative link is a file or folder of the repository, and every anchor a heading', () => {
    const found = readmes.flatMap((readme) => brokenIn(repository, readme));
    const { unlisted, resolved } = against(found, KNOWN_BROKEN);

    expect(unlisted, `links and anchors that do not resolve:\n${unlisted.join('\n')}`).toEqual([]);
    expect(
      resolved,
      `listed in KNOWN_BROKEN, and not broken any more: remove the entry\n${resolved.join('\n')}`,
    ).toEqual([]);
  });

  it('lists each known broken link once, under a package README, with its reason', () => {
    expect(new Set(KNOWN_BROKEN.map(key)).size).toBe(KNOWN_BROKEN.length);
    for (const entry of KNOWN_BROKEN) {
      expect(readmes, `${key(entry)} names no package README`).toContain(entry.readme);
      expect(entry.why.trim(), `${key(entry)} gives no reason`).not.toBe('');
      expect(entry.why, `${key(entry)} gives its reason on more than one line`).not.toContain('\n');
    }
  });
});

describe('the package README check, on a sample held in memory', () => {
  const README = 'packages/sample/README.md';
  const sample = [
    '# Sample',
    '',
    '## Usage',
    '',
    '[good file](./src/index.ts) and [good anchor](#usage) and [out of the package](../../docs/guide.md#set-up)',
    '[broken link](./src/missing.ts)',
    '[broken anchor](#no-such-heading)',
    '[web](https://example.com/missing.md#none) and [mail](mailto:someone@example.com)',
    '<img src="assets/logo.png" alt="logo"> and <img alt="gone" src="assets/missing.png">',
    '<a href="../../docs/guide.md#not-a-heading">guide</a> and <a href="https://example.com/">web</a>',
  ].join('\n');
  const tree = memoryTree({
    [README]: sample,
    'packages/sample/src/index.ts': '',
    'packages/sample/assets/logo.png': '',
    'packages/bare/index.ts': '',
    'docs/guide.md': '# Guide\n\n## Set up\n',
  });

  it('finds a README directly in a folder under packages, and no other', () => {
    expect(packageReadmes(tree, ['bare', 'sample'])).toEqual([README]);
    expect(packageReadmes(tree, [])).toEqual([]);
  });

  it('reports the broken link and the broken anchor, and not the links that resolve', () => {
    expect(relativeLinksOf(sample)).toHaveLength(8);
    expect(brokenIn(tree, README)).toEqual([
      {
        readme: README,
        line: 6,
        link: './src/missing.ts',
        why: 'resolves to packages/sample/src/missing.ts, which the repository does not hold',
      },
      {
        readme: README,
        line: 7,
        link: '#no-such-heading',
        why: `names #no-such-heading, and no heading of ${README} gives that anchor`,
      },
      {
        readme: README,
        line: 9,
        link: 'assets/missing.png',
        why: 'resolves to packages/sample/assets/missing.png, which the repository does not hold',
      },
      {
        readme: README,
        line: 10,
        link: '../../docs/guide.md#not-a-heading',
        why: 'names #not-a-heading, and no heading of docs/guide.md gives that anchor',
      },
    ]);
  });

  it('fails on a broken link the list does not hold, and on a listed entry that resolves again', () => {
    const found = brokenIn(tree, README);
    expect(against(found, []).unlisted).toHaveLength(4);
    expect(against(found, []).resolved).toEqual([]);

    const listed: Broken[] = found.map(({ readme, link, why }) => ({ readme, link, why }));
    expect(against(found, listed)).toEqual({ unlisted: [], resolved: [] });

    expect(against(found.slice(1), listed)).toEqual({
      unlisted: [],
      resolved: [`${README} -> ./src/missing.ts`],
    });
    expect(against(found, listed.slice(1))).toEqual({
      unlisted: [
        `${README}:6: ./src/missing.ts resolves to packages/sample/src/missing.ts, which the repository does not hold`,
      ],
      resolved: [],
    });
  });
});
