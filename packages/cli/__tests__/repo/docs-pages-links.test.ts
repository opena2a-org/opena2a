/**
 * The root README sends a reader on to docs/USE-CASES.md, and that page to the
 * walkthroughs under docs/use-cases. It also sends them to docs/commands.md, by
 * heading anchor, and to docs/verifying-npm-packages.md. This suite holds every
 * relative link and heading anchor on those pages to something the repository
 * holds, so a reader one click past the README does not meet a dead link.
 *
 * For every Markdown link and image outside fenced code blocks (inline
 * `[text](target)`, `![alt](target)` and reference definitions `[label]: target`)
 * whose target is not a scheme URL (http:, https:, mailto: ...):
 *
 * 1. the path part, resolved from the folder of the page that holds the link,
 *    is a file or folder of the repository, spelled in the same letter case;
 * 2. where the target carries a `#fragment` and points at a Markdown file, or
 *    is only `#fragment` for the page itself, a heading of that file gives that
 *    anchor under GitHub's rule.
 *
 * A failure names the page, the line and the target.
 *
 * It reads files of the repository only: no network, no built CLI, no process.
 * The checker is markdown-links.ts. It is also run below on pages held in
 * memory, so it cannot pass by finding nothing.
 */
import { describe, it, expect } from 'vitest';
import {
  anchorsOf, brokenLinks, linksOf, listing, memoryTree, repository, slug, withoutCodeSpans,
} from './markdown-links.js';

/**
 * The pages this suite covers, as paths from the repository root. An entry is
 * one Markdown file, or `<folder>/**\/*.md` for every Markdown file under a
 * folder. To cover another page, add one line.
 */
const PAGES: readonly string[] = [
  'docs/USE-CASES.md',
  'docs/use-cases/**/*.md',
  'docs/commands.md',
  'docs/verifying-npm-packages.md',
];

const FOLDER_GLOB = '/**/*.md';

/** Every Markdown file under a folder of the repository, sorted. */
function markdownUnder(folderRel: string): string[] {
  if (repository.kind(folderRel) !== 'folder') return [];
  const found: string[] = [];
  for (const [name, kind] of listing(folderRel)) {
    const rel = `${folderRel}/${name}`;
    if (kind === 'folder') found.push(...markdownUnder(rel));
    else if (name.toLowerCase().endsWith('.md')) found.push(rel);
  }
  return found.sort();
}

/** The files an entry of PAGES names; empty when it names nothing that exists. */
function pagesOf(entry: string): string[] {
  if (entry.endsWith(FOLDER_GLOB)) return markdownUnder(entry.slice(0, -FOLDER_GLOB.length));
  return repository.kind(entry) === 'file' ? [entry] : [];
}

// ---------------------------------------------------------------------------

describe('relative links and anchors in the docs pages the README sends a reader to', () => {
  it('covers docs/USE-CASES.md and at least one Markdown file under docs/use-cases', () => {
    expect(PAGES).toContain('docs/USE-CASES.md');
    expect(PAGES).toContain('docs/use-cases/**/*.md');
    for (const entry of PAGES) {
      expect(pagesOf(entry), `${entry} names no Markdown file of the repository`).not.toEqual([]);
    }
  });

  it('covers docs/commands.md and docs/verifying-npm-packages.md', () => {
    const pages = PAGES.flatMap(pagesOf);
    expect(pages).toContain('docs/commands.md');
    expect(pages).toContain('docs/verifying-npm-packages.md');
  });

  it('every relative link is a file or folder of the repository, and every anchor a heading', () => {
    const pages = [...new Set(PAGES.flatMap(pagesOf))];
    const relative = pages.flatMap((page) =>
      linksOf(repository.read(page)).filter(({ target }) => !/^[a-z][a-z0-9+.-]*:/i.test(target)),
    );
    expect(relative.length, 'no relative link was found on the covered pages').toBeGreaterThan(0);

    const problems = pages.flatMap((page) => brokenLinks(repository, page));
    expect(problems, problems.join('\n')).toEqual([]);
  });
});

describe('the link checker, on pages held in memory', () => {
  const tree = memoryTree({
    'docs/page.md': '# Page\n',
    'docs/guide/other.md': [
      '# Other page',
      '',
      '## Set up: the `init` command, step_1 (v2.0)',
      '',
      '## Repeated',
      '',
      '## Repeated',
      '',
      '```',
      '## Only in a code block',
      '```',
      '',
      'Underlined heading',
      '------------------',
      '',
      '## Read [the guide](https://example.com/guide) first ##',
    ].join('\n'),
    'docs/images/shot.png': '',
    'docs/My File.md': '# Spaced\n',
  });
  const check = (markdown: string): string[] => brokenLinks(tree, 'docs/page.md', markdown);

  it('gives a heading the anchor GitHub gives it', () => {
    expect(slug('Set up: the `init` command, step_1 (v2.0)')).toBe('set-up-the-init-command-step_1-v20');
    expect(slug('CI/CD pipeline - integration')).toBe('cicd-pipeline---integration');
    expect(slug('Read [the guide](https://example.com/guide) first')).toBe('read-the-guide-first');
    expect(slug('Étape 2: déployer')).toBe('étape-2-déployer');
    expect([...anchorsOf(tree.read('docs/guide/other.md'))]).toEqual([
      'other-page',
      'set-up-the-init-command-step_1-v20',
      'repeated',
      'repeated-1',
      'underlined-heading',
      'read-the-guide-first',
    ]);
    expect([...anchorsOf('# A\n\n# A\n\n# A-1\n\n# A\n')]).toEqual(['a', 'a-1', 'a-1-1', 'a-2']);
  });

  it('accepts links that resolve and anchors that a heading gives', () => {
    const live = [
      '# Top heading',
      '',
      '[sibling folder](guide/) and [a file](./guide/other.md) and [up and back](../docs/page.md)',
      '[from the root](/docs/guide/other.md#other-page)',
      '![image](images/shot.png "a title") and [a line of a file](images/shot.png#L3)',
      '[anchor here](#top-heading) and [elsewhere](guide/other.md#set-up-the-init-command-step_1-v20)',
      '[second repeat](guide/other.md#repeated-1) and [underlined](guide/other.md#underlined-heading)',
      '[spaced](<My File.md>) and [encoded](My%20File.md#spaced) and [query](guide/other.md?plain=1#repeated)',
      '[web](https://example.com/nowhere.md#none) and [mail](mailto:someone@example.com)',
      '',
      '[defined]: guide/other.md#read-the-guide-first',
      '[^note]: missing-footnote.md is prose, not a target',
      '',
      'A code span is not a link: `[dead](missing.md)`.',
      '',
      '```md',
      '[dead in a block](missing.md)',
      '```',
    ].join('\n');
    expect(check(live)).toEqual([]);
    expect(linksOf(live)).toHaveLength(16);
  });

  it('reports the link to a missing file and the link to a missing anchor, and not the good one', () => {
    const sample = [
      '# Sample',
      '[good](guide/other.md#other-page)',
      '[missing file](guide/missing.md)',
      '[missing anchor](guide/other.md#no-such-heading)',
    ].join('\n');
    expect(linksOf(sample)).toHaveLength(3);
    expect(check(sample)).toEqual([
      'docs/page.md:3: guide/missing.md resolves to docs/guide/missing.md, which the repository does not hold',
      'docs/page.md:4: guide/other.md#no-such-heading names #no-such-heading, and no heading of docs/guide/other.md gives that anchor',
    ]);
  });

  it('refuses a dead link, a dead anchor and a path in the wrong letter case, naming page, line and target', () => {
    const dead = [
      '# Top heading',
      '[gone](guide/missing.md)',
      '![gone image](images/missing.png)',
      '[dead anchor here](#no-such-heading)',
      '[dead anchor elsewhere](guide/other.md#only-in-a-code-block)',
      '[one repeat too many](guide/other.md#repeated-2)',
      '[anchor in capitals](guide/other.md#Other-Page)',
      '[outside](../../elsewhere.md)',
      '',
      '[defined]: guide/missing.md#heading',
      '~~~',
      '[in a block](missing.md)',
      '~~~',
      '[after the block](missing.md)',
      '[wrong letter case](Guide/other.md)',
    ].join('\n');
    expect(check(dead)).toEqual([
      'docs/page.md:2: guide/missing.md resolves to docs/guide/missing.md, which the repository does not hold',
      'docs/page.md:3: images/missing.png resolves to docs/images/missing.png, which the repository does not hold',
      'docs/page.md:4: #no-such-heading names #no-such-heading, and no heading of docs/page.md gives that anchor',
      'docs/page.md:5: guide/other.md#only-in-a-code-block names #only-in-a-code-block, and no heading of docs/guide/other.md gives that anchor',
      'docs/page.md:6: guide/other.md#repeated-2 names #repeated-2, and no heading of docs/guide/other.md gives that anchor',
      'docs/page.md:7: guide/other.md#Other-Page names #Other-Page, and no heading of docs/guide/other.md gives that anchor',
      'docs/page.md:8: ../../elsewhere.md points outside the repository',
      'docs/page.md:10: guide/missing.md#heading resolves to docs/guide/missing.md, which the repository does not hold',
      'docs/page.md:14: missing.md resolves to docs/missing.md, which the repository does not hold',
      'docs/page.md:15: Guide/other.md resolves to docs/Guide/other.md, which the repository does not hold',
    ]);
  });

  it('checks a link that stands between two code spans of a line, and blanks each span alone', () => {
    expect(withoutCodeSpans('[`foo`](missing.md) and [`bar`](x.md)')).toBe(
      `[${' '.repeat(5)}](missing.md) and [${' '.repeat(5)}](x.md)`,
    );
    expect(withoutCodeSpans('a `` b ` c `` d `e` f')).toBe(`a ${' '.repeat(11)} d ${' '.repeat(3)} f`);
    expect(withoutCodeSpans('one ` alone and ``two`` after')).toBe(`one \` alone and ${' '.repeat(7)} after`);
    expect(withoutCodeSpans('an escaped \\` and [x](y.md) and `code`')).toBe(`an escaped \\\` and [x](y.md) and ${' '.repeat(6)}`);
    expect(withoutCodeSpans('`[a](b.md)` and ``[c](d.md) ` [e](f.md)``')).toBe(`${' '.repeat(11)} and ${' '.repeat(25)}`);

    const between = [
      '# Top heading',
      '[`foo`](missing.md) and [`bar`](guide/other.md)',
      '`first` then [gone](guide/missing.md) then `second` then [dead anchor](#none) then ``third``',
      'Run `init`, read [`other`](guide/other.md#repeated), then `check`: `[dead](missing.md)`.',
      'An escaped \\` and [gone again](images/missing.png) and `code`.',
    ].join('\n');
    expect(linksOf(between).map(({ line, target }) => `${line}: ${target}`)).toEqual([
      '2: missing.md',
      '2: guide/other.md',
      '3: guide/missing.md',
      '3: #none',
      '4: guide/other.md#repeated',
      '5: images/missing.png',
    ]);
    expect(check(between)).toEqual([
      'docs/page.md:2: missing.md resolves to docs/missing.md, which the repository does not hold',
      'docs/page.md:3: guide/missing.md resolves to docs/guide/missing.md, which the repository does not hold',
      'docs/page.md:3: #none names #none, and no heading of docs/page.md gives that anchor',
      'docs/page.md:5: images/missing.png resolves to docs/images/missing.png, which the repository does not hold',
    ]);
  });

  it('looks a path up in the repository by the letter case it is written in', () => {
    expect(repository.kind('docs/USE-CASES.md')).toBe('file');
    expect(repository.kind('docs/use-cases')).toBe('folder');
    expect(repository.kind('docs/use-cases.md')).toBeUndefined();
    expect(repository.kind('docs/USE-CASES')).toBeUndefined();
    expect(repository.kind('docs/USE-CASES.md/nothing')).toBeUndefined();
  });
});
