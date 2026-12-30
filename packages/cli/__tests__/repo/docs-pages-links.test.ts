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
 * The checker is also run below on pages held in memory, so it cannot pass by
 * finding nothing.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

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

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');

const FOLDER_GLOB = '/**/*.md';

// ---------------------------------------------------------------------------
// The tree the checker reads: the repository on disk, or pages held in memory
// ---------------------------------------------------------------------------

interface Tree {
  /** What a path from the root names, with the letter case it is written in. */
  kind(rel: string): 'file' | 'folder' | undefined;
  /** The text of a file. */
  read(rel: string): string;
}

/** The names a folder of the repository holds, read once. */
const listings = new Map<string, Map<string, 'file' | 'folder'>>();

function listing(folderRel: string): Map<string, 'file' | 'folder'> {
  let names = listings.get(folderRel);
  if (names === undefined) {
    names = new Map();
    for (const entry of fs.readdirSync(path.join(REPO_ROOT, folderRel), { withFileTypes: true })) {
      if (entry.isDirectory()) names.set(entry.name, 'folder');
      else if (entry.isFile()) names.set(entry.name, 'file');
    }
    listings.set(folderRel, names);
  }
  return names;
}

/**
 * The repository on disk. A path is looked up one segment at a time in the
 * listing of its folder, so a name in the wrong letter case is not found even
 * on a file system that ignores case, as it would not be on GitHub.
 */
const repository: Tree = {
  kind(rel) {
    let found: 'file' | 'folder' | undefined = 'folder';
    let folder = '';
    for (const segment of rel.split('/').filter((s) => s !== '')) {
      if (found !== 'folder') return undefined;
      found = listing(folder).get(segment);
      folder = folder === '' ? segment : `${folder}/${segment}`;
    }
    return found;
  },
  read(rel) {
    return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
  },
};

/** A tree held in memory, for exercising the checker: every key is a file. */
function memoryTree(files: Readonly<Record<string, string>>): Tree {
  const names = Object.keys(files);
  return {
    kind(rel) {
      if (names.includes(rel)) return 'file';
      return rel === '' || names.some((name) => name.startsWith(`${rel}/`)) ? 'folder' : undefined;
    },
    read(rel) {
      const text = files[rel];
      if (text === undefined) throw new Error(`no such file: ${rel}`);
      return text;
    },
  };
}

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
// Reading a page: its prose lines, its links, its heading anchors
// ---------------------------------------------------------------------------

/** The lines of a page outside fenced code blocks, with their line numbers. */
function proseLines(markdown: string): Array<{ line: number; text: string }> {
  const prose: Array<{ line: number; text: string }> = [];
  let fence: { mark: string; length: number } | undefined;
  markdown.split('\n').forEach((raw, index) => {
    const text = raw.replace(/\r$/, '');
    const opened = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(text);
    if (fence === undefined) {
      // A backtick fence cannot carry a backtick in its info string.
      if (opened !== null && !(opened[1][0] === '`' && opened[2].includes('`'))) {
        fence = { mark: opened[1][0], length: opened[1].length };
      } else {
        prose.push({ line: index + 1, text });
      }
      return;
    }
    // A fence closes on a run of its own mark, at least as long, with nothing after it.
    if (
      opened !== null &&
      opened[1][0] === fence.mark &&
      opened[1].length >= fence.length &&
      opened[2].trim() === ''
    ) {
      fence = undefined;
    }
  });
  return prose;
}

/**
 * A line with its code spans blanked: what a code span shows is not a link.
 *
 * A code span opens on a run of backticks and closes on the next run of the
 * same length, and on no other: so each span ends at its own closing run, and
 * what stands between two spans of a line stays prose. A run that no later run
 * closes is plain text, and so is a backtick behind a backslash.
 */
function withoutCodeSpans(text: string): string {
  let prose = '';
  let at = 0;
  while (at < text.length) {
    if (text[at] === '\\') {
      // An escaped character is itself: an escaped backtick opens no span.
      prose += text.slice(at, at + 2);
      at += 2;
      continue;
    }
    if (text[at] !== '`') {
      prose += text[at];
      at += 1;
      continue;
    }
    let opened = at;
    while (text[opened] === '`') opened += 1;
    const length = opened - at;
    // The nearest later run of the same length closes the span.
    let closed = -1;
    for (let from = opened; from < text.length; ) {
      if (text[from] !== '`') {
        from += 1;
        continue;
      }
      let to = from;
      while (text[to] === '`') to += 1;
      if (to - from === length) {
        closed = to;
        break;
      }
      from = to;
    }
    if (closed === -1) {
      prose += text.slice(at, opened);
      at = opened;
    } else {
      prose += ' '.repeat(closed - at);
      at = closed;
    }
  }
  return prose;
}

interface Link {
  readonly line: number;
  readonly target: string;
}

/** Targets of inline links and images and of reference definitions, outside fences and code spans. */
function linksOf(markdown: string): Link[] {
  const links: Link[] = [];
  for (const { line, text } of proseLines(markdown)) {
    const prose = withoutCodeSpans(text);
    // `](target)`, `](<target>)` and `](target "title")`; one level of brackets may sit inside a target.
    for (const m of prose.matchAll(/\]\(\s*(?:<([^<>]*)>|((?:[^\s()]|\([^\s()]*\))+))/g)) {
      links.push({ line, target: m[1] ?? m[2] });
    }
    // `[label]: target`; `[^label]:` opens a footnote, not a link.
    const definition = /^ {0,3}\[(?!\^)[^\]]+\]:\s*(?:<([^<>]*)>|(\S+))/.exec(prose);
    if (definition !== null) links.push({ line, target: definition[1] ?? definition[2] });
  }
  return links;
}

/**
 * The anchor GitHub gives a heading, before repeats are numbered: lower case,
 * punctuation dropped except hyphens and underscores, each space turned into a
 * hyphen. A link in a heading counts by its text, markup by what it shows.
 */
function slug(heading: string): string {
  return heading
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/<[^>]+>/g, '')
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{M}\p{N}_ -]/gu, '')
    .replace(/ /g, '-');
}

/** The text of every heading of a page, in order: `# text` lines and lines underlined with = or -. */
function headingsOf(markdown: string): string[] {
  const headings: string[] = [];
  let previous: { line: number; text: string } | undefined;
  for (const current of proseLines(markdown)) {
    const hashes = /^ {0,3}#{1,6}(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$/.exec(current.text);
    if (hashes !== null) {
      headings.push(hashes[1] ?? '');
      previous = undefined;
      continue;
    }
    // An underline makes a heading of the paragraph line right above it.
    if (
      /^ {0,3}(=+|-+)[ \t]*$/.test(current.text) &&
      previous !== undefined &&
      previous.line === current.line - 1 &&
      /^ {0,3}[^\s>|#*+-]/.test(previous.text) &&
      !/^ {0,3}[0-9]+[.)] /.test(previous.text)
    ) {
      headings.push(previous.text.trim());
      previous = undefined;
      continue;
    }
    previous = current;
  }
  return headings;
}

/** Every anchor the headings of a page give; a repeated heading gets -1, -2 and so on. */
function anchorsOf(markdown: string): Set<string> {
  const anchors = new Set<string>();
  const repeats = new Map<string, number>();
  for (const heading of headingsOf(markdown)) {
    const base = slug(heading);
    let anchor = base;
    let n = repeats.get(base) ?? 0;
    while (anchors.has(anchor)) {
      n += 1;
      anchor = `${base}-${n}`;
    }
    repeats.set(base, n);
    anchors.add(anchor);
  }
  return anchors;
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

/** `%20` and the like read as the characters they stand for; a stray `%` stays as written. */
function decoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/** Every relative link of a page that resolves to nothing, as `page:line: target ...`. */
function brokenLinks(tree: Tree, pageRel: string, markdown: string = tree.read(pageRel)): string[] {
  const problems: string[] = [];
  for (const { line, target } of linksOf(markdown)) {
    // A scheme URL (https:, mailto: ...) or a `//host` one leads out of the repository.
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) continue;
    const at = `${pageRel}:${line}: ${target}`;

    const hash = target.indexOf('#');
    const fragment = hash === -1 ? '' : decoded(target.slice(hash + 1));
    const pathPart = decoded((hash === -1 ? target : target.slice(0, hash)).replace(/\?.*$/, ''));

    let rel = pageRel;
    if (pathPart !== '') {
      // A path with a leading slash starts at the repository root, as it does on GitHub.
      rel = pathPart.startsWith('/')
        ? path.posix.normalize(pathPart.slice(1))
        : path.posix.normalize(path.posix.join(path.posix.dirname(pageRel), pathPart));
      rel = rel === '.' ? '' : rel.replace(/\/$/, '');
      if (rel === '..' || rel.startsWith('../')) {
        problems.push(`${at} points outside the repository`);
        continue;
      }
      if (tree.kind(rel) === undefined) {
        problems.push(`${at} resolves to ${rel}, which the repository does not hold`);
        continue;
      }
    }

    if (fragment === '') continue;
    const sameFile = pathPart === '';
    if (!sameFile && !(tree.kind(rel) === 'file' && rel.toLowerCase().endsWith('.md'))) continue;
    if (!anchorsOf(sameFile ? markdown : tree.read(rel)).has(fragment)) {
      problems.push(`${at} names #${fragment}, and no heading of ${rel} gives that anchor`);
    }
  }
  return problems;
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
