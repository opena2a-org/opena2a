/**
 * Finds the relative links and heading anchors of a Markdown page that resolve
 * to nothing in the repository. Shared by docs-pages-links.test.ts, whose
 * header states the rules and which holds this checker on pages kept in memory,
 * and post-incident-commands-links.test.ts.
 *
 * It reads files of the repository only: no network, no built CLI, no process.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');

// ---------------------------------------------------------------------------
// The tree the checker reads: the repository on disk, or pages held in memory
// ---------------------------------------------------------------------------

export interface Tree {
  /** What a path from the root names, with the letter case it is written in. */
  kind(rel: string): 'file' | 'folder' | undefined;
  /** The text of a file. */
  read(rel: string): string;
}

/** The names a folder of the repository holds, read once. */
const listings = new Map<string, Map<string, 'file' | 'folder'>>();

export function listing(folderRel: string): Map<string, 'file' | 'folder'> {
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
export const repository: Tree = {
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
export function memoryTree(files: Readonly<Record<string, string>>): Tree {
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

// ---------------------------------------------------------------------------
// Reading a page: its prose lines, its links, its heading anchors
// ---------------------------------------------------------------------------

/** The lines of a page outside fenced code blocks, with their line numbers. */
export function proseLines(markdown: string): Array<{ line: number; text: string }> {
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
export function withoutCodeSpans(text: string): string {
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
export function linksOf(markdown: string): Link[] {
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
export function slug(heading: string): string {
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
export function anchorsOf(markdown: string): Set<string> {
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
export function brokenLinks(tree: Tree, pageRel: string, markdown: string = tree.read(pageRel)): string[] {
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
