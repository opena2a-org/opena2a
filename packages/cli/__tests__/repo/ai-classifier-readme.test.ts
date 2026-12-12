/**
 * packages/ai-classifier/README.md is the npm page of @opena2a/ai-classifier.
 * This suite fails when the page and the package drift apart:
 *
 * 1. Name and install: the title is the package.json name, and the install
 *    line is `npm install <name>` when the package is published, absent when
 *    it is private. A Node.js version is stated only when `engines` has one.
 * 2. Exports: every public export of the entry point (src/index.ts, the
 *    source of the `main` and `types` the package.json publishes) has an
 *    entry under "Reference" that says what it is for, and every entry and
 *    every name a code block imports from the package is such an export.
 * 3. Input and result: the fields under "Input" and "Result" are the members
 *    of ClassifyInput and ClassificationResult, and every key a code block
 *    passes to `classify({ ... })` is a member of ClassifyInput.
 * 4. Values: every quoted string in a code span (a tier, a label, a
 *    package_type) is a string the source holds; each union an entry spells
 *    out is the union the source declares; the package types, prefixes and
 *    table of tiers agree with what the source returns when run.
 * 5. Network: the source imports nothing but its own files and calls no
 *    fetch, and the page says so. No accuracy figure is stated.
 * 6. Paths and links: every file path in a code span and every relative link
 *    resolves to a file inside the repository.
 *
 * Every expected value is read from disk or from the package's source,
 * imported as TypeScript (never from dist/). No network.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';
import * as classifier from '../../../ai-classifier/src/index.ts';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'ai-classifier');
const SRC_DIR = path.join(PKG_DIR, 'src');
const ENTRY = path.join(SRC_DIR, 'index.ts');
const README_PATH = path.join(PKG_DIR, 'README.md');

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  private?: boolean;
  main: string;
  types: string;
  engines?: { node?: string };
};
const PACKAGE_NAME = PACKAGE_JSON.name;

const SOURCE_FILES = fs
  .readdirSync(SRC_DIR)
  .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
  .map((f) => path.join(SRC_DIR, f));

// ---------------------------------------------------------------------------
// Markdown

interface Markdown {
  /** The text with every fenced code block removed. */
  prose: string;
  blocks: string[];
}

function parseMarkdown(markdown: string): Markdown {
  const prose: string[] = [];
  const blocks: string[] = [];
  let open: { fence: string; code: string[] } | undefined;
  for (const line of markdown.split('\n')) {
    const fence = /^\s*(`{3,}|~{3,})/.exec(line)?.[1];
    if (open) {
      if (fence && fence[0] === open.fence[0] && fence.length >= open.fence.length) {
        blocks.push(open.code.join('\n'));
        open = undefined;
      } else {
        open.code.push(line);
      }
    } else if (fence) {
      open = { fence, code: [] };
    } else {
      prose.push(line);
    }
  }
  if (open) blocks.push(open.code.join('\n'));
  return { prose: prose.join('\n'), blocks };
}

/** The prose under the heading `title`, down to the next heading of the same or a higher level. */
function section(markdown: string, title: string): string | undefined {
  let level = 0;
  let body: string[] | undefined;
  for (const line of parseMarkdown(markdown).prose.split('\n')) {
    const heading = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line);
    if (body) {
      if (heading && heading[1].length <= level) break;
      body.push(line);
    } else if (heading && heading[2].trim().toLowerCase() === title.toLowerCase()) {
      level = heading[1].length;
      body = [];
    }
  }
  return body?.join('\n');
}

interface Entry {
  /** The identifier the item's first code span opens with. */
  name: string;
  /** The whole item. */
  text: string;
  /** The words after the first code span. */
  explanation: string;
}

/** The list items of `text` that open with a code span: "- `name(...)` — what it is for". */
function entries(text: string): Entry[] {
  const found: Entry[] = [];
  for (const line of text.split('\n')) {
    const head = /^[-*]\s+`([A-Za-z_$][\w$]*)[^`\n]*`(.*)$/.exec(line);
    if (head) found.push({ name: head[1], text: line, explanation: head[2].replace(/^[\s:—–-]+/, '').trim() });
  }
  return found;
}

/** Every inline code span of the prose. */
function codeSpans(markdown: string): string[] {
  return [...parseMarkdown(markdown).prose.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

/** Every double-quoted string inside the code spans of `text`. */
function quoted(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].flatMap((m) => [...m[1].matchAll(/"([^"\n]*)"/g)].map((q) => q[1]));
}

/** The strings of each union a code span spells out, e.g. `"a" | "b"`, sorted. */
function unionsStated(text: string): string[][] {
  return [...text.matchAll(/`([^`\n]+)`/g)]
    .map((m) => m[1].split('|').map((s) => s.trim()))
    .filter((members) => members.length > 1 && members.every((s) => /^"[^"]*"$/.test(s)))
    .map((members) => members.map((s) => s.slice(1, -1)).sort());
}

/**
 * The names the code blocks import from `pkg`, read with a regular expression:
 * `import { a, b as c, type T } from "pkg"`.
 */
function blockImports(markdown: string, pkg: string): string[] {
  const names: string[] = [];
  const quotedPkg = pkg.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  const pattern = new RegExp(`import\\s+(?:type\\s+)?\\{([^}]*)\\}\\s*from\\s*["']${quotedPkg}["']`, 'g');
  for (const block of parseMarkdown(markdown).blocks) {
    for (const m of block.matchAll(pattern)) {
      for (const part of m[1].split(',')) {
        const name = /^(?:type\s+)?([A-Za-z_$][\w$]*)/.exec(part.trim())?.[1];
        if (name) names.push(name);
      }
    }
  }
  return names;
}

/** The keys of every object literal a code block passes to `classify({ ... })`. */
function classifyKeys(markdown: string): string[] {
  return parseMarkdown(markdown).blocks.flatMap((block) =>
    [...block.matchAll(/\bclassify\(\s*\{([^}]*)\}/g)].flatMap((m) =>
      [...m[1].matchAll(/([A-Za-z_$][\w$]*)\s*:/g)].map((k) => k[1]),
    ),
  );
}

/** Every line of a code block that installs a package. */
function installLines(markdown: string): string[] {
  return parseMarkdown(markdown)
    .blocks.flatMap((block) => block.split('\n'))
    .map((line) => line.trim())
    .filter((line) => /^(npm\s+(install|i|add)|yarn\s+add|pnpm\s+(add|install|i))\b/.test(line));
}

/**
 * `resolved` when it lies inside the repository, else undefined. The `..` test
 * catches a path that climbs out; the isAbsolute test catches one that lands on
 * another root or drive, where path.relative returns an absolute path.
 */
function insideRepo(resolved: string): string | undefined {
  const fromRoot = path.relative(REPO_ROOT, resolved);
  if (!fromRoot || fromRoot === '..' || fromRoot.startsWith('..' + path.sep) || path.isAbsolute(fromRoot)) {
    return undefined;
  }
  return resolved;
}

const PATH_SHAPE = /^[\w.@-]+(\/[\w.@-]+)*\.(ts|js|mjs|cjs|json|md|yml|yaml)$/;

/**
 * The code spans shaped as file paths that do not name a file in the package
 * or the repository. A path with a `.` or `..` segment is reported outright,
 * before it is resolved: the page names files from the package or the root.
 */
function badPaths(spans: string[]): string[] {
  const bad: string[] = [];
  for (const span of spans) {
    if (!PATH_SHAPE.test(span)) continue;
    if (span.split('/').some((segment) => segment === '.' || segment === '..')) {
      bad.push(`${span}: a path on the page may not climb with "." or ".."`);
      continue;
    }
    const found = [path.join(PKG_DIR, span), path.join(REPO_ROOT, span)]
      .map(insideRepo)
      .some((p) => p !== undefined && fs.existsSync(p));
    if (!found) bad.push(`${span}: no such file in the package or the repository`);
  }
  return bad;
}

/** GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens. */
function slug(heading: string): string {
  return heading.trim().toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-');
}

/** The relative links of the page that do not resolve, as `target: reason`. */
function brokenLinks(markdown: string, fromFile: string): string[] {
  const prose = parseMarkdown(markdown).prose.replace(/`[^`\n]+`/g, '');
  const targets = [...prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)].map((m) => m[1]);
  const broken: string[] = [];
  for (const target of targets) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) continue;
    const [filePart, anchor] = target.split('#', 2);
    const resolved = filePart ? insideRepo(path.resolve(path.dirname(fromFile), decodeURIComponent(filePart))) : fromFile;
    if (!resolved || !fs.existsSync(resolved)) {
      broken.push(`${target}: no such file in the repository`);
      continue;
    }
    if (anchor !== undefined && resolved.endsWith('.md')) {
      const page = resolved === fromFile ? markdown : fs.readFileSync(resolved, 'utf-8');
      const anchors = [...parseMarkdown(page).prose.matchAll(/^#{1,6}\s+(.*?)\s*#*\s*$/gm)].map((m) => slug(m[1]));
      if (!anchors.includes(anchor)) broken.push(`${target}: no heading with that anchor`);
    }
  }
  return broken;
}

// ---------------------------------------------------------------------------
// TypeScript source (the package's own files, never the README)

function parseSource(file: string): ts.SourceFile {
  return ts.createSourceFile(file, fs.readFileSync(file, 'utf-8'), ts.ScriptTarget.Latest, true);
}

/** The names the entry point exports, read from its export declarations. */
function entryExports(file: string): string[] {
  const names: string[] = [];
  for (const statement of parseSource(file).statements) {
    if (ts.isExportDeclaration(statement)) {
      const clause = statement.exportClause;
      if (!clause) throw new Error(`${file}: "export *" hides its names from this test; list them`);
      if (ts.isNamespaceExport(clause)) names.push(clause.name.text);
      else names.push(...clause.elements.map((e) => e.name.text));
    } else if (
      ts.canHaveModifiers(statement) &&
      (ts.getModifiers(statement) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
    ) {
      throw new Error(`${file}: declares an export of its own; this test reads only "export { ... } from"`);
    }
  }
  return names;
}

/** Every string literal written in the package's source. */
function sourceStrings(files: string[]): Set<string> {
  const strings = new Set<string>();
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) strings.add(node.text);
    ts.forEachChild(node, visit);
  };
  for (const file of files) visit(parseSource(file));
  return strings;
}

/** The members of the interface `name`, and the string-literal unions, of the source. */
function declarations(files: string[]): { members: Map<string, string[]>; unions: Map<string, string[]> } {
  const members = new Map<string, string[]>();
  const unions = new Map<string, string[]>();
  for (const file of files) {
    for (const statement of parseSource(file).statements) {
      if (ts.isInterfaceDeclaration(statement)) {
        const names = statement.members.map((m) => (m.name && ts.isIdentifier(m.name) ? m.name.text : ''));
        members.set(statement.name.text, names.filter(Boolean).sort());
      } else if (ts.isTypeAliasDeclaration(statement)) {
        const parts = ts.isUnionTypeNode(statement.type) ? statement.type.types : [statement.type];
        const values = parts.map((p) => (ts.isLiteralTypeNode(p) && ts.isStringLiteral(p.literal) ? p.literal.text : undefined));
        if (values.every((v): v is string => v !== undefined)) unions.set(statement.name.text, values.sort());
      }
    }
  }
  return { members, unions };
}

/** The module specifiers of every import and re-export of the source. */
function sourceImports(files: string[]): string[] {
  return files.flatMap((file) =>
    parseSource(file)
      .statements.filter((s): s is ts.ImportDeclaration | ts.ExportDeclaration => ts.isImportDeclaration(s) || ts.isExportDeclaration(s))
      .map((s) => s.moduleSpecifier)
      .filter((m): m is ts.StringLiteral => m !== undefined && ts.isStringLiteral(m))
      .map((m) => m.text),
  );
}

// ---------------------------------------------------------------------------

const README = fs.readFileSync(README_PATH, 'utf-8');
const EXPORTS = entryExports(ENTRY);
const EXPORT_NAMES = new Set(EXPORTS);
const REFERENCE = entries(section(README, 'Reference') ?? '');
const { members: MEMBERS, unions: UNIONS } = declarations(SOURCE_FILES);
const sorted = (values: Iterable<string>): string[] => [...values].sort();

describe('packages/ai-classifier/README.md and the package agree', () => {
  it('reads the entry point the package.json publishes', () => {
    expect(PACKAGE_JSON.main).toBe('dist/index.js');
    expect(PACKAGE_JSON.types).toBe('dist/index.d.ts');
    expect(fs.existsSync(ENTRY)).toBe(true);
    expect(sorted(EXPORTS.filter((n) => n in classifier))).toEqual(sorted(Object.keys(classifier)));
  });

  it('is titled with the package name from package.json', () => {
    expect(/^#\s+(.+?)\s*$/m.exec(README)?.[1]).toBe(PACKAGE_NAME);
  });

  it('gives the install line only when package.json does not mark the package private', () => {
    if (PACKAGE_JSON.private) {
      expect(installLines(README)).toEqual([]);
      expect(README).toContain('`private`');
    } else {
      expect(installLines(README)).toEqual([`npm install ${PACKAGE_NAME}`]);
    }
  });

  it('states a Node.js version only as package.json engines states it', () => {
    const node = PACKAGE_JSON.engines?.node;
    if (node) {
      expect(README).toContain(node);
    } else {
      expect(README).toContain('no `engines` field');
      expect(parseMarkdown(README).prose).not.toMatch(/node(\.js)?\s+(v?\d|>=|\^|~)/i);
    }
  });

  it('explains every public export under "Reference"', () => {
    const explained = new Set(REFERENCE.filter((e) => e.explanation.split(/\s+/).length >= 3).map((e) => e.name));
    expect(EXPORTS.filter((name) => !explained.has(name)), 'exports with no "- `name` — what it is for" entry').toEqual([]);
  });

  it('names under "Reference" and imports in its code only what the entry point exports', () => {
    expect(REFERENCE.map((e) => e.name).filter((n) => !EXPORT_NAMES.has(n))).toEqual([]);
    const imported = blockImports(README, PACKAGE_NAME);
    expect(imported.length).toBeGreaterThan(0);
    expect(imported.filter((n) => !EXPORT_NAMES.has(n))).toEqual([]);
  });

  it('lists the input and result fields the source declares, and passes only input options', () => {
    const input = MEMBERS.get('ClassifyInput');
    const result = MEMBERS.get('ClassificationResult');
    expect(input).toBeDefined();
    expect(result).toBeDefined();
    expect(sorted(entries(section(README, 'Input') ?? '').map((e) => e.name))).toEqual(input);
    expect(sorted(entries(section(README, 'Result') ?? '').map((e) => e.name))).toEqual(result);
    const keys = classifyKeys(README);
    expect(keys.length).toBeGreaterThan(0);
    expect(keys.filter((k) => !input?.includes(k))).toEqual([]);
  });

  it('quotes only strings the source holds, and each union as the source declares it', () => {
    const strings = sourceStrings(SOURCE_FILES);
    expect(quoted(parseMarkdown(README).prose).filter((q) => !strings.has(q))).toEqual([]);
    const wrong: string[] = [];
    for (const entry of [...REFERENCE, ...entries(section(README, 'Result') ?? '')]) {
      const declared = UNIONS.get(entry.name === 'tier' ? 'Tier' : entry.name);
      for (const stated of unionsStated(entry.text)) {
        if (declared && stated.join('|') !== declared.join('|')) wrong.push(`${entry.name}: ${stated.join(' | ')}`);
      }
    }
    expect(wrong).toEqual([]);
    const tierEntry = entries(section(README, 'Result') ?? '').find((e) => e.name === 'tier');
    expect(sorted(quoted(tierEntry?.text ?? ''))).toEqual(UNIONS.get('Tier'));
  });

  it('states the rules classify follows with the values the source runs on', () => {
    const rules = (section(README, 'How `classify` decides') ?? '').split('\n').filter((l) => /^\d+\.\s/.test(l));
    expect(rules).toHaveLength(4);
    const tiers = new Set(UNIONS.get('Tier'));
    const types = quoted(rules[0]).filter((q) => !tiers.has(q));
    expect(sorted(types)).toEqual(sorted(classifier.AI_NATIVE_PACKAGE_TYPES));
    expect(quoted(rules[1])).toContain(classifier.LIBRARY_PACKAGE_TYPE);
    const spans = [...rules[2].matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
    expect(spans.filter((s) => s.endsWith('/'))).toEqual([...classifier.UNRELATED_SCOPE_PREFIXES]);
    const examples = [.../such as ([^)]*)\)/.exec(rules[2])?.[1].matchAll(/`([^`\n]+)`/g) ?? []].map((m) => m[1]);
    expect(examples.length).toBeGreaterThan(0);
    for (const name of examples) {
      expect(classifier.UNRELATED_PACKAGE_NAMES.has(name), name).toBe(true);
    }
    expect(classifier.classify({ name: 'x', packageType: types[0] }).tier).toBe(quoted(rules[0]).find((q) => tiers.has(q)));
    expect(classifier.classify({ name: 'x', packageType: classifier.LIBRARY_PACKAGE_TYPE }).reasoning).toBe(
      quoted(rules[1]).find((q) => q.startsWith('Registered')),
    );
    expect(classifier.classify({ name: 'some-unlisted-name' }).reasoning).toBe(quoted(rules[3]).find((q) => !tiers.has(q)));
  });

  it('gives each tier the label and routes the source returns', () => {
    const rows = (section(README, 'Tiers and labels') ?? '')
      .split('\n')
      .map((line) => line.split('|').slice(1, -1).map((c) => c.trim()))
      .filter((cells) => cells.length === 4 && /^`"/.test(cells[0]));
    expect(sorted(rows.map((r) => quoted(r[0])[0]))).toEqual(UNIONS.get('Tier'));
    for (const [tierCell, labelCell, trustCell, hmaCell] of rows) {
      const tier = quoted(tierCell)[0] as classifier.Tier;
      const result = { tier, reasons: [], reasoning: '' };
      expect(quoted(labelCell)[0], tier).toBe(classifier.tierLabel(tier));
      expect(trustCell, tier).toBe(String(classifier.isAiTrustScope(result)));
      expect(hmaCell, tier).toBe(String(classifier.isHmaRoute(result)));
    }
  });

  it('says the package uses no network and no file, as its source shows', () => {
    expect(sourceImports(SOURCE_FILES).filter((m) => !m.startsWith('./'))).toEqual([]);
    for (const file of SOURCE_FILES) {
      expect(fs.readFileSync(file, 'utf-8'), file).not.toMatch(/\b(fetch|require|import)\s*\(/);
    }
    expect((section(README, 'Network and files') ?? '').trim()).toMatch(/^None\. The package makes no network request, reads no file and downloads nothing/);
  });

  it('states no accuracy figure', () => {
    expect(README).not.toMatch(/\d\s*%|\baccura/i);
  });

  it('names only files that exist and links only to files that exist', () => {
    expect(badPaths(codeSpans(README))).toEqual([]);
    expect(brokenLinks(README, README_PATH)).toEqual([]);
  });
});

describe('the checks above fail when they should', () => {
  const page = [
    '# pkg',
    '',
    '## Reference',
    '',
    '- `kept(a: string): void` — does a thing for a caller.',
    '- `ghost` — names an export that is not there.',
    '- `bare`',
    '- `Mode` — `"b" | "a"`, the modes.',
    '',
    '```ts',
    `import { classify, type Tier, ghost as g } from "${PACKAGE_NAME}";`,
    'import { other } from "elsewhere";',
    'classify({ name: "x", colour: "red" });',
    '```',
    '',
    '```sh',
    'npm install some-other-package',
    '```',
    '',
    '## Other',
    '',
    '- `elsewhere` — another section is not the reference.',
    '',
    '[ok](#reference) [bad](#nowhere) [missing](./no-such-file.md) [out](../../../../../etc/hosts.md) [site](https://example.com)',
  ].join('\n');

  it('reads entries only from the section, with their explanations', () => {
    const found = entries(section(page, 'Reference') ?? '');
    expect(found.map((e) => e.name)).toEqual(['kept', 'ghost', 'bare', 'Mode']);
    expect(found.find((e) => e.name === 'bare')?.explanation).toBe('');
    expect(section(page, 'Absent')).toBeUndefined();
  });

  it('reads the imports, classify options and install lines of the code blocks', () => {
    expect(blockImports(page, PACKAGE_NAME)).toEqual(['classify', 'Tier', 'ghost']);
    expect(classifyKeys(page)).toEqual(['name', 'colour']);
    expect(installLines(page)).toEqual(['npm install some-other-package']);
  });

  it('reads quoted strings and unions from code spans', () => {
    expect(quoted('`"a"` and `f("b")` but not "c"')).toEqual(['a', 'b']);
    expect(unionsStated('`Mode` — `"b" | "a"`, `"c"` alone')).toEqual([['a', 'b']]);
  });

  it('reports paths that climb, leave the repository or do not exist', () => {
    expect(badPaths(['src/index.ts', 'packages/ai-classifier/package.json', 'not a path'])).toEqual([]);
    expect(badPaths(['../../../../etc/passwd.json', 'src/../../cli/package.json', './src/index.ts', 'src/none.ts'])).toEqual([
      '../../../../etc/passwd.json: a path on the page may not climb with "." or ".."',
      'src/../../cli/package.json: a path on the page may not climb with "." or ".."',
      './src/index.ts: a path on the page may not climb with "." or ".."',
      'src/none.ts: no such file in the package or the repository',
    ]);
    expect(insideRepo(path.resolve(REPO_ROOT, '..', 'x'))).toBeUndefined();
    expect(insideRepo(REPO_ROOT)).toBeUndefined();
  });

  it('reports links that do not resolve and leaves external ones alone', () => {
    expect(brokenLinks(page, README_PATH)).toEqual([
      '#nowhere: no heading with that anchor',
      './no-such-file.md: no such file in the repository',
      '../../../../../etc/hosts.md: no such file in the repository',
    ]);
  });
});
