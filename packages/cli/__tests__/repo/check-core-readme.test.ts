/**
 * packages/check-core/README.md is the npm page of @opena2a/check-core, the
 * package behind `check <target> --json` in hackmyagent and ai-trust. This
 * suite fails when the page and the package drift apart:
 *
 * 1. Exports: every public export of the entry point (src/index.ts, the
 *    source of the `main` and `types` the package.json publishes) has an
 *    entry under "Reference": a list item that opens with the name in a code
 *    span and goes on to say what it is for. Every such entry, and every name
 *    a code block imports from the package, is an export of the entry point
 *    under that name.
 * 2. Literal unions: where an entry spells out a union of string literals
 *    (`"a" | "b"`), it is the union the source declares for that name.
 * 3. Examples: every `ts` code block compiles under strict TypeScript against
 *    the package's source (and the sibling registry-client's source), so an
 *    example cannot call a function with a signature it does not have.
 * 4. Names and paths: every `@opena2a/...` package named in a code span is a
 *    workspace package under packages/, and every file path in a code span
 *    exists in the package.
 * 5. Links: every relative link resolves to a file in the repository and
 *    every `#anchor` to a heading of the page it points at. External URLs
 *    are not fetched.
 *
 * Every expected value is read from disk: the README, package.json and the
 * package's source. No network, and no build: the source is read as
 * TypeScript, never imported from dist/.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'check-core');
const README_PATH = path.join(PKG_DIR, 'README.md');
const REFERENCE_HEADING = 'Reference';

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  main: string;
  types: string;
  exports: Record<string, { types: string; default: string }>;
};
const PACKAGE_NAME = PACKAGE_JSON.name;

// ---------------------------------------------------------------------------
// Markdown

interface CodeBlock {
  /** 1-based line of the opening fence. */
  line: number;
  lang: string;
  code: string;
}

interface ParsedMarkdown {
  /** The text with every fenced code block removed. */
  prose: string;
  blocks: CodeBlock[];
}

function parseMarkdown(markdown: string): ParsedMarkdown {
  const prose: string[] = [];
  const blocks: CodeBlock[] = [];
  let open: { fence: string; lang: string; line: number; code: string[] } | undefined;
  markdown.split('\n').forEach((line, index) => {
    const fence = /^\s*(`{3,}|~{3,})\s*([\w-]*)/.exec(line);
    if (open) {
      if (fence && fence[1][0] === open.fence[0] && fence[1].length >= open.fence.length) {
        blocks.push({ line: open.line, lang: open.lang, code: open.code.join('\n') });
        open = undefined;
      } else {
        open.code.push(line);
      }
    } else if (fence) {
      open = { fence: fence[1], lang: fence[2], line: index + 1, code: [] };
    } else {
      prose.push(line);
    }
  });
  if (open) blocks.push({ line: open.line, lang: open.lang, code: open.code.join('\n') });
  return { prose: prose.join('\n'), blocks };
}

/**
 * The prose under the heading `title`, down to the next heading of the same or
 * a higher level. Undefined when the page has no such heading.
 */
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

interface ReferenceEntry {
  /** The identifier the entry's first code span opens with. */
  name: string;
  /** The whole item, continuation lines joined. */
  text: string;
  /** The words after the first code span. */
  explanation: string;
}

/**
 * The list items of `text` that open with a code span, e.g.
 * "- `name(arg: T): R` — what it is for". Continuation lines (indented) are
 * part of the item.
 */
function referenceEntries(text: string): ReferenceEntry[] {
  const items: string[] = [];
  for (const line of text.split('\n')) {
    if (/^[-*]\s+/.test(line)) items.push(line.replace(/^[-*]\s+/, ''));
    else if (items.length && /^\s+\S/.test(line)) items[items.length - 1] += ' ' + line.trim();
    else if (!line.trim() || /^\S/.test(line)) items.push('\u0000');
  }
  const entries: ReferenceEntry[] = [];
  for (const item of items) {
    const head = /^`([^`\n]+)`([\s\S]*)$/.exec(item);
    if (!head) continue;
    const name = /^[A-Za-z_$][\w$]*/.exec(head[1])?.[0];
    if (!name) continue;
    entries.push({ name, text: item, explanation: head[2].replace(/^[\s:—–-]+/, '').trim() });
  }
  return entries;
}

/** Every inline code span of the prose. */
function codeSpans(markdown: string): string[] {
  return [...parseMarkdown(markdown).prose.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

/** GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens. */
function slug(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

function anchorsOf(markdown: string): Set<string> {
  const seen = new Map<string, number>();
  const anchors = new Set<string>();
  for (const line of parseMarkdown(markdown).prose.split('\n')) {
    const heading = /^#{1,6}\s+(.*?)\s*#*\s*$/.exec(line);
    if (!heading) continue;
    const base = slug(heading[1]);
    const count = seen.get(base) ?? 0;
    seen.set(base, count + 1);
    anchors.add(count ? `${base}-${count}` : base);
  }
  return anchors;
}

/** The relative links of the page that do not resolve, as `target: reason`. */
function brokenLinks(markdown: string, fromFile: string): string[] {
  const broken: string[] = [];
  const prose = parseMarkdown(markdown).prose.replace(/`[^`\n]+`/g, '');
  const targets = [
    ...[...prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)].map((m) => m[1]),
    ...[...prose.matchAll(/^\s*\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+"[^"]*")?\s*$/gm)].map((m) => m[1]),
    ...[...prose.matchAll(/\bhref="([^"]+)"/g)].map((m) => m[1]),
  ];
  for (const target of targets) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) continue;
    const [filePart, anchor] = target.split('#', 2);
    const resolved = filePart
      ? path.resolve(path.dirname(fromFile), decodeURIComponent(filePart))
      : fromFile;
    if (!resolved.startsWith(REPO_ROOT + path.sep) || !fs.existsSync(resolved)) {
      broken.push(`${target}: no such file in the repository`);
      continue;
    }
    if (anchor !== undefined && resolved.endsWith('.md')) {
      const page = resolved === fromFile ? markdown : fs.readFileSync(resolved, 'utf-8');
      if (!anchorsOf(page).has(anchor)) broken.push(`${target}: no heading with that anchor`);
    }
  }
  return broken;
}

// ---------------------------------------------------------------------------
// TypeScript source

function parseSource(file: string): ts.SourceFile {
  return ts.createSourceFile(file, fs.readFileSync(file, 'utf-8'), ts.ScriptTarget.Latest, true);
}

interface EntryExport {
  name: string;
  typeOnly: boolean;
}

/** The names the entry point exports, read from its export declarations. */
function entryExports(file: string): EntryExport[] {
  const found: EntryExport[] = [];
  const source = parseSource(file);
  const hasExport = (node: ts.Node): boolean =>
    ts.canHaveModifiers(node) &&
    (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
  for (const statement of source.statements) {
    if (ts.isExportDeclaration(statement)) {
      const clause = statement.exportClause;
      if (!clause) throw new Error(`${file}: "export *" hides its names from this test; list them`);
      if (ts.isNamespaceExport(clause)) {
        found.push({ name: clause.name.text, typeOnly: statement.isTypeOnly });
        continue;
      }
      for (const element of clause.elements) {
        found.push({ name: element.name.text, typeOnly: statement.isTypeOnly || element.isTypeOnly });
      }
    } else if (hasExport(statement)) {
      if (ts.isVariableStatement(statement)) {
        for (const decl of statement.declarationList.declarations) {
          if (ts.isIdentifier(decl.name)) found.push({ name: decl.name.text, typeOnly: false });
        }
      } else if (
        (ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isEnumDeclaration(statement)) &&
        statement.name
      ) {
        found.push({ name: statement.name.text, typeOnly: false });
      } else if (
        (ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)) &&
        statement.name
      ) {
        found.push({ name: statement.name.text, typeOnly: true });
      }
    }
  }
  return found;
}

/**
 * Each exported type alias of the package's source that is a union of string
 * literals only, by name, as a sorted list of its members.
 */
function literalUnions(srcDir: string): Map<string, string[]> {
  const unions = new Map<string, string[]>();
  for (const name of fs.readdirSync(srcDir)) {
    if (!name.endsWith('.ts') || name.endsWith('.test.ts')) continue;
    for (const statement of parseSource(path.join(srcDir, name)).statements) {
      if (!ts.isTypeAliasDeclaration(statement)) continue;
      const type = statement.type;
      const members = ts.isUnionTypeNode(type) ? type.types : [type];
      const values = members.map((m) =>
        ts.isLiteralTypeNode(m) && ts.isStringLiteral(m.literal) ? m.literal.text : undefined,
      );
      if (values.every((v): v is string => v !== undefined)) {
        unions.set(statement.name.text, [...values].sort());
      }
    }
  }
  return unions;
}

/** The string-literal unions an entry spells out, e.g. `"a" | "b"`. */
function unionsStated(text: string): string[][] {
  const stated: string[][] = [];
  for (const span of text.matchAll(/`([^`\n]+)`/g)) {
    const members = span[1].split('|').map((s) => s.trim());
    if (members.length < 2) continue;
    if (!members.every((m) => /^"[^"]*"$/.test(m))) continue;
    stated.push(members.map((m) => m.slice(1, -1)).sort());
  }
  return stated;
}

interface ImportedName {
  name: string;
  /** 1-based line of the opening fence of the code block that imports it. */
  line: number;
}

/** Every name a code block takes from `packageName` by `import { ... }`. */
function importedNames(markdown: string, packageName: string): ImportedName[] {
  const found: ImportedName[] = [];
  for (const block of parseMarkdown(markdown).blocks) {
    if (!block.code.includes(packageName)) continue;
    const source = ts.createSourceFile('block.ts', block.code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    for (const statement of source.statements) {
      const from =
        (ts.isImportDeclaration(statement) || ts.isExportDeclaration(statement)) &&
        statement.moduleSpecifier &&
        ts.isStringLiteralLike(statement.moduleSpecifier)
          ? statement.moduleSpecifier.text
          : undefined;
      if (from !== packageName) continue;
      if (ts.isImportDeclaration(statement)) {
        const clause = statement.importClause;
        if (clause?.name) found.push({ name: 'default', line: block.line });
        const bindings = clause?.namedBindings;
        if (bindings && ts.isNamedImports(bindings)) {
          for (const el of bindings.elements) {
            found.push({ name: (el.propertyName ?? el.name).text, line: block.line });
          }
        }
      } else if (ts.isExportDeclaration(statement) && statement.exportClause && ts.isNamedExports(statement.exportClause)) {
        for (const el of statement.exportClause.elements) {
          found.push({ name: (el.propertyName ?? el.name).text, line: block.line });
        }
      }
    }
  }
  return found;
}

/**
 * Compile every `ts` code block of the page under strict settings, with the
 * workspace packages resolved to their source. Returns the diagnostics as
 * `README.md:<line>: <message>`.
 */
function compileBlocks(markdown: string): string[] {
  const blocks = parseMarkdown(markdown).blocks.filter((b) => b.lang === 'ts' || b.lang === 'typescript');
  const virtual = new Map<string, { code: string; line: number }>();
  blocks.forEach((block, i) => {
    // `export {}` makes each block a module, so top-level await is allowed
    // and two blocks may declare the same name.
    virtual.set(path.join(PKG_DIR, `__readme_block_${i}.ts`), { code: `${block.code}\nexport {};\n`, line: block.line });
  });
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ES2022,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    noEmit: true,
    skipLibCheck: true,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
    types: ['node'],
    typeRoots: [path.join(REPO_ROOT, 'node_modules', '@types')],
    paths: {
      [PACKAGE_NAME]: [path.join(PKG_DIR, 'src', 'index.ts')],
      '@opena2a/registry-client': [path.join(REPO_ROOT, 'packages', 'registry-client', 'src', 'index.ts')],
    },
  };
  const host = ts.createCompilerHost(options);
  const { fileExists, readFile, getSourceFile } = host;
  host.fileExists = (f) => virtual.has(path.resolve(f)) || fileExists.call(host, f);
  host.readFile = (f) => virtual.get(path.resolve(f))?.code ?? readFile.call(host, f);
  host.getSourceFile = (f, lang, ...rest) => {
    const v = virtual.get(path.resolve(f));
    return v ? ts.createSourceFile(f, v.code, lang, true) : getSourceFile.call(host, f, lang, ...rest);
  };
  const program = ts.createProgram([...virtual.keys()], options, host);
  return ts.getPreEmitDiagnostics(program).map((d) => {
    const message = ts.flattenDiagnosticMessageText(d.messageText, '\n');
    const file = d.file ? path.resolve(d.file.fileName) : undefined;
    const block = file ? virtual.get(file) : undefined;
    if (d.file && block && d.start !== undefined) {
      const { line } = d.file.getLineAndCharacterOfPosition(d.start);
      return `README.md:${block.line + 1 + line}: ${message}`;
    }
    return `${file ? path.relative(REPO_ROOT, file) : '(global)'}: ${message}`;
  });
}

// ---------------------------------------------------------------------------

const README = fs.readFileSync(README_PATH, 'utf-8');
const ENTRY = path.join(PKG_DIR, 'src', 'index.ts');
const EXPORTS = entryExports(ENTRY);
const EXPORT_NAMES = new Set(EXPORTS.map((e) => e.name));
const REFERENCE = section(README, REFERENCE_HEADING) ?? '';
const ENTRIES = referenceEntries(REFERENCE);

describe('packages/check-core/README.md and the package agree', () => {
  it('reads the entry point the package.json publishes', () => {
    const entry = path.join(PKG_DIR, 'src', 'index.ts');
    const tsconfig = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config as {
      compilerOptions: { outDir: string; rootDir: string };
    };
    const built = (rel: string): string =>
      path.join(PKG_DIR, tsconfig.compilerOptions.rootDir, path.relative(tsconfig.compilerOptions.outDir, rel));
    expect(built(PACKAGE_JSON.main).replace(/\.js$/, '.ts')).toBe(entry);
    expect(built(PACKAGE_JSON.types).replace(/\.d\.ts$/, '.ts')).toBe(entry);
    expect(built(PACKAGE_JSON.exports['.'].default).replace(/\.js$/, '.ts')).toBe(entry);
    expect(EXPORTS.length).toBeGreaterThan(0);
  });

  it(`has a "${REFERENCE_HEADING}" section`, () => {
    expect(section(README, REFERENCE_HEADING), `README.md has no "## ${REFERENCE_HEADING}" heading`).toBeDefined();
  });

  it(`explains every public export under "${REFERENCE_HEADING}"`, () => {
    const explained = new Set(ENTRIES.filter((e) => e.explanation.split(/\s+/).length >= 3).map((e) => e.name));
    const missing = EXPORTS.map((e) => e.name).filter((name) => !explained.has(name));
    expect(missing, 'exports of src/index.ts with no "- `name` — what it is for" entry').toEqual([]);
  });

  it(`names under "${REFERENCE_HEADING}" only what the entry point exports`, () => {
    const unknown = ENTRIES.map((e) => e.name).filter((name) => !EXPORT_NAMES.has(name));
    expect(unknown, 'entries naming something src/index.ts does not export').toEqual([]);
  });

  it('imports in its code blocks only what the entry point exports', () => {
    const imported = importedNames(README, PACKAGE_NAME);
    expect(imported.length).toBeGreaterThan(0);
    const unknown = imported.filter((i) => !EXPORT_NAMES.has(i.name)).map((i) => `README.md:${i.line}: ${i.name}`);
    expect(unknown).toEqual([]);
  });

  it('spells out each literal union as the source declares it', () => {
    const unions = literalUnions(path.join(PKG_DIR, 'src'));
    const wrong: string[] = [];
    for (const entry of ENTRIES) {
      const declared = unions.get(entry.name);
      if (!declared) continue;
      for (const stated of unionsStated(entry.text)) {
        if (stated.join('|') !== declared.join('|')) {
          wrong.push(`${entry.name}: README says ${stated.join(' | ')}, source says ${declared.join(' | ')}`);
        }
      }
    }
    expect(wrong).toEqual([]);
  });

  it('shows code that compiles against the package source', () => {
    expect(compileBlocks(README)).toEqual([]);
  }, 120_000);

  it('names only workspace packages and files that exist', () => {
    const workspace = new Set(
      fs
        .readdirSync(path.join(REPO_ROOT, 'packages'))
        .map((dir) => path.join(REPO_ROOT, 'packages', dir, 'package.json'))
        .filter((file) => fs.existsSync(file))
        .map((file) => (JSON.parse(fs.readFileSync(file, 'utf-8')) as { name: string }).name),
    );
    const wrong: string[] = [];
    for (const span of codeSpans(README)) {
      for (const pkg of span.match(/@opena2a\/[a-z0-9-]+/g) ?? []) {
        if (!workspace.has(pkg)) wrong.push(`package ${pkg}`);
      }
      if (/^[\w.-]+(\/[\w.-]+)*\.(ts|js|mjs|cjs|json|md|yml|yaml)$/.test(span)) {
        if (!fs.existsSync(path.join(PKG_DIR, span)) && !fs.existsSync(path.join(REPO_ROOT, span))) {
          wrong.push(`path ${span}`);
        }
      }
    }
    expect(wrong).toEqual([]);
  });

  it('has relative links that all resolve', () => {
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
    '- `Mode` — `"a" | "b"`, the modes.',
    '  continued line `inside` the item.',
    '',
    '```ts',
    '- `inBlock` — a code block is not an entry.',
    '```',
    '',
    '## Other',
    '',
    '- `elsewhere` — another section is not the reference.',
    '',
    '[ok](#reference) [bad](#nowhere) [missing](./no-such-file.md) [site](https://example.com)',
  ].join('\n');

  it('reads entries only from the section, with their explanations', () => {
    const entries = referenceEntries(section(page, 'Reference') ?? '');
    expect(entries.map((e) => e.name)).toEqual(['kept', 'ghost', 'bare', 'Mode']);
    expect(entries.find((e) => e.name === 'bare')?.explanation).toBe('');
    expect(entries.find((e) => e.name === 'Mode')?.text).toContain('`inside`');
  });

  it('reports a missing section as undefined', () => {
    expect(section(page, 'Absent')).toBeUndefined();
  });

  it('reads a union an entry states', () => {
    expect(unionsStated('`Mode` — `"b" | "a"`, the modes.')).toEqual([['a', 'b']]);
    expect(unionsStated('`x` — `"a"` alone')).toEqual([]);
  });

  it('reports links that do not resolve and leaves external ones alone', () => {
    const broken = brokenLinks(page, README_PATH);
    expect(broken).toEqual(['#nowhere: no heading with that anchor', './no-such-file.md: no such file in the repository']);
  });

  it('slugs a heading with code and punctuation as GitHub does', () => {
    expect(slug('`check --json` score fields — which one do I gate CI on?')).toBe(
      'check---json-score-fields--which-one-do-i-gate-ci-on',
    );
  });

  it('reads every import from the package and nothing else', () => {
    const md = [
      '```ts',
      `import def, { a, b as c, type T } from "${PACKAGE_NAME}";`,
      'import { z } from "other";',
      `export { e } from "${PACKAGE_NAME}";`,
      '```',
    ].join('\n');
    expect(importedNames(md, PACKAGE_NAME).map((i) => i.name)).toEqual(['default', 'a', 'b', 'T', 'e']);
  });

  it('reports code that does not compile against the source', () => {
    const md = ['```ts', `import { parseCheckInput } from "${PACKAGE_NAME}";`, 'parseCheckInput(42);', '```'].join('\n');
    const errors = compileBlocks(md);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/^README\.md:3: .*number.*string/);
  }, 120_000);

  it('reads type-only and value exports from an entry point', () => {
    const names = EXPORTS.filter((e) => e.typeOnly).map((e) => e.name);
    expect(names).toContain('CheckOutput');
    expect(names).not.toContain('checkPackage');
    expect(EXPORT_NAMES.has('checkPackage')).toBe(true);
  });
});
