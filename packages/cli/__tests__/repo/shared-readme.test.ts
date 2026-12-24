/**
 * packages/shared/README.md is the npm page of @opena2a/shared. This suite
 * fails when the page and the package drift apart. It lives in this folder
 * because the tests of the repository's documents live here, whichever
 * package a document describes (check-core-readme.test.ts and
 * ai-classifier-readme.test.ts beside it).
 *
 * 1. Exports: every public export of the entry point (src/index.ts, the
 *    source of the `main` and `types` the package.json publishes; the package
 *    declares no sub-path) has an entry under "Reference" that says what it is
 *    for, and every entry is an export under that name.
 * 2. Vocabulary: a code span that is a call, a bare identifier or a dotted
 *    path names an export or something the source declares; a quoted string
 *    in a code span is a string of the source; and a name the source declares
 *    without exporting it from the entry point appears nowhere on the page.
 * 3. Types: an entry for an interface names each of its fields, optional ones
 *    with `?`; a literal union an entry spells out is the one declared.
 * 4. Examples: every `ts` code block compiles under strict TypeScript against
 *    the package's source, and is run in a child process against the package
 *    as built (the `main` of package.json), with the home directory and the
 *    temporary directory inside a scratch directory. What it prints is the
 *    `text` block that follows it.
 * 5. Behaviour: what "Reference" says each function returns, throws and
 *    writes is asserted by calling the package's source here, on the branches
 *    the page names: an unusable file, a section of the wrong type, a field
 *    of the wrong type, the registry migration, a failed write.
 * 6. Links, names and files: relative links resolve, `@opena2a/...` names are
 *    workspace packages, and the modules the page says the package imports
 *    are the ones its source imports.
 *
 * Nothing is fetched. Everything written goes under a directory made with
 * mkdtemp in the system's temporary directory and removed afterwards: HOME,
 * USERPROFILE and OPENA2A_HOME are pointed into it before every test, and a
 * test stops before it writes if os.homedir() is not that directory.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

type Shared = typeof import('../../../shared/src/index.js');

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'shared');
const SRC_DIR = path.join(PKG_DIR, 'src');
const ENTRY = path.join(SRC_DIR, 'index.ts');
const README_PATH = path.join(PKG_DIR, 'README.md');
const REFERENCE_HEADING = 'Reference';

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  main: string;
  types: string;
  license: string;
  private?: boolean;
  exports?: unknown;
};
const PACKAGE_NAME = PACKAGE_JSON.name;
const BUILT_MAIN = path.join(PKG_DIR, PACKAGE_JSON.main);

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
 * The top-level list items of `text` that open with a code span, e.g.
 * "- `name(arg)` -- what it is for". Indented lines, nested items among
 * them, are part of the item.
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

function spansOf(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

/** Every inline code span of the prose. */
function codeSpans(markdown: string): string[] {
  return spansOf(parseMarkdown(markdown).prose);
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
    const resolved = filePart ? path.resolve(path.dirname(fromFile), decodeURIComponent(filePart)) : fromFile;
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

/** The package's source files, tests left out. */
const SOURCE_FILES = fs
  .readdirSync(SRC_DIR)
  .filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts'))
  .map((name) => path.join(SRC_DIR, name));

interface EntryExport {
  name: string;
  typeOnly: boolean;
}

/** The names the entry point exports, read from its export declarations. */
function entryExports(file: string): EntryExport[] {
  const found: EntryExport[] = [];
  for (const statement of parseSource(file).statements) {
    if (ts.isExportDeclaration(statement)) {
      const clause = statement.exportClause;
      if (!clause || !ts.isNamedExports(clause)) {
        throw new Error(`${file}: "export *" hides its names from this test; list them`);
      }
      for (const element of clause.elements) {
        found.push({ name: element.name.text, typeOnly: statement.isTypeOnly || element.isTypeOnly });
      }
    } else if (ts.canHaveModifiers(statement) && (ts.getModifiers(statement) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) {
      throw new Error(`${file}: an export declared in the entry point itself; teach this test to read it`);
    }
  }
  return found;
}

interface SourceFacts {
  /** Every identifier and every string literal the source holds. */
  words: Set<string>;
  /** Every string literal of the source. */
  strings: Set<string>;
  /** Names declared at the top level of a source file. */
  declared: Set<string>;
  /** Each interface's fields, optional ones with a trailing `?`. */
  interfaces: Map<string, string[]>;
  /** Each type alias that is a union of string literals, members sorted. */
  unions: Map<string, string[]>;
  /** The modules imported from outside the package. */
  imports: Set<string>;
}

function readSource(files: string[]): SourceFacts {
  const facts: SourceFacts = {
    words: new Set(),
    strings: new Set(),
    declared: new Set(),
    interfaces: new Map(),
    unions: new Map(),
    imports: new Set(),
  };
  for (const file of files) {
    const source = parseSource(file);
    for (const statement of source.statements) {
      if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier)) {
        if (!statement.moduleSpecifier.text.startsWith('.')) facts.imports.add(statement.moduleSpecifier.text);
      } else if (ts.isVariableStatement(statement)) {
        for (const decl of statement.declarationList.declarations) {
          if (ts.isIdentifier(decl.name)) facts.declared.add(decl.name.text);
        }
      } else if (ts.isFunctionDeclaration(statement) && statement.name) {
        facts.declared.add(statement.name.text);
      } else if (ts.isInterfaceDeclaration(statement)) {
        facts.declared.add(statement.name.text);
        facts.interfaces.set(
          statement.name.text,
          statement.members
            .filter(ts.isPropertySignature)
            .map((m) => m.name.getText(source) + (m.questionToken ? '?' : '')),
        );
      } else if (ts.isTypeAliasDeclaration(statement)) {
        facts.declared.add(statement.name.text);
        const members = ts.isUnionTypeNode(statement.type) ? [...statement.type.types] : [statement.type];
        const values = members.map((m) =>
          ts.isLiteralTypeNode(m) && ts.isStringLiteral(m.literal) ? m.literal.text : undefined,
        );
        if (values.every((v): v is string => v !== undefined)) {
          facts.unions.set(statement.name.text, [...values].sort());
        }
      }
    }
    const walk = (node: ts.Node): void => {
      if (ts.isIdentifier(node)) facts.words.add(node.text);
      if (ts.isStringLiteralLike(node)) {
        facts.words.add(node.text);
        facts.strings.add(node.text);
      }
      ts.forEachChild(node, walk);
    };
    walk(source);
  }
  return facts;
}

/** The string-literal unions a text spells out in one code span, e.g. `"a" | "b"`. */
function unionsStated(text: string): string[][] {
  const stated: string[][] = [];
  for (const span of spansOf(text)) {
    const members = span.split('|').map((s) => s.trim());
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
      if (!ts.isImportDeclaration(statement) || !ts.isStringLiteralLike(statement.moduleSpecifier)) continue;
      if (statement.moduleSpecifier.text !== packageName) continue;
      const clause = statement.importClause;
      if (clause?.name) found.push({ name: 'default', line: block.line });
      const bindings = clause?.namedBindings;
      if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) found.push({ name: (el.propertyName ?? el.name).text, line: block.line });
      } else if (bindings) {
        found.push({ name: '*', line: block.line });
      }
    }
  }
  return found;
}

function isTsBlock(block: CodeBlock): boolean {
  return block.lang === 'ts' || block.lang === 'typescript';
}

/**
 * Compile every `ts` code block of the page under strict settings, with the
 * package resolved to its source. Returns the diagnostics as
 * `README.md:<line>: <message>`.
 */
function compileBlocks(markdown: string): string[] {
  const virtual = new Map<string, { code: string; line: number }>();
  parseMarkdown(markdown)
    .blocks.filter(isTsBlock)
    .forEach((block, i) => {
      // `export {}` makes each block a module, so two blocks may declare the same name.
      virtual.set(path.join(PKG_DIR, `__readme_block_${i}.ts`), { code: `${block.code}\nexport {};\n`, line: block.line });
    });
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ES2022,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    noEmit: true,
    skipLibCheck: true,
    lib: ['lib.es2022.d.ts'],
    types: ['node'],
    typeRoots: [path.join(REPO_ROOT, 'node_modules', '@types')],
    paths: { [PACKAGE_NAME]: [ENTRY] },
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
// The page against the source

const README = fs.readFileSync(README_PATH, 'utf-8');
const EXPORTS = entryExports(ENTRY);
const EXPORT_NAMES = new Set(EXPORTS.map((e) => e.name));
const VALUE_EXPORTS = new Set(EXPORTS.filter((e) => !e.typeOnly).map((e) => e.name));
const SOURCE = readSource(SOURCE_FILES);
/** Declared in the source, not exported from the entry point: not part of the package's surface. */
const INTERNAL_NAMES = [...SOURCE.declared].filter((name) => !EXPORT_NAMES.has(name));

/** Words of JavaScript the page may put in a code span. */
const JS_WORDS = new Set(['null', 'undefined', 'true', 'false', 'TypeError', 'toString', 'constructor', '__proto__']);

function entriesOf(markdown: string): ReferenceEntry[] {
  return referenceEntries(section(markdown, REFERENCE_HEADING) ?? '');
}

/** Exports with no explained entry, and entries that are no export. */
function exportProblems(markdown: string): { missing: string[]; unknown: string[] } {
  const entries = entriesOf(markdown);
  const explained = new Set(entries.filter((e) => e.explanation.split(/\s+/).length >= 3).map((e) => e.name));
  return {
    missing: EXPORTS.map((e) => e.name).filter((name) => !explained.has(name)),
    unknown: entries.map((e) => e.name).filter((name) => !EXPORT_NAMES.has(name)),
  };
}

/** Code spans, and names anywhere on the page, that the package does not hold. */
function vocabularyProblems(markdown: string): string[] {
  const problems: string[] = [];
  const known = (word: string): boolean =>
    EXPORT_NAMES.has(word) || JS_WORDS.has(word) || (SOURCE.words.has(word) && !INTERNAL_NAMES.includes(word));
  for (const name of INTERNAL_NAMES) {
    if (new RegExp(`(?<![\\w$])${name.replace(/\$/g, '\\$')}(?![\\w$])`).test(markdown)) {
      problems.push(`${name}: declared in the source but not exported from the entry point`);
    }
  }
  const ident = '[A-Za-z_$][\\w$]*';
  for (const span of codeSpans(markdown)) {
    const call = new RegExp(`^(${ident})\\(`).exec(span);
    if (call && !VALUE_EXPORTS.has(call[1])) problems.push(`\`${span}\`: ${call[1]} is not a function the package exports`);
    if (new RegExp(`^${ident}\\??$`).test(span) && !known(span.replace(/\?$/, ''))) {
      problems.push(`\`${span}\`: not an export and not a name of the source`);
    }
    if (new RegExp(`^${ident}(\\.${ident})+$`).test(span) && !SOURCE.strings.has(span)) {
      for (const part of span.split('.')) {
        if (!known(part)) problems.push(`\`${span}\`: ${part} is not an export and not a name of the source`);
      }
    }
    for (const quoted of span.matchAll(/"([^"]*)"/g)) {
      if (!SOURCE.words.has(quoted[1])) problems.push(`\`${span}\`: "${quoted[1]}" is not a string or a name of the source`);
    }
  }
  return problems;
}

/** The entry of `name`, which the tests below read statements from. */
function entry(name: string): ReferenceEntry {
  const found = entriesOf(README).find((e) => e.name === name);
  if (!found) throw new Error(`README.md has no "${REFERENCE_HEADING}" entry for ${name}`);
  return found;
}

describe('packages/shared/README.md and the package agree', () => {
  it('reads the entry point the package.json publishes, and the package has no sub-path', () => {
    const tsconfig = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config as {
      compilerOptions: { outDir: string; rootDir: string };
    };
    const built = (rel: string): string =>
      path.join(PKG_DIR, tsconfig.compilerOptions.rootDir, path.relative(tsconfig.compilerOptions.outDir, rel));
    expect(built(PACKAGE_JSON.main).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(built(PACKAGE_JSON.types).replace(/\.d\.ts$/, '.ts')).toBe(ENTRY);
    expect(PACKAGE_JSON.exports, 'package.json now declares exports: the README must explain each sub-path').toBeUndefined();
    expect(README).toContain('the package declares no sub-path');
    expect(EXPORTS.length).toBeGreaterThan(0);
  });

  it('is titled with the package name and says what package.json says', () => {
    expect(README.split('\n')[0]).toBe(`# ${PACKAGE_NAME}`);
    expect(PACKAGE_JSON.private).toBeUndefined();
    const installs = parseMarkdown(README)
      .blocks.flatMap((b) => b.code.split('\n'))
      .filter((line) => /^\s*npm (install|i)\b/.test(line));
    expect(installs).toEqual([`npm install ${PACKAGE_NAME}`]);
    expect(section(README, 'License')?.trim()).toBe(PACKAGE_JSON.license);
    const cli = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'packages', 'cli', 'package.json'), 'utf-8')) as {
      name: string;
      dependencies: Record<string, string>;
    };
    expect(README).toContain(`\`${cli.name}\` is the package that depends on it`);
    expect(Object.keys(cli.dependencies)).toContain(PACKAGE_NAME);
  });

  it(`explains every public export under "${REFERENCE_HEADING}", and nothing else`, () => {
    expect(section(README, REFERENCE_HEADING), `README.md has no "## ${REFERENCE_HEADING}" heading`).toBeDefined();
    expect(exportProblems(README)).toEqual({ missing: [], unknown: [] });
    const names = entriesOf(README).map((e) => e.name);
    expect(names.filter((name, i) => names.indexOf(name) !== i), 'exports with two entries').toEqual([]);
  });

  it('names in its code spans only what the package holds', () => {
    expect(vocabularyProblems(README)).toEqual([]);
  });

  it('imports in its code blocks only what the entry point exports', () => {
    const imported = importedNames(README, PACKAGE_NAME);
    expect(imported.length).toBeGreaterThan(0);
    const unknown = imported.filter((i) => !VALUE_EXPORTS.has(i.name)).map((i) => `README.md:${i.line}: ${i.name}`);
    expect(unknown).toEqual([]);
  });

  it('names every field of each interface, optional ones with a question mark', () => {
    const wrong: string[] = [];
    let checked = 0;
    for (const e of entriesOf(README)) {
      const fields = SOURCE.interfaces.get(e.name);
      if (!fields) continue;
      checked++;
      const spans = new Set(spansOf(e.text));
      for (const field of fields) {
        if (!spans.has(field)) wrong.push(`${e.name}: no \`${field}\``);
        const other = field.endsWith('?') ? field.slice(0, -1) : `${field}?`;
        if (spans.has(other)) wrong.push(`${e.name}: \`${other}\` should be \`${field}\``);
      }
    }
    expect(wrong).toEqual([]);
    expect(checked).toBe(EXPORTS.filter((e) => SOURCE.interfaces.has(e.name)).length);
    expect(checked).toBeGreaterThanOrEqual(8);
  });

  it('spells out each literal union as the source declares it', () => {
    const wrong: string[] = [];
    let checked = 0;
    for (const e of entriesOf(README)) {
      const declared = SOURCE.unions.get(e.name);
      if (!declared) continue;
      const stated = unionsStated(e.text);
      checked += stated.length;
      for (const union of stated) {
        if (union.join('|') !== declared.join('|')) {
          wrong.push(`${e.name}: README says ${union.join(' | ')}, source says ${declared.join(' | ')}`);
        }
      }
    }
    expect(wrong).toEqual([]);
    expect(checked).toBeGreaterThan(0);
  });

  it('shows code that compiles against the package source', () => {
    expect(parseMarkdown(README).blocks.filter(isTsBlock).length).toBeGreaterThanOrEqual(3);
    expect(compileBlocks(README)).toEqual([]);
  }, 120_000);

  it('names only workspace packages, and the modules the source imports', () => {
    const workspace = new Set(
      fs
        .readdirSync(path.join(REPO_ROOT, 'packages'))
        .map((dir) => path.join(REPO_ROOT, 'packages', dir, 'package.json'))
        .filter((file) => fs.existsSync(file))
        .map((file) => (JSON.parse(fs.readFileSync(file, 'utf-8')) as { name: string }).name),
    );
    const scoped = codeSpans(README).flatMap((span) => span.match(/@opena2a\/[a-z0-9-]+/g) ?? []);
    expect(scoped.filter((pkg) => !workspace.has(pkg))).toEqual([]);

    // "it imports `node:fs`, ... and nothing else": the sentence lists the source's imports, all of them.
    const sentence = /Nothing in it opens a network connection: it imports ([^.]*?), and nothing else\./.exec(README);
    expect(sentence, 'the sentence that lists the imports').not.toBeNull();
    expect(spansOf(sentence?.[1] ?? '').sort()).toEqual([...SOURCE.imports].sort());
    // None of them is a way onto the network.
    expect([...SOURCE.imports].filter((m) => /^(node:)?(https?|http2|net|tls|dgram|dns|child_process|worker_threads)$/.test(m))).toEqual([]);
    for (const file of SOURCE_FILES) {
      expect(fs.readFileSync(file, 'utf-8'), path.basename(file)).not.toMatch(/\bfetch\s*\(|\brequire\s*\(|\bimport\s*\(/);
    }
  });

  it('has relative links that all resolve', () => {
    expect(brokenLinks(README, README_PATH)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// A scratch home for everything below

let scratch = '';
let home = '';

beforeEach(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'shared-readme-')));
  home = path.join(scratch, 'home');
  fs.mkdirSync(home);
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  vi.stubEnv('OPENA2A_HOME', '');
  // Nothing below may reach the real home directory.
  if (os.homedir() !== home) throw new Error(`os.homedir() is ${os.homedir()}, not the scratch home ${home}`);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  fs.rmSync(scratch, { recursive: true, force: true });
});

/**
 * The package's source, loaded anew: loadUserConfig() hands out the module's
 * own default objects (the README says so), so a module one test has used is
 * not fit for the next.
 */
async function fresh(): Promise<Shared> {
  vi.resetModules();
  return import('../../../shared/src/index.js');
}

const DEFAULTS = {
  version: 1,
  contribute: { enabled: false, consentedAt: null, consentVersion: '1.0' },
  registry: { url: '' },
  llm: { enabled: false, consentedAt: null, consentVersion: '1.0' },
  preferences: { rememberedChoices: {} },
  telemetry: { scanCount: 0, contributePromptDismissedAt: null },
};
const SECTIONS = ['contribute', 'registry', 'llm', 'preferences', 'telemetry'] as const;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const POSIX = process.platform !== 'win32';
/** A file mode stops the owner only when the owner is not root. */
const MODES_BIND = POSIX && process.getuid?.() !== 0;

const userDir = (): string => path.join(home, '.opena2a');
const configFile = (): string => path.join(userDir(), 'config.json');
const historyFile = (): string => path.join(userDir(), 'history.json');

function putFile(file: string, content: unknown): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content));
}
const putConfig = (content: unknown): void => putFile(configFile(), content);
const putHistory = (content: unknown): void => putFile(historyFile(), content);
const readJson = (file: string): unknown => JSON.parse(fs.readFileSync(file, 'utf-8'));
const mode = (file: string): number => fs.statSync(file).mode & 0o777;

/** Every file under `dir`, relative, sorted. */
function filesUnder(dir: string): string[] {
  const found: string[] = [];
  const walk = (at: string): void => {
    for (const item of fs.readdirSync(at, { withFileTypes: true })) {
      const full = path.join(at, item.name);
      if (item.isDirectory()) walk(full);
      else found.push(path.relative(dir, full));
    }
  };
  if (fs.existsSync(dir)) walk(dir);
  return found.sort();
}

function scanEntry(target: string): Parameters<Shared['appendScanEntry']>[0] {
  return {
    timestamp: '2026-01-01T00:00:00.000Z',
    command: 'scan',
    target,
    findings: { critical: 0, high: 0, medium: 0, low: 0 },
    duration: 1,
    contributed: false,
  };
}

describe('the examples of the README, run against the package as built', () => {
  const blocks = parseMarkdown(README).blocks;
  const examples = blocks.flatMap((block, i) => (isTsBlock(block) ? [{ block, output: blocks[i + 1] }] : []));

  it('has an output block after every example', () => {
    expect(examples.length).toBeGreaterThanOrEqual(3);
    for (const { block, output } of examples) {
      expect(output?.lang, `README.md:${block.line}: the example is not followed by a \`text\` block`).toBe('text');
    }
  });

  it('builds an entry point with the exports the source has', () => {
    expect(fs.existsSync(BUILT_MAIN), `${BUILT_MAIN} is not built: run "npm run build" first`).toBe(true);
    const run = spawnSync(process.execPath, ['-e', 'console.log(JSON.stringify(Object.keys(require(process.argv[1])).sort()))', BUILT_MAIN], {
      encoding: 'utf-8',
      cwd: scratch,
      env: { PATH: process.env.PATH ?? '', HOME: home, USERPROFILE: home },
    });
    expect(run.stderr).toBe('');
    expect(JSON.parse(run.stdout)).toEqual([...VALUE_EXPORTS].sort());
  });

  it.each(examples.map((e) => [e.block.line, e] as const))('prints what the README shows (README.md:%i)', (line, { block, output }) => {
    expect(fs.existsSync(BUILT_MAIN), `${BUILT_MAIN} is not built: run "npm run build" first`).toBe(true);
    const js = ts
      .transpileModule(block.code, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } })
      .outputText.replaceAll(`require("${PACKAGE_NAME}")`, `require(${JSON.stringify(BUILT_MAIN)})`);
    expect(js, `README.md:${line}: the example does not import ${PACKAGE_NAME}`).toContain(JSON.stringify(BUILT_MAIN));
    const tmp = path.join(scratch, 'tmp');
    fs.mkdirSync(tmp);
    const script = path.join(scratch, 'example.cjs');
    fs.writeFileSync(script, js);
    // The example's own home and temporary directory are inside the scratch
    // directory, and it starts with no config file and no history file.
    const run = spawnSync(process.execPath, [script], {
      encoding: 'utf-8',
      cwd: scratch,
      env: { PATH: process.env.PATH ?? '', HOME: home, USERPROFILE: home, TMPDIR: tmp, TMP: tmp, TEMP: tmp },
    });
    expect(run.stderr).toBe('');
    expect(run.status).toBe(0);
    expect(run.stdout).toBe(`${output.code}\n`);
  }, 60_000);

  it('shows as the defaults what loadUserConfig() returns with no file', async () => {
    const shown = blocks.filter((b) => b.lang === 'text').flatMap((b) => b.code.split('\n')).filter((l) => l.startsWith('{"version":1,"contribute"'));
    expect(shown).toHaveLength(1);
    expect(JSON.parse(shown[0])).toEqual(DEFAULTS);
    expect((await fresh()).loadUserConfig()).toEqual(DEFAULTS);
  });
});

describe('project config, as the README states it', () => {
  const NAMES = ['.opena2a.yaml', '.opena2a.yml', '.opena2a.json', 'opena2a.config.json'];
  const content = (file: string): string =>
    file.endsWith('.json') ? JSON.stringify({ version: 1, project: { name: file } }) : `version: 1\nproject:\n  name: ${file}\n`;

  it('names the four files in the order they are tried', () => {
    const spans = spansOf(entry('loadProjectConfig').text).filter((s) => /opena2a.*\.(ya?ml|json)$/.test(s));
    expect(spans.slice(0, 4)).toEqual(NAMES);
  });

  it('returns the first of the four that qualifies and null when none does', async () => {
    const { loadProjectConfig } = await fresh();
    const dir = path.join(scratch, 'project');
    fs.mkdirSync(dir);
    expect(loadProjectConfig(dir)).toBeNull();
    for (const name of NAMES) fs.writeFileSync(path.join(dir, name), content(name));
    for (const name of NAMES) {
      expect(loadProjectConfig(dir)).toEqual({ version: 1, project: { name, type: 'unknown' } });
      fs.rmSync(path.join(dir, name));
    }
    expect(loadProjectConfig(dir)).toBeNull();
  });

  it('skips a file that is malformed, invalid or unreadable, and tries the next name', async () => {
    const { loadProjectConfig } = await fresh();
    const dir = path.join(scratch, 'project');
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, '.opena2a.json'), content('.opena2a.json'));
    const fallback = { version: 1, project: { name: '.opena2a.json', type: 'unknown' } };
    // "without a message": nothing goes to standard output or standard error.
    const said = [
      vi.spyOn(process.stdout, 'write').mockImplementation(() => true),
      vi.spyOn(process.stderr, 'write').mockImplementation(() => true),
      vi.spyOn(console, 'log').mockImplementation(() => undefined),
      vi.spyOn(console, 'warn').mockImplementation(() => undefined),
      vi.spyOn(console, 'error').mockImplementation(() => undefined),
    ];
    for (const bad of ['version: [1', 'version: 2\n', '', 'project:\n  type: spaceship\nversion: 1\n', 'version: 1\nscan: !!binary aGVsbG8=\n', 'version: 1\nx: !!js/function "function () {}"\n']) {
      fs.writeFileSync(path.join(dir, '.opena2a.yaml'), bad);
      expect(loadProjectConfig(dir), JSON.stringify(bad)).toEqual(fallback);
    }
    fs.rmSync(path.join(dir, '.opena2a.yaml'));
    fs.mkdirSync(path.join(dir, '.opena2a.yaml'));
    expect(loadProjectConfig(dir)).toEqual(fallback);
    // With no valid file left, the answer is null, not an error.
    fs.writeFileSync(path.join(dir, '.opena2a.json'), '{');
    expect(loadProjectConfig(dir)).toBeNull();
    for (const spy of said) expect(spy).not.toHaveBeenCalled();
  });

  it('looks in the given directory only, and in the working directory when none is given', async () => {
    const { loadProjectConfig } = await fresh();
    const parent = path.join(scratch, 'parent');
    const child = path.join(parent, 'child');
    fs.mkdirSync(child, { recursive: true });
    fs.writeFileSync(path.join(parent, '.opena2a.yml'), content('.opena2a.yml'));
    expect(loadProjectConfig(child)).toBeNull();
    vi.spyOn(process, 'cwd').mockReturnValue(parent);
    expect(loadProjectConfig()).toEqual({ version: 1, project: { name: '.opena2a.yml', type: 'unknown' } });
  });

  it('keeps a date-like YAML value a string, drops unknown keys and leaves an absent section absent', async () => {
    const { loadProjectConfig } = await fresh();
    const dir = path.join(scratch, 'project');
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, '.opena2a.yaml'), 'version: 1\nproject:\n  name: 2024-01-01\n  colour: red\nextra: true\n');
    expect(loadProjectConfig(dir)).toEqual({ version: 1, project: { name: '2024-01-01', type: 'unknown' } });
  });

  it('gives each section the defaults and the choices the projectConfigSchema entry states', async () => {
    const { projectConfigSchema } = await fresh();
    const text = entry('projectConfigSchema').text;
    const filled = projectConfigSchema.parse({ version: 1, project: {}, scan: {}, protect: {}, registry: {} });
    expect(projectConfigSchema.parse({ version: 1 })).toEqual({ version: 1 });
    const render = (value: unknown): string =>
      value === '' ? 'the empty string' : `\`${Array.isArray(value) ? `[${value.map((v) => JSON.stringify(v)).join(', ')}]` : JSON.stringify(value)}\``;
    let defaults = 0;
    for (const [name, body] of Object.entries(filled)) {
      if (name === 'version') continue;
      expect(text).toContain(`\`${name}\``);
      for (const [key, value] of Object.entries(body as Record<string, unknown>)) {
        defaults++;
        const stated = new RegExp(`\`${key}\` \\(([^)]*)\\)`).exec(text.slice(text.indexOf(`\`${name}\` has`)));
        expect(stated?.[1], `${name}.${key}`).toContain(`default ${render(value)}`);
      }
    }
    expect(defaults).toBe(7);
    // The page says nothing has a default but those seven.
    expect(text.match(/default /g)).toHaveLength(7);

    // "one of ...": each choice is accepted, and they are all the choices the source declares.
    const enums: string[][] = [];
    const walk = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && node.expression.getText() === 'z.enum' && ts.isArrayLiteralExpression(node.arguments[0])) {
        enums.push(node.arguments[0].elements.map((el) => (el as ts.StringLiteral).text));
      }
      ts.forEachChild(node, walk);
    };
    walk(parseSource(path.join(SRC_DIR, 'config.ts')));
    const stated = [...text.matchAll(/one of ((?:`"[^"]+"`(?:, )?)+)/g)].map((m) => spansOf(m[1]).map((s) => s.slice(1, -1)));
    expect(stated).toEqual(enums);
    for (const type of stated[0]) expect(projectConfigSchema.safeParse({ version: 1, project: { type } }).success).toBe(true);
    for (const backend of stated[1]) expect(projectConfigSchema.safeParse({ version: 1, protect: { backend } }).success).toBe(true);
    expect(projectConfigSchema.safeParse({ version: 1, project: { type: 'other' } }).success).toBe(false);

    // version is required and is the number 1; parse throws for anything else.
    for (const bad of [{}, { version: '1' }, { version: 2 }, null]) expect(() => projectConfigSchema.parse(bad)).toThrow();
  });
});

describe('user home and project store, as the README states them', () => {
  it('takes the user home from OPENA2A_HOME unless that is blank, and creates nothing', async () => {
    const { getUserConfigDir, getUserConfigPath, getProjectStoreDir } = await fresh();
    expect(getUserConfigDir()).toBe(userDir());
    vi.stubEnv('OPENA2A_HOME', '  \t ');
    expect(getUserConfigDir()).toBe(userDir());
    expect(getUserConfigPath()).toBe(configFile());

    vi.stubEnv('OPENA2A_HOME', `  ${path.join(scratch, 'elsewhere')} `);
    expect(getUserConfigDir()).toBe(path.join(scratch, 'elsewhere'));
    expect(getUserConfigPath()).toBe(path.join(scratch, 'elsewhere', 'config.json'));
    expect(getProjectStoreDir(scratch).startsWith(path.join(scratch, 'elsewhere', 'projects') + path.sep)).toBe(true);

    vi.stubEnv('OPENA2A_HOME', path.join('relative', 'home'));
    expect(getUserConfigDir()).toBe(path.resolve('relative', 'home'));

    expect(fs.readdirSync(scratch)).toEqual(['home']);
    expect(fs.readdirSync(home)).toEqual([]);
  });

  it('keys a project on the SHA-256 of its canonical path', async () => {
    const { getProjectStoreKey, getProjectStoreDir } = await fresh();
    const sha = (text: string): string => createHash('sha256').update(text).digest('hex').slice(0, 16);

    // The vector the README gives.
    const text = entry('getProjectStoreKey').text;
    const vector = /canonical path is `([^`]+)` has the key `([0-9a-f]{16})`/.exec(text);
    expect(vector, 'the sentence that gives a key').not.toBeNull();
    expect(sha(vector?.[1] ?? '')).toBe(vector?.[2]);
    if (POSIX && !fs.existsSync(vector?.[1] ?? '')) expect(getProjectStoreKey(vector?.[1] ?? '')).toBe(vector?.[2]);

    // Not on disk: the absolute form, also for a relative path.
    const absent = path.join(scratch, 'not', 'there');
    expect(getProjectStoreKey(absent)).toBe(sha(absent));
    expect(getProjectStoreKey(path.relative(process.cwd(), absent))).toBe(sha(absent));
    expect(getProjectStoreKey(absent)).toMatch(/^[0-9a-f]{16}$/);

    // On disk: a link has the key of what it points at.
    const real = path.join(scratch, 'real');
    fs.mkdirSync(real);
    expect(getProjectStoreKey(real)).toBe(sha(real));
    if (POSIX) {
      fs.symlinkSync(real, path.join(scratch, 'link'));
      expect(getProjectStoreKey(path.join(scratch, 'link'))).toBe(sha(real));
    }

    expect(getProjectStoreDir(real)).toBe(path.join(userDir(), 'projects', sha(real)));
    expect(fs.existsSync(userDir())).toBe(false);
  });
});

describe('loadUserConfig(), as the README states it', () => {
  it('returns the defaults for a file it cannot use, and writes nothing', async () => {
    const { loadUserConfig } = await fresh();
    expect(loadUserConfig()).toEqual(DEFAULTS);
    expect(fs.existsSync(userDir())).toBe(false);
    for (const unusable of ['{', '', 'null', '{"registry": {"url": 5}}', '{"registry": {"url": true}}', '{"registry": {"url": {}}}']) {
      putConfig(unusable);
      expect(loadUserConfig(), unusable).toEqual(DEFAULTS);
      expect(fs.readFileSync(configFile(), 'utf-8')).toBe(unusable);
    }
    fs.rmSync(configFile());
    fs.mkdirSync(configFile());
    expect(loadUserConfig()).toEqual(DEFAULTS);
    expect(filesUnder(home)).toEqual([]);
  });

  it('hands out the module\'s own default sections when the file is unusable, so a setter changes the defaults', async () => {
    const shared = await fresh();
    const a = shared.loadUserConfig();
    const b = shared.loadUserConfig();
    expect(a).not.toBe(b);
    for (const name of SECTIONS) expect(a[name], name).toBe(b[name]);

    // The case the README spells out.
    shared.setContributeEnabled(true);
    fs.rmSync(configFile());
    expect(shared.loadUserConfig().contribute.enabled).toBe(true);
    expect(shared.isContributeEnabled()).toBe(true);

    // A module loaded anew has the defaults again: it is in the process, not on disk.
    expect((await fresh()).loadUserConfig()).toEqual(DEFAULTS);
  });

  it('builds every section anew when the file is usable', async () => {
    const { loadUserConfig } = await fresh();
    putConfig({});
    const a = loadUserConfig();
    const b = loadUserConfig();
    expect(a).toEqual(DEFAULTS);
    for (const name of SECTIONS) expect(a[name], name).not.toBe(b[name]);
    expect(a.preferences.rememberedChoices).not.toBe(b.preferences.rememberedChoices);
    a.contribute.enabled = true;
    expect(loadUserConfig()).toEqual(DEFAULTS);
  });

  it('keeps top-level keys and section keys as the file has them, of whatever type', async () => {
    const { loadUserConfig } = await fresh();
    putConfig({
      version: 'two',
      extra: [1],
      contribute: { enabled: 'yes', more: 1 },
      registry: { url: '' },
      llm: { consentVersion: 7 },
      telemetry: { scanCount: '4' },
    });
    expect(loadUserConfig()).toEqual({
      version: 'two',
      extra: [1],
      contribute: { enabled: 'yes', consentedAt: null, consentVersion: '1.0', more: 1 },
      registry: { url: '' },
      llm: { enabled: false, consentedAt: null, consentVersion: 7 },
      preferences: { rememberedChoices: {} },
      telemetry: { scanCount: '4', contributePromptDismissedAt: null },
    });
    // A falsy registry.url of the wrong type is kept too; only a truthy one makes the file unusable.
    for (const url of [null, 0, false]) {
      putConfig({ version: 3, registry: { url } });
      expect(loadUserConfig()).toEqual({ ...DEFAULTS, version: 3, registry: { url } });
    }
  });

  it('gives a section of the wrong type its defaults, plus index keys for a string or a list', async () => {
    const { loadUserConfig } = await fresh();
    // A boolean, a number or null in place of a section: the section's defaults.
    for (const name of SECTIONS) {
      for (const wrong of [true, false, 5, 0, null]) {
        putConfig({ [name]: wrong });
        expect(loadUserConfig(), `${name}: ${String(wrong)}`).toEqual(DEFAULTS);
      }
      // A string or a list: the defaults plus one key per index.
      putConfig({ [name]: 'ab' });
      expect(loadUserConfig(), `${name}: "ab"`).toEqual({ ...DEFAULTS, [name]: { ...DEFAULTS[name], 0: 'a', 1: 'b' } });
      putConfig({ [name]: [7] });
      expect(loadUserConfig(), `${name}: [7]`).toEqual({ ...DEFAULTS, [name]: { ...DEFAULTS[name], 0: 7 } });
    }

    // The files the README gives as examples, each read from the page.
    const text = entry('loadUserConfig').text;
    const given = spansOf(text).filter((s) => s.startsWith('{'));
    expect(given).toEqual(['{"registry": {"url": 5}}', '{"llm": true}', '{"telemetry": 5}']);
    expect(text).toContain('A section the file gives as a boolean, a number or `null` (`{"llm": true}`, `{"telemetry": 5}`) comes back as the section\'s defaults');
    for (const file of given) {
      putConfig(file);
      expect(loadUserConfig(), file).toEqual(DEFAULTS);
    }
  });

  it('merges preferences.rememberedChoices one level down', async () => {
    const { loadUserConfig } = await fresh();
    putConfig({ preferences: { rememberedChoices: { a: true, b: 'no' }, other: 1 } });
    expect(loadUserConfig().preferences).toEqual({ rememberedChoices: { a: true, b: 'no' }, other: 1 });
    for (const wrong of [3, true, null]) {
      putConfig({ preferences: { rememberedChoices: wrong } });
      expect(loadUserConfig(), String(wrong)).toEqual(DEFAULTS);
    }
    putConfig({ preferences: { rememberedChoices: 'ab' } });
    expect(loadUserConfig().preferences).toEqual({ rememberedChoices: { 0: 'a', 1: 'b' } });
    putConfig({ preferences: { rememberedChoices: [true] } });
    expect(loadUserConfig().preferences).toEqual({ rememberedChoices: { 0: true } });
  });

  it('treats a file whose JSON is not an object as the README says', async () => {
    const { loadUserConfig } = await fresh();
    for (const file of ['5', '0', 'true', 'false', '""']) {
      putConfig(file);
      const loaded = loadUserConfig();
      expect(loaded, file).toEqual(DEFAULTS);
      // Equal to the defaults, and built by the merge: the sections are new objects.
      expect(loaded.llm).not.toBe(loadUserConfig().llm);
    }
    putConfig('"ab"');
    expect(loadUserConfig()).toEqual({ ...DEFAULTS, 0: 'a', 1: 'b' });
    putConfig('[7]');
    expect(loadUserConfig()).toEqual({ ...DEFAULTS, 0: 7 });
  });

  it('migrates a registry URL on one of the four old hosts, rewrites the file and says so on standard error', async () => {
    const internals = await import('../../../shared/src/user-config.js');
    const text = entry('loadUserConfig').text;
    const urls = spansOf(text).filter((s) => /^https?:\/\//.test(s));
    expect(urls.slice(0, -1)).toEqual([...internals.STALE_REGISTRY_HOSTS]);
    expect(urls.at(-1)).toBe(internals.CANONICAL_REGISTRY_URL);
    const canonical = urls.at(-1);
    const line = spansOf(text).find((s) => s.startsWith('opena2a: migrated'));
    expect(line).toBe(`opena2a: migrated stale registry URL to ${canonical}`);

    const { loadUserConfig } = await fresh();
    const written: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: string | Uint8Array) => {
      written.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);

    for (const host of urls.slice(0, -1)) {
      for (const url of [host, `${host}///`, `  ${host.toUpperCase()}/api/v1/trust  `]) {
        written.length = 0;
        putConfig({ registry: { url }, extra: 1, llm: { enabled: true } });
        const migrated = { ...DEFAULTS, extra: 1, llm: { ...DEFAULTS.llm, enabled: true }, registry: { url: canonical } };
        expect(loadUserConfig(), url).toEqual(migrated);
        expect(written).toEqual([`${line}\n`]);
        // The whole merged config is in the file now, in saveUserConfig()'s format.
        expect(fs.readFileSync(configFile(), 'utf-8')).toBe(JSON.stringify(migrated, null, 2) + '\n');
        // The next load has nothing to migrate.
        expect(loadUserConfig()).toEqual(migrated);
        expect(written).toHaveLength(1);
      }
    }

    // Not one of the four: left alone, file and all.
    for (const url of ['https://not-registry.opena2a.org', 'https://registry.opena2a.org.example', canonical, 'https://api.opena2a.orgx/v1']) {
      written.length = 0;
      const file = JSON.stringify({ registry: { url } });
      putConfig(file);
      expect(loadUserConfig().registry.url).toBe(url);
      expect(fs.readFileSync(configFile(), 'utf-8')).toBe(file);
      expect(written).toEqual([]);
    }
  });

  it.runIf(MODES_BIND)('ignores a migration it cannot write, returns the new URL and migrates again on the next load', async () => {
    const { loadUserConfig } = await fresh();
    const written: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: string | Uint8Array) => {
      written.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    const file = JSON.stringify({ registry: { url: 'https://registry.opena2a.org' } });
    putConfig(file);
    fs.chmodSync(configFile(), 0o400);
    expect(loadUserConfig().registry.url).toBe('https://api.oa2a.org');
    expect(loadUserConfig().registry.url).toBe('https://api.oa2a.org');
    expect(written).toHaveLength(2);
    expect(fs.readFileSync(configFile(), 'utf-8')).toBe(file);
  });

  it('returns the new URL when standard error cannot be written either', async () => {
    const { loadUserConfig } = await fresh();
    vi.spyOn(process.stderr, 'write').mockImplementation(() => {
      throw new Error('closed');
    });
    putConfig({ registry: { url: 'http://api.opena2a.org/x' } });
    expect(loadUserConfig().registry.url).toBe('https://api.oa2a.org');
  });
});

describe('saving the user config, as the README states it', () => {
  it('writes what it is given, unchecked, as indented JSON with a newline', async () => {
    const { saveUserConfig } = await fresh();
    const odd = { anything: ['at', 'all'], version: 9 };
    saveUserConfig(odd as never);
    expect(fs.readFileSync(configFile(), 'utf-8')).toBe(JSON.stringify(odd, null, 2) + '\n');
    expect(filesUnder(home)).toEqual([path.join('.opena2a', 'config.json')]);
  });

  it('creates the directory with its parents, and follows OPENA2A_HOME', async () => {
    const { saveUserConfig } = await fresh();
    const deep = path.join(scratch, 'a', 'b', 'c');
    vi.stubEnv('OPENA2A_HOME', deep);
    saveUserConfig(DEFAULTS as never);
    expect(readJson(path.join(deep, 'config.json'))).toEqual(DEFAULTS);
    expect(fs.existsSync(userDir())).toBe(false);
    if (POSIX) {
      // 0o700 and 0o600 are asked for: whatever the umask, group and others get nothing.
      expect(mode(deep) & 0o077).toBe(0);
      expect(mode(path.join(deep, 'config.json')) & 0o177).toBe(0);
    }
  });

  it.runIf(POSIX)('leaves the mode of a directory and a file that are already there', async () => {
    const { saveUserConfig } = await fresh();
    putConfig('{}');
    fs.chmodSync(userDir(), 0o755);
    fs.chmodSync(configFile(), 0o644);
    saveUserConfig(DEFAULTS as never);
    expect(mode(userDir())).toBe(0o755);
    expect(mode(configFile())).toBe(0o644);
    expect(readJson(configFile())).toEqual(DEFAULTS);
  });

  it('throws when the directory or the file cannot be written, and so does every setter', async () => {
    const shared = await fresh();
    // The user home is under a regular file: the directory cannot be made.
    fs.writeFileSync(path.join(scratch, 'file'), '');
    vi.stubEnv('OPENA2A_HOME', path.join(scratch, 'file', 'home'));
    expect(() => shared.saveUserConfig(DEFAULTS as never)).toThrow(/ENOTDIR|ENOENT|EEXIST/);
    // The config path is a directory: the file cannot be written.
    vi.stubEnv('OPENA2A_HOME', '');
    fs.mkdirSync(configFile(), { recursive: true });
    expect(() => shared.saveUserConfig(DEFAULTS as never)).toThrow(/EISDIR|EPERM|EACCES/);

    const setters: Array<[string, () => unknown]> = [
      ['setContributeEnabled', () => shared.setContributeEnabled(true)],
      ['setLlmEnabled', () => shared.setLlmEnabled(true)],
      ['setRememberedChoice', () => shared.setRememberedChoice('x', true)],
      ['incrementScanCount', () => shared.incrementScanCount()],
      ['dismissContributePrompt', () => shared.dismissContributePrompt()],
    ];
    // The closing paragraph of the section names these five, and they are all that save.
    const paragraph = /Every function above that saves \(([^)]*(?:\(\)[^)]*)*)\) goes through/.exec(README);
    expect(spansOf(paragraph?.[1] ?? '').map((s) => s.replace('()', '')).sort()).toEqual(setters.map(([name]) => name).sort());
    for (const [name, call] of setters) expect(call, name).toThrow(/EISDIR|EPERM|EACCES/);
  });

  it('replaces a file the load could not use with the defaults and the one change', async () => {
    const shared = await fresh();
    putConfig('not json, and something the user may have wanted');
    shared.setRememberedChoice('action', false);
    expect(readJson(configFile())).toEqual({ ...DEFAULTS, preferences: { rememberedChoices: { action: false } } });
  });
});

describe('the getters and setters of the user config, as the README states them', () => {
  it('sets and clears contribute consent, and keeps the rest of the file', async () => {
    const { isContributeEnabled, setContributeEnabled, loadUserConfig } = await fresh();
    putConfig({ extra: 1, contribute: { consentVersion: '2.0' }, llm: { enabled: true } });
    expect(isContributeEnabled()).toBe(false);
    const before = Date.now();
    setContributeEnabled(true);
    const on = loadUserConfig();
    expect(isContributeEnabled()).toBe(true);
    expect(on.contribute.consentedAt).toMatch(ISO);
    expect(Date.parse(on.contribute.consentedAt ?? '')).toBeGreaterThanOrEqual(before);
    expect(Date.parse(on.contribute.consentedAt ?? '')).toBeLessThanOrEqual(Date.now());
    expect(readJson(configFile())).toEqual({
      ...DEFAULTS,
      extra: 1,
      contribute: { enabled: true, consentedAt: on.contribute.consentedAt, consentVersion: '2.0' },
      llm: { ...DEFAULTS.llm, enabled: true },
    });
    setContributeEnabled(false);
    expect(isContributeEnabled()).toBe(false);
    expect(loadUserConfig().contribute).toEqual({ enabled: false, consentedAt: null, consentVersion: '2.0' });
  });

  it('does the same for llm', async () => {
    const { isLlmEnabled, setLlmEnabled, loadUserConfig } = await fresh();
    putConfig({});
    expect(isLlmEnabled()).toBe(false);
    setLlmEnabled(true);
    expect(isLlmEnabled()).toBe(true);
    expect(loadUserConfig().llm.consentedAt).toMatch(ISO);
    expect(loadUserConfig().contribute).toEqual(DEFAULTS.contribute);
    setLlmEnabled(false);
    expect(loadUserConfig().llm).toEqual(DEFAULTS.llm);
  });

  it('returns from a getter what the file holds, whatever its type', async () => {
    const { isContributeEnabled, isLlmEnabled, getScanCount } = await fresh();
    putConfig({ contribute: { enabled: 'yes' }, llm: { enabled: 1 }, telemetry: { scanCount: '4' } });
    expect(isContributeEnabled()).toBe('yes');
    expect(isLlmEnabled()).toBe(1);
    expect(getScanCount()).toBe('4');
  });

  it('remembers a choice by action id, with the two oddities of a plain property read', async () => {
    const { getRememberedChoice, setRememberedChoice } = await fresh();
    putConfig({});
    expect(getRememberedChoice('action')).toBeUndefined();
    setRememberedChoice('action', true);
    setRememberedChoice('other', false);
    expect(getRememberedChoice('action')).toBe(true);
    expect(getRememberedChoice('other')).toBe(false);
    expect(readJson(configFile())).toEqual({ ...DEFAULTS, preferences: { rememberedChoices: { action: true, other: false } } });

    // The inherited names the README gives are read from the page.
    const text = entry('getRememberedChoice').text;
    const inherited = /\(((?:`\w+`(?:, )?)+)\) returns that inherited value/.exec(text);
    expect(spansOf(inherited?.[1] ?? '')).toEqual(['toString', 'constructor']);
    for (const name of spansOf(inherited?.[1] ?? '')) {
      expect(getRememberedChoice(name), name).toBe(({} as Record<string, unknown>)[name]);
      expect(getRememberedChoice(name), name).not.toBeUndefined();
    }

    expect(entry('setRememberedChoice').text).toContain('An `actionId` of `__proto__` stores nothing.');
    setRememberedChoice('__proto__', true);
    expect(readJson(configFile())).toEqual({ ...DEFAULTS, preferences: { rememberedChoices: { action: true, other: false } } });
  });

  it('counts scans with +, from 0 when the count is missing or null', async () => {
    const { incrementScanCount, getScanCount } = await fresh();
    putConfig({});
    expect(getScanCount()).toBe(0);
    expect(incrementScanCount()).toBe(1);
    expect(incrementScanCount()).toBe(2);
    expect(getScanCount()).toBe(2);
    expect(readJson(configFile())).toEqual({ ...DEFAULTS, telemetry: { ...DEFAULTS.telemetry, scanCount: 2 } });

    putConfig({ telemetry: { scanCount: null } });
    expect(getScanCount()).toBe(0);
    expect(incrementScanCount()).toBe(1);

    putConfig({ telemetry: { scanCount: '7' } });
    expect(incrementScanCount()).toBe('71');
    expect(getScanCount()).toBe('71');
  });

  it('prompts when contribution is off, three scans are counted and no dismissal is recent', async () => {
    const { shouldPromptContribute, dismissContributePrompt, loadUserConfig } = await fresh();
    const text = entry('shouldPromptContribute').text;
    expect(text).toContain('is not below 3');
    expect(text).toContain('30 days (of 24 hours) or more in the past');
    const DAY = 24 * 60 * 60 * 1000;
    const ago = (days: number): string => new Date(Date.now() - days * DAY).toISOString();
    const cases: Array<[boolean, unknown]> = [
      [false, {}],
      [false, { telemetry: { scanCount: 2 } }],
      [false, { telemetry: { scanCount: null } }],
      [true, { telemetry: { scanCount: 3 } }],
      [true, { telemetry: { scanCount: 400 } }],
      [false, { telemetry: { scanCount: 3 }, contribute: { enabled: true } }],
      [false, { telemetry: { scanCount: 3 }, contribute: { enabled: 'yes' } }],
      [true, { telemetry: { scanCount: 3 }, contribute: { enabled: 0 } }],
      [false, { telemetry: { scanCount: 3, contributePromptDismissedAt: ago(0) } }],
      [false, { telemetry: { scanCount: 3, contributePromptDismissedAt: ago(29) } }],
      [true, { telemetry: { scanCount: 3, contributePromptDismissedAt: ago(31) } }],
      [true, { telemetry: { scanCount: 3, contributePromptDismissedAt: ago(4000) } }],
      [false, { telemetry: { scanCount: 3, contributePromptDismissedAt: ago(-5) } }],
      [true, { telemetry: { scanCount: 3, contributePromptDismissedAt: 'not a date' } }],
      [true, { telemetry: { scanCount: 3, contributePromptDismissedAt: '' } }],
      [true, { telemetry: { scanCount: 3, contributePromptDismissedAt: null } }],
      [false, { telemetry: { scanCount: 2, contributePromptDismissedAt: ago(31) } }],
    ];
    for (const [expected, file] of cases) {
      putConfig(file);
      expect(shouldPromptContribute(), JSON.stringify(file)).toBe(expected);
    }

    putConfig({ telemetry: { scanCount: 5 } });
    const before = Date.now();
    dismissContributePrompt();
    const at = loadUserConfig().telemetry.contributePromptDismissedAt;
    expect(at).toMatch(ISO);
    expect(Date.parse(at ?? '')).toBeGreaterThanOrEqual(before);
    expect(readJson(configFile())).toEqual({ ...DEFAULTS, telemetry: { scanCount: 5, contributePromptDismissedAt: at } });
    expect(shouldPromptContribute()).toBe(false);
  });
});

describe('scan history, as the README states it', () => {
  it('returns a new empty history when the file is missing or is not JSON, and writes nothing', async () => {
    const { loadScanHistory, getLastScan, getRecentScans } = await fresh();
    const empty = { version: 1, entries: [] };
    expect(loadScanHistory()).toEqual(empty);
    expect(loadScanHistory()).not.toBe(loadScanHistory());
    expect(loadScanHistory().entries).not.toBe(loadScanHistory().entries);
    expect(getLastScan()).toBeNull();
    expect(getRecentScans()).toEqual([]);
    expect(fs.existsSync(userDir())).toBe(false);
    putHistory('{ not json');
    expect(loadScanHistory()).toEqual(empty);
    expect(fs.readFileSync(historyFile(), 'utf-8')).toBe('{ not json');
  });

  it('returns the content of the file unchecked', async () => {
    const { loadScanHistory } = await fresh();
    for (const content of [{ version: 4, entries: 'none', more: true }, [1, 2], 'text', 7, null]) {
      putHistory(JSON.stringify(content));
      expect(loadScanHistory()).toEqual(content);
    }
  });

  it('is in ~/.opena2a whatever OPENA2A_HOME says', async () => {
    const { appendScanEntry, loadScanHistory, getLastScan } = await fresh();
    const elsewhere = path.join(scratch, 'elsewhere');
    vi.stubEnv('OPENA2A_HOME', elsewhere);
    appendScanEntry(scanEntry('one'));
    expect(fs.existsSync(elsewhere)).toBe(false);
    expect(filesUnder(home)).toEqual([path.join('.opena2a', 'history.json')]);
    expect(loadScanHistory()).toEqual({ version: 1, entries: [scanEntry('one')] });
    expect(getLastScan()).toEqual(scanEntry('one'));
    expect(fs.readFileSync(historyFile(), 'utf-8')).toBe(JSON.stringify({ version: 1, entries: [scanEntry('one')] }, null, 2) + '\n');
    if (POSIX) {
      expect(mode(userDir()) & 0o077).toBe(0);
      expect(mode(historyFile()) & 0o177).toBe(0);
    }
  });

  it('adds an entry as given and keeps the last 100', async () => {
    const { appendScanEntry, loadScanHistory, getLastScan, getRecentScans } = await fresh();
    expect(entry('appendScanEntry').text).toContain('keeps only the last 100 entries');
    // As given: nothing is filled in and nothing is taken out.
    const bare = { target: 'bare', note: 'kept' };
    appendScanEntry(bare as never);
    expect(loadScanHistory().entries).toEqual([bare]);

    putHistory({ version: 1, entries: Array.from({ length: 99 }, (_, i) => scanEntry(`t${i}`)) });
    appendScanEntry(scanEntry('t99'));
    expect(loadScanHistory().entries).toHaveLength(100);
    expect(loadScanHistory().entries[0].target).toBe('t0');
    appendScanEntry(scanEntry('t100'));
    const { entries } = loadScanHistory();
    expect(entries).toHaveLength(100);
    expect(entries[0].target).toBe('t1');
    expect(getLastScan()?.target).toBe('t100');

    // A longer file is cut to its last 100 by the next append.
    putHistory({ version: 1, entries: Array.from({ length: 150 }, (_, i) => scanEntry(`t${i}`)) });
    appendScanEntry(scanEntry('t150'));
    expect(loadScanHistory().entries.map((e) => e.target)).toEqual(Array.from({ length: 100 }, (_, i) => `t${i + 51}`));

    // getRecentScans(count?) is entries.slice(-count), 10 by default.
    const text = entry('getRecentScans').text;
    expect(text).toContain('with `count` 10 when it is left out');
    expect(text).toContain('A `count` of 0 returns every entry, not none.');
    const targets = (list: Array<{ target: string }>): string[] => list.map((e) => e.target);
    const all = targets(loadScanHistory().entries);
    expect(targets(getRecentScans())).toEqual(all.slice(-10));
    expect(targets(getRecentScans(1))).toEqual(['t150']);
    expect(targets(getRecentScans(3))).toEqual(['t148', 't149', 't150']);
    expect(targets(getRecentScans(100))).toEqual(all);
    expect(targets(getRecentScans(5000))).toEqual(all);
    expect(targets(getRecentScans(0))).toEqual(all);
  });

  it.runIf(POSIX)('leaves the mode of a directory and a file that are already there', async () => {
    const { appendScanEntry } = await fresh();
    putHistory({ version: 1, entries: [] });
    fs.chmodSync(userDir(), 0o755);
    fs.chmodSync(historyFile(), 0o644);
    appendScanEntry(scanEntry('one'));
    expect(mode(userDir())).toBe(0o755);
    expect(mode(historyFile())).toBe(0o644);
  });

  it('throws a TypeError from the three functions when the file is null or an object with no entries', async () => {
    const { appendScanEntry, getLastScan, getRecentScans } = await fresh();
    const paragraph = /`appendScanEntry\(\)`, `getLastScan\(\)` and `getRecentScans\(\)` take `entries` to be a list\. When the history file holds the JSON `null` or a JSON object with no `entries` key \(`\{\}`\), each of the three throws a `TypeError`\./;
    expect(README).toMatch(paragraph);
    for (const content of ['null', '{}', '{"version": 1}']) {
      putHistory(content);
      expect(() => appendScanEntry(scanEntry('x')), content).toThrow(TypeError);
      expect(() => getLastScan(), content).toThrow(TypeError);
      expect(() => getRecentScans(), content).toThrow(TypeError);
      expect(fs.readFileSync(historyFile(), 'utf-8')).toBe(content);
    }
  });

  it('throws when the history cannot be written', async () => {
    const { appendScanEntry } = await fresh();
    fs.writeFileSync(userDir(), 'a file where the directory should be');
    expect(() => appendScanEntry(scanEntry('x'))).toThrow(/ENOTDIR|ENOENT|EEXIST/);
  });
});

describe('what the package writes, as the README states it', () => {
  it('writes config.json and history.json and nothing else', async () => {
    expect(README).toContain('The only files it writes are `config.json` in the user home and `~/.opena2a/history.json`, with the directory that holds each.');
    const shared = await fresh();
    const project = path.join(scratch, 'project');
    fs.mkdirSync(project);
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    shared.loadProjectConfig(project);
    shared.getProjectStoreDir(project);
    shared.getProjectStoreKey(project);
    shared.loadUserConfig();
    shared.loadScanHistory();
    shared.getLastScan();
    shared.getRecentScans();
    shared.getScanCount();
    shared.isContributeEnabled();
    shared.isLlmEnabled();
    shared.shouldPromptContribute();
    shared.getRememberedChoice('x');
    expect(filesUnder(scratch)).toEqual([]);

    shared.saveUserConfig({ ...DEFAULTS, registry: { url: 'https://registry.opena2a.org' } } as never);
    shared.loadUserConfig();
    shared.setContributeEnabled(true);
    shared.setLlmEnabled(true);
    shared.setRememberedChoice('x', true);
    shared.incrementScanCount();
    shared.dismissContributePrompt();
    shared.appendScanEntry(scanEntry('x'));
    expect(filesUnder(scratch)).toEqual([path.join('home', '.opena2a', 'config.json'), path.join('home', '.opena2a', 'history.json')]);
  });

  it('declares the adapter types and uses them nowhere', () => {
    expect(README).toContain('These four are type declarations only; no function of this package takes or returns them.');
    const types = parseSource(path.join(SRC_DIR, 'types.ts'));
    expect(types.statements.every((s) => ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s))).toBe(true);
    const four = entriesOf(README)
      .map((e) => e.name)
      .filter((name) => types.statements.some((s) => (ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s)) && s.name.text === name));
    expect(four.sort()).toEqual(['AdapterOptions', 'AdapterResult', 'AdapterType', 'Finding']);
    for (const file of SOURCE_FILES) {
      if (file === ENTRY || path.basename(file) === 'types.ts') continue;
      expect(fs.readFileSync(file, 'utf-8'), path.basename(file)).not.toMatch(/types\.js|Adapter|Finding\b/);
    }
  });
});

describe('the checks above fail when they should', () => {
  const dropEntry = (name: string): string =>
    README.split('\n')
      .filter((l) => !l.startsWith(`- \`${name}`))
      .join('\n');

  it('reports an export whose entry is removed, for every export', () => {
    for (const { name } of EXPORTS) {
      // An entry is one line, or one line and its indented lines; without its first line it is no entry.
      expect(exportProblems(dropEntry(name)).missing, name).toEqual([name]);
    }
  });

  it('reports an export whose name is removed from its entry, or whose entry explains nothing', () => {
    expect(exportProblems(README.replace('- `getLastScan()` --', '- The last scan --')).missing).toEqual(['getLastScan']);
    expect(exportProblems(README.replace(/^- `ScanHistory` -- .*$/m, '- `ScanHistory`')).missing).toEqual(['ScanHistory']);
  });

  it('reports an entry that is no export', () => {
    const page = README.replace('- `getLastScan()` --', '- `ghostExport()` -- is not in the package at all.\n- `getLastScan()` --');
    expect(exportProblems(page)).toEqual({ missing: [], unknown: ['ghostExport'] });
    // A name the source declares but the entry point does not export is no export either.
    const internal = README.replace('- `getLastScan()` --', '- `findProjectRoot()` -- walks up to the project root.\n- `getLastScan()` --');
    expect(exportProblems(internal).unknown).toEqual(['findProjectRoot']);
    expect(vocabularyProblems(internal).join('\n')).toContain('findProjectRoot: declared in the source but not exported');
  });

  it('reports a false name in a code span outside the reference', () => {
    const at = '## Usage\n';
    const withText = (text: string): string[] => vocabularyProblems(README.replace(at, `${at}\n${text}\n`));
    expect(withText('Plain words and `loadUserConfig()` are fine.')).toEqual([]);
    expect(withText('Call `resetUserConfig()` first.')).toHaveLength(1);
    expect(withText('See the `GhostConfig` type.')).toHaveLength(1);
    expect(withText('Set `telemetry.uploadUrl` to send it.')).toHaveLength(1);
    expect(withText('The backend may be `"vault"`.')).toHaveLength(1);
    expect(withText('`UserConfig()` is a type, not a function.')).toHaveLength(1);
    expect(withText('The list is in `STALE_REGISTRY_HOSTS`.').length).toBeGreaterThan(0);
    expect(withText('It is a ContributeConfig.')).toHaveLength(1);
  });

  it('reports an import of something the package does not export', () => {
    const md = ['```ts', `import { loadUserConfig, ghost, type UserConfig } from '${PACKAGE_NAME}';`, "import { z } from 'zod';", '```'].join('\n');
    expect(importedNames(md, PACKAGE_NAME).map((i) => i.name)).toEqual(['loadUserConfig', 'ghost', 'UserConfig']);
  });

  it('reports code that does not compile against the source', () => {
    const md = ['```ts', `import { getRecentScans } from '${PACKAGE_NAME}';`, "getRecentScans('ten');", '```'].join('\n');
    const errors = compileBlocks(md);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/^README\.md:3: .*string.*number/);
  }, 120_000);

  it('reports links that do not resolve and leaves external ones alone', () => {
    const page = '# t\n\n## One\n\n[ok](#one) [bad](#nowhere) [missing](./no-such-file.md) [site](https://example.com)\n';
    expect(brokenLinks(page, README_PATH)).toEqual(['#nowhere: no heading with that anchor', './no-such-file.md: no such file in the repository']);
  });

  it('reads type-only and value exports, fields and unions from the source', () => {
    expect(EXPORTS).toHaveLength(33);
    expect(VALUE_EXPORTS.has('loadUserConfig')).toBe(true);
    expect(VALUE_EXPORTS.has('UserConfig')).toBe(false);
    expect(EXPORT_NAMES.has('UserConfig')).toBe(true);
    expect(INTERNAL_NAMES).toContain('findProjectRoot');
    expect(INTERNAL_NAMES).toContain('ContributeConfig');
    expect(SOURCE.interfaces.get('AdapterResult')).toEqual(['exitCode', 'stdout?', 'stderr?', 'findings?']);
    expect(SOURCE.unions.get('AdapterType')).toEqual(['docker', 'import', 'python', 'spawn']);
    expect(unionsStated('`"b" | "a"`, and `"a"` alone')).toEqual([['a', 'b']]);
  });
});
