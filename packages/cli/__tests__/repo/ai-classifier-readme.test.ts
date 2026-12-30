/**
 * packages/ai-classifier/README.md is the npm page of @opena2a/ai-classifier.
 * This suite fails when the page and the package drift apart. It lives in
 * this folder because the tests of the repository's documents live here,
 * whichever package a document describes (check-core-readme.test.ts,
 * security-policy-doc.test.ts and the others beside it).
 *
 * 1. Manifest: the title is the package name; the install line is there, and
 *    is `npm install <name>`, only when package.json does not mark the
 *    package private; the Node.js requirement and the licence are the ones
 *    package.json states.
 * 2. Exports: every export of the entry point has an entry under "Reference"
 *    that says what it is for, and every entry is an export.
 * 3. Vocabulary: every inline code span is something the package holds: an
 *    export, a field of the input or of the result, a quoted string that is a
 *    string literal of the source, an input written as JSON, the package
 *    name, or a path that exists. A span of any other shape fails, so the
 *    page cannot name an export, a label or an option the code does not have.
 * 4. Behaviour: the tables of fields, tiers and examples say what the source
 *    declares and what classify(), tierLabel(), isAiTrustScope() and
 *    isHmaRoute() return when they are called here.
 * 5. Examples: every `ts` code block compiles under strict TypeScript against
 *    the package's source.
 * 6. Network and files: the source reaches only its own modules and compiles
 *    with the ES2022 library alone (no DOM, no Node.js types), so it cannot
 *    name fetch, require, process or a Node.js module. It also has no dynamic
 *    import() and does not name globalThis, eval or Function, the ways around
 *    that. Code written to hide an I/O call from a type checker is outside
 *    what this proves.
 * 7. Links: every relative link is a file inside the repository, and every
 *    `#anchor` a heading of the page.
 * 8. URLs and environment variables: every one the page names, in prose, in a
 *    link or in a code block, is a string literal of the source.
 *
 * How the source is read: with the TypeScript type checker, so every form of
 * export (`export { a } from`, `export *`, `export const`) counts, and with
 * the package's source imported and called. Nothing is read from dist/ and
 * nothing is fetched.
 *
 * How paths are checked: a link or a path is resolved with realpath and must
 * land inside the repository, so a symbolic link that leaves the tree fails.
 * A target is only tested for existence; the one Markdown file this suite
 * reads is the README itself, which is why an anchor into another file is
 * refused rather than looked up.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import * as classifier from '../../../ai-classifier/src/index.js';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = fs.realpathSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..'));
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'ai-classifier');
const SRC_DIR = path.join(PKG_DIR, 'src');
const ENTRY = path.join(SRC_DIR, 'index.ts');
const README_PATH = path.join(PKG_DIR, 'README.md');

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// ---------------------------------------------------------------------------
// package.json

interface Manifest {
  name: string;
  main: string;
  types: string;
  license: string;
  moduleType: string;
  isPrivate: boolean;
  /** `engines.node`, when package.json states one. */
  nodeRange: string | undefined;
  dependencies: string[];
}

/** package.json with every field this suite uses checked, not assumed. */
function readManifest(file: string): Manifest {
  const raw: unknown = JSON.parse(fs.readFileSync(file, 'utf-8'));
  if (!isRecord(raw)) throw new Error(`${file}: not a JSON object`);
  const text = (key: string): string => {
    const value = raw[key];
    if (typeof value !== 'string' || !value) throw new Error(`${file}: "${key}" is not a non-empty string`);
    return value;
  };
  const node = isRecord(raw.engines) ? raw.engines.node : undefined;
  return {
    name: text('name'),
    main: text('main'),
    types: text('types'),
    license: text('license'),
    moduleType: text('type'),
    isPrivate: raw.private === true,
    nodeRange: typeof node === 'string' ? node : undefined,
    dependencies: isRecord(raw.dependencies) ? Object.keys(raw.dependencies) : [],
  };
}

// ---------------------------------------------------------------------------
// Markdown. The patterns below match within one line and have no nested
// repetition, so their cost grows with the length of the line and no faster.

interface CodeBlock {
  /** 1-based line of the opening fence. */
  line: number;
  lang: string;
  code: string;
}

interface Page {
  /** The text with every fenced code block removed. */
  prose: string;
  blocks: CodeBlock[];
}

function parseMarkdown(markdown: string): Page {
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

function heading(line: string): { level: number; title: string } | undefined {
  const match = /^(#{1,6})[ \t]+(\S.*)$/.exec(line);
  return match ? { level: match[1].length, title: match[2].trim() } : undefined;
}

/** The prose under the heading `title`, down to the next heading of its level or higher. */
function section(prose: string, title: string): string {
  let level = 0;
  let body: string[] | undefined;
  for (const line of prose.split('\n')) {
    const found = heading(line);
    if (body) {
      if (found && found.level <= level) break;
      body.push(line);
    } else if (found && found.title === title) {
      level = found.level;
      body = [];
    }
  }
  if (!body) throw new Error(`the page has no "${title}" heading`);
  return body.join('\n');
}

/** Every inline code span of the prose. */
function codeSpans(prose: string): string[] {
  return [...prose.matchAll(/`([^`\n]+)`/g)].map((match) => match[1]);
}

/** The inside of a cell that is exactly one code span. */
function spanOf(cell: string): string | undefined {
  return /^`([^`]+)`$/.exec(cell)?.[1];
}

/** The string a span such as `"native"` quotes. */
function quoted(span: string | undefined): string | undefined {
  return span !== undefined && /^"[^"\\]*"$/.test(span) ? span.slice(1, -1) : undefined;
}

/**
 * The rows of the table in `text`, without its header. A cell cannot hold a
 * `|`: a row with more or fewer cells than the header throws.
 */
function tableRows(text: string): string[][] {
  const rows = text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.startsWith('|') && line.endsWith('|'))
    .map((line) => line.slice(1, -1).split('|').map((cell) => cell.trim()));
  const [header, ...rest] = rows;
  if (!header) throw new Error('no table here');
  for (const row of rest) {
    if (row.length !== header.length) throw new Error(`a row of ${row.length} cells under a header of ${header.length}`);
  }
  return rest.filter((row) => !row.every((cell) => /^:?-+:?$/.test(cell)));
}

/** The list items that open with a code span, as [name, the words after it]. */
function referenceEntries(text: string): [string, string][] {
  const entries: [string, string][] = [];
  for (const line of text.split('\n')) {
    const match = /^[-*] `([^`]+)`(.*)$/.exec(line);
    if (match) entries.push([match[1], match[2].replace(/^[\s:—–-]+/, '').trim()]);
  }
  return entries;
}

/** What is wrong with the reference entries of `text`, given the names the entry point exports. */
function referenceProblems(text: string, exported: ReadonlySet<string>): string[] {
  const entries = referenceEntries(text);
  const names = entries.map(([name]) => name);
  return [
    ...[...exported].filter((name) => !names.includes(name)).map((name) => `${name}: exported, with no entry`),
    ...names.filter((name) => !exported.has(name)).map((name) => `${name}: an entry, and not exported`),
    ...names.filter((name, i) => names.indexOf(name) !== i).map((name) => `${name}: more than one entry`),
    ...entries.filter(([, words]) => words.split(/\s+/).length < 3).map(([name]) => `${name}: not explained`),
  ];
}

/** Every package-manager install command of the page, in a code block or a code span. */
function installLines(page: Page): string[] {
  const candidates = [...page.blocks.flatMap((block) => block.code.split('\n')), ...codeSpans(page.prose)];
  return candidates.map((line) => line.trim()).filter((line) => /^(npm|pnpm|yarn|bun)\s+(install|i|add)\b/.test(line));
}

/** GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens. */
function slug(title: string): string {
  return title
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

/**
 * Why `target`, read from the folder `fromDir`, is not a file or folder of the
 * repository. `root` is the repository, already resolved with realpath.
 */
function pathProblem(target: string, fromDir: string, root: string = REPO_ROOT): string | undefined {
  let real: string;
  try {
    // realpath follows symbolic links, so the test below is on where the path really leads.
    real = fs.realpathSync(path.resolve(fromDir, target));
  } catch {
    return 'does not exist';
  }
  const fromRoot = path.relative(root, real);
  const outside = fromRoot === '..' || fromRoot.startsWith('..' + path.sep) || path.isAbsolute(fromRoot);
  return outside ? 'leads outside the repository' : undefined;
}

/** The relative links of the page that do not resolve, as `target: reason`. */
function linkProblems(page: Page, fromDir: string): string[] {
  const prose = page.prose.replace(/`[^`\n]+`/g, '');
  const targets = [
    ...[...prose.matchAll(/\]\(([^()\s]+)\)/g)].map((match) => match[1]),
    ...[...prose.matchAll(/^\[[^\]\n]+\]:[ \t]*(\S+)/gm)].map((match) => match[1]),
    ...[...prose.matchAll(/\b(?:href|src)="([^"\n]+)"/g)].map((match) => match[1]),
  ];
  const seen = new Map<string, number>();
  const anchors = new Set<string>();
  for (const line of prose.split('\n')) {
    const found = heading(line);
    if (!found) continue;
    const base = slug(found.title);
    const count = seen.get(base) ?? 0;
    seen.set(base, count + 1);
    anchors.add(count ? `${base}-${count}` : base);
  }
  const problems: string[] = [];
  for (const target of targets) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) continue;
    const hash = target.indexOf('#');
    const file = hash < 0 ? target : target.slice(0, hash);
    const anchor = hash < 0 ? undefined : target.slice(hash + 1);
    if (file) {
      let decoded = file;
      try {
        decoded = decodeURIComponent(file);
      } catch {
        // Not valid percent-encoding: test the target as written.
      }
      const problem = pathProblem(decoded, fromDir);
      if (problem) problems.push(`${target}: ${problem}`);
      else if (anchor !== undefined) problems.push(`${target}: an anchor into another file is not checked here`);
    } else if (anchor === undefined || !anchors.has(anchor)) {
      problems.push(`${target}: no heading with that anchor`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// The package's source, read with the type checker

interface Analysis {
  /** Every name the entry point exports, values and types. */
  exports: Set<string>;
  /** Exported interface -> field -> whether the field is required. */
  fields: Map<string, Map<string, boolean>>;
  /** Exported union of string literals -> its members. */
  unions: Map<string, string[]>;
  /** Every string literal of the source the entry point reaches, module specifiers left out. */
  literals: Set<string>;
  /** Compile errors of the source and of the code blocks, as `file:line: message`. */
  diagnostics: string[];
  /** What the source reaches beyond its own modules and the ES2022 library. */
  reaches: string[];
}

const HIDDEN_GLOBALS = new Set(['globalThis', 'eval', 'Function']);

/**
 * Compile the entry point together with the `ts` code blocks of a page, the
 * package name resolving to the source. The library is ES2022 alone and no
 * `@types` package is loaded, so a use of fetch, require, process or a
 * Node.js module in the source is a compile error here.
 */
function analyse(packageName: string, blocks: CodeBlock[]): Analysis {
  const virtual = new Map<string, CodeBlock>();
  blocks
    .filter((block) => block.lang === 'ts' || block.lang === 'typescript')
    .forEach((block, i) => virtual.set(path.join(PKG_DIR, `readme-block-${i}.ts`), block));
  // `export {}` makes each block a module, so two blocks may declare the same name.
  const blockText = (file: string): string | undefined => {
    const block = virtual.get(path.resolve(file));
    return block ? `${block.code}\nexport {};\n` : undefined;
  };
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ES2022,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    noEmit: true,
    lib: ['lib.es2022.d.ts'],
    types: [],
    paths: { [packageName]: [ENTRY] },
  };
  const host = ts.createCompilerHost(options);
  const { fileExists, readFile, getSourceFile } = host;
  host.fileExists = (file) => blockText(file) !== undefined || fileExists.call(host, file);
  host.readFile = (file) => blockText(file) ?? readFile.call(host, file);
  host.getSourceFile = (file, languageVersion, ...rest) => {
    const text = blockText(file);
    return text === undefined
      ? getSourceFile.call(host, file, languageVersion, ...rest)
      : ts.createSourceFile(file, text, languageVersion, true);
  };
  const program = ts.createProgram([ENTRY, ...virtual.keys()], options, host);
  const checker = program.getTypeChecker();

  const diagnostics = ts.getPreEmitDiagnostics(program).map((diagnostic) => {
    const message = ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n');
    if (!diagnostic.file || diagnostic.start === undefined) return `(options): ${message}`;
    const file = path.resolve(diagnostic.file.fileName);
    const { line } = diagnostic.file.getLineAndCharacterOfPosition(diagnostic.start);
    const block = virtual.get(file);
    return block ? `README.md:${block.line + 1 + line}: ${message}` : `${path.relative(PKG_DIR, file)}:${line + 1}: ${message}`;
  });

  const literals = new Set<string>();
  const reaches: string[] = [];
  for (const sourceFile of program.getSourceFiles()) {
    const file = path.resolve(sourceFile.fileName);
    if (program.isSourceFileDefaultLibrary(sourceFile) || virtual.has(file)) continue;
    const name = path.relative(PKG_DIR, file);
    if (path.dirname(file) !== SRC_DIR) {
      reaches.push(`${name}: a file outside src/`);
      continue;
    }
    const visit = (node: ts.Node): void => {
      // The names and the module specifier of an import or a re-export are not values of the package.
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) return;
      if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) literals.add(node.text);
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) reaches.push(`${name}: import()`);
      if (ts.isIdentifier(node) && HIDDEN_GLOBALS.has(node.text)) reaches.push(`${name}: ${node.text}`);
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);
  }

  const entry = program.getSourceFile(ENTRY);
  const entrySymbol = entry && checker.getSymbolAtLocation(entry);
  if (!entrySymbol) throw new Error(`${ENTRY}: not a module`);
  const exports = new Set<string>();
  const fields = new Map<string, Map<string, boolean>>();
  const unions = new Map<string, string[]>();
  for (const exported of checker.getExportsOfModule(entrySymbol)) {
    exports.add(exported.name);
    const symbol = exported.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(exported) : exported;
    if (!(symbol.flags & (ts.SymbolFlags.Interface | ts.SymbolFlags.TypeAlias))) continue;
    const type = checker.getDeclaredTypeOfSymbol(symbol);
    if (type.isUnion()) {
      const members = type.types.flatMap((member) => (member.isStringLiteral() ? [member.value] : []));
      if (members.length === type.types.length) unions.set(exported.name, members);
    } else if (symbol.flags & ts.SymbolFlags.Interface) {
      const required = (field: ts.Symbol): boolean => !(field.flags & ts.SymbolFlags.Optional);
      fields.set(exported.name, new Map(type.getProperties().map((field) => [field.name, required(field)])));
    }
  }
  return { exports, fields, unions, literals, diagnostics, reaches };
}

/** The input a span such as `{"name":"chalk"}` writes as JSON; undefined when it is not one. */
function inputOf(span: string | undefined): classifier.ClassifyInput | undefined {
  if (span === undefined || !span.startsWith('{')) return undefined;
  let raw: unknown;
  try {
    raw = JSON.parse(span);
  } catch {
    return undefined;
  }
  if (!isRecord(raw)) return undefined;
  const { name, packageType, ...others } = raw;
  if (typeof name !== 'string' || Object.keys(others).length > 0) return undefined;
  if (packageType === undefined) return { name };
  return typeof packageType === 'string' ? { name, packageType } : undefined;
}

/**
 * The code spans of the prose that are not something the package holds. A
 * span that is none of the shapes named in the header is read as a path, so
 * a span this suite cannot check fails rather than passes.
 */
function spanProblems(prose: string, source: Analysis, packageName: string, fromDir: string): string[] {
  const fieldNames = new Set([...source.fields.values()].flatMap((fields) => [...fields.keys()]));
  const problems: string[] = [];
  for (const span of new Set(codeSpans(prose))) {
    if (span === packageName) continue;
    if (/^[A-Za-z_$][\w$]*$/.test(span)) {
      if (!source.exports.has(span) && !fieldNames.has(span)) problems.push(`${span}: not an export or a field`);
    } else if (span.startsWith('"')) {
      const value = quoted(span);
      if (value === undefined || !source.literals.has(value)) problems.push(`${span}: not a string of the source`);
    } else if (span.startsWith('{')) {
      if (!inputOf(span)) problems.push(`${span}: not an input of classify written as JSON`);
    } else {
      const problem = pathProblem(span, fromDir);
      if (problem) problems.push(`${span}: read as a path, ${problem}`);
    }
  }
  return problems;
}

/**
 * The URLs and environment variables of the whole page, code blocks included,
 * that the source does not hold. A variable is a name in capitals with an
 * underscore, or any name written `$NAME` or `process.env.NAME`; an exported
 * constant has the same shape and is not one.
 */
function outsideNameProblems(markdown: string, source: Pick<Analysis, 'exports' | 'literals'>): string[] {
  const urls = [...markdown.matchAll(/\b(?:https?|wss?):\/\/[^\s<>()"'`\]|]+/gi)].map((match) => match[0].replace(/[.,;:!?*]+$/, ''));
  const variables = [
    ...[...markdown.matchAll(/\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b/g)].map((match) => match[0]),
    ...[...markdown.matchAll(/(?:\$\{?|\bprocess\.env\.)([A-Z][A-Z0-9_]*)\b/g)].map((match) => match[1]),
  ].filter((name) => !source.exports.has(name));
  const missing = (names: string[]): string[] => [...new Set(names)].filter((name) => !source.literals.has(name));
  return [
    ...missing(urls).map((url) => `${url}: a URL the source does not hold`),
    ...missing(variables).map((name) => `${name}: an environment variable the source does not hold`),
  ];
}

// ---------------------------------------------------------------------------

const MANIFEST = readManifest(path.join(PKG_DIR, 'package.json'));
const README = fs.readFileSync(README_PATH, 'utf-8');
const PAGE = parseMarkdown(README);
const SOURCE = analyse(MANIFEST.name, PAGE.blocks);

/** Every tier, so that a tier read from the page is checked before a function is called with it. */
const TIERS: Record<classifier.Tier, true> = { native: true, adjacent: true, unrelated: true, unknown: true };
const isTier = (value: string | undefined): value is classifier.Tier => value !== undefined && Object.hasOwn(TIERS, value);
const yesNo = (value: boolean): string => (value ? 'yes' : 'no');
const sorted = (values: Iterable<string>): string[] => [...values].sort();

describe('packages/ai-classifier/README.md and the package agree', () => {
  it('reads the entry point the package.json publishes', () => {
    const config: unknown = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config;
    const compilerOptions = isRecord(config) && isRecord(config.compilerOptions) ? config.compilerOptions : {};
    const { outDir, rootDir } = compilerOptions;
    if (typeof outDir !== 'string' || typeof rootDir !== 'string') throw new Error('tsconfig.json: no outDir or rootDir');
    const sourceOf = (built: string, extension: string): string =>
      path.join(PKG_DIR, rootDir, path.relative(outDir, built).slice(0, -extension.length) + '.ts');
    expect(MANIFEST.main.endsWith('.js') && MANIFEST.types.endsWith('.d.ts')).toBe(true);
    expect(sourceOf(MANIFEST.main, '.js')).toBe(ENTRY);
    expect(sourceOf(MANIFEST.types, '.d.ts')).toBe(ENTRY);
    expect(SOURCE.exports.size).toBeGreaterThan(0);
    // The module this suite calls is the one the checker read: same value exports.
    expect(sorted(Object.keys(classifier).filter((name) => !SOURCE.exports.has(name)))).toEqual([]);
  });

  it('is titled with the package name and says what package.json says', () => {
    expect(README.split('\n')[0]).toBe(`# ${MANIFEST.name}`);
    expect(README.includes('published to npm')).toBe(!MANIFEST.isPrivate);
    expect(installLines(PAGE)).toEqual(MANIFEST.isPrivate ? [] : [`npm install ${MANIFEST.name}`]);
    expect(README.includes('states no Node.js version requirement')).toBe(MANIFEST.nodeRange === undefined);
    if (MANIFEST.nodeRange !== undefined) expect(README).toContain(MANIFEST.nodeRange);
    expect(README.includes('is an ES module')).toBe(MANIFEST.moduleType === 'module');
    expect(README.includes('has no runtime dependencies')).toBe(MANIFEST.dependencies.length === 0);
    expect(section(PAGE.prose, 'License')).toContain(MANIFEST.license);
  });

  it('explains every export of the entry point under "Reference", and nothing else', () => {
    expect(referenceProblems(section(PAGE.prose, 'Reference'), SOURCE.exports)).toEqual([]);
  });

  it('names in its code spans only what the package holds', () => {
    expect(spanProblems(PAGE.prose, SOURCE, MANIFEST.name, PKG_DIR)).toEqual([]);
  });

  it('states every tier, reason tag, package type and scope prefix the code holds', () => {
    const spans = new Set(codeSpans(PAGE.prose));
    const held = [
      ...(SOURCE.unions.get('Tier') ?? []),
      ...(SOURCE.unions.get('ReasonTag') ?? []),
      ...classifier.AI_NATIVE_PACKAGE_TYPES,
      classifier.LIBRARY_PACKAGE_TYPE,
      ...classifier.UNRELATED_SCOPE_PREFIXES,
    ];
    expect(held.length).toBeGreaterThan(0);
    expect(held.filter((value) => !spans.has(JSON.stringify(value)))).toEqual([]);
  });

  it.each([
    ['Input', 'ClassifyInput'],
    ['Result', 'ClassificationResult'],
  ])('lists under "%s" the fields %s declares', (title, type) => {
    const stated = tableRows(section(PAGE.prose, title)).map(([field, required]) => [spanOf(field), required]);
    const declared = [...(SOURCE.fields.get(type) ?? [])].map(([field, required]) => [field, yesNo(required)]);
    expect(declared.length).toBeGreaterThan(0);
    expect(stated).toEqual(declared);
  });

  it('gives each tier the label and the routing the code gives it', () => {
    expect(sorted(Object.keys(TIERS))).toEqual(sorted(SOURCE.unions.get('Tier') ?? []));
    const rows = tableRows(section(PAGE.prose, 'Tiers'));
    expect(sorted(rows.map(([tier]) => tier))).toEqual(sorted(Object.keys(TIERS).map((tier) => `\`"${tier}"\``)));
    for (const [tierCell, label, aiTrustScope, hmaRoute] of rows) {
      const tier = quoted(spanOf(tierCell));
      if (!isTier(tier)) throw new Error(`${tierCell}: not a tier`);
      const result: classifier.ClassificationResult = { tier, reasons: [], reasoning: '' };
      expect([tierCell, label, aiTrustScope, hmaRoute]).toEqual([
        tierCell,
        `\`${JSON.stringify(classifier.tierLabel(tier))}\``,
        yesNo(classifier.isAiTrustScope(result)),
        yesNo(classifier.isHmaRoute(result)),
      ]);
    }
  });

  it('gives examples that classify() returns as stated', () => {
    const rows = tableRows(section(PAGE.prose, 'Examples'));
    expect(rows.length).toBeGreaterThan(0);
    for (const [inputCell, tier, reasoning] of rows) {
      const input = inputOf(spanOf(inputCell));
      if (!input) throw new Error(`${inputCell}: not an input of classify written as JSON`);
      const result = classifier.classify(input);
      expect([inputCell, tier, reasoning, []]).toEqual([
        inputCell,
        `\`${JSON.stringify(result.tier)}\``,
        result.reasoning,
        result.reasons,
      ]);
    }
    // A package type no rule knows is classified by name alone, and "adjacent" is never returned.
    const returned = new Set(rows.map(([, tier]) => tier));
    expect(sorted(returned)).toEqual(['`"native"`', '`"unknown"`', '`"unrelated"`']);
    expect(classifier.classify({ name: 'some-agent', packageType: 'adjacent' }).tier).toBe('unknown');
  });

  it('shows code that compiles against the package source', () => {
    expect(PAGE.blocks.some((block) => block.lang === 'ts')).toBe(true);
    expect(SOURCE.diagnostics).toEqual([]);
  });

  it('says it uses no network and no file, which the source bears out', () => {
    expect(section(PAGE.prose, 'Network and files')).toContain('makes no network request, downloads nothing and reads no file');
    expect(SOURCE.reaches).toEqual([]);
    expect(SOURCE.diagnostics).toEqual([]);
  });

  it('has relative links that all resolve inside the repository', () => {
    expect(linkProblems(PAGE, PKG_DIR)).toEqual([]);
  });

  it('names no URL and no environment variable the source does not hold', () => {
    expect(outsideNameProblems(README, SOURCE)).toEqual([]);
  });
});

describe('the checks above fail when they should', () => {
  const page = parseMarkdown(
    [
      '# pkg',
      '',
      'Run `npm i other-package`, call `ghost`, pass `"bogus"` or `{"name":"x","mode":"fast"}`, see `src/absent.ts`.',
      'These hold: `classify`, `packageType`, `"native"`, `{"name":"x"}`, `src/index.ts`.',
      '',
      '## Reference',
      '',
      '- `classify` — sorts a package into a tier.',
      '- `ghost` — an export that is not there.',
      '- `tierLabel`',
      '',
      '```sh',
      'npm install left-pad',
      '```',
      '',
      '[ok](#reference) [bad](#nowhere) [missing](./absent.md) [out](../../../outside.md) [far](./README.md#install) [site](https://example.com)',
    ].join('\n'),
  );

  it('reports an export with no entry, an entry that is no export and an entry with no explanation', () => {
    const problems = referenceProblems(section(page.prose, 'Reference'), new Set(['classify', 'tierLabel', 'isHmaRoute']));
    expect(problems).toEqual(['isHmaRoute: exported, with no entry', 'ghost: an entry, and not exported', 'tierLabel: not explained']);
  });

  it('reports a code span that names an export, a label, an option or a path the package does not hold', () => {
    expect(spanProblems(page.prose, SOURCE, MANIFEST.name, PKG_DIR)).toEqual([
      'npm i other-package: read as a path, does not exist',
      'ghost: not an export or a field',
      '"bogus": not a string of the source',
      '{"name":"x","mode":"fast"}: not an input of classify written as JSON',
      'src/absent.ts: read as a path, does not exist',
    ]);
  });

  it('reads every install command, so one that differs from package.json is seen', () => {
    expect(installLines(page)).toEqual(['npm install left-pad', 'npm i other-package']);
  });

  it('reports links that do not resolve and leaves external ones alone', () => {
    expect(linkProblems(page, PKG_DIR)).toEqual([
      '#nowhere: no heading with that anchor',
      './absent.md: does not exist',
      '../../../outside.md: does not exist',
      './README.md#install: an anchor into another file is not checked here',
    ]);
  });

  it('reports a URL and an environment variable the source does not hold, wherever the page names them', () => {
    const text = [
      'Asks [the API](https://api.example.com/a), then https://api.example.com/b. Set GHOST_ONE to stop it.',
      'These hold: `HELD_NAME`, `HELD_VARIABLE` and https://held.example.com/.',
      '```sh',
      'GHOST_TWO=1 run "$GHOST"',
      '```',
    ].join('\n');
    const source = { exports: new Set(['HELD_NAME']), literals: new Set(['HELD_VARIABLE', 'https://held.example.com/']) };
    expect(outsideNameProblems(text, source)).toEqual([
      'https://api.example.com/a: a URL the source does not hold',
      'https://api.example.com/b: a URL the source does not hold',
      'GHOST_ONE: an environment variable the source does not hold',
      'GHOST_TWO: an environment variable the source does not hold',
      'GHOST: an environment variable the source does not hold',
    ]);
  });

  it('refuses a path that leaves the repository, by name or through a symbolic link', () => {
    expect(pathProblem(path.relative(PKG_DIR, path.dirname(REPO_ROOT)), PKG_DIR)).toBe('leads outside the repository');
    expect(pathProblem('.', REPO_ROOT)).toBeUndefined();
    // A stand-in repository in the system's temporary folder: nothing is written to this one.
    const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ai-classifier-readme-')));
    try {
      const root = path.join(scratch, 'repo');
      fs.mkdirSync(root);
      fs.mkdirSync(path.join(scratch, 'elsewhere'));
      fs.writeFileSync(path.join(root, 'page.md'), '');
      fs.symlinkSync(path.join(scratch, 'elsewhere'), path.join(root, 'link'), 'dir');
      expect(pathProblem('page.md', root, root)).toBeUndefined();
      expect(pathProblem('link', root, root)).toBe('leads outside the repository');
    } finally {
      fs.rmSync(scratch, { recursive: true, force: true });
    }
  });

  it('reports code that does not compile, an option and a label the code does not have', () => {
    const code = [
      `import { classify, ghost } from "${MANIFEST.name}";`,
      'const result = classify({ name: "x", mode: "fast" });',
      'export const wrong = result.tier === "bogus";',
    ].join('\n');
    const { diagnostics } = analyse(MANIFEST.name, [{ line: 10, lang: 'ts', code }]);
    expect(diagnostics.map((line) => line.slice(0, line.indexOf(': ')))).toEqual(['README.md:11', 'README.md:12', 'README.md:13']);
  });

  it('reads type-only and value exports, fields and unions from the entry point', () => {
    expect(SOURCE.exports.has('Tier') && SOURCE.exports.has('classify')).toBe(true);
    expect(SOURCE.fields.get('ClassifyInput')?.get('packageType')).toBe(false);
    expect(SOURCE.unions.get('Tier')).toContain('adjacent');
  });
});
