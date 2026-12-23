/**
 * packages/registry-client/README.md is the npm page of
 * @opena2a/registry-client, the HTTP client behind the registry lookups of
 * opena2a-cli and hackmyagent. This suite fails when the page and the package
 * drift apart:
 *
 * 1. Exports: every value the entry point (src/index.ts, the source of the
 *    `main`, `types` and `exports` the package.json publishes) exports is in
 *    the "Reference" table and has a section of its own that explains it, and
 *    every exported type has a row of the "Types" table. Every name those
 *    tables, the sections and the code blocks use is an export.
 * 2. Calls: every call written in a code span (`client.checkTrust(name,
 *    type?)`, `new FirstPartySigner(options)`) names the parameters the source
 *    declares, in its order, with the same ones optional.
 * 3. Options and defaults: each options table lists exactly the members of
 *    the options interface, marks as required exactly the ones that are not
 *    optional, and states the default the source applies.
 * 4. Values: the error codes, the HTTP statuses that map to them, the string
 *    unions spelled out, and every size, length, count and time the prose
 *    states are the ones the source holds.
 * 5. Hosts and versions: every host the page names is the registry host the
 *    opena2a CLI defaults to, the client itself holds none, the endpoints are
 *    the ones the client calls, and the Node.js range, dependencies, module
 *    type and the version pins of the workspace are what package.json says.
 * 6. Links: every relative link resolves to a file in the repository and
 *    every `#anchor` to a heading of the page it points at. External URLs are
 *    not fetched.
 *
 * Every expected value is read from disk: the README, the package.json files
 * and the TypeScript source. No network, and no build: nothing is imported
 * from dist/, so the suite runs after `npm ci` alone.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'registry-client');
const README_PATH = path.join(PKG_DIR, 'README.md');
const SRC = (name: string): string => path.join(PKG_DIR, 'src', name);

interface PackageJson {
  name: string;
  type?: string;
  main: string;
  types: string;
  exports: Record<string, { types: string; default: string }>;
  engines: { node: string };
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  bin?: Record<string, string>;
}

const readJson = (file: string): PackageJson => JSON.parse(fs.readFileSync(file, 'utf-8')) as PackageJson;
const PACKAGE_JSON = readJson(path.join(PKG_DIR, 'package.json'));
const PACKAGE_NAME = PACKAGE_JSON.name;

const NUMBER_WORDS = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve'];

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

/** The headings of the page, by level and text. */
function headings(markdown: string): Array<{ level: number; text: string }> {
  const found: Array<{ level: number; text: string }> = [];
  for (const line of parseMarkdown(markdown).prose.split('\n')) {
    const heading = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line);
    if (heading) found.push({ level: heading[1].length, text: heading[2].trim() });
  }
  return found;
}

/**
 * The rows of the first table of `text`, as cells keyed by the header row's
 * text. The separator row is dropped.
 */
function firstTable(text: string): Array<Record<string, string>> {
  const lines = text.split('\n');
  const start = lines.findIndex((l) => /^\s*\|/.test(l));
  if (start < 0) return [];
  const cells = (line: string): string[] =>
    line
      .trim()
      .replace(/^\|/, '')
      .replace(/\|$/, '')
      .split(/(?<!\\)\|/)
      .map((c) => c.trim());
  const header = cells(lines[start]);
  const rows: Array<Record<string, string>> = [];
  for (let i = start + 1; i < lines.length && /^\s*\|/.test(lines[i]); i++) {
    const row = cells(lines[i]);
    if (row.every((c) => /^:?-+:?$/.test(c))) continue;
    rows.push(Object.fromEntries(header.map((h, j) => [h, row[j] ?? ''])));
  }
  return rows;
}

/** The text of every inline code span of `text`. */
function spansOf(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

/** The name in a cell that opens with a code span, e.g. "`baseUrl`" -> "baseUrl". */
function cellName(cell: string): string | undefined {
  return /^`([A-Za-z_$][\w$]*)`/.exec(cell)?.[1];
}

/** The double-quoted string literals of `text`, sorted. */
function quotedLiterals(text: string): string[] {
  return [...text.matchAll(/"([^"\n]*)"/g)].map((m) => m[1]).sort();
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
  for (const { text } of headings(markdown)) {
    const base = slug(text);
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

interface ImportedName {
  name: string;
  /** 1-based line of the opening fence of the code block that imports it. */
  line: number;
}

/** Every name a code block takes from `packageName` by `import { ... }` or `export { ... } from`. */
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
          for (const el of bindings.elements) found.push({ name: (el.propertyName ?? el.name).text, line: block.line });
        }
      } else if (ts.isExportDeclaration(statement) && statement.exportClause && ts.isNamedExports(statement.exportClause)) {
        for (const el of statement.exportClause.elements) found.push({ name: (el.propertyName ?? el.name).text, line: block.line });
      }
    }
  }
  return found;
}

interface StatedCall {
  /** The code span as written. */
  span: string;
  /** `new`, a receiver (`client`, `signer`, a class name) or none. */
  receiver: string | undefined;
  isNew: boolean;
  name: string;
  /** Undefined when the parentheses are empty: the span names the callable without its parameters. */
  params: Array<{ name: string; optional: boolean }> | undefined;
}

/** Every call a code span writes out: `f(a, b?)`, `new C(a)`, `client.m(a)`, `C.m()`. */
function statedCalls(markdown: string): StatedCall[] {
  const calls: StatedCall[] = [];
  for (const span of spansOf(parseMarkdown(markdown).prose)) {
    const m = /^(new\s+)?(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)\(([^()]*)\)$/.exec(span.trim());
    if (!m) continue;
    const params = m[4].trim()
      ? m[4].split(',').map((p) => {
          const name = p.trim();
          return { name: name.replace(/\?$/, ''), optional: name.endsWith('?') };
        })
      : undefined;
    calls.push({ span, receiver: m[2], isNew: !!m[1], name: m[3], params });
  }
  return calls;
}

/** Numbers the prose states with a unit, e.g. "1,048,576 bytes", "64-byte", "10 seconds". */
function statedQuantities(markdown: string): Array<{ value: number; unit: string; text: string }> {
  const prose = parseMarkdown(markdown).prose.replace(/`/g, '');
  const found: Array<{ value: number; unit: string; text: string }> = [];
  for (const m of prose.matchAll(/\b(\d[\d,]*)[\s-](bytes?|characters|MiB|seconds|ms)\b/g)) {
    const unit = m[2] === 'byte' ? 'bytes' : m[2];
    found.push({ value: Number(m[1].replace(/,/g, '')), unit, text: m[0] });
  }
  return found;
}

// ---------------------------------------------------------------------------
// TypeScript source

const sourceCache = new Map<string, ts.SourceFile>();
function parseSource(file: string): ts.SourceFile {
  let source = sourceCache.get(file);
  if (!source) {
    source = ts.createSourceFile(file, fs.readFileSync(file, 'utf-8'), ts.ScriptTarget.Latest, true);
    sourceCache.set(file, source);
  }
  return source;
}

const hasModifier = (node: ts.Node, kind: ts.SyntaxKind): boolean =>
  ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === kind);

interface EntryExport {
  name: string;
  typeOnly: boolean;
  /** The file, relative to src/, the name is re-exported from. */
  from: string | undefined;
}

/** The names the entry point exports, read from its export declarations. */
function entryExports(file: string): EntryExport[] {
  const found: EntryExport[] = [];
  for (const statement of parseSource(file).statements) {
    if (ts.isExportDeclaration(statement)) {
      const clause = statement.exportClause;
      if (!clause) throw new Error(`${file}: "export *" hides its names from this test; list them`);
      const from =
        statement.moduleSpecifier && ts.isStringLiteralLike(statement.moduleSpecifier)
          ? statement.moduleSpecifier.text.replace(/^\.\//, '').replace(/\.js$/, '.ts')
          : undefined;
      if (ts.isNamespaceExport(clause)) {
        found.push({ name: clause.name.text, typeOnly: statement.isTypeOnly, from });
        continue;
      }
      for (const element of clause.elements) {
        found.push({ name: element.name.text, typeOnly: statement.isTypeOnly || element.isTypeOnly, from });
      }
    } else if (hasModifier(statement, ts.SyntaxKind.ExportKeyword)) {
      const named = statement as ts.Node & { name?: ts.Identifier };
      const typeOnly = ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement);
      if (named.name && ts.isIdentifier(named.name)) found.push({ name: named.name.text, typeOnly, from: undefined });
    }
  }
  return found;
}

/** Every top-level declaration of the package's source files (not tests), by name. */
function declarations(): Map<string, ts.Statement> {
  const found = new Map<string, ts.Statement>();
  for (const name of fs.readdirSync(path.join(PKG_DIR, 'src'))) {
    if (!name.endsWith('.ts') || name.endsWith('.test.ts')) continue;
    for (const statement of parseSource(SRC(name)).statements) {
      const named = statement as ts.Statement & { name?: ts.Node };
      if (named.name && ts.isIdentifier(named.name)) found.set(named.name.text, statement);
      if (ts.isVariableStatement(statement)) {
        for (const decl of statement.declarationList.declarations) {
          if (ts.isIdentifier(decl.name)) found.set(decl.name.text, statement);
        }
      }
    }
  }
  return found;
}

const DECLARATIONS = declarations();

function declaration<T extends ts.Statement>(name: string, guard: (n: ts.Node) => n is T): T {
  const node = DECLARATIONS.get(name);
  if (!node || !guard(node)) throw new Error(`the source of ${PACKAGE_NAME} declares no ${name} of the kind this test reads`);
  return node;
}

interface Param {
  name: string;
  optional: boolean;
}

function paramsOf(node: ts.SignatureDeclaration): Param[] {
  return node.parameters.map((p) => ({
    name: p.name.getText(),
    optional: !!p.questionToken || !!p.initializer,
  }));
}

/** The public methods of a class (not private, not `#`, not a getter), by name. */
function publicMethods(cls: ts.ClassDeclaration): Map<string, ts.MethodDeclaration> {
  const found = new Map<string, ts.MethodDeclaration>();
  for (const member of cls.members) {
    if (!ts.isMethodDeclaration(member) || !ts.isIdentifier(member.name)) continue;
    if (hasModifier(member, ts.SyntaxKind.PrivateKeyword) || hasModifier(member, ts.SyntaxKind.ProtectedKeyword)) continue;
    found.set(member.name.text, member);
  }
  return found;
}

/** The members of an interface, with whether each is optional. */
function interfaceMembers(name: string): Param[] {
  const iface = declaration(name, ts.isInterfaceDeclaration);
  return iface.members.filter(ts.isPropertySignature).map((m) => ({ name: m.name.getText(), optional: !!m.questionToken }));
}

/** The string literals of a union type node, or undefined when a member is not one. */
function literalsOf(type: ts.TypeNode | undefined): string[] | undefined {
  if (!type) return undefined;
  const members = ts.isUnionTypeNode(type) ? type.types : [type];
  const values = members.map((m) => (ts.isLiteralTypeNode(m) && ts.isStringLiteral(m.literal) ? m.literal.text : undefined));
  return values.every((v): v is string => v !== undefined) ? [...values].sort() : undefined;
}

/**
 * The default the code applies to each `options.<name>` read inside `scope`:
 * the right side of `options.<name> ?? <default>`, as text (a string literal
 * as its value), or `false` when the option is only tested for truth.
 */
function defaultsIn(scope: ts.Node): Map<string, string> {
  const found = new Map<string, string>();
  const truthy = new Set<string>();
  const visit = (node: ts.Node): void => {
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken &&
      ts.isPropertyAccessExpression(node.left) &&
      node.left.expression.getText() === 'options'
    ) {
      const right = node.right;
      found.set(node.left.name.text, ts.isStringLiteralLike(right) ? right.text : right.getText());
    }
    if (
      ts.isIfStatement(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.expression.getText() === 'options'
    ) {
      truthy.add(node.expression.name.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(scope);
  for (const name of truthy) if (!found.has(name)) found.set(name, 'false');
  return found;
}

/** The value of a top-level numeric constant: a literal, or literals joined by `*`. */
function numericConstant(name: string): number {
  const statement = declaration(name, ts.isVariableStatement);
  const decl = statement.declarationList.declarations.find((d) => d.name.getText() === name);
  const evaluate = (node: ts.Expression): number => {
    if (ts.isNumericLiteral(node)) return Number(node.text);
    if (ts.isParenthesizedExpression(node)) return evaluate(node.expression);
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AsteriskToken) {
      return evaluate(node.left) * evaluate(node.right);
    }
    throw new Error(`${name} is not a number this test can read: ${node.getText()}`);
  };
  if (!decl?.initializer) throw new Error(`${name} has no value`);
  return evaluate(decl.initializer);
}

/** `status === N` -> code, and `status >= N` -> code, read from classifyHttpStatus. */
function statusMapping(): Array<{ op: '===' | '>='; status: number; code: string }> {
  const fn = declaration('classifyHttpStatus', ts.isFunctionDeclaration);
  const found: Array<{ op: '===' | '>='; status: number; code: string }> = [];
  for (const statement of fn.body?.statements ?? []) {
    if (!ts.isIfStatement(statement) || !ts.isBinaryExpression(statement.expression)) continue;
    const cond = statement.expression;
    const op =
      cond.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken
        ? '==='
        : cond.operatorToken.kind === ts.SyntaxKind.GreaterThanEqualsToken
          ? '>='
          : undefined;
    const ret = statement.thenStatement;
    if (!op || !ts.isNumericLiteral(cond.right) || !ts.isReturnStatement(ret) || !ret.expression) continue;
    if (!ts.isStringLiteralLike(ret.expression)) continue;
    found.push({ op, status: Number(cond.right.text), code: ret.expression.text });
  }
  return found;
}

/** Each public method of RegistryClient -> the HTTP verb and path it requests. */
function endpoints(): Map<string, { verb: string; path: string }> {
  const cls = declaration('RegistryClient', ts.isClassDeclaration);
  const found = new Map<string, { verb: string; path: string }>();
  for (const [name, method] of publicMethods(cls)) {
    let urlPath: string | undefined;
    let verb: string | undefined;
    const visit = (node: ts.Node): void => {
      if (ts.isTemplateExpression(node) && node.templateSpans[0]?.expression.getText() === 'this.baseUrl') {
        urlPath = node.templateSpans[0].literal.text.split('?')[0];
      }
      if (ts.isPropertyAssignment(node) && node.name.getText() === 'method' && ts.isStringLiteralLike(node.initializer)) {
        verb = node.initializer.text;
      }
      ts.forEachChild(node, visit);
    };
    visit(method);
    if (urlPath && verb) found.set(name, { verb, path: urlPath });
  }
  return found;
}

/** Every string literal in the code of a file (comments are not code). */
function stringLiterals(file: string): string[] {
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteralLike(node)) found.push(node.text);
    if (ts.isTemplateExpression(node)) {
      found.push(node.head.text, ...node.templateSpans.map((s) => s.literal.text));
    }
    ts.forEachChild(node, visit);
  };
  visit(parseSource(file));
  return found;
}

/** The value of `export const <name> = '<string>'` in a file. */
function exportedString(file: string, name: string): string {
  for (const statement of parseSource(file).statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const decl of statement.declarationList.declarations) {
      if (decl.name.getText() === name && decl.initializer && ts.isStringLiteralLike(decl.initializer)) {
        return decl.initializer.text;
      }
    }
  }
  throw new Error(`${path.relative(REPO_ROOT, file)} no longer exports the string ${name}`);
}

// ---------------------------------------------------------------------------

const README = fs.readFileSync(README_PATH, 'utf-8');
const PROSE = parseMarkdown(README).prose;
const ENTRY = SRC('index.ts');
const EXPORTS = entryExports(ENTRY);
const EXPORT_NAMES = new Set(EXPORTS.map((e) => e.name));
const VALUE_EXPORTS = EXPORTS.filter((e) => !e.typeOnly).map((e) => e.name).sort();
const TYPE_EXPORTS = EXPORTS.filter((e) => e.typeOnly).map((e) => e.name).sort();
const REFERENCE = section(README, 'Reference') ?? '';
const ERRORS = section(README, 'Errors') ?? '';
const ERROR_CLASSES = VALUE_EXPORTS.filter((name) => {
  const node = DECLARATIONS.get(name);
  return !!node && ts.isClassDeclaration(node) && node.heritageClauses?.some((h) => h.getText() === 'extends Error') === true;
});

/** The section that explains an export: a heading that is the name in a code span. */
function exportSection(name: string): string | undefined {
  return section(README, `\`${name}\``);
}

/** The options tables, by the section they sit in, and the interface and scope they document. */
const OPTION_TABLES = [
  { heading: 'RegistryClient', iface: 'RegistryClientOptions', scope: 'RegistryClient' },
  { heading: 'FirstPartySigner', iface: 'FirstPartySignerOptions', scope: 'FirstPartySigner' },
  { heading: 'firstPartySignerFromEnv', iface: 'SignerFromEnvOptions', scope: 'firstPartySignerFromEnv' },
];

describe('packages/registry-client/README.md and the package agree', () => {
  it('reads the entry point the package.json publishes', () => {
    const tsconfig = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config as {
      compilerOptions: { outDir: string; rootDir: string };
    };
    const built = (rel: string): string =>
      path.join(PKG_DIR, tsconfig.compilerOptions.rootDir, path.relative(tsconfig.compilerOptions.outDir, rel));
    expect(built(PACKAGE_JSON.main).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(built(PACKAGE_JSON.types).replace(/\.d\.ts$/, '.ts')).toBe(ENTRY);
    expect(built(PACKAGE_JSON.exports['.'].default).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(Object.keys(PACKAGE_JSON.exports), 'package.json publishes more than one entry point').toEqual(['.']);
    // A guard against the checks below passing on empty lists.
    expect(VALUE_EXPORTS).toContain('RegistryClient');
    expect(TYPE_EXPORTS).toContain('TrustAnswer');
    expect(ERROR_CLASSES).toContain('RegistryApiError');
  });

  describe('exports', () => {
    it('lists every value export in the Reference table, and nothing else', () => {
      expect(REFERENCE, 'README.md has no "## Reference" section').not.toBe('');
      const listed = firstTable(REFERENCE).map((r) => cellName(r.Export ?? '') ?? `(unreadable: ${r.Export})`);
      expect(listed.sort()).toEqual(VALUE_EXPORTS);
      for (const row of firstTable(REFERENCE)) {
        expect((row['Use it to'] ?? '').split(/\s+/).length, `${row.Export}: the Reference table says nothing of what it is for`).toBeGreaterThanOrEqual(3);
      }
    });

    it('counts the value exports as the entry point has them', () => {
      const stated = /exports (\w+) values/.exec(REFERENCE)?.[1];
      expect(stated, 'the Reference section no longer says how many values the entry point exports').toBeDefined();
      expect(stated).toBe(NUMBER_WORDS[VALUE_EXPORTS.length]);
    });

    it('explains every value export in a section of its own', () => {
      const thin = VALUE_EXPORTS.filter((name) => {
        const body = exportSection(name);
        return !body || body.replace(/\s+/g, ' ').trim().split(' ').length < 30;
      });
      expect(thin, 'value exports with no "### `Name`" section that says what it takes, returns and does').toEqual([]);
    });

    it('explains the error classes under "Errors"', () => {
      const outside = ERROR_CLASSES.filter((name) => section(ERRORS, `\`${name}\``) === undefined);
      expect(outside, 'error classes with no "### `Name`" section under "## Errors"').toEqual([]);
    });

    it('has a section only for names the entry point exports', () => {
      const unknown = headings(README)
        .map((h) => /^`([A-Za-z_$][\w$]*)`$/.exec(h.text)?.[1])
        .filter((name): name is string => !!name && !EXPORT_NAMES.has(name));
      expect(unknown).toEqual([]);
    });

    it('lists every exported type in the Types table, each with what it describes, and nothing else', () => {
      const types = section(REFERENCE, 'Types') ?? '';
      const rows = firstTable(types);
      expect(rows.map((r) => cellName(r.Type ?? '') ?? `(unreadable: ${r.Type})`).sort()).toEqual(TYPE_EXPORTS);
      const empty = rows.filter((r) => (r['What it describes'] ?? '').split(/\s+/).length < 2).map((r) => r.Type);
      expect(empty, 'types the table does not explain').toEqual([]);
    });

    it('imports in its code blocks only what the entry point exports', () => {
      const imported = importedNames(README, PACKAGE_NAME);
      expect(imported.length).toBeGreaterThan(0);
      const unknown = imported.filter((i) => !EXPORT_NAMES.has(i.name)).map((i) => `README.md:${i.line}: ${i.name}`);
      expect(unknown).toEqual([]);
    });

    it('names every public method of RegistryClient, and counts them right', () => {
      const methods = [...publicMethods(declaration('RegistryClient', ts.isClassDeclaration)).keys()].sort();
      const named = [
        ...new Set(statedCalls(README).filter((c) => c.receiver === 'client').map((c) => c.name)),
      ].sort();
      expect(named).toEqual(methods);
      const stated = /The client has (\w+) methods/.exec(PROSE)?.[1];
      expect(stated).toBe(NUMBER_WORDS[methods.length]);
    });
  });

  describe('calls, options and defaults', () => {
    it('writes every call with the parameters the source declares', () => {
      const client = declaration('RegistryClient', ts.isClassDeclaration);
      const signer = declaration('FirstPartySigner', ts.isClassDeclaration);
      const classes = new Map<string, ts.ClassDeclaration>([
        ['client', client],
        ['RegistryClient', client],
        ['signer', signer],
        ['FirstPartySigner', signer],
      ]);
      const wrong: string[] = [];
      let checked = 0;
      for (const call of statedCalls(README)) {
        let target: ts.SignatureDeclaration | undefined;
        if (call.isNew) {
          const cls = classes.get(call.name);
          if (!cls) {
            wrong.push(`${call.span}: no exported class ${call.name}`);
            continue;
          }
          target = cls.members.find(ts.isConstructorDeclaration);
        } else if (call.receiver !== undefined) {
          const cls = classes.get(call.receiver);
          if (!cls) continue; // JSON.stringify(), process.env and the like are not the package's
          target = publicMethods(cls).get(call.name);
          if (!target) {
            wrong.push(`${call.span}: ${cls.name?.text} has no public method ${call.name}`);
            continue;
          }
        } else if (EXPORT_NAMES.has(call.name)) {
          const node = DECLARATIONS.get(call.name);
          target = node && ts.isFunctionDeclaration(node) ? node : undefined;
        } else {
          continue; // json(), text(): not the package's
        }
        if (!target) {
          wrong.push(`${call.span}: the source has no signature for it`);
          continue;
        }
        checked++;
        if (!call.params) continue;
        const stated = call.params.map((p) => `${p.name}${p.optional ? '?' : ''}`).join(', ');
        const declared = paramsOf(target).map((p) => `${p.name}${p.optional ? '?' : ''}`).join(', ');
        if (stated !== declared) wrong.push(`${call.span}: the source declares (${declared})`);
      }
      expect(checked).toBeGreaterThan(5);
      expect(wrong).toEqual([]);
    });

    for (const table of OPTION_TABLES) {
      it(`lists the options of ${table.iface} under "${table.heading}", required and defaults as the source has them`, () => {
        const body = exportSection(table.heading);
        expect(body, `README.md has no "### \`${table.heading}\`" section`).toBeDefined();
        const rows = firstTable(body ?? '');
        const members = interfaceMembers(table.iface);
        expect(rows.map((r) => cellName(r.Option ?? '') ?? `(unreadable: ${r.Option})`).sort()).toEqual(
          members.map((m) => m.name).sort(),
        );
        const scope = DECLARATIONS.get(table.scope);
        if (!scope) throw new Error(`the source no longer declares ${table.scope}`);
        const defaults = defaultsIn(scope);
        const wrong: string[] = [];
        for (const row of rows) {
          const name = cellName(row.Option ?? '') ?? '';
          const member = members.find((m) => m.name === name);
          if (!member) continue;
          const required = row.Required?.trim().toLowerCase();
          if (required !== (member.optional ? 'no' : 'yes')) {
            wrong.push(`${name}: README says required "${row.Required}", the interface marks it ${member.optional ? 'optional' : 'required'}`);
          }
          if (row.Default === undefined) continue;
          const applied = defaults.get(name);
          if (applied === undefined) {
            if (row.Default.trim() !== 'none') wrong.push(`${name}: README states the default ${row.Default}, the source applies none`);
          } else if (!spansOf(row.Default).includes(applied)) {
            wrong.push(`${name}: README states the default ${row.Default}, the source applies \`${applied}\``);
          }
        }
        expect(wrong).toEqual([]);
      });
    }

    it('states the default time limit and cache time the client applies', () => {
      const defaults = defaultsIn(declaration('RegistryClient', ts.isClassDeclaration));
      const timeout = Number(defaults.get('timeoutMs'));
      const ttl = Number(defaults.get('cacheTtlMs'));
      expect(PROSE).toContain(`${timeout / 1000} seconds (\`${timeout}\` ms)`);
      expect(PROSE).toContain(`for ${ttl / 1000} seconds (\`cacheTtlMs\`)`);
    });
  });

  describe('values', () => {
    it('lists every RegistryErrorCode, and only those, in the RegistryApiError table', () => {
      const declared = literalsOf(declaration('RegistryErrorCode', ts.isTypeAliasDeclaration).type);
      const rows = firstTable(section(ERRORS, '`RegistryApiError`') ?? '');
      expect(rows.map((r) => cellName(r['`code`'] ?? '') ?? `(unreadable: ${r['`code`']})`).sort()).toEqual(declared);
    });

    it('maps each HTTP status to the code classifyHttpStatus gives it', () => {
      const rows = new Map(
        firstTable(section(ERRORS, '`RegistryApiError`') ?? '').map((r) => [cellName(r['`code`'] ?? ''), r['What happened'] ?? '']),
      );
      const mapping = statusMapping();
      expect(mapping.length).toBeGreaterThan(4);
      const wrong: string[] = [];
      for (const { op, status, code } of mapping) {
        const text = rows.get(code) ?? '';
        const phrase = op === '===' ? `answered ${status}` : `${status} or above`;
        if (code === 'not_found' && op === '===') {
          // checkTrust turns every 404 into PackageNotFoundError; the other two methods get this code.
          if (!/got a 404/.test(text)) wrong.push(`${code}: the row does not say it is a 404`);
          continue;
        }
        if (!text.includes(phrase)) wrong.push(`${code}: the row does not say "${phrase}"`);
      }
      // Every status a row states maps to that row's code.
      for (const [code, text] of rows) {
        for (const m of text.matchAll(/answered (\d{3})/g)) {
          const status = Number(m[1]);
          const mapped = mapping.find((x) => (x.op === '===' ? x.status === status : status >= x.status));
          if (mapped?.code !== code) wrong.push(`${code}: the row says ${status}, classifyHttpStatus maps it to ${mapped?.code}`);
        }
      }
      expect(wrong).toEqual([]);
    });

    it('spells out the literal unions as the source declares them', () => {
      const privileged = literalsOf(declaration('PrivilegedSource', ts.isTypeAliasDeclaration).type);
      const typesRows = firstTable(section(REFERENCE, 'Types') ?? '');
      const row = typesRows.find((r) => cellName(r.Type ?? '') === 'PrivilegedSource');
      expect(quotedLiterals(row?.['What it describes'] ?? '')).toEqual(privileged);

      const signerRow = firstTable(exportSection('FirstPartySigner') ?? '').find((r) => cellName(r.Option ?? '') === 'source');
      const scanSource = declaration('ScanSource', ts.isTypeAliasDeclaration).type;
      // ScanSource is PrivilegedSource plus literals of its own; the row names them all.
      const extra = (ts.isUnionTypeNode(scanSource) ? scanSource.types : [scanSource])
        .filter(ts.isLiteralTypeNode)
        .map((m) => (ts.isStringLiteral(m.literal) ? m.literal.text : ''));
      expect([...new Set(quotedLiterals(signerRow?.Meaning ?? ''))]).toEqual([...(privileged ?? []), ...extra].sort());

      const ecosystem = declaration('PackageQuery', ts.isInterfaceDeclaration)
        .members.filter(ts.isPropertySignature)
        .find((m) => m.name.getText() === 'ecosystem');
      const stated = /`ecosystem` is ([^.]+)\./.exec(PROSE)?.[1] ?? '';
      expect(quotedLiterals(stated)).toEqual(literalsOf(ecosystem?.type));

      const code = declaration('PackageNotFoundError', ts.isClassDeclaration)
        .members.filter(ts.isPropertyDeclaration)
        .find((m) => m.name.getText() === 'code');
      const always = /`code`, which is always `"([^"]+)"`/.exec(ERRORS)?.[1];
      expect(always).toBe(code?.initializer && ts.isStringLiteralLike(code.initializer) ? code.initializer.text : undefined);
    });

    it('states the limits the source holds', () => {
      const nameLength = numericConstant('MAX_PACKAGE_NAME_LENGTH');
      const errorBody = numericConstant('MAX_ERROR_BODY_BYTES');
      const query = numericConstant('MAX_QUERY_BODY_BYTES');
      const batch = numericConstant('MAX_BATCH_BODY_BYTES');
      const nonce = numericConstant('MIN_NONCE_LENGTH');
      const seed = numericConstant('ED25519_SEED_BYTES');
      const secret = numericConstant('ED25519_SECRET_KEY_BYTES');
      const MiB = 1024 * 1024;
      const phrases = [
        `at most ${nameLength} characters`,
        `longer than ${nameLength} characters`,
        `first ${errorBody} bytes`,
        `${query / MiB} MiB (${query.toLocaleString('en-US')} bytes) for \`checkTrust\` and \`publishScan\``,
        `${batch / MiB} MiB (${batch.toLocaleString('en-US')} bytes) for \`batchQuery\``,
        `integer from ${numericConstant('MIN_TRUST_LEVEL')} to ${numericConstant('MAX_TRUST_LEVEL')}`,
        `number from ${numericConstant('MIN_TRUST_SCORE')} to ${numericConstant('MAX_TRUST_SCORE')}`,
        `at least ${nonce} characters`,
        `${seed}-byte seed`,
        `${secret}-byte secret key`,
        `hex of exactly ${seed * 2} or ${secret * 2} characters`,
      ];
      expect(phrases.filter((p) => !PROSE.includes(p))).toEqual([]);

      // And no other size, length or time: each one the prose states is one the source holds.
      const defaults = defaultsIn(declaration('RegistryClient', ts.isClassDeclaration));
      const timeout = Number(defaults.get('timeoutMs'));
      const ttl = Number(defaults.get('cacheTtlMs'));
      const allowed: Record<string, number[]> = {
        bytes: [errorBody, query, batch, seed, secret],
        MiB: [query / MiB, batch / MiB],
        characters: [nameLength, nonce, errorBody, seed * 2, secret * 2],
        seconds: [timeout / 1000, ttl / 1000],
        ms: [timeout, ttl],
      };
      const stray = statedQuantities(README).filter((q) => !allowed[q.unit]?.includes(q.value));
      expect(stray.map((q) => q.text)).toEqual([]);
    });
  });

  describe('hosts and versions', () => {
    const cliDefault = exportedString(path.join(REPO_ROOT, 'packages', 'cli', 'src', 'util', 'report-submission.ts'), 'CANONICAL_REGISTRY_URL');

    it('names only the registry host the opena2a CLI defaults to', () => {
      const hosts = [...new Set([...README.matchAll(/\bhttps?:\/\/([^/\s)`>"'<]+)/g)].map((m) => m[1]))];
      expect(hosts.length).toBeGreaterThan(0);
      expect(hosts).toEqual([new URL(cliDefault).host]);
      expect(PROSE).toContain(`The public OpenA2A Registry is at \`${cliDefault}\``);
    });

    it('holds no default host in the client, as the README says', () => {
      expect(PROSE).toContain('The client has no default host');
      const client = SRC('client.ts');
      const urls = stringLiterals(client).filter((s) => /^https?:\/\//.test(s) || /\.(org|com|net|io)\b/.test(s));
      expect(urls, 'client.ts now holds a host in its code').toEqual([]);
      expect(fs.readFileSync(client, 'utf-8')).not.toMatch(/process\.env/);
    });

    it('states the endpoint and verb each method requests', () => {
      const table = firstTable(section(README, 'Requests, hosts and limits') ?? '');
      const stated = new Map(
        table.map((r) => [cellName(r.Method ?? ''), /^`(GET|POST|PUT|DELETE|PATCH) <baseUrl>(\S+)`$/.exec(r.Request ?? '')]),
      );
      const actual = endpoints();
      expect(actual.size).toBe(3);
      expect([...stated.keys()].sort()).toEqual([...actual.keys()].sort());
      for (const [method, { verb, path: urlPath }] of actual) {
        const m = stated.get(method);
        expect(m ? `${m[1]} ${m[2]}` : undefined, `${method}`).toBe(`${verb} ${urlPath}`);
      }
    });

    it('states the Node.js range, the dependencies and the module type of package.json', () => {
      const range = PACKAGE_JSON.engines.node;
      expect(spansOf(PROSE)).toContain(range);
      const major = /\d+/.exec(range)?.[0];
      expect(/Node\.js (\d+) or later/.exec(PROSE)?.[1]).toBe(major);

      const deps = Object.keys(PACKAGE_JSON.dependencies ?? {}).sort();
      const sentence = /has (\w+) dependenc(?:y|ies), ([^.]+?), for/.exec(PROSE);
      expect(sentence, 'the README no longer says what the package depends on').not.toBeNull();
      expect(sentence?.[1]).toBe(NUMBER_WORDS[deps.length]);
      expect(spansOf(sentence?.[2] ?? '').sort()).toEqual(deps);

      expect(PROSE).toContain(`(\`"type": "${PACKAGE_JSON.type}"\``);
    });

    it('is right that the workspace packages that depend on it pin an exact version', () => {
      expect(PROSE).toContain('pin an exact version');
      const pins: string[] = [];
      for (const dir of fs.readdirSync(path.join(REPO_ROOT, 'packages'))) {
        const file = path.join(REPO_ROOT, 'packages', dir, 'package.json');
        if (!fs.existsSync(file)) continue;
        const pkg = readJson(file);
        const range = pkg.dependencies?.[PACKAGE_NAME];
        if (range !== undefined) pins.push(`${pkg.name}: ${range}`);
      }
      expect(pins.length).toBeGreaterThan(0);
      expect(pins.filter((p) => !/: \d+\.\d+\.\d+$/.test(p))).toEqual([]);
      expect(pins.some((p) => p.startsWith('opena2a-cli: ')), 'the README says opena2a-cli depends on it').toBe(true);
    });

    it('names the opena2a command and package as the CLI has them', () => {
      const cli = readJson(path.join(REPO_ROOT, 'packages', 'cli', 'package.json'));
      expect(PROSE).toContain(`\`npm install -g ${cli.name}\``);
      const command = /`(\w+) trust <pkg>`/.exec(PROSE)?.[1];
      expect(command).toBeDefined();
      expect(Object.keys(cli.bin ?? {})).toContain(command);
      expect(fs.readFileSync(path.join(REPO_ROOT, 'packages', 'cli', 'src', 'index.ts'), 'utf-8')).toMatch(
        /\.command\('trust[ '[]/,
      );
    });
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
    '| Export | Kind | Use it to |',
    '|---|---|---|',
    '| `Kept` | class | do a thing well |',
    '| `a \\| b` | type | escaped pipe |',
    '',
    '### `Kept`',
    '',
    '`new Kept(options)`, `client.go(name, type?)`, `Kept.run()` and `json()`.',
    'It holds 2048 bytes, waits 10 seconds (`10000` ms) and reads a 64-byte key.',
    '',
    '```ts',
    '`notACall(x)` in a code block is not read, nor 99 bytes.',
    '```',
    '',
    '## Other',
    '',
    '[ok](#reference) [bad](#nowhere) [missing](./no-such-file.md) [site](https://example.com) [lic](LICENSE)',
  ].join('\n');

  it('reads a table by its header, keeping an escaped pipe in its cell', () => {
    const rows = firstTable(section(page, 'Reference') ?? '');
    expect(rows.map((r) => r.Export)).toEqual(['`Kept`', '`a \\| b`']);
    expect(cellName(rows[0].Export)).toBe('Kept');
    expect(rows[0]['Use it to']).toBe('do a thing well');
  });

  it('reads a section by its code-span heading, and nothing past it', () => {
    const body = section(page, '`Kept`') ?? '';
    expect(body).toContain('new Kept(options)');
    expect(body).not.toContain('[ok]');
    expect(section(page, '`Gone`')).toBeUndefined();
  });

  it('reads the calls the prose writes, with their parameters', () => {
    const calls = statedCalls(page);
    expect(calls.map((c) => [c.isNew, c.receiver, c.name, c.params?.map((p) => p.name + (p.optional ? '?' : ''))])).toEqual([
      [true, undefined, 'Kept', ['options']],
      [false, 'client', 'go', ['name', 'type?']],
      [false, 'Kept', 'run', undefined],
      [false, undefined, 'json', undefined],
    ]);
  });

  it('reads every quantity of the prose and none of a code block', () => {
    expect(statedQuantities(page).map((q) => `${q.value} ${q.unit}`)).toEqual([
      '2048 bytes',
      '10 seconds',
      '10000 ms',
      '64 bytes',
    ]);
    expect(statedQuantities('It reads 1,048,576 bytes.').map((q) => q.value)).toEqual([1048576]);
  });

  it('reports links that do not resolve and leaves external ones alone', () => {
    expect(brokenLinks(page, README_PATH)).toEqual([
      '#nowhere: no heading with that anchor',
      './no-such-file.md: no such file in the repository',
    ]);
  });

  it('reads the defaults the source applies, and the ones it only tests for truth', () => {
    const defaults = defaultsIn(declaration('firstPartySignerFromEnv', ts.isFunctionDeclaration));
    expect(defaults.get('keyEnv')).toMatch(/^[A-Z0-9_]+$/);
    expect(defaults.get('strict')).toBe('false');
    expect(defaults.has('source')).toBe(false);
  });

  it('evaluates a constant written as a product', () => {
    expect(numericConstant('MAX_BATCH_BODY_BYTES')).toBe(10 * 1024 * 1024);
  });

  it('reads type-only and value exports, and the methods that are public', () => {
    expect(TYPE_EXPORTS).toContain('RegistryClientOptions');
    expect(VALUE_EXPORTS).not.toContain('RegistryClientOptions');
    const methods = publicMethods(declaration('RegistryClient', ts.isClassDeclaration));
    expect(methods.has('checkTrust')).toBe(true);
    expect(methods.has('request')).toBe(false);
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
});
