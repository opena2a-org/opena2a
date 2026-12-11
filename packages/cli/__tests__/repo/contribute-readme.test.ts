/**
 * packages/contribute/README.md is the npm page of @opena2a/contribute, the
 * client that passes a user's scan summaries on to the Registry. What it says
 * is sent, where and when is what a user consents to, so this suite fails
 * when the page and the package drift apart:
 *
 * 1. Exports: every public export of the entry point (src/index.ts, the
 *    source of the `main` and `types` the package.json publishes) has an
 *    entry under "Reference" that says what it is for; every entry, every
 *    `name(...)` code span and every name a code block imports is an export.
 *    Every method of the `contribute` object is explained, with the
 *    parameters its `params` object declares (required and optional), and
 *    no other `contribute.<name>` is named.
 * 2. Fields: under "What a contribution holds", one subsection per object of
 *    src/types.ts (`ContributionBatch`, `ContributionEvent`, each nested
 *    object, `SuppressionRow`) lists exactly the fields the source declares,
 *    with "optional" on exactly the optional ones, and `type` spells out the
 *    union the source declares. Under "What each call fills", each method of
 *    `contribute` that builds an event lists exactly the fields it fills.
 * 3. Where and when: the default Registry, the endpoint path, the queue
 *    threshold and cap, the request timeout, every `~/.opena2a/...` file, the
 *    consent switch and every environment variable the page names are the
 *    ones the source holds.
 * 4. Examples: every `ts` code block compiles under strict TypeScript against
 *    the package's source.
 * 5. Paths and links: every file path in a code span exists, every relative
 *    link resolves to a file in the repository and every `#anchor` to a
 *    heading. External URLs are not fetched.
 *
 * Every expected value is read from disk: the README, package.json and the
 * package's source. No network, and no build: the source is parsed as
 * TypeScript, never imported from dist/.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'contribute');
const SRC_DIR = path.join(PKG_DIR, 'src');
const README_PATH = path.join(PKG_DIR, 'README.md');
const ENTRY = path.join(SRC_DIR, 'index.ts');

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  main: string;
  types: string;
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

function parseMarkdown(markdown: string): { prose: string; blocks: CodeBlock[] } {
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

interface Section {
  title: string;
  body: string;
}

/**
 * The subsections of `markdown` one level below the heading `title`, down to
 * the next heading of the same or a higher level than `title`. Undefined when
 * the page has no such heading.
 */
function sections(markdown: string, title: string): { body: string; subsections: Section[] } | undefined {
  let level = 0;
  let body: string[] | undefined;
  const subsections: { title: string; lines: string[] }[] = [];
  for (const line of parseMarkdown(markdown).prose.split('\n')) {
    const heading = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line);
    if (body) {
      if (heading && heading[1].length <= level) break;
      if (heading && heading[1].length === level + 1) {
        subsections.push({ title: heading[2], lines: [] });
        continue;
      }
      (subsections.length ? subsections[subsections.length - 1].lines : body).push(line);
    } else if (heading && heading[2].trim().toLowerCase() === title.toLowerCase()) {
      level = heading[1].length;
      body = [];
    }
  }
  if (!body) return undefined;
  return {
    body: [body.join('\n'), ...subsections.map((s) => `### ${s.title}\n${s.lines.join('\n')}`)].join('\n'),
    subsections: subsections.map((s) => ({ title: s.title, body: s.lines.join('\n') })),
  };
}

interface ListEntry {
  /** The identifier (dotted for `a.b`) the entry's first code span opens with. */
  name: string;
  /** The whole item, continuation lines joined. */
  text: string;
  /** The words after the first code span. */
  explanation: string;
}

/**
 * The top-level list items of `text` that open with a code span, e.g.
 * "- `name(arg)` — what it is for". Indented lines (continuations and
 * nested items) are part of the item.
 */
function listEntries(text: string): ListEntry[] {
  const items: string[] = [];
  for (const line of text.split('\n')) {
    if (/^[-*]\s+/.test(line)) items.push(line.replace(/^[-*]\s+/, ''));
    else if (items.length && /^\s+\S/.test(line)) items[items.length - 1] += '\n' + line.trim();
    else if (!line.trim() || /^\S/.test(line)) items.push('\u0000');
  }
  const entries: ListEntry[] = [];
  for (const item of items) {
    const head = /^`([^`\n]+)`([\s\S]*)$/.exec(item);
    if (!head) continue;
    const name = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*/.exec(head[1])?.[0];
    if (!name) continue;
    entries.push({ name, text: item, explanation: head[2].replace(/^[\s:—–-]+/, '').trim() });
  }
  return entries;
}

/** Every inline code span of `text`. */
function spansOf(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

/** Every inline code span of the prose of `markdown`. */
function codeSpans(markdown: string): string[] {
  return spansOf(parseMarkdown(markdown).prose);
}

/** The code spans of `text` that are a plain field name or a dotted path of them. */
function fieldSpans(text: string): string[] {
  return spansOf(text).filter((s) => /^[A-Za-z]+(\.[A-Za-z]+)*$/.test(s));
}

/** The string-literal unions `text` spells out, e.g. `"a" | "b"`, each sorted. */
function unionsStated(text: string): string[][] {
  const stated: string[][] = [];
  for (const span of spansOf(text)) {
    const members = span.split('|').map((s) => s.trim());
    if (members.length < 2 || !members.every((m) => /^"[^"]*"$/.test(m))) continue;
    stated.push(members.map((m) => m.slice(1, -1)).sort());
  }
  return stated;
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

/** The code spans of the page that name a file path that does not exist. */
function missingPaths(markdown: string): string[] {
  const missing: string[] = [];
  for (const span of codeSpans(markdown)) {
    if (span.startsWith('~/') || /^[a-z]+:\/\//.test(span)) continue;
    if (!/^[\w.-]+(\/[\w.-]+)*\.(ts|js|mjs|cjs|json|md|yml|yaml)$/.test(span)) continue;
    if (!fs.existsSync(path.join(PKG_DIR, span)) && !fs.existsSync(path.join(REPO_ROOT, span))) {
      missing.push(span);
    }
  }
  return missing;
}

// ---------------------------------------------------------------------------
// TypeScript source

function parseSource(file: string): ts.SourceFile {
  return ts.createSourceFile(file, fs.readFileSync(file, 'utf-8'), ts.ScriptTarget.Latest, true);
}

function sourceFiles(): ts.SourceFile[] {
  return fs
    .readdirSync(SRC_DIR)
    .filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts'))
    .map((name) => parseSource(path.join(SRC_DIR, name)));
}

function walk(node: ts.Node, visit: (n: ts.Node) => void): void {
  visit(node);
  node.forEachChild((child) => walk(child, visit));
}

/** The names the entry point exports, read from its export declarations. */
function entryExports(file: string): string[] {
  const found: string[] = [];
  const hasExport = (node: ts.Node): boolean =>
    ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
  for (const statement of parseSource(file).statements) {
    if (ts.isExportDeclaration(statement)) {
      const clause = statement.exportClause;
      if (!clause) throw new Error(`${file}: "export *" hides its names from this test; list them`);
      if (ts.isNamespaceExport(clause)) found.push(clause.name.text);
      else for (const element of clause.elements) found.push(element.name.text);
    } else if (hasExport(statement)) {
      if (ts.isVariableStatement(statement)) {
        for (const decl of statement.declarationList.declarations) {
          if (ts.isIdentifier(decl.name)) found.push(decl.name.text);
        }
      } else if (
        (ts.isFunctionDeclaration(statement) ||
          ts.isClassDeclaration(statement) ||
          ts.isEnumDeclaration(statement) ||
          ts.isInterfaceDeclaration(statement) ||
          ts.isTypeAliasDeclaration(statement)) &&
        statement.name
      ) {
        found.push(statement.name.text);
      }
    }
  }
  return found;
}

/** The object literal `export const contribute = { ... }` of the entry point. */
function contributeObject(file: string): ts.ObjectLiteralExpression {
  for (const statement of parseSource(file).statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const decl of statement.declarationList.declarations) {
      if (ts.isIdentifier(decl.name) && decl.name.text === 'contribute' && decl.initializer) {
        if (ts.isObjectLiteralExpression(decl.initializer)) return decl.initializer;
      }
    }
  }
  throw new Error(`${file}: no "export const contribute = { ... }"`);
}

interface Method {
  name: string;
  /** Members of the method's `params` object type, when its first parameter is one. */
  params?: { name: string; optional: boolean }[];
  /** Field paths of the `ContributionEvent` literal the method builds, if any. */
  fills?: string[];
  /** The value the built event's `type` is set to. */
  type?: string;
}

function propertyName(name: ts.PropertyName): string {
  return ts.isIdentifier(name) || ts.isStringLiteral(name) ? name.text : name.getText();
}

/** The field paths an object literal sets, nested literals as `outer.inner`. */
function literalPaths(literal: ts.ObjectLiteralExpression, prefix = ''): string[] {
  const paths: string[] = [];
  for (const prop of literal.properties) {
    if (!prop.name) continue;
    const name = prefix + propertyName(prop.name);
    if (ts.isPropertyAssignment(prop) && ts.isObjectLiteralExpression(prop.initializer)) {
      paths.push(...literalPaths(prop.initializer, `${name}.`));
    } else {
      paths.push(name);
    }
  }
  return paths;
}

function contributeMethods(file: string): Method[] {
  const methods: Method[] = [];
  for (const prop of contributeObject(file).properties) {
    if (!ts.isMethodDeclaration(prop) || !prop.name) continue;
    const method: Method = { name: propertyName(prop.name) };
    const first = prop.parameters[0]?.type;
    if (first && ts.isTypeLiteralNode(first)) {
      method.params = first.members
        .filter(ts.isPropertySignature)
        .map((m) => ({ name: propertyName(m.name), optional: !!m.questionToken }));
    }
    walk(prop, (node) => {
      if (
        ts.isVariableDeclaration(node) &&
        node.type?.getText() === 'ContributionEvent' &&
        node.initializer &&
        ts.isObjectLiteralExpression(node.initializer)
      ) {
        method.fills = literalPaths(node.initializer);
        for (const p of node.initializer.properties) {
          if (ts.isPropertyAssignment(p) && propertyName(p.name) === 'type' && ts.isStringLiteral(p.initializer)) {
            method.type = p.initializer.text;
          }
        }
      }
    });
    methods.push(method);
  }
  return methods;
}

interface ObjectShape {
  fields: { name: string; optional: boolean }[];
  /** For a field typed as a union of string literals, its sorted members. */
  unions: Map<string, string[]>;
}

/**
 * Every object of src/types.ts by name: each interface under its own name and
 * each inline object type of a field as `Interface.field`.
 */
function declaredShapes(file: string): Map<string, ObjectShape> {
  const shapes = new Map<string, ObjectShape>();
  const add = (key: string, members: ts.NodeArray<ts.TypeElement>): void => {
    const shape: ObjectShape = { fields: [], unions: new Map() };
    for (const member of members) {
      if (!ts.isPropertySignature(member)) continue;
      const name = propertyName(member.name);
      shape.fields.push({ name, optional: !!member.questionToken });
      const type = member.type;
      if (type && ts.isTypeLiteralNode(type)) add(`${key}.${name}`, type.members);
      if (type && ts.isUnionTypeNode(type)) {
        const values = type.types.map((t) =>
          ts.isLiteralTypeNode(t) && ts.isStringLiteral(t.literal) ? t.literal.text : undefined,
        );
        if (values.every((v): v is string => v !== undefined)) shape.unions.set(name, [...values].sort());
      }
    }
    shapes.set(key, shape);
  };
  for (const statement of parseSource(file).statements) {
    if (ts.isInterfaceDeclaration(statement)) add(statement.name.text, statement.members);
  }
  return shapes;
}

/** The initializer of `const <name> = <literal>` in a source file. */
function constant(file: string, name: string): string | number {
  for (const statement of parseSource(file).statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const decl of statement.declarationList.declarations) {
      if (!ts.isIdentifier(decl.name) || decl.name.text !== name || !decl.initializer) continue;
      if (ts.isStringLiteral(decl.initializer)) return decl.initializer.text;
      if (ts.isNumericLiteral(decl.initializer)) return Number(decl.initializer.text.replace(/_/g, ''));
    }
  }
  throw new Error(`${path.relative(REPO_ROOT, file)}: no constant ${name}`);
}

/** The literal tail of the template the Registry URL is built with: `${...}/api/...`. */
function endpointPath(file: string): string {
  let found: string | undefined;
  walk(parseSource(file), (node) => {
    if (ts.isTemplateExpression(node) && node.templateSpans.length === 1) {
      const tail = node.templateSpans[0].literal.text;
      if (node.head.text === '' && tail.startsWith('/api/')) found = tail;
    }
  });
  if (!found) throw new Error(`${path.relative(REPO_ROOT, file)}: no \`\${...}/api/...\` URL template`);
  return found;
}

/**
 * The files the source keeps under ~/.opena2a: the last argument of every
 * `join(...)` whose arguments hold the literal '.opena2a', or a call to a
 * function of the same file that returns such a join.
 */
function opena2aFiles(): Set<string> {
  const files = new Set<string>();
  for (const source of sourceFiles()) {
    const isDirJoin = (node: ts.Node): boolean =>
      ts.isCallExpression(node) &&
      node.expression.getText() === 'join' &&
      node.arguments.some((a) => ts.isStringLiteral(a) && a.text === '.opena2a');
    const dirFunctions = new Set<string>();
    walk(source, (node) => {
      if (ts.isFunctionDeclaration(node) && node.name && node.body) {
        const ret = node.body.statements.find(ts.isReturnStatement);
        if (ret?.expression && isDirJoin(ret.expression)) dirFunctions.add(node.name.text);
      }
    });
    walk(source, (node) => {
      if (!ts.isCallExpression(node) || node.expression.getText() !== 'join') return;
      const underDir =
        isDirJoin(node) ||
        node.arguments.some((a) => ts.isCallExpression(a) && dirFunctions.has(a.expression.getText()));
      const last = node.arguments[node.arguments.length - 1];
      if (underDir && last && ts.isStringLiteral(last) && last.text !== '.opena2a') files.add(last.text);
    });
  }
  return files;
}

/** Every `process.env.NAME` / `process.env['NAME']` the source reads. */
function envRead(): Set<string> {
  const names = new Set<string>();
  for (const source of sourceFiles()) {
    walk(source, (node) => {
      if (ts.isPropertyAccessExpression(node) && node.expression.getText() === 'process.env') names.add(node.name.text);
      if (
        ts.isElementAccessExpression(node) &&
        node.expression.getText() === 'process.env' &&
        ts.isStringLiteral(node.argumentExpression)
      ) {
        names.add(node.argumentExpression.text);
      }
    });
  }
  return names;
}

/**
 * Compile every `ts` code block of the page under strict settings, with the
 * package resolved to its source. Returns the diagnostics as
 * `README.md:<line>: <message>`.
 */
function compileBlocks(markdown: string): string[] {
  const blocks = parseMarkdown(markdown).blocks.filter((b) => b.lang === 'ts' || b.lang === 'typescript');
  const virtual = new Map<string, { code: string; line: number }>();
  blocks.forEach((block, i) => {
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

/** Every name a code block takes from `packageName` by `import { ... }`. */
function importedNames(markdown: string, packageName: string): { name: string; line: number }[] {
  const found: { name: string; line: number }[] = [];
  for (const block of parseMarkdown(markdown).blocks) {
    if (!block.code.includes(packageName)) continue;
    const source = ts.createSourceFile('block.ts', block.code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    for (const statement of source.statements) {
      if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
      if (statement.moduleSpecifier.text !== packageName) continue;
      const clause = statement.importClause;
      if (clause?.name) found.push({ name: 'default', line: block.line });
      const bindings = clause?.namedBindings;
      if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) found.push({ name: (el.propertyName ?? el.name).text, line: block.line });
      }
    }
  }
  return found;
}

// ---------------------------------------------------------------------------
// The README's claims, read from its sections

const FIELDS_HEADING = 'What a contribution holds';
/** The key of ~/.opena2a/config.json the consent check reads. */
const CONSENT_KEY = 'contribute.enabled';
const FILLS_HEADING = 'What each call fills';
const REFERENCE_HEADING = 'Reference';

/** The object a subsection of "What a contribution holds" lists: the last code span of its heading. */
function shapeKey(title: string): string | undefined {
  const spans = spansOf(title);
  return spans.length ? spans[spans.length - 1] : undefined;
}

/** Each nested "  - `contribute.<method>(...)` ..." item of the Reference, by method. */
function methodItems(reference: string): Map<string, string> {
  const items = new Map<string, string>();
  let current: string | undefined;
  for (const line of reference.split('\n')) {
    const item = /^\s+[-*]\s+`contribute\.(\w+)\(/.exec(line);
    if (item) {
      current = item[1];
      items.set(current, line.trim());
    } else if (current && /^\s{4,}\S/.test(line)) {
      items.set(current, `${items.get(current)} ${line.trim()}`);
    } else {
      current = undefined;
    }
  }
  return items;
}

/** The parameters a method item says it takes, split at "optionally". */
function statedParams(item: string): { required: string[]; optional: string[] } | undefined {
  const takes = /\btakes\b([^.]*)\./.exec(item);
  if (!takes) return undefined;
  const [required, optional = ''] = takes[1].split(/\boptionally\b/);
  return { required: fieldSpans(required), optional: fieldSpans(optional) };
}

function diff(label: string, stated: string[], actual: string[]): string[] {
  const s = new Set(stated);
  const a = new Set(actual);
  return [
    ...[...s].filter((x) => !a.has(x)).map((x) => `${label}: README lists \`${x}\`, the code has no such field`),
    ...[...a].filter((x) => !s.has(x)).map((x) => `${label}: the code has \`${x}\`, the README does not list it`),
  ];
}

// ---------------------------------------------------------------------------

const README = fs.readFileSync(README_PATH, 'utf-8');
const EXPORTS = entryExports(ENTRY);
const EXPORT_NAMES = new Set(EXPORTS);
const METHODS = contributeMethods(ENTRY);
const REFERENCE = sections(README, REFERENCE_HEADING)?.body ?? '';
const ENTRIES = listEntries(REFERENCE);
const SHAPES = declaredShapes(path.join(SRC_DIR, 'types.ts'));
const FIELDS = sections(README, FIELDS_HEADING);

describe('packages/contribute/README.md and the package agree', () => {
  it('reads the entry point the package.json publishes', () => {
    const tsconfig = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config as {
      compilerOptions: { outDir: string; rootDir: string };
    };
    const source = (rel: string): string =>
      path.join(PKG_DIR, tsconfig.compilerOptions.rootDir, path.relative(tsconfig.compilerOptions.outDir, rel));
    expect(source(PACKAGE_JSON.main).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(source(PACKAGE_JSON.types).replace(/\.d\.ts$/, '.ts')).toBe(ENTRY);
    expect(EXPORTS).toContain('contribute');
    expect(METHODS.length).toBeGreaterThan(0);
  });

  describe('exports', () => {
    it(`explains every public export under "${REFERENCE_HEADING}"`, () => {
      expect(sections(README, REFERENCE_HEADING), `README.md has no "## ${REFERENCE_HEADING}" heading`).toBeDefined();
      const explained = new Set(ENTRIES.filter((e) => e.explanation.split(/\s+/).length >= 3).map((e) => e.name));
      const missing = EXPORTS.filter((name) => !explained.has(name));
      expect(missing, 'exports of src/index.ts with no "- `name` — what it is for" entry').toEqual([]);
    });

    it(`names under "${REFERENCE_HEADING}" only what the entry point exports`, () => {
      const unknown = ENTRIES.map((e) => e.name).filter((name) => !EXPORT_NAMES.has(name));
      expect(unknown, 'entries naming something src/index.ts does not export').toEqual([]);
    });

    it('calls in its code spans only exports and methods of `contribute`', () => {
      const methods = new Set(METHODS.map((m) => m.name));
      const wrong: string[] = [];
      for (const span of codeSpans(README)) {
        const call = /^([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?\(/.exec(span);
        if (call && !EXPORT_NAMES.has(call[1])) wrong.push(`\`${span}\`: ${call[1]} is not an export`);
        // `contribute.enabled` is the consent key of ~/.opena2a/config.json,
        // checked against config.ts below, not a method.
        for (const m of span.replaceAll(CONSENT_KEY, '').matchAll(/\bcontribute\.([A-Za-z_$][\w$]*)/g)) {
          if (!methods.has(m[1])) wrong.push(`\`${span}\`: contribute has no method ${m[1]}`);
        }
      }
      for (const m of parseMarkdown(README).prose.matchAll(/\bcontribute\.([A-Za-z_$][\w$]*)\(/g)) {
        if (!methods.has(m[1])) wrong.push(`contribute.${m[1]}(: contribute has no method ${m[1]}`);
      }
      expect(wrong).toEqual([]);
    });

    it('imports in its code blocks only what the entry point exports', () => {
      const imported = importedNames(README, PACKAGE_NAME);
      expect(imported.length).toBeGreaterThan(0);
      expect(imported.filter((i) => !EXPORT_NAMES.has(i.name)).map((i) => `README.md:${i.line}: ${i.name}`)).toEqual([]);
    });

    it('explains every method of `contribute`, with the parameters it takes', () => {
      const items = methodItems(REFERENCE);
      const wrong: string[] = [];
      for (const method of METHODS) {
        const item = items.get(method.name);
        if (!item) {
          wrong.push(`contribute.${method.name}: no "  - \`contribute.${method.name}(...)\` ..." item under the contribute entry`);
          continue;
        }
        if (!method.params) continue;
        const stated = statedParams(item);
        if (!stated) {
          wrong.push(`contribute.${method.name}: the item does not say what it "takes"`);
          continue;
        }
        wrong.push(
          ...diff(`contribute.${method.name} required params`, stated.required, method.params.filter((p) => !p.optional).map((p) => p.name)),
          ...diff(`contribute.${method.name} optional params`, stated.optional, method.params.filter((p) => p.optional).map((p) => p.name)),
        );
      }
      for (const name of items.keys()) {
        if (!METHODS.some((m) => m.name === name)) wrong.push(`contribute.${name}: contribute has no such method`);
      }
      expect(wrong).toEqual([]);
    });
  });

  describe('what a contribution holds', () => {
    it(`lists every object of src/types.ts under "${FIELDS_HEADING}", and only those`, () => {
      expect(FIELDS, `README.md has no "## ${FIELDS_HEADING}" heading`).toBeDefined();
      const listed = (FIELDS?.subsections ?? []).map((s) => shapeKey(s.title)).filter((k): k is string => !!k);
      expect(diff('objects', listed, [...SHAPES.keys()])).toEqual([]);
    });

    it('lists for each object exactly the fields the source declares, marking the optional ones', () => {
      const wrong: string[] = [];
      for (const sub of FIELDS?.subsections ?? []) {
        const key = shapeKey(sub.title);
        const shape = key ? SHAPES.get(key) : undefined;
        if (!key || !shape) continue;
        const entries = listEntries(sub.body);
        wrong.push(...diff(key, entries.map((e) => e.name), shape.fields.map((f) => f.name)));
        for (const entry of entries) {
          const field = shape.fields.find((f) => f.name === entry.name);
          if (!field) continue;
          const saysOptional = /^optional\b/i.test(entry.explanation);
          if (field.optional !== saysOptional) {
            wrong.push(
              `${key}.${entry.name}: the code declares it ${field.optional ? 'optional' : 'required'}, ` +
                `the README entry ${saysOptional ? 'opens with' : 'does not open with'} "optional"`,
            );
          }
          const union = shape.unions.get(entry.name);
          if (union) {
            const stated = unionsStated(entry.text);
            if (stated.length === 0) wrong.push(`${key}.${entry.name}: the README does not spell out its values`);
            for (const s of stated) {
              if (s.join('|') !== union.join('|')) {
                wrong.push(`${key}.${entry.name}: README says ${s.join(' | ')}, source says ${union.join(' | ')}`);
              }
            }
          }
        }
      }
      expect(wrong).toEqual([]);
    });

    it(`lists under "${FILLS_HEADING}" exactly the fields each call fills`, () => {
      const fills = FIELDS?.subsections.find((s) => s.title.trim().toLowerCase() === FILLS_HEADING.toLowerCase());
      expect(fills, `README.md has no "### ${FILLS_HEADING}" heading under "${FIELDS_HEADING}"`).toBeDefined();
      const entries = listEntries(fills?.body ?? '');
      const wrong: string[] = [];
      const builders = METHODS.filter((m) => m.fills);
      expect(builders.length).toBeGreaterThan(0);
      for (const method of builders) {
        const entry = entries.find((e) => e.name === `contribute.${method.name}`);
        if (!entry) {
          wrong.push(`contribute.${method.name}: builds an event, but has no "- \`contribute.${method.name}\` — ..." item`);
          continue;
        }
        // The value of `type` is stated as "`type` (always `<value>`)", not a field.
        const fields = fieldSpans(entry.explanation.replace(/\(always `[^`]*`\)/g, ''));
        wrong.push(...diff(`contribute.${method.name}`, fields, method.fills ?? []));
        if (method.type && !entry.explanation.includes(`\`type\` (always \`${method.type}\`)`)) {
          wrong.push(`contribute.${method.name}: sets \`type\` to ${method.type}; the item does not say "\`type\` (always \`${method.type}\`)"`);
        }
      }
      for (const entry of entries) {
        if (!builders.some((m) => entry.name === `contribute.${m.name}`)) {
          wrong.push(`${entry.name}: no method of contribute builds an event by that name`);
        }
      }
      expect(wrong).toEqual([]);
    });
  });

  describe('where and when data is sent', () => {
    const queueFile = path.join(SRC_DIR, 'queue.ts');
    const clientFile = path.join(SRC_DIR, 'client.ts');
    const registry = String(constant(queueFile, 'DEFAULT_REGISTRY_URL'));
    const endpoint = endpointPath(clientFile);

    it('names the default Registry and the endpoint the client posts to, and no other address', () => {
      const spans = codeSpans(README);
      expect(spans, `README names the default Registry ${registry}`).toContain(registry);
      expect(spans, `README names the default endpoint ${registry}${endpoint}`).toContain(`${registry}${endpoint}`);
      expect(spans, `README names the endpoint <registry>${endpoint}`).toContain(`<registry>${endpoint}`);
      const allowed = new Set([registry, `${registry}${endpoint}`, `<registry>${endpoint}`]);
      const wrong = spans
        .filter((s) => /^[a-z]+:\/\//i.test(s) || s.includes('/api/') || s.startsWith('<registry>'))
        .filter((s) => !allowed.has(s));
      expect(wrong, 'addresses in code spans that the client does not send to').toEqual([]);
    });

    it('states the flush threshold, the queue cap and the request timeout the source holds', () => {
      const threshold = Number(constant(queueFile, 'FLUSH_THRESHOLD'));
      const cap = Number(constant(queueFile, 'MAX_QUEUE_SIZE'));
      const timeoutSeconds = Number(constant(clientFile, 'TIMEOUT_MS')) / 1000;
      const prose = parseMarkdown(README).prose;
      expect(prose, 'the flush threshold').toMatch(new RegExp(`\\b${threshold} events or more\\b`));
      expect(prose, 'the queue cap').toMatch(new RegExp(`\\bnewest ${cap} events\\b`));
      expect(prose, 'the request timeout').toMatch(new RegExp(`\\bwithin ${timeoutSeconds} seconds\\b`));
      const counts = [...prose.matchAll(/\b(\d+) events\b/g)].map((m) => Number(m[1]));
      expect(counts.filter((n) => n !== threshold && n !== cap), 'other event counts').toEqual([]);
      const seconds = [...prose.matchAll(/\b(\d+) seconds\b/g)].map((m) => Number(m[1]));
      expect(seconds.filter((n) => n !== timeoutSeconds), 'other timeouts').toEqual([]);
    });

    it('names every file the package keeps under ~/.opena2a, and only those', () => {
      const stated = new Set(
        codeSpans(README)
          .map((s) => /^~\/\.opena2a\/([\w.-]+)$/.exec(s)?.[1])
          .filter((s): s is string => !!s),
      );
      expect(diff('~/.opena2a files', [...stated], [...opena2aFiles()])).toEqual([]);
    });

    it('names the consent switch the package reads', () => {
      const config = fs.readFileSync(path.join(SRC_DIR, 'config.ts'), 'utf-8');
      expect(config, `config.ts reads ${CONSENT_KEY} === true`).toMatch(/\.contribute\?\.enabled === true/);
      expect(codeSpans(README)).toContain(`${CONSENT_KEY}: true`);
      expect(codeSpans(README)).toContain('"contribute": { "enabled": true }');
    });

    it('names exactly the environment variables the package reads', () => {
      const read = envRead();
      const named = codeSpans(README).filter((s) => /^[A-Z][A-Z0-9]*_[A-Z0-9_]+$/.test(s));
      const prose = parseMarkdown(README).prose;
      const wrong = diff('environment variables', named, [...read]);
      if (read.size > 0 && /reads no environment variable/.test(prose)) {
        wrong.push(`README says the package reads no environment variable; it reads ${[...read].join(', ')}`);
      }
      if (read.size === 0 && !/reads no environment variable/.test(prose)) {
        wrong.push('the package reads no environment variable, and the README does not say so');
      }
      expect(wrong).toEqual([]);
    });
  });

  it('shows code that compiles against the package source', () => {
    expect(compileBlocks(README)).toEqual([]);
  }, 120_000);

  it('names only files that exist', () => {
    expect(missingPaths(README)).toEqual([]);
  });

  it('has relative links that all resolve', () => {
    expect(brokenLinks(README, README_PATH)).toEqual([]);
  });
});

describe('the checks above fail when they should', () => {
  const page = [
    '# pkg',
    '',
    '## What a contribution holds',
    '',
    '### The batch: `Batch`',
    '',
    '- `kept` — a field.',
    '- `extra` — optional: a field the code does not have.',
    '',
    '### What each call fills',
    '',
    '- `contribute.scanResult` — `type` (always `scan_result`), `tool`, `package.name`.',
    '',
    '## Reference',
    '',
    '- `contribute` — the object.',
    '  - `contribute.scanResult(params)` takes `tool` and `score`, and optionally `verbose`. Returns `Promise<void>`.',
    '  - `contribute.flush(registryUrl?)` submits.',
    '- `ghost` — names an export that is not there.',
    '',
    '[ok](#reference) [bad](#nowhere) [missing](./no-such-file.md) [site](https://example.com) `src/nope.ts`',
  ].join('\n');

  it('reads the objects and fields a page lists', () => {
    const fields = sections(page, 'What a contribution holds');
    expect(fields?.subsections.map((s) => shapeKey(s.title))).toEqual(['Batch', undefined]);
    expect(listEntries(fields?.subsections[0].body ?? '').map((e) => e.name)).toEqual(['kept', 'extra']);
    expect(diff('Batch', ['kept', 'extra'], ['kept', 'other'])).toEqual([
      'Batch: README lists `extra`, the code has no such field',
      'Batch: the code has `other`, the README does not list it',
    ]);
  });

  it('reads the fields a call fills, leaving out the type value', () => {
    const fills = sections(page, 'What a contribution holds')?.subsections[1];
    const entry = listEntries(fills?.body ?? '')[0];
    expect(entry.name).toBe('contribute.scanResult');
    expect(fieldSpans(entry.explanation)).toEqual(['type', 'tool', 'package.name']);
    expect(fieldSpans('`type` (always `detection`), `tool`'.replace(/\(always `[^`]*`\)/g, ''))).toEqual(['type', 'tool']);
  });

  it('reads the Reference entries, the method items and their parameters', () => {
    const reference = sections(page, 'Reference')?.body ?? '';
    expect(listEntries(reference).map((e) => e.name)).toEqual(['contribute', 'ghost']);
    const items = methodItems(reference);
    expect([...items.keys()]).toEqual(['scanResult', 'flush']);
    expect(statedParams(items.get('scanResult') ?? '')).toEqual({ required: ['tool', 'score'], optional: ['verbose'] });
    expect(statedParams(items.get('flush') ?? '')).toBeUndefined();
  });

  it('reads what the source declares', () => {
    expect(EXPORTS).toContain('ContributionEvent');
    expect(METHODS.find((m) => m.name === 'scanResult')?.fills).toContain('package.name');
    expect(METHODS.find((m) => m.name === 'flush')?.fills).toBeUndefined();
    expect(SHAPES.get('ContributionEvent')?.unions.get('type')).toContain('scan_result');
    expect(SHAPES.has('ContributionEvent.scanSummary')).toBe(true);
    expect(opena2aFiles().size).toBeGreaterThan(0);
  });

  it('reports links and paths that do not resolve, and leaves external ones alone', () => {
    expect(brokenLinks(page, README_PATH)).toEqual([
      '#nowhere: no heading with that anchor',
      './no-such-file.md: no such file in the repository',
    ]);
    expect(missingPaths(page)).toEqual(['src/nope.ts']);
  });

  it('reports code that does not compile against the source', () => {
    const md = ['```ts', `import { shouldFlush } from "${PACKAGE_NAME}";`, 'shouldFlush(42);', '```'].join('\n');
    const errors = compileBlocks(md);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/^README\.md:3: .*number.*string/);
  }, 120_000);
});
