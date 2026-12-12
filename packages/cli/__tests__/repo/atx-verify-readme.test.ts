/**
 * packages/atx-verify/README.md is the npm page of @opena2a/atx-verify, the
 * offline verifier for ATX credentials. This suite fails when the page and the
 * package drift apart:
 *
 * 1. Identity: the title is the package name of package.json; the install line
 *    is there exactly when the package is published (no `"private": true`) and
 *    names that package; the Node.js range is `engines.node`.
 * 2. Exports: every public export of the entry point (src/index.ts, the source
 *    of the `main` and `types` the package.json publishes) has an entry under
 *    "Reference" that opens with the name in a code span and says what it is
 *    for. Every such entry, and every name a code block imports from the
 *    package, is an export of the entry point.
 * 3. Literal unions: where an entry spells out a union of string literals, it
 *    is the union the source declares for that name.
 * 4. Results: every row of the table under "Results" pairs a reject category
 *    with a reason the source passes to `reject(...)` with that category, and
 *    every `reject(...)` of the source has a row. A `<placeholder>` stands for
 *    each value the source interpolates. Every field the section names is a
 *    field of the result, the context, the credential or an export.
 * 5. Errors: every message the verifier source throws with `throw new
 *    Error(...)` is quoted under "Where it throws"; every message and error
 *    class that section quotes is one the source throws (or a JavaScript
 *    built-in error); and the throws it lists for `verify` still happen.
 * 6. Examples: every `ts` code block compiles under strict TypeScript against
 *    the package's source.
 * 7. Names and paths: every `@opena2a/...` package named in a code span is a
 *    workspace package, every file path in a code span exists, and every
 *    relative link resolves to a file in the repository and every `#anchor` to
 *    a heading. External URLs are not fetched.
 *
 * Every expected value is read from disk: the README, package.json and the
 * package's source. No network, and no build: the source is read as TypeScript
 * and, for the throws of 5, run from src/ through vitest, never from dist/.
 */
import { describe, it, expect } from 'vitest';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';
import { LocalAtxVerifier, canonicalPayloadV11, type Atx, type AtxTrustAnchors } from '../../../atx-verify/src/index.js';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'atx-verify');
const SRC_DIR = path.join(PKG_DIR, 'src');
const README_PATH = path.join(PKG_DIR, 'README.md');
const REFERENCE_HEADING = 'Reference';
const RESULTS_HEADING = 'Results';
const THROWS_HEADING = 'Where it throws';

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  private?: boolean;
  main: string;
  types: string;
  exports: Record<string, { types: string; default: string }>;
  engines?: { node?: string };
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

/** Every inline code span of the prose of `markdown`. */
function codeSpans(markdown: string): string[] {
  return [...parseMarkdown(markdown).prose.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

interface TableRow {
  /** 1-based line within the text the row was read from. */
  line: number;
  cells: string[];
}

/** The body rows of every pipe table in `text` (header and divider rows dropped). */
function tableRows(text: string): TableRow[] {
  const rows: TableRow[] = [];
  const lines = text.split('\n');
  lines.forEach((line, i) => {
    if (!/^\s*\|.*\|\s*$/.test(line)) return;
    if (/^\s*\|[\s|:-]+\|\s*$/.test(line)) return;
    if (i + 1 < lines.length && /^\s*\|[\s|:-]+\|\s*$/.test(lines[i + 1])) return;
    const cells = line.trim().slice(1, -1).split('|').map((c) => c.trim());
    rows.push({ line: i + 1, cells });
  });
  return rows;
}

/** The text of a cell that is one code span, else undefined. */
function spanCell(cell: string | undefined): string | undefined {
  return cell === undefined ? undefined : /^`([^`]+)`$/.exec(cell)?.[1];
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

/** The package's non-test source files. */
function sourceFiles(): string[] {
  return fs
    .readdirSync(SRC_DIR)
    .filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts'))
    .map((name) => path.join(SRC_DIR, name));
}

function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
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
 * Each type alias of the package's source that is a union of string literals
 * only, by name, as a sorted list of its members.
 */
function literalUnions(): Map<string, string[]> {
  const unions = new Map<string, string[]>();
  for (const file of sourceFiles()) {
    for (const statement of parseSource(file).statements) {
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

/** The string-literal unions a text spells out, e.g. `"a" | "b"`. */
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

/** The property, method and parameter-property names each interface and class of the source declares. */
function declaredMembers(): Set<string> {
  const names = new Set<string>();
  for (const file of sourceFiles()) {
    walk(parseSource(file), (node) => {
      if (
        (ts.isPropertySignature(node) || ts.isMethodSignature(node) || ts.isMethodDeclaration(node) || ts.isPropertyDeclaration(node)) &&
        ts.isIdentifier(node.name)
      ) {
        names.add(node.name.text);
      }
    });
  }
  return names;
}

/**
 * A message the source builds: literal text, and `null` for each value it
 * interpolates. One expression can build several (a `cond ? a : b`).
 */
type Message = (string | null)[];

function messagesOf(expr: ts.Expression): Message[] {
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return [[expr.text]];
  if (ts.isParenthesizedExpression(expr)) return messagesOf(expr.expression);
  if (ts.isTemplateExpression(expr)) {
    const parts: Message = [expr.head.text];
    for (const span of expr.templateSpans) parts.push(null, span.literal.text);
    return [parts];
  }
  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const out: Message[] = [];
    for (const left of messagesOf(expr.left)) for (const right of messagesOf(expr.right)) out.push([...left, ...right]);
    return out;
  }
  if (ts.isConditionalExpression(expr)) return [...messagesOf(expr.whenTrue), ...messagesOf(expr.whenFalse)];
  return [[null]];
}

const escapeRegExp = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** A pattern that matches the README's spelling of a message: `<name>` for each interpolated value. */
function messagePattern(message: Message): RegExp {
  return new RegExp(`^${message.map((p) => (p === null ? '<[^<>]+>' : escapeRegExp(p))).join('')}$`);
}

/** The README spelling of a message with `<value>` for each interpolation (for error output only). */
function messageText(message: Message): string {
  return message.map((p) => p ?? '<value>').join('');
}

interface SourceReject {
  category: string;
  message: Message;
  where: string;
}

/** Every `reject('<CATEGORY>', <reason>)` call of the source, one per reason it can build. */
function sourceRejects(): SourceReject[] {
  const found: SourceReject[] = [];
  for (const file of sourceFiles()) {
    const source = parseSource(file);
    walk(source, (node) => {
      if (!ts.isCallExpression(node) || !ts.isIdentifier(node.expression) || node.expression.text !== 'reject') return;
      const [category, reason] = node.arguments;
      if (!category || !reason || !ts.isStringLiteral(category)) return;
      const line = source.getLineAndCharacterOfPosition(node.getStart()).line + 1;
      for (const message of messagesOf(reason)) {
        found.push({ category: category.text, message, where: `${path.basename(file)}:${line}` });
      }
    });
  }
  return found;
}

interface SourceThrow {
  errorClass: string;
  message: Message;
  where: string;
}

/** Every `throw new X(<message>)` of the source. */
function sourceThrows(): SourceThrow[] {
  const found: SourceThrow[] = [];
  for (const file of sourceFiles()) {
    const source = parseSource(file);
    walk(source, (node) => {
      if (!ts.isThrowStatement(node) || !node.expression || !ts.isNewExpression(node.expression)) return;
      const ctor = node.expression.expression;
      const arg = node.expression.arguments?.[0];
      if (!ts.isIdentifier(ctor) || !arg) return;
      const line = source.getLineAndCharacterOfPosition(node.getStart()).line + 1;
      for (const message of messagesOf(arg)) {
        found.push({ errorClass: ctor.text, message, where: `${path.basename(file)}:${line}` });
      }
    });
  }
  return found;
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
 * package resolved to its source. Returns the diagnostics as
 * `README.md:<line>: <message>`.
 */
function compileBlocks(markdown: string): string[] {
  const blocks = parseMarkdown(markdown).blocks.filter((b) => b.lang === 'ts' || b.lang === 'typescript');
  const virtual = new Map<string, { code: string; line: number }>();
  blocks.forEach((block, i) => {
    // `export {}` makes each block a module, so two blocks may declare the
    // same name.
    virtual.set(path.join(PKG_DIR, `__readme_block_${i}.ts`), { code: `${block.code}\nexport {};\n`, line: block.line });
  });
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ES2022,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    noEmit: true,
    skipLibCheck: true,
    esModuleInterop: true,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
    types: ['node'],
    typeRoots: [path.join(REPO_ROOT, 'node_modules', '@types')],
    paths: { [PACKAGE_NAME]: [path.join(SRC_DIR, 'index.ts')] },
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
// The checks, as functions of the page so the self-tests below can feed them
// a broken one.

/** Rows of the Results table that name no `reject(...)` of the source, and rejects with no row. */
function resultProblems(results: string, rejects: SourceReject[]): string[] {
  const problems: string[] = [];
  const rows = tableRows(results)
    .map((row) => ({ line: row.line, category: spanCell(row.cells[0]), reason: spanCell(row.cells[1]) }))
    .filter((row): row is { line: number; category: string; reason: string } => !!row.category && !!row.reason);
  if (rows.length === 0) problems.push(`"${RESULTS_HEADING}" has no table of \`CATEGORY\` | \`reason\` rows`);
  for (const row of rows) {
    const match = rejects.some((r) => r.category === row.category && messagePattern(r.message).test(row.reason));
    if (!match) problems.push(`row ${row.category} "${row.reason}": the source rejects with no such category and reason`);
  }
  for (const r of rejects) {
    const listed = rows.some((row) => row.category === r.category && messagePattern(r.message).test(row.reason));
    if (!listed) problems.push(`${r.where}: ${r.category} "${messageText(r.message)}" has no row`);
  }
  return problems;
}

/** Messages and error classes "Where it throws" names that the source does not throw, and source throws it omits. */
function throwProblems(throwsText: string, throwsInSource: SourceThrow[], rejects: SourceReject[], exportNames: Set<string>): string[] {
  const problems: string[] = [];
  const spans = codeSpans(throwsText);
  for (const t of throwsInSource.filter((t) => t.errorClass === 'Error')) {
    if (!spans.some((s) => messagePattern(t.message).test(s))) {
      problems.push(`${t.where}: throws "${messageText(t.message)}", which "${THROWS_HEADING}" does not quote`);
    }
  }
  for (const span of spans) {
    if (/^[A-Z][A-Za-z]*Error$/.test(span)) {
      const thrown = throwsInSource.some((t) => t.errorClass === span) && exportNames.has(span);
      const builtin = (globalThis as Record<string, unknown>)[span];
      const isBuiltinError = typeof builtin === 'function' && (builtin === Error || builtin.prototype instanceof Error);
      if (!thrown && !isBuiltinError) problems.push(`error class ${span}: neither exported and thrown by the source nor built in`);
      continue;
    }
    if (!/\s/.test(span)) continue;
    const isThrow = throwsInSource.some((t) => messagePattern(t.message).test(span));
    const isReasonHead = rejects.some((r) => typeof r.message[0] === 'string' && r.message[0].startsWith(span));
    if (!isThrow && !isReasonHead) problems.push(`"${span}": no message of the source reads so`);
  }
  return problems;
}

/** Fields the Results prose names that no interface, class or export of the source declares. */
function fieldProblems(results: string, known: Set<string>): string[] {
  const problems: string[] = [];
  // The list items of the section's own text: its tables and subsections
  // name messages, not fields.
  const own = results.split(/^#{1,6}\s/m)[0];
  const prose = own
    .split('\n')
    .filter((line) => /^[-*]\s|^\s+\S/.test(line) && !/^\s*\|/.test(line))
    .join('\n');
  for (const span of codeSpans(prose)) {
    const field = /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)(?::\s*(?:true|false))?$/.exec(span);
    if (!field) continue;
    for (const part of field[1].split('.')) {
      if (['true', 'false', 'null', 'undefined', 'result'].includes(part)) continue;
      if (!known.has(part)) problems.push(`\`${span}\`: ${part} is not a field the source declares`);
    }
  }
  return problems;
}

/** The install lines of the page, and what is wrong with them for this package.json. */
function installProblems(markdown: string, pkg: { name: string; private?: boolean }): string[] {
  const problems: string[] = [];
  const lines = parseMarkdown(markdown)
    .blocks.flatMap((b) => b.code.split('\n'))
    .concat(codeSpans(markdown))
    .map((l) => l.trim())
    .filter((l) => /^(?:npm|pnpm|yarn)\s+(?:install|i|add)\b/.test(l));
  if (pkg.private) {
    for (const line of lines) problems.push(`"${line}": the package is private and is not installed from a registry`);
    return problems;
  }
  if (!lines.includes(`npm install ${pkg.name}`)) problems.push(`no "npm install ${pkg.name}" line`);
  for (const line of lines) {
    if (line !== `npm install ${pkg.name}`) problems.push(`"${line}" is not "npm install ${pkg.name}"`);
  }
  return problems;
}

// ---------------------------------------------------------------------------

const README = fs.readFileSync(README_PATH, 'utf-8');
const ENTRY = path.join(SRC_DIR, 'index.ts');
const EXPORTS = entryExports(ENTRY);
const EXPORT_NAMES = new Set(EXPORTS.map((e) => e.name));
const REFERENCE = section(README, REFERENCE_HEADING) ?? '';
const ENTRIES = referenceEntries(REFERENCE);
const REJECTS = sourceRejects();
const THROWS = sourceThrows();

describe('packages/atx-verify/README.md and the package agree', () => {
  it('reads the entry point the package.json publishes', () => {
    const tsconfig = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config as {
      compilerOptions: { outDir: string; rootDir: string };
    };
    const built = (rel: string): string =>
      path.join(PKG_DIR, tsconfig.compilerOptions.rootDir, path.relative(tsconfig.compilerOptions.outDir, rel));
    expect(built(PACKAGE_JSON.main).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(built(PACKAGE_JSON.types).replace(/\.d\.ts$/, '.ts')).toBe(ENTRY);
    expect(built(PACKAGE_JSON.exports['.'].default).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(EXPORTS.length).toBeGreaterThan(0);
  });

  it('is titled with the package name', () => {
    expect(README.split('\n')[0]).toBe(`# ${PACKAGE_NAME}`);
  });

  it('has an install line exactly when the package is published, naming it', () => {
    expect(installProblems(README, PACKAGE_JSON)).toEqual([]);
  });

  it('states the Node.js range package.json requires, and no other', () => {
    const range = PACKAGE_JSON.engines?.node;
    const stated = [...parseMarkdown(README).prose.matchAll(/Node(?:\.js)?\s+`([<>=^~\d][^`]*)`/g)].map((m) => m[1]);
    if (range) expect(stated).toEqual([range]);
    else expect(stated).toEqual([]);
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
    const unions = literalUnions();
    const wrong: string[] = [];
    for (const entry of ENTRIES) {
      const declared = unions.get(entry.name);
      if (!declared) continue;
      const stated = unionsStated(entry.text);
      if (stated.length === 0) wrong.push(`${entry.name}: the entry does not spell out ${declared.join(' | ')}`);
      for (const s of stated) {
        if (s.join('|') !== declared.join('|')) {
          wrong.push(`${entry.name}: README says ${s.join(' | ')}, source says ${declared.join(' | ')}`);
        }
      }
    }
    expect(wrong).toEqual([]);
  });

  it(`lists under "${RESULTS_HEADING}" every rejection the source returns, and no other`, () => {
    expect(REJECTS.length).toBeGreaterThan(0);
    expect(resultProblems(section(README, RESULTS_HEADING) ?? '', REJECTS)).toEqual([]);
  });

  it(`names under "${RESULTS_HEADING}" only fields the source declares`, () => {
    const known = new Set([...declaredMembers(), ...EXPORT_NAMES, ...(literalUnions().get('RejectCategory') ?? [])]);
    expect(fieldProblems(section(README, RESULTS_HEADING) ?? '', known)).toEqual([]);
  });

  it(`quotes under "${THROWS_HEADING}" what the source throws, and nothing it does not`, () => {
    const throwsText = section(README, THROWS_HEADING);
    expect(throwsText, `README.md has no "${THROWS_HEADING}" heading`).toBeDefined();
    expect(throwProblems(throwsText ?? '', THROWS, REJECTS, EXPORT_NAMES)).toEqual([]);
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
      if (/^[\w.-]+(\/[\w.-]+)*\.(ts|js|mjs|cjs|json|md|yml|yaml)$/.test(span) || /^src(\/[\w.-]+)*$/.test(span)) {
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

describe(`the behaviour "${THROWS_HEADING}" and "What it does not verify" state still holds`, () => {
  const issuer = 'did:opena2a:authority:example.org';
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  const anchors: AtxTrustAnchors = {
    trustedIssuers: [issuer],
    publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: Buffer.from(jwk.x, 'base64url').toString('hex'), keyId: `${issuer}#key-1` }],
    crl: { entries: [] },
  };
  const verifier = new LocalAtxVerifier(anchors);
  const credential = (over: Partial<Atx> = {}): Atx => ({
    atcVersion: '1.1',
    agentId: 'example-agent',
    agentDid: 'did:opena2a:agent:example-agent',
    version: '1.0.0',
    contentHash: 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    issuerDid: issuer,
    trustLevel: 2,
    trustScore: 80,
    issuedAt: new Date(Date.now() - 60_000).toISOString(),
    expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    capabilities: ['registry:read'],
    signatures: [],
    ...over,
  });
  const signed = (atx: Atx): Atx => ({
    ...atx,
    signatures: [
      { algorithm: 'Ed25519', value: crypto.sign(null, canonicalPayloadV11(atx), privateKey).toString('base64'), keyId: `${issuer}#key-1` },
    ],
  });

  it('accepts a credential signed as "Building a test credential" shows', () => {
    const result = verifier.verifyCredential(JSON.stringify(signed(credential())));
    expect(result.valid).toBe(true);
    expect(result.context?.signedCapabilities).toBe(true);
  });

  it('rejects a fold-colliding duplicate member as MALFORMED', () => {
    const result = verifier.verifyCredential('{"trustLevel":4,"TRUSTLEVEL":9}');
    expect(result.rejectCategory).toBe('MALFORMED');
  });

  it('throws a TypeError on signatures that are not iterable or hold null', () => {
    expect(() => verifier.verify(credential({ signatures: 5 as unknown as Atx['signatures'] }))).toThrow(TypeError);
    expect(() => verifier.verify(credential({ signatures: [null] as unknown as Atx['signatures'] }))).toThrow(TypeError);
    expect(() => verifier.verifyCredential(JSON.stringify(credential({ signatures: {} as unknown as Atx['signatures'] })))).toThrow(TypeError);
  });

  it('throws on a v1.0 issuedAt that does not parse, and rejects it on v1.1', () => {
    expect(() => verifier.verify(credential({ atcVersion: '1.0', issuedAt: 'nope' }))).toThrow('invalid RFC 3339 timestamp: nope');
    const v11 = verifier.verify(credential({ issuedAt: 'nope' }));
    expect(v11.rejectCategory).toBe('MALFORMED');
    expect(v11.reason).toMatch(/^v1\.1 canonicalization failed: /);
  });

  it('keeps the signature valid when jurisdiction or a sub-integer trustLevel changes', () => {
    const atx = signed(credential());
    const result = verifier.verify({ ...atx, trustLevel: 2.5, jurisdiction: ['XX'] });
    expect(result.valid).toBe(true);
    expect(result.context?.trustLevel).toBe(2.5);
    expect(result.context?.jurisdiction).toEqual(['XX']);
  });

  it('does not compare issuedAt with the clock', () => {
    const result = verifier.verify(signed(credential({ issuedAt: new Date(Date.now() + 3_600_000).toISOString() })));
    expect(result.valid).toBe(true);
  });

  it('skips a signature entry of another algorithm', () => {
    const atx = signed(credential());
    const result = verifier.verify({ ...atx, signatures: [...atx.signatures, { algorithm: 'RSA', value: 'AAAA' }] });
    expect(result.valid).toBe(true);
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

  it('reports links that do not resolve and leaves external ones alone', () => {
    expect(brokenLinks(page, README_PATH)).toEqual([
      '#nowhere: no heading with that anchor',
      './no-such-file.md: no such file in the repository',
    ]);
  });

  it('reads the reasons the source builds, interpolations and branches included', () => {
    const texts = REJECTS.map((r) => `${r.category} ${messageText(r.message)}`);
    expect(texts).toContain('UNSUPPORTED_VERSION atcVersion is missing (supported: "1.0", "1.1")');
    expect(texts).toContain('UNSUPPORTED_VERSION unsupported atcVersion <value>');
    expect(texts.some((t) => t.startsWith('MALFORMED credential contains duplicate member "<value>" (strict parse'))).toBe(true);
  });

  it('reports a result row the source does not return, and a reject with no row', () => {
    const rejects: SourceReject[] = [
      { category: 'EXPIRED', message: ['expired at ', null], where: 'x.ts:1' },
      { category: 'REVOKED', message: ['revoked'], where: 'x.ts:2' },
    ];
    const table = [
      '| Category | Reason | When |',
      '|---|---|---|',
      '| `EXPIRED` | `expired at <expiresAt>` | ok |',
      '| `EXPIRED` | `expired at` | no placeholder |',
      '| `GONE` | `revoked` | no such category |',
    ].join('\n');
    expect(resultProblems(table, rejects)).toEqual([
      'row EXPIRED "expired at": the source rejects with no such category and reason',
      'row GONE "revoked": the source rejects with no such category and reason',
      'x.ts:2: REVOKED "revoked" has no row',
    ]);
  });

  it('reports a thrown message left out, and a message or error class the source does not throw', () => {
    const thrown: SourceThrow[] = [
      { errorClass: 'Error', message: ['bad time: ', null], where: 'x.ts:1' },
      { errorClass: 'Error', message: ['left out'], where: 'x.ts:2' },
    ];
    const text = 'It throws `bad time: <value>`, a `TypeError`, a `MadeUpError` and `never thrown here`.';
    expect(throwProblems(text, thrown, [], new Set())).toEqual([
      'x.ts:2: throws "left out", which "Where it throws" does not quote',
      'error class MadeUpError: neither exported and thrown by the source nor built in',
      '"never thrown here": no message of the source reads so',
    ]);
  });

  it('reports a result field the source does not declare', () => {
    expect(fieldProblems('- `valid: true` with `context.nope` and `[x]`', new Set(['valid', 'context']))).toEqual([
      '`context.nope`: nope is not a field the source declares',
    ]);
  });

  it('reports a missing, wrong or forbidden install line', () => {
    const md = (line: string): string => ['```sh', line, '```'].join('\n');
    expect(installProblems(md('npm install @x/y'), { name: '@x/y' })).toEqual([]);
    expect(installProblems(md('npm install @x/z'), { name: '@x/y' })).toEqual([
      'no "npm install @x/y" line',
      '"npm install @x/z" is not "npm install @x/y"',
    ]);
    expect(installProblems(md('npm install @x/y'), { name: '@x/y', private: true })).toEqual([
      '"npm install @x/y": the package is private and is not installed from a registry',
    ]);
  });

  it('reports code that does not compile against the source', () => {
    const md = ['```ts', `import { normalizeRfc3339 } from "${PACKAGE_NAME}";`, 'normalizeRfc3339(42);', '```'].join('\n');
    const errors = compileBlocks(md);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/^README\.md:3: .*number.*string/);
  }, 120_000);

  it('reads type-only and value exports from the entry point', () => {
    expect(EXPORTS.filter((e) => e.typeOnly).map((e) => e.name)).toContain('RejectCategory');
    expect(EXPORTS.filter((e) => !e.typeOnly).map((e) => e.name)).toContain('LocalAtxVerifier');
  });
});
