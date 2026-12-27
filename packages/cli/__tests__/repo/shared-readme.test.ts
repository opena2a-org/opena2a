/**
 * packages/shared/README.md is the npm page of @opena2a/shared. This suite
 * fails when the page and the package drift apart. It lives in this folder
 * because the tests of the repository's documents live here, whichever
 * package a document describes (check-core-readme.test.ts and
 * ai-classifier-readme.test.ts beside it).
 *
 * 1. Surface: package.json publishes one entry point (src/index.ts, built)
 *    and declares no sub-path, as the page says.
 * 2. Exports, both ways: every export of the entry point has an entry under
 *    "Reference" that says what it is for, and every entry there is an
 *    export. Every export of the package's other source files that the entry
 *    point does not re-export has an entry under "Outside the entry point",
 *    with the built file that holds it, and every entry there is such an
 *    export. A code span anywhere on the page that is written as a call,
 *    `name(...)`, names an export.
 * 3. What an export takes and returns: an entry for a function opens with
 *    the signature the source declares, parameter for parameter, and an
 *    entry for a type that has fields lists those fields, with `?` on the
 *    ones that may be left out.
 * 4. Examples: every `ts` code block compiles under strict TypeScript
 *    against the package's source, and is run here against that source; what
 *    it prints is the `text` block that follows it.
 * 5. Behaviour: what the entries say a function returns, writes or leaves
 *    alone is what the function does when it is called here.
 * 6. Names and links: every `@opena2a/...` package in a code span is a
 *    workspace package, and every relative link resolves.
 *
 * How the source is read: as TypeScript for the names, signatures and
 * fields, and imported into this process and called for everything else.
 * Nothing is read from dist/, no process is started and nothing is fetched.
 * Each test gets a fresh copy of the package and a scratch directory that
 * stands in for the home directory, for `OPENA2A_HOME` and for the system's
 * temporary directory; nothing is written outside it.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import ts from 'typescript';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'shared');
const SRC_DIR = path.join(PKG_DIR, 'src');
const ENTRY = path.join(SRC_DIR, 'index.ts');
const README_PATH = path.join(PKG_DIR, 'README.md');
const REFERENCE_HEADING = 'Reference';
const OUTSIDE_HEADING = 'Outside the entry point';

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  main: string;
  types: string;
  exports?: unknown;
};
const PACKAGE_NAME = PACKAGE_JSON.name;

type Shared = typeof import('../../../shared/src/index.js');
type UserConfigModule = typeof import('../../../shared/src/user-config.js');
type ConfigModule = typeof import('../../../shared/src/config.js');

/**
 * A fresh copy of the package's source, loaded into this process. Fresh
 * because the package keeps its default user config in memory, and one test
 * must not start from what another left there.
 */
async function loadShared(): Promise<Shared> {
  vi.resetModules();
  return import('../../../shared/src/index.js');
}

// ---------------------------------------------------------------------------
// Scratch directory: home, OPENA2A_HOME and the temporary directory of a test

const REAL_TMP = fs.realpathSync(os.tmpdir());
const ENV_KEYS = ['HOME', 'USERPROFILE', 'OPENA2A_HOME', 'TMPDIR', 'TMP', 'TEMP'] as const;

let root = '';
/** Stands in for the home directory of the operating system user. */
let home = '';
/** What OPENA2A_HOME names: an empty directory when a test starts. */
let userHome = '';
let savedEnv: Record<string, string | undefined> = {};

beforeEach(() => {
  root = fs.mkdtempSync(path.join(REAL_TMP, 'shared-readme-'));
  home = path.join(root, 'home');
  userHome = path.join(root, 'opena2a-home');
  const tmp = path.join(root, 'tmp');
  for (const dir of [home, userHome, tmp]) fs.mkdirSync(dir);
  savedEnv = Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.OPENA2A_HOME = userHome;
  process.env.TMPDIR = tmp;
  process.env.TMP = tmp;
  process.env.TEMP = tmp;
  // Every write below lands under `root` only if these two hold.
  expect(os.homedir()).toBe(home);
  expect(os.tmpdir()).toBe(tmp);
});

afterEach(() => {
  vi.restoreAllMocks();
  for (const key of ENV_KEYS) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
  fs.rmSync(root, { recursive: true, force: true });
});

const configFile = (): string => path.join(userHome, 'config.json');
const historyFile = (): string => path.join(home, '.opena2a', 'history.json');

function readJson(file: string): Record<string, any> {
  return JSON.parse(fs.readFileSync(file, 'utf-8')) as Record<string, any>;
}

function writeJson(file: string, value: unknown): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
}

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
  /** The whole of the first code span: a name, or a function's signature. */
  head: string;
  /** The whole item. */
  text: string;
  /** The words after the first code span. */
  explanation: string;
}

/** The list items of `text` that open with a code span: "- `name(arg: T): R` -- what it is for". */
function referenceEntries(text: string): ReferenceEntry[] {
  const entries: ReferenceEntry[] = [];
  for (const line of text.split('\n')) {
    const item = /^[-*]\s+`([^`\n]+)`(.*)$/.exec(line);
    if (!item) continue;
    const name = /^[A-Za-z_$][\w$]*/.exec(item[1])?.[0];
    if (!name) continue;
    entries.push({
      name,
      head: item[1],
      text: line,
      explanation: item[2].replace(/^[\s:—–-]+/, '').trim(),
    });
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

/** The relative links of the page that do not resolve, as `target: reason`. */
function brokenLinks(markdown: string, fromFile: string): string[] {
  const broken: string[] = [];
  const prose = parseMarkdown(markdown).prose;
  const anchors = new Set(
    [...prose.matchAll(/^#{1,6}\s+(.*?)\s*#*\s*$/gm)].map((m) => slug(m[1])),
  );
  const targets = [...prose.replace(/`[^`\n]+`/g, '').matchAll(/\]\(\s*<?([^)\s>]+)>?\s*\)/g)].map((m) => m[1]);
  for (const target of targets) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) continue;
    const [filePart, anchor] = target.split('#', 2);
    if (filePart) {
      const resolved = path.resolve(path.dirname(fromFile), decodeURIComponent(filePart));
      if (!resolved.startsWith(REPO_ROOT + path.sep) || !fs.existsSync(resolved)) {
        broken.push(`${target}: no such file in the repository`);
      }
    } else if (anchor !== undefined && !anchors.has(anchor)) {
      broken.push(`${target}: no heading with that anchor`);
    }
  }
  return broken;
}

// ---------------------------------------------------------------------------
// TypeScript source

interface Declared {
  name: string;
  kind: 'function' | 'value' | 'type';
  /** Source file, relative to src/, without its extension. */
  module: string;
  /** For a function: `name(a: T, b?: U): R`, as the page writes it. */
  signature?: string;
  /** For an interface: its fields in order, `?` on the optional ones. */
  fields?: string[];
  /** For a function: how many parameters come before the first that has a default. */
  arity?: number;
  /** For a type alias: its text, a union of string literals written with double quotes. */
  alias?: string;
}

function parseSource(file: string): ts.SourceFile {
  return ts.createSourceFile(file, fs.readFileSync(file, 'utf-8'), ts.ScriptTarget.Latest, true);
}

/** What one source file declares with `export`, read from its top-level statements. */
function declaredExports(file: string): Declared[] {
  const found: Declared[] = [];
  const module = path.basename(file, '.ts');
  const exported = (node: ts.Node): boolean =>
    ts.canHaveModifiers(node) &&
    (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
  for (const statement of parseSource(file).statements) {
    if (ts.isExportDeclaration(statement)) {
      throw new Error(`${file}: re-exports are read from the entry point only`);
    }
    if (!exported(statement)) continue;
    if (ts.isFunctionDeclaration(statement) && statement.name) {
      const name = statement.name.text;
      const params = statement.parameters.map((p) => {
        if (!p.type) throw new Error(`${file}: parameter ${p.name.getText()} of ${name} has no type`);
        return `${p.name.getText()}${p.questionToken || p.initializer ? '?' : ''}: ${p.type.getText()}`;
      });
      if (!statement.type) throw new Error(`${file}: ${name} declares no return type`);
      const defaulted = statement.parameters.findIndex((p) => p.initializer || p.dotDotDotToken);
      found.push({
        name,
        kind: 'function',
        module,
        signature: `${name}(${params.join(', ')}): ${statement.type.getText()}`,
        arity: defaulted === -1 ? params.length : defaulted,
      });
    } else if (ts.isVariableStatement(statement)) {
      for (const decl of statement.declarationList.declarations) {
        if (ts.isIdentifier(decl.name)) found.push({ name: decl.name.text, kind: 'value', module });
      }
    } else if (ts.isInterfaceDeclaration(statement)) {
      const fields = statement.members.map((m) => {
        if (!ts.isPropertySignature(m)) throw new Error(`${file}: ${statement.name.text} has a member that is not a field`);
        return `${m.name.getText()}${m.questionToken ? '?' : ''}`;
      });
      found.push({ name: statement.name.text, kind: 'type', module, fields });
    } else if (ts.isTypeAliasDeclaration(statement)) {
      const type = statement.type;
      const literals = (ts.isUnionTypeNode(type) ? [...type.types] : []).map((m) =>
        ts.isLiteralTypeNode(m) && ts.isStringLiteral(m.literal) ? JSON.stringify(m.literal.text) : undefined,
      );
      const alias = literals.length && literals.every((l) => l !== undefined) ? literals.join(' | ') : type.getText();
      found.push({ name: statement.name.text, kind: 'type', module, alias });
    } else {
      throw new Error(`${file}: an export this suite cannot read: ${statement.getText().slice(0, 60)}`);
    }
  }
  return found;
}

interface EntryExport {
  name: string;
  typeOnly: boolean;
  /** Source file the entry point takes the name from, without its extension. */
  module: string;
}

/** The names the entry point exports, read from its `export { ... } from` lines. */
function entryExports(file: string): EntryExport[] {
  const found: EntryExport[] = [];
  for (const statement of parseSource(file).statements) {
    if (!ts.isExportDeclaration(statement)) {
      throw new Error(`${file}: the entry point holds something other than "export { ... } from"`);
    }
    const clause = statement.exportClause;
    if (!clause || !ts.isNamedExports(clause) || !statement.moduleSpecifier || !ts.isStringLiteral(statement.moduleSpecifier)) {
      throw new Error(`${file}: "export *" hides its names from this suite; list them`);
    }
    const module = path.basename(statement.moduleSpecifier.text, '.js');
    for (const element of clause.elements) {
      if (element.propertyName) throw new Error(`${file}: ${element.name.text} is exported under another name`);
      found.push({ name: element.name.text, typeOnly: statement.isTypeOnly || element.isTypeOnly, module });
    }
  }
  return found;
}

/** The source files of the package other than its entry point and its tests. */
function sourceModules(): string[] {
  return fs
    .readdirSync(SRC_DIR)
    .filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts') && name !== 'index.ts')
    .sort()
    .map((name) => path.join(SRC_DIR, name));
}

const DECLARED = sourceModules().flatMap(declaredExports);
const ENTRY_EXPORTS = entryExports(ENTRY);
const ENTRY_NAMES = new Set(ENTRY_EXPORTS.map((e) => e.name));
/** Exported by a source file, not by the entry point: reachable only by file path. */
const PATH_ONLY = DECLARED.filter((d) => !ENTRY_NAMES.has(d.name));

function declaredAs(name: string): Declared | undefined {
  return DECLARED.find((d) => d.name === name);
}

/** The fields an entry lists: "Fields: `a`, `b?`." */
function fieldsStated(text: string): string[] | undefined {
  const list = /Fields: ((?:`[^`]+`(?:, )?)+)\./.exec(text);
  return list ? [...list[1].matchAll(/`([^`]+)`/g)].map((m) => m[1]) : undefined;
}

/** The string-literal unions an entry spells out, e.g. `"a" | "b"`. */
function unionsStated(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]).filter((span) => /^"[^"]*"(\s*\|\s*"[^"]*")+$/.test(span));
}

/**
 * Everything wrong with the two lists of a page, one line per fault: an
 * export with no entry, an entry that is no export, an entry that says too
 * little, a signature or a field list that is not the source's.
 */
function surfaceProblems(markdown: string): string[] {
  const problems: string[] = [];
  const lists: Array<{ heading: string; expected: string[] }> = [
    { heading: REFERENCE_HEADING, expected: ENTRY_EXPORTS.map((e) => e.name) },
    { heading: OUTSIDE_HEADING, expected: PATH_ONLY.map((d) => d.name) },
  ];
  for (const { heading, expected } of lists) {
    const body = section(markdown, heading);
    if (body === undefined) {
      problems.push(`no "${heading}" section`);
      continue;
    }
    const entries = referenceEntries(body);
    const named = entries.map((e) => e.name);
    for (const name of expected) {
      const count = named.filter((n) => n === name).length;
      if (count === 0) problems.push(`${heading}: no entry for the export ${name}`);
      if (count > 1) problems.push(`${heading}: ${count} entries for ${name}`);
    }
    for (const entry of entries) {
      const declared = declaredAs(entry.name);
      if (!expected.includes(entry.name) || !declared) {
        problems.push(`${heading}: ${entry.name} is not an export this section lists`);
        continue;
      }
      if (entry.explanation.split(/\s+/).length < 3) problems.push(`${heading}: ${entry.name} is not explained`);
      const head = declared.signature ?? declared.name;
      if (entry.head !== head) problems.push(`${heading}: ${entry.name} is written \`${entry.head}\`, the source declares \`${head}\``);
      const stated = fieldsStated(entry.text);
      if (declared.fields && stated?.join(', ') !== declared.fields.join(', ')) {
        problems.push(`${heading}: ${entry.name} has the fields ${declared.fields.join(', ')}; the page lists ${stated?.join(', ') ?? 'none'}`);
      }
      if (!declared.fields && stated) problems.push(`${heading}: ${entry.name} is not a type with fields`);
      for (const union of unionsStated(entry.text)) {
        if (union !== declared.alias) problems.push(`${heading}: ${entry.name} is ${declared.alias ?? 'no union'}, not ${union}`);
      }
      if (heading === OUTSIDE_HEADING && !entry.text.includes(`in \`dist/${declared.module}.js\``)) {
        problems.push(`${heading}: ${entry.name} is in dist/${declared.module}.js`);
      }
    }
  }
  // Anywhere on the page: a code span written as a call names an export.
  for (const span of codeSpans(markdown)) {
    const call = /^([A-Za-z_$][\w$]*)\(/.exec(span);
    if (call && !declaredAs(call[1])) problems.push(`\`${span}\` names no export of the package`);
  }
  return problems;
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
    if (block.lang !== 'ts') continue;
    const source = ts.createSourceFile('block.ts', block.code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    for (const statement of source.statements) {
      if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
      if (statement.moduleSpecifier.text !== packageName) continue;
      const bindings = statement.importClause?.namedBindings;
      if (statement.importClause?.name || !bindings || !ts.isNamedImports(bindings)) {
        found.push({ name: 'default', line: block.line });
        continue;
      }
      for (const el of bindings.elements) found.push({ name: (el.propertyName ?? el.name).text, line: block.line });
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
  const blocks = parseMarkdown(markdown).blocks.filter((b) => b.lang === 'ts');
  const virtual = new Map<string, { code: string; line: number }>();
  blocks.forEach((block, i) => {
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
// Running an example
//
// An example is run by walking its syntax tree, not by handing its text to
// the JavaScript engine: imports, `const` declarations and calls, over
// literals, names and property reads. That is all the page's examples use,
// and anything else stops the run with the name of the syntax it met.

type Modules = Record<string, Record<string, unknown>>;

function evaluate(node: ts.Expression, scope: Map<string, unknown>): unknown {
  if (ts.isParenthesizedExpression(node)) return evaluate(node.expression, scope);
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isNumericLiteral(node)) return Number(node.text);
  if (node.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (node.kind === ts.SyntaxKind.FalseKeyword) return false;
  if (node.kind === ts.SyntaxKind.NullKeyword) return null;
  if (ts.isIdentifier(node)) {
    if (!scope.has(node.text)) throw new Error(`example: ${node.text} is not defined`);
    return scope.get(node.text);
  }
  if (ts.isArrayLiteralExpression(node)) return node.elements.map((el) => evaluate(el, scope));
  if (ts.isObjectLiteralExpression(node)) {
    const object: Record<string, unknown> = {};
    for (const prop of node.properties) {
      if (!ts.isPropertyAssignment(prop) || !(ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))) {
        throw new Error(`example: unsupported property ${prop.getText()}`);
      }
      object[prop.name.text] = evaluate(prop.initializer, scope);
    }
    return object;
  }
  if (ts.isPropertyAccessExpression(node)) {
    const target = evaluate(node.expression, scope);
    if (node.questionDotToken && (target === null || target === undefined)) return undefined;
    return (target as Record<string, unknown>)[node.name.text];
  }
  if (ts.isCallExpression(node)) {
    const args = node.arguments.map((arg) => evaluate(arg, scope));
    const callee = node.expression;
    const self = ts.isPropertyAccessExpression(callee) ? evaluate(callee.expression, scope) : undefined;
    const fn = ts.isPropertyAccessExpression(callee)
      ? (self as Record<string, unknown>)[callee.name.text]
      : evaluate(callee, scope);
    if (typeof fn !== 'function') throw new Error(`example: ${callee.getText()} is not a function`);
    return (fn as (...a: unknown[]) => unknown).apply(self, args);
  }
  throw new Error(`example: unsupported syntax ${ts.SyntaxKind[node.kind]} in ${node.getText()}`);
}

/** Run one example against `modules` and return the lines it prints with console.log. */
function runExample(code: string, modules: Modules): string[] {
  const printed: string[] = [];
  const scope = new Map<string, unknown>([
    ['console', { log: (...args: unknown[]) => void printed.push(args.map((a) => String(a)).join(' ')) }],
    ['JSON', JSON],
  ]);
  const source = ts.createSourceFile('example.ts', code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  for (const statement of source.statements) {
    if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier)) {
      const from = statement.moduleSpecifier.text;
      const bindings = statement.importClause?.namedBindings;
      if (!(from in modules) || !bindings || !ts.isNamedImports(bindings)) {
        throw new Error(`example: unsupported import ${statement.getText()}`);
      }
      for (const el of bindings.elements) {
        const name = (el.propertyName ?? el.name).text;
        if (!(name in modules[from])) throw new Error(`example: ${from} has no export ${name}`);
        scope.set(el.name.text, modules[from][name]);
      }
    } else if (ts.isVariableStatement(statement)) {
      for (const decl of statement.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name) || !decl.initializer) throw new Error(`example: unsupported declaration ${decl.getText()}`);
        scope.set(decl.name.text, evaluate(decl.initializer, scope));
      }
    } else if (ts.isExpressionStatement(statement)) {
      evaluate(statement.expression, scope);
    } else {
      throw new Error(`example: unsupported statement ${ts.SyntaxKind[statement.kind]}`);
    }
  }
  return printed;
}

interface Example {
  line: number;
  code: string;
  /** The `text` block that follows the example: what it prints. */
  output: string[];
}

/** Each `ts` block of the page with the `text` block right after it. */
function examples(markdown: string): Example[] {
  const blocks = parseMarkdown(markdown).blocks;
  const found: Example[] = [];
  blocks.forEach((block, i) => {
    if (block.lang !== 'ts') return;
    const next = blocks[i + 1];
    if (!next || next.lang !== 'text') throw new Error(`README.md:${block.line}: the example is not followed by a text block`);
    found.push({ line: block.line, code: block.code, output: next.code.split('\n') });
  });
  return found;
}

// ---------------------------------------------------------------------------

const README = fs.readFileSync(README_PATH, 'utf-8');
const REFERENCE = referenceEntries(section(README, REFERENCE_HEADING) ?? '');
const OUTSIDE = referenceEntries(section(README, OUTSIDE_HEADING) ?? '');

function entryOf(name: string): ReferenceEntry {
  const entry = [...REFERENCE, ...OUTSIDE].find((e) => e.name === name);
  if (!entry) throw new Error(`README.md has no entry for ${name}`);
  return entry;
}

describe('packages/shared/README.md names the surface the package has', () => {
  it('reads the one entry point the package.json publishes, which declares no sub-path', () => {
    const tsconfig = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config as {
      compilerOptions: { outDir: string; rootDir: string };
    };
    const source = (built: string): string =>
      path.join(PKG_DIR, tsconfig.compilerOptions.rootDir, path.relative(tsconfig.compilerOptions.outDir, built));
    expect(source(PACKAGE_JSON.main).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(source(PACKAGE_JSON.types).replace(/\.d\.ts$/, '.ts')).toBe(ENTRY);
    // The page says there is no sub-path. An `exports` map would add some, or
    // close the built files the page lists under "Outside the entry point".
    expect(PACKAGE_JSON.exports, 'package.json gained an "exports" map: the README must list its sub-paths').toBeUndefined();
    expect(README).toContain(`one entry point, \`${PACKAGE_NAME}\`, and its \`package.json\` declares no sub-path`);
    expect(README).toContain('The `package.json` has no `exports` map');
  });

  it('has an entry for every export, and an export for every entry', () => {
    expect(ENTRY_EXPORTS.length).toBeGreaterThan(0);
    expect(PATH_ONLY.length).toBeGreaterThan(0);
    expect(surfaceProblems(README)).toEqual([]);
    expect(REFERENCE.map((e) => e.name).sort()).toEqual([...ENTRY_NAMES].sort());
    expect(OUTSIDE.map((e) => e.name).sort()).toEqual(PATH_ONLY.map((d) => d.name).sort());
  });

  it('lists the values the loaded source exports, no more and no fewer', async () => {
    const shared = await loadShared();
    const values = ENTRY_EXPORTS.filter((e) => !e.typeOnly).map((e) => e.name);
    expect(Object.keys(shared).sort()).toEqual(values.sort());
    for (const entry of ENTRY_EXPORTS) {
      const declared = declaredAs(entry.name);
      expect(declared?.module, `${entry.name} comes from ${entry.module}.ts`).toBe(entry.module);
      expect(declared?.kind === 'type', `${entry.name}: type or value`).toBe(entry.typeOnly);
      if (declared?.kind === 'function') {
        const fn = (shared as Record<string, unknown>)[entry.name] as (...args: unknown[]) => unknown;
        expect(typeof fn).toBe('function');
        // The function that is loaded has the parameters the source text declares.
        expect(fn.length, entry.name).toBe(declared.arity);
      }
    }
    // The names outside the entry point are in the files the page gives for them.
    const byModule: Record<string, Record<string, unknown>> = {
      config: (await import('../../../shared/src/config.js')) as ConfigModule,
      'user-config': (await import('../../../shared/src/user-config.js')) as UserConfigModule,
    };
    for (const declared of PATH_ONLY.filter((d) => d.kind !== 'type')) {
      expect(Object.keys(byModule[declared.module] ?? {}), declared.name).toContain(declared.name);
      expect(Object.keys(shared)).not.toContain(declared.name);
    }
  });

  it('imports in its examples only what the entry point exports', () => {
    const imported = importedNames(README, PACKAGE_NAME);
    expect(imported.length).toBeGreaterThan(0);
    expect(imported.filter((i) => !ENTRY_NAMES.has(i.name)).map((i) => `README.md:${i.line}: ${i.name}`)).toEqual([]);
  });

  it('names only workspace packages, and says which of them depends on this one', () => {
    const manifests = fs
      .readdirSync(path.join(REPO_ROOT, 'packages'))
      .map((dir) => path.join(REPO_ROOT, 'packages', dir, 'package.json'))
      .filter((file) => fs.existsSync(file))
      .map((file) => JSON.parse(fs.readFileSync(file, 'utf-8')) as { name: string; dependencies?: Record<string, string> });
    const workspace = new Set(manifests.map((m) => m.name));
    const unknown = codeSpans(README).flatMap((span) => span.match(/@opena2a\/[a-z0-9-]+/g) ?? []).filter((pkg) => !workspace.has(pkg));
    expect(unknown).toEqual([]);
    const dependents = manifests.filter((m) => m.dependencies && PACKAGE_NAME in m.dependencies).map((m) => m.name);
    expect(dependents).toEqual(['opena2a-cli']);
    expect(README).toContain('In this repository `opena2a-cli` is the package that depends on it.');
    expect(README.split('\n')[0]).toBe(`# ${PACKAGE_NAME}`);
    expect(parseMarkdown(README).blocks.find((b) => b.lang === 'bash')?.code).toBe(`npm install ${PACKAGE_NAME}`);
  });

  it('has relative links that all resolve', () => {
    expect(brokenLinks(README, README_PATH)).toEqual([]);
  });

  it('says of the adapter types that no function of the package uses them', () => {
    expect(README).toContain('No function of this package takes or returns them.');
    const types = DECLARED.filter((d) => d.module === 'types').map((d) => d.name);
    expect(types.sort()).toEqual(['AdapterOptions', 'AdapterResult', 'AdapterType', 'Finding']);
    for (const file of sourceModules().filter((f) => path.basename(f) !== 'types.ts')) {
      const text = fs.readFileSync(file, 'utf-8');
      for (const name of types) expect(new RegExp(`\\b${name}\\b`).test(text), `${name} in ${path.basename(file)}`).toBe(false);
    }
  });
});

describe('the examples of packages/shared/README.md', () => {
  it('compile against the package source', () => {
    expect(examples(README).length).toBe(3);
    expect(compileBlocks(README)).toEqual([]);
  }, 120_000);

  it('print what the page shows when they are run against the package source', async () => {
    for (const example of examples(README)) {
      // Each example starts as the page says: a new process (a fresh copy of
      // the package), an empty OPENA2A_HOME and no history file.
      fs.rmSync(userHome, { recursive: true, force: true });
      fs.mkdirSync(userHome);
      fs.rmSync(path.join(home, '.opena2a'), { recursive: true, force: true });
      const modules: Modules = {
        [PACKAGE_NAME]: await loadShared(),
        'node:fs': fs,
        'node:os': os,
        'node:path': path,
      };
      expect(runExample(example.code, modules), `README.md:${example.line}`).toEqual(example.output);
    }
    // The last example is the scan history one: it wrote where the page says.
    expect(fs.existsSync(historyFile())).toBe(true);
    expect(fs.readdirSync(userHome)).toEqual([]);
  });
});

describe('project config does what packages/shared/README.md says', () => {
  const NAMES = ['.opena2a.yaml', '.opena2a.yml', '.opena2a.json', 'opena2a.config.json'];
  const body = (name: string): string =>
    name.endsWith('.json') ? JSON.stringify({ version: 1, project: { name } }) : `version: 1\nproject:\n  name: ${name}\n`;

  it('names the four files in the order loadProjectConfig() tries them', () => {
    const spans = [...entryOf('loadProjectConfig').text.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
    expect(spans.filter((s) => /^\.?opena2a\./.test(s))).toEqual(NAMES);
  });

  it('loadProjectConfig() returns the first of the four that reads, parses and validates, or null', async () => {
    const { loadProjectConfig } = await loadShared();
    const dir = path.join(root, 'project');
    fs.mkdirSync(dir);
    expect(loadProjectConfig(dir)).toBeNull();
    for (const name of NAMES) fs.writeFileSync(path.join(dir, name), body(name));
    for (const name of NAMES) {
      // As the schema returns it: the default of `type` is filled in.
      expect(loadProjectConfig(dir)).toEqual({ version: 1, project: { name, type: 'unknown' } });
      // A file that does not pass is skipped, whatever the reason.
      const broken = [': not yaml: [', 'version: 2\n', '{"version": 1, "project": {"type": "nothing"}}', '{'][NAMES.indexOf(name)];
      fs.writeFileSync(path.join(dir, name), broken);
    }
    expect(loadProjectConfig(dir)).toBeNull();
  });

  it('loadProjectConfig() looks in the directory it is given and in no parent, and in the working directory by default', async () => {
    const { loadProjectConfig } = await loadShared();
    const parent = path.join(root, 'parent');
    const child = path.join(parent, 'child');
    fs.mkdirSync(child, { recursive: true });
    fs.writeFileSync(path.join(parent, '.opena2a.json'), body('.opena2a.json'));
    expect(loadProjectConfig(child)).toBeNull();
    const cwd = vi.spyOn(process, 'cwd');
    cwd.mockReturnValue(parent);
    expect(loadProjectConfig()?.project?.name).toBe('.opena2a.json');
    cwd.mockReturnValue(child);
    expect(loadProjectConfig()).toBeNull();
  });

  it('projectConfigSchema requires version 1 and lets each section be left out', async () => {
    const { projectConfigSchema } = await loadShared();
    for (const value of [{}, { version: 2 }, { version: '1' }, null]) {
      expect(projectConfigSchema.safeParse(value).success, JSON.stringify(value)).toBe(false);
    }
    expect(projectConfigSchema.parse({ version: 1 })).toEqual({ version: 1 });
    for (const sectionName of ['project', 'scan', 'protect', 'registry']) {
      expect(Object.keys(projectConfigSchema.parse({ version: 1, [sectionName]: {} }))).toEqual(['version', sectionName]);
      expect(entryOf('projectConfigSchema').text).toContain(`\`${sectionName}\``);
    }
    expect(declaredAs('ProjectConfig')?.alias).toBe('z.infer<typeof projectConfigSchema>');
  });
});

describe('the user home and the project store do what packages/shared/README.md says', () => {
  it('getUserConfigDir() is OPENA2A_HOME, trimmed and absolute, or .opena2a in the home directory', async () => {
    const { getUserConfigDir, getUserConfigPath } = await loadShared();
    expect(getUserConfigDir()).toBe(userHome);
    expect(getUserConfigPath()).toBe(path.join(userHome, 'config.json'));
    process.env.OPENA2A_HOME = '  relative/home  ';
    expect(getUserConfigDir()).toBe(path.resolve('relative/home'));
    expect(getUserConfigPath()).toBe(path.join(path.resolve('relative/home'), 'config.json'));
    for (const blank of ['', '   ', undefined]) {
      if (blank === undefined) delete process.env.OPENA2A_HOME;
      else process.env.OPENA2A_HOME = blank;
      expect(getUserConfigDir()).toBe(path.join(home, '.opena2a'));
      expect(getUserConfigPath()).toBe(path.join(home, '.opena2a', 'config.json'));
    }
    expect(fs.readdirSync(home)).toEqual([]);
  });

  it('getProjectStoreKey() is 16 hex characters of the SHA-256 of the canonical path', async () => {
    const { getProjectStoreKey } = await loadShared();
    const key = (canonical: string): string => createHash('sha256').update(canonical).digest('hex').slice(0, 16);
    // The vector the page gives.
    expect(key('/srv/example-project')).toBe('2550ea6e13e5f88a');
    expect(entryOf('getProjectStoreKey').text).toContain('`/srv/example-project` has the key `2550ea6e13e5f88a`');
    // Not on disk: the absolute path as given.
    const missing = path.join(root, 'no-such-project');
    expect(getProjectStoreKey(missing)).toBe(key(missing));
    expect(getProjectStoreKey('relative/no-such-project')).toBe(key(path.resolve('relative/no-such-project')));
    // On disk: symbolic links resolved, so a link has the key of what it points at.
    const real = path.join(root, 'real-project');
    const link = path.join(root, 'linked-project');
    fs.mkdirSync(real);
    fs.symlinkSync(real, link, 'dir');
    expect(getProjectStoreKey(real)).toBe(key(fs.realpathSync.native(real)));
    expect(getProjectStoreKey(link)).toBe(getProjectStoreKey(real));
    expect(getProjectStoreKey(link)).not.toBe(key(link));
    expect(getProjectStoreKey(real)).toMatch(/^[0-9a-f]{16}$/);
  });

  it('getProjectStoreDir() is projects/<key> in the user home and creates nothing', async () => {
    const { getProjectStoreDir, getProjectStoreKey } = await loadShared();
    const project = path.join(root, 'some-project');
    const dir = getProjectStoreDir(project);
    expect(dir).toBe(path.join(userHome, 'projects', getProjectStoreKey(project)));
    expect(fs.existsSync(dir)).toBe(false);
    expect(fs.readdirSync(userHome)).toEqual([]);
  });
});

describe('the user config functions do what packages/shared/README.md says', () => {
  const isoNow = (value: unknown, before: number): void => {
    expect(typeof value).toBe('string');
    expect(new Date(value as string).toISOString()).toBe(value);
    expect(new Date(value as string).getTime()).toBeGreaterThanOrEqual(before);
    expect(new Date(value as string).getTime()).toBeLessThanOrEqual(Date.now());
  };

  it('names each section type of a UserConfig as the source declares it', () => {
    const source = fs.readFileSync(path.join(SRC_DIR, 'user-config.ts'), 'utf-8');
    const userConfig = /export interface UserConfig \{[\s\S]*?\n\}/.exec(source)?.[0] ?? '';
    for (const [field, type] of [
      ['contribute', 'ContributeConfig'],
      ['llm', 'LlmConfig'],
      ['preferences', 'PreferencesConfig'],
      ['telemetry', 'TelemetryConfig'],
    ]) {
      expect(userConfig).toContain(`  ${field}: ${type};`);
      expect(entryOf(type).explanation).toContain(`\`${field}\` section of a \`UserConfig\``);
    }
    const history = fs.readFileSync(path.join(SRC_DIR, 'history.ts'), 'utf-8');
    expect(/export interface ScanHistory \{[\s\S]*?\n\}/.exec(history)?.[0]).toContain('  lookups?: LookupCounts;');
  });

  it('loadUserConfig() reads the file at getUserConfigPath()', async () => {
    const { loadUserConfig } = await loadShared();
    writeJson(configFile(), { version: 1, contribute: { enabled: true }, telemetry: { scanCount: 7 } });
    const config = loadUserConfig();
    expect(config.contribute.enabled).toBe(true);
    expect(config.telemetry.scanCount).toBe(7);
  });

  it('saveUserConfig() writes the config as JSON, creating the directory when it is missing', async () => {
    const { loadUserConfig, saveUserConfig } = await loadShared();
    const config = loadUserConfig();
    config.registry.url = 'https://registry.example';
    process.env.OPENA2A_HOME = path.join(userHome, 'not', 'there', 'yet');
    expect(saveUserConfig(config)).toBeUndefined();
    expect(readJson(path.join(userHome, 'not', 'there', 'yet', 'config.json'))).toEqual(config);
    // The directory is there now: the same call writes into it.
    config.registry.url = 'https://other.example';
    saveUserConfig(config);
    expect(readJson(path.join(userHome, 'not', 'there', 'yet', 'config.json')).registry.url).toBe('https://other.example');
  });

  it.each([
    ['contribute', 'isContributeEnabled', 'setContributeEnabled'],
    ['llm', 'isLlmEnabled', 'setLlmEnabled'],
  ] as const)('the %s switch: %s() reads it, %s() sets it with the time and saves', async (key, getter, setter) => {
    const shared = await loadShared();
    writeJson(configFile(), { version: 1, [key]: { enabled: false, consentedAt: null, consentVersion: '1.0' } });
    expect(shared[getter]()).toBe(false);
    const before = Date.now();
    expect(shared[setter](true)).toBeUndefined();
    expect(readJson(configFile())[key].enabled).toBe(true);
    isoNow(readJson(configFile())[key].consentedAt, before);
    expect(shared[getter]()).toBe(true);
    expect(shared.loadUserConfig()[key].enabled).toBe(true);
    shared[setter](false);
    expect(readJson(configFile())[key]).toEqual({ enabled: false, consentedAt: null, consentVersion: '1.0' });
    expect(shared[getter]()).toBe(false);
  });

  it('getRememberedChoice() and setRememberedChoice() read and assign preferences.rememberedChoices[actionId]', async () => {
    const { getRememberedChoice, setRememberedChoice } = await loadShared();
    writeJson(configFile(), { version: 1, preferences: { rememberedChoices: { kept: false } } });
    expect(getRememberedChoice('kept')).toBe(false);
    expect(getRememberedChoice('example-action')).toBeUndefined();
    expect(setRememberedChoice('example-action', true)).toBeUndefined();
    expect(readJson(configFile()).preferences.rememberedChoices).toEqual({ kept: false, 'example-action': true });
    expect(getRememberedChoice('example-action')).toBe(true);
  });

  it('incrementScanCount() stores and returns (scanCount ?? 0) + 1, and getScanCount() returns scanCount ?? 0', async () => {
    const { getScanCount, incrementScanCount } = await loadShared();
    writeJson(configFile(), { version: 1, telemetry: { scanCount: null } });
    expect(getScanCount()).toBe(0);
    expect(incrementScanCount()).toBe(1);
    expect(readJson(configFile()).telemetry.scanCount).toBe(1);
    writeJson(configFile(), { version: 1, telemetry: { scanCount: 41 } });
    expect(getScanCount()).toBe(41);
    expect(incrementScanCount()).toBe(42);
    expect(readJson(configFile()).telemetry.scanCount).toBe(42);
    expect(getScanCount()).toBe(42);
  });

  it('shouldPromptContribute() answers from the three fields the page names, and dismissContributePrompt() stores the time', async () => {
    const { dismissContributePrompt, shouldPromptContribute } = await loadShared();
    for (const field of ['contribute.enabled', 'telemetry.scanCount', 'telemetry.contributePromptDismissedAt']) {
      expect(entryOf('shouldPromptContribute').text).toContain(`\`${field}\``);
    }
    const due = { version: 1, contribute: { enabled: false }, telemetry: { scanCount: 5, contributePromptDismissedAt: null } };
    writeJson(configFile(), due);
    expect(shouldPromptContribute()).toBe(true);
    // Each of the three fields changes the answer on its own.
    writeJson(configFile(), { ...due, contribute: { enabled: true } });
    expect(shouldPromptContribute()).toBe(false);
    writeJson(configFile(), { ...due, telemetry: { ...due.telemetry, scanCount: 0 } });
    expect(shouldPromptContribute()).toBe(false);
    writeJson(configFile(), due);
    const before = Date.now();
    expect(dismissContributePrompt()).toBeUndefined();
    isoNow(readJson(configFile()).telemetry.contributePromptDismissedAt, before);
    expect(readJson(configFile()).telemetry.scanCount).toBe(5);
    expect(shouldPromptContribute()).toBe(false);
  });
});

describe('the scan history functions do what packages/shared/README.md says', () => {
  const scan = (target: string) => ({
    timestamp: '2026-01-01T00:00:00.000Z',
    command: 'scan',
    target,
    findings: { critical: 0, high: 0, medium: 0, low: 0 },
    duration: 1,
    contributed: false,
  });
  const share = (packageName: string, timestamp: string, packageVersion?: string) => ({
    timestamp,
    packageName,
    ...(packageVersion === undefined ? {} : { packageVersion }),
    tool: 'HackMyAgent',
    endpoint: 'https://registry.example/publish',
  });

  it('keeps the history in .opena2a/history.json in the home directory, wherever OPENA2A_HOME points', async () => {
    const { appendScanEntry, recordLookups, recordSharedScan } = await loadShared();
    expect(fs.existsSync(historyFile())).toBe(false);
    appendScanEntry(scan('a'));
    expect(readJson(historyFile()).entries).toEqual([scan('a')]);
    recordSharedScan(share('pkg', '2026-01-02T00:00:00.000Z'));
    recordLookups(1, 1);
    expect(Object.keys(readJson(historyFile())).sort()).toEqual(['entries', 'lookups', 'shared', 'sharedCount', 'version']);
    expect(fs.readdirSync(userHome)).toEqual([]);
  });

  it('loadScanHistory() returns a history whose entries is a list, whatever the file holds', async () => {
    const { getLastScan, getRecentScans, loadScanHistory } = await loadShared();
    expect(Array.isArray(loadScanHistory().entries)).toBe(true);
    for (const content of ['null', '[]', '{}', '{"entries": 5}', '"text"', '7', 'not json', '{"version":1,"entries":[]}']) {
      writeJson(historyFile(), content);
      expect(loadScanHistory().entries, content).toEqual([]);
      expect(getLastScan(), content).toBeNull();
      expect(getRecentScans(), content).toEqual([]);
    }
    writeJson(historyFile(), { version: 1, entries: [scan('a'), scan('b')] });
    expect(loadScanHistory().entries).toEqual([scan('a'), scan('b')]);
  });

  it('appendScanEntry() adds at the end and keeps the last 100; getLastScan() and getRecentScans() read them', async () => {
    const { appendScanEntry, getLastScan, getRecentScans } = await loadShared();
    expect(entryOf('appendScanEntry').text).toContain('keeps the last 100 of them');
    expect(entryOf('getRecentScans').text).toContain('takes a number, 10 when it is left out');
    const targets = Array.from({ length: 100 }, (_, i) => `t${i}`);
    writeJson(historyFile(), { version: 1, entries: targets.map(scan) });
    expect(appendScanEntry(scan('newest'))).toBeUndefined();
    const stored = readJson(historyFile()).entries as Array<{ target: string }>;
    expect(stored.map((e) => e.target)).toEqual([...targets.slice(1), 'newest']);
    expect(getLastScan()).toEqual(scan('newest'));
    expect(getRecentScans().map((e) => e.target)).toEqual([...targets.slice(-9), 'newest']);
    expect(getRecentScans(2).map((e) => e.target)).toEqual(['t99', 'newest']);
    expect(getRecentScans(0)).toEqual(stored.slice(-0));
  });

  it('recordSharedScan() lists the share, keeps the last 100 and counts it; getLastSharedScan() finds it', async () => {
    const { getLastSharedScan, getSharingSummary, recordSharedScan } = await loadShared();
    expect(getLastSharedScan('pkg')).toBeNull();
    expect(recordSharedScan({ ...share('pkg', '2026-01-01T00:00:00.000Z', '1.0.0'), extra: 'dropped' } as never)).toBeUndefined();
    recordSharedScan(share('other', '2026-01-02T00:00:00.000Z', ''));
    recordSharedScan(share('pkg', '2026-01-03T00:00:00.000Z', '2.0.0'));
    const history = readJson(historyFile());
    expect(history.shared).toEqual([
      share('pkg', '2026-01-01T00:00:00.000Z', '1.0.0'),
      share('other', '2026-01-02T00:00:00.000Z'),
      share('pkg', '2026-01-03T00:00:00.000Z', '2.0.0'),
    ]);
    expect(history.sharedCount).toBe(3);
    expect(getLastSharedScan('pkg')).toEqual(share('pkg', '2026-01-03T00:00:00.000Z', '2.0.0'));
    expect(getLastSharedScan('other')).toEqual(share('other', '2026-01-02T00:00:00.000Z'));
    expect(getLastSharedScan('absent')).toBeNull();
    // An item whose timestamp or packageName is not a string is not a share.
    writeJson(historyFile(), { version: 1, entries: [], shared: [share('pkg', '2026-01-01T00:00:00.000Z'), { packageName: 'pkg' }, { packageName: 'odd', timestamp: 5 }] });
    expect(getLastSharedScan('pkg')).toEqual(share('pkg', '2026-01-01T00:00:00.000Z'));
    expect(getLastSharedScan('odd')).toBeNull();
    // The list is cut to its last 100; the count goes on.
    const full = Array.from({ length: 100 }, (_, i) => share(`p${i}`, '2026-01-01T00:00:00.000Z'));
    writeJson(historyFile(), { version: 1, entries: [], shared: full, sharedCount: 250 });
    recordSharedScan(share('newest', '2026-02-01T00:00:00.000Z'));
    const cut = readJson(historyFile());
    expect(cut.shared).toEqual([...full.slice(1), share('newest', '2026-02-01T00:00:00.000Z')]);
    expect(cut.sharedCount).toBe(251);
    expect(getSharingSummary()).toEqual({
      sharedCount: 251,
      lastSharedAt: '2026-02-01T00:00:00.000Z',
      lookupsAnswered: 0,
      lookupsWithSharedScans: 0,
    });
  });

  it('recordLookups() adds to the two totals as the page counts them, and writes nothing for no answered lookup', async () => {
    const { getSharingSummary, recordLookups } = await loadShared();
    for (const answered of [0, 0.9, -3, Number.NaN, Number.POSITIVE_INFINITY, '4' as unknown as number]) {
      expect(recordLookups(answered, 2)).toBeUndefined();
      expect(fs.existsSync(historyFile()), String(answered)).toBe(false);
    }
    recordLookups(4, 1);
    expect(readJson(historyFile()).lookups).toEqual({ answered: 4, withSharedScans: 1 });
    // A fraction is rounded down, and withSharedScans counts for no more than answered.
    recordLookups(2.9, 5);
    expect(readJson(historyFile()).lookups).toEqual({ answered: 6, withSharedScans: 3 });
    // Not a finite number above 0: counts as 0.
    recordLookups(1, Number.NaN);
    recordLookups(1, -1);
    expect(readJson(historyFile()).lookups).toEqual({ answered: 8, withSharedScans: 3 });
    const written = fs.readFileSync(historyFile(), 'utf-8');
    recordLookups(0, 1);
    expect(fs.readFileSync(historyFile(), 'utf-8')).toBe(written);
    expect(getSharingSummary()).toEqual({ sharedCount: 0, lastSharedAt: null, lookupsAnswered: 8, lookupsWithSharedScans: 3 });
  });
});

describe('the names outside the entry point are what packages/shared/README.md says', () => {
  it('STALE_REGISTRY_HOSTS and CANONICAL_REGISTRY_URL hold the strings the page lists', async () => {
    vi.resetModules();
    const userConfig: UserConfigModule = await import('../../../shared/src/user-config.js');
    const spans = (name: string): string[] =>
      [...entryOf(name).explanation.matchAll(/`([^`]+)`/g)].map((m) => m[1]).filter((s) => /^https?:/.test(s));
    expect(spans('STALE_REGISTRY_HOSTS')).toEqual([...userConfig.STALE_REGISTRY_HOSTS]);
    expect(userConfig.STALE_REGISTRY_HOSTS).toHaveLength(4);
    expect(spans('CANONICAL_REGISTRY_URL')).toEqual([userConfig.CANONICAL_REGISTRY_URL]);
  });

  it('isStaleRegistryUrl() is true for a listed host and what is under it, false for the rest', async () => {
    vi.resetModules();
    const { STALE_REGISTRY_HOSTS, CANONICAL_REGISTRY_URL, isStaleRegistryUrl }: UserConfigModule = await import(
      '../../../shared/src/user-config.js'
    );
    for (const host of STALE_REGISTRY_HOSTS) {
      for (const url of [host, `  ${host}//  `, host.toUpperCase(), `${host}/api/v1`]) {
        expect(isStaleRegistryUrl(url), url).toBe(true);
      }
      for (const url of [`${host}.example`, `${host}:8080`, `x${host}`]) {
        expect(isStaleRegistryUrl(url), url).toBe(false);
      }
    }
    for (const url of [undefined, null, '', '   ', '/', CANONICAL_REGISTRY_URL, 'https://registry.example']) {
      expect(isStaleRegistryUrl(url), String(url)).toBe(false);
    }
  });

  it('findProjectRoot() returns the directory it is given, a parent of it, or the working directory', async () => {
    vi.resetModules();
    const { findProjectRoot }: ConfigModule = await import('../../../shared/src/config.js');
    const project = path.join(root, 'project');
    const deep = path.join(project, 'a', 'b');
    fs.mkdirSync(deep, { recursive: true });
    fs.writeFileSync(path.join(project, 'package.json'), '{}');
    expect(findProjectRoot(project)).toBe(project);
    expect(findProjectRoot(deep)).toBe(project);
    vi.spyOn(process, 'cwd').mockReturnValue(deep);
    expect(findProjectRoot()).toBe(project);
    // Nothing marks a root on the way up from here, or something above the
    // scratch directory does: a parent, or the working directory.
    fs.rmSync(path.join(project, 'package.json'));
    const found = findProjectRoot(project);
    expect(found === deep || project.startsWith(found + path.sep) || found === path.parse(project).root).toBe(true);
  });
});

describe('the checks above fail when they should', () => {
  const without = (name: string): string =>
    README.split('\n')
      .filter((line) => !line.startsWith(`- \`${name}`))
      .join('\n');

  it('reports an export whose entry is taken off the page', () => {
    expect(surfaceProblems(without('getScanCount()'))).toEqual([`${REFERENCE_HEADING}: no entry for the export getScanCount`]);
    expect(surfaceProblems(without('TelemetryConfig'))).toEqual([`${REFERENCE_HEADING}: no entry for the export TelemetryConfig`]);
    expect(surfaceProblems(without('CANONICAL_REGISTRY_URL'))).toEqual([
      `${OUTSIDE_HEADING}: no entry for the export CANONICAL_REGISTRY_URL`,
    ]);
    for (const name of [...ENTRY_NAMES, ...PATH_ONLY.map((d) => d.name)]) {
      const head = declaredAs(name)?.signature ?? name;
      expect(surfaceProblems(without(head)).length, name).toBeGreaterThan(0);
    }
  });

  it('reports an entry that names an export the package does not have', () => {
    const added = (heading: string, line: string): string => README.replace(`## ${heading}\n`, `## ${heading}\n\n${line}\n`);
    expect(surfaceProblems(added(REFERENCE_HEADING, '- `ghostExport(): void` -- names an export that is not there.'))).toEqual([
      `${REFERENCE_HEADING}: ghostExport is not an export this section lists`,
      '`ghostExport(): void` names no export of the package',
    ]);
    // An export of a source file is not an export of the entry point, and the other way round.
    expect(surfaceProblems(added(REFERENCE_HEADING, '- `CANONICAL_REGISTRY_URL` -- the registry of this package.'))).toEqual([
      `${REFERENCE_HEADING}: CANONICAL_REGISTRY_URL is not an export this section lists`,
    ]);
    expect(surfaceProblems(added(OUTSIDE_HEADING, '- `getScanCount(): number` -- in `dist/user-config.js`. A count.'))).toEqual([
      `${OUTSIDE_HEADING}: getScanCount is not an export this section lists`,
    ]);
    expect(surfaceProblems(README.replace('`saveUserConfig()` and', '`storeUserConfig()` and'))).toEqual([
      '`storeUserConfig()` names no export of the package',
    ]);
  });

  it('reports a signature, a field list, a union or a file that is not the source\'s', () => {
    const changed = (from: string, to: string): string[] => {
      expect(README).toContain(from);
      return surfaceProblems(README.replace(from, to));
    };
    expect(changed('`getRecentScans(count?: number): ScanEntry[]`', '`getRecentScans(count: number): ScanEntry[]`')).toEqual([
      `${REFERENCE_HEADING}: getRecentScans is written \`getRecentScans(count: number): ScanEntry[]\`, the source declares \`getRecentScans(count?: number): ScanEntry[]\``,
    ]);
    expect(changed('`getLastScan(): ScanEntry | null`', '`getLastScan(): ScanEntry`')).toHaveLength(1);
    expect(changed('`packageVersion?`, `tool`', '`packageVersion`, `tool`')).toEqual([
      `${REFERENCE_HEADING}: SharedScan has the fields timestamp, packageName, packageVersion?, tool, endpoint; the page lists timestamp, packageName, packageVersion, tool, endpoint`,
    ]);
    expect(changed(' Fields: `answered`, `withSharedScans`.', '')).toHaveLength(1);
    expect(changed('`"import" | "spawn" | "docker" | "python"`', '`"import" | "spawn"`')).toHaveLength(1);
    expect(changed('`findProjectRoot(startDir?: string): string` -- in `dist/config.js`', '`findProjectRoot(startDir?: string): string` -- in `dist/user-config.js`')).toEqual([
      `${OUTSIDE_HEADING}: findProjectRoot is in dist/config.js`,
    ]);
    expect(changed('- `ProjectConfig` -- the type of a value that `projectConfigSchema` parses to.', '- `ProjectConfig` -- a type.')).toEqual([
      `${REFERENCE_HEADING}: ProjectConfig is not explained`,
    ]);
  });

  it('reads a function\'s signature, an interface\'s fields and an alias from the source', () => {
    expect(declaredAs('getRecentScans')).toEqual({
      name: 'getRecentScans',
      kind: 'function',
      module: 'history',
      signature: 'getRecentScans(count?: number): ScanEntry[]',
      arity: 0,
    });
    expect(declaredAs('recordLookups')?.arity).toBe(2);
    expect(declaredAs('AdapterResult')?.fields).toEqual(['exitCode', 'stdout?', 'stderr?', 'findings?']);
    expect(declaredAs('AdapterType')?.alias).toBe('"import" | "spawn" | "docker" | "python"');
    expect(ENTRY_EXPORTS.find((e) => e.name === 'UserConfig')).toEqual({ name: 'UserConfig', typeOnly: true, module: 'user-config' });
    expect(ENTRY_EXPORTS.find((e) => e.name === 'loadUserConfig')?.typeOnly).toBe(false);
  });

  it('runs an example and stops at an import or a syntax it does not know', () => {
    const modules: Modules = { pkg: { twice: (n: number) => n * 2, box: { value: null } } };
    const run = (...lines: string[]): string[] => runExample(lines.join('\n'), modules);
    expect(
      run(
        "import { twice, box as renamed } from 'pkg';",
        'const four = twice(2);',
        "console.log(four, 'text', renamed.value, renamed.value?.deeper);",
        'console.log(JSON.stringify({ a: [four, true], "b": null }));',
      ),
    ).toEqual(['4 text null undefined', '{"a":[4,true],"b":null}']);
    expect(() => run("import { thrice } from 'pkg';")).toThrow('pkg has no export thrice');
    expect(() => run("import { twice } from 'other';")).toThrow('unsupported import');
    expect(() => run('console.log(missing);')).toThrow('missing is not defined');
    expect(() => run('console.log(1 + 1);')).toThrow('unsupported syntax BinaryExpression');
    expect(() => run('for (;;) {}')).toThrow('unsupported statement ForStatement');
  });

  it('reports an example that does not compile, and one with no output block', () => {
    const md = ['```ts', `import { getRecentScans } from "${PACKAGE_NAME}";`, "getRecentScans('ten');", '```'].join('\n');
    const errors = compileBlocks(md);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/^README\.md:3: .*string.*number/);
    expect(() => examples(md)).toThrow('README.md:1: the example is not followed by a text block');
    expect(examples(`${md}\n\n\`\`\`text\nline\n\`\`\``)[0].output).toEqual(['line']);
  }, 120_000);

  it('reports links that do not resolve and leaves external ones alone', () => {
    const page = '# pkg\n\n## Reference\n\n[ok](#reference) [bad](#nowhere) [missing](./no-such-file.md) [site](https://example.com)';
    expect(brokenLinks(page, README_PATH)).toEqual(['#nowhere: no heading with that anchor', './no-such-file.md: no such file in the repository']);
  });
});
