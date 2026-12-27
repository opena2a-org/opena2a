/**
 * packages/contribute/README.md is the npm page of @opena2a/contribute, the
 * package that queues scan summaries on a user's machine and sends them to a
 * Registry. This suite fails, naming the statement at fault, when the page
 * and the package drift apart:
 *
 * 1. Exports: every public export of the entry point (src/index.ts, the
 *    source of the `main` and `types` the package.json publishes) has an
 *    entry under "Exports": a list item that opens with the name in a code
 *    span and goes on to say what it is. The entry of a function opens with
 *    its signature, which is the one the source declares: the same parameter
 *    names and the same return type. Every such entry, every name a code
 *    block imports from the package and every name the page writes as a call
 *    is an export of the entry point.
 * 2. Fields: the table under "Contribution format" lists exactly the keys of
 *    `CONTRIBUTION_WIRE_KEYS` (what `toWire` lets out) and exactly the keys
 *    the types in src/types.ts declare. The table under "Which call builds
 *    which key" lists, for each function that writes keys, exactly the keys
 *    its object literal holds, and the sentence on every other key names
 *    exactly the exports a tool can hand its own event or batch to. The rows
 *    of the closed lists name exactly the values the source allows.
 * 3. When it is sent: the table under "Which call reads the switch" says
 *    "yes" for exactly the calls whose code reaches `isContributeEnabled`.
 *    The config key, the file names, the limits (flush threshold, queue size,
 *    timeout), the default address, the path and the method are the ones in
 *    the source, the source makes one `fetch` call, and every environment
 *    variable the page names is one the source reads, and the other way round.
 *    What "The request" says about the queue names the call whose code does
 *    it. The entry of `contribute.flush` gives, under the value it resolves
 *    to, every case the code is run through here with a stand-in for `fetch`.
 * 4. Paths and links: every repository path in a code span exists, every
 *    `@opena2a/...` name is a workspace package, every `npm run` script is in
 *    the root package.json, every relative link resolves to a file in the
 *    repository and every `#anchor` to a heading of the page it points at.
 *    External URLs are not fetched.
 * 5. Examples: every TypeScript code block compiles under strict settings
 *    against the package's source.
 *
 * Every expected value is read from disk. No network, and no build: the
 * source is read as TypeScript, never from dist/.
 */
import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import ts from 'typescript';
import {
  CONTRIBUTION_ECOSYSTEMS,
  CONTRIBUTION_SEVERITIES,
  CONTRIBUTION_TYPES,
  CONTRIBUTION_VERDICTS,
  CONTRIBUTION_WIRE_KEYS,
} from '../../../contribute/src/wire.js';
import { CONTRIBUTION_ORIGINS, SEND_ORIGIN } from '../../../contribute/src/origin.js';
import { DEFAULT_REGISTRY_URL } from '../../../contribute/src/queue.js';
import { contribute, getQueuedEvents, queueEvent, submitBatch } from '../../../contribute/src/index.js';
import type { ContributionBatch, ContributionEvent } from '../../../contribute/src/index.js';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'contribute');
const SRC_DIR = path.join(PKG_DIR, 'src');
const README_PATH = path.join(PKG_DIR, 'README.md');
const ENTRY = path.join(SRC_DIR, 'index.ts');

const EXPORTS_HEADING = 'Exports';
const FORMAT_HEADING = 'Contribution format';
const BUILDERS_HEADING = 'Which call builds which key';
const SWITCH_HEADING = 'Which call reads the switch';
const REQUEST_HEADING = 'The request';

/** Hosts a link of the page may point at. None of them receives a contribution. */
const LINK_HOSTS = new Set(['github.com', 'www.npmjs.com', 'img.shields.io', 'opensource.org']);

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  version: string;
  main: string;
  types: string;
  dependencies?: Record<string, string>;
};
const PACKAGE_NAME = PACKAGE_JSON.name;
const README = fs.readFileSync(README_PATH, 'utf-8');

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

/** The body rows of the first table of `text`, as their trimmed cells. */
function tableRows(text: string | undefined): string[][] {
  const rows: string[][] = [];
  let seen = false;
  for (const line of (text ?? '').split('\n')) {
    if (line.startsWith('|')) {
      seen = true;
      rows.push(line.split('|').slice(1, -1).map((cell) => cell.trim()));
    } else if (seen) {
      break;
    }
  }
  return rows.slice(2);
}

function spansOf(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

/** Every inline code span of the prose (fenced code blocks left out). */
function codeSpans(markdown: string): string[] {
  return spansOf(parseMarkdown(markdown).prose);
}

interface ReferenceEntry {
  /** The identifier the entry's first code span opens with. */
  name: string;
  /** The whole first code span. */
  head: string;
  /** The whole item, continuation lines joined. */
  text: string;
  /** The words after the first code span. */
  explanation: string;
}

/** The list items of `text` that open with a code span. */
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
    entries.push({ name, head: head[1], text: item, explanation: head[2].replace(/^[\s:—–-]+/, '').trim() });
  }
  return entries;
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

/** Every link target of the page: inline, reference-style and href. */
function linkTargets(markdown: string): string[] {
  const prose = parseMarkdown(markdown).prose;
  return [
    ...[...prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)].map((m) => m[1]),
    ...[...prose.matchAll(/^\s*\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+"[^"]*")?\s*$/gm)].map((m) => m[1]),
    ...[...prose.matchAll(/\bhref="([^"]+)"/g)].map((m) => m[1]),
  ];
}

function isExternal(target: string): boolean {
  return /^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//');
}

/** The relative links of the page that do not resolve, as `target: reason`. */
function brokenLinks(markdown: string, fromFile: string): string[] {
  const broken: string[] = [];
  for (const target of linkTargets(markdown)) {
    if (isExternal(target)) continue;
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

const SOURCES: ts.SourceFile[] = fs
  .readdirSync(SRC_DIR)
  .filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts'))
  .sort()
  .map((name) => parseSource(path.join(SRC_DIR, name)));

function sourceNamed(name: string): ts.SourceFile {
  const found = SOURCES.find((s) => path.basename(s.fileName) === name);
  if (!found) throw new Error(`packages/contribute/src/${name} is gone; this test reads it`);
  return found;
}

function visit(node: ts.Node, each: (node: ts.Node) => void): void {
  each(node);
  ts.forEachChild(node, (child) => visit(child, each));
}

function isExported(node: ts.Node): boolean {
  return ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
}

/** The names a file exports, read from its export declarations. */
function entryExports(source: ts.SourceFile): string[] {
  const found: string[] = [];
  for (const statement of source.statements) {
    if (ts.isExportDeclaration(statement)) {
      const clause = statement.exportClause;
      if (!clause) throw new Error(`${source.fileName}: "export *" hides its names from this test; list them`);
      if (ts.isNamespaceExport(clause)) found.push(clause.name.text);
      else for (const element of clause.elements) found.push(element.name.text);
    } else if (isExported(statement)) {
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

interface FunctionInfo {
  /** The name as the page writes it: `queueEvent`, `contribute.flush`. */
  name: string;
  /** `name(a, b?): R`, as the source declares it. */
  signature: string;
  /** The keys of the object type the first parameter takes, when it takes one. */
  optionKeys: string[];
  /** The type of each parameter, as the source writes it. */
  paramTypes: string[];
  body: ts.Node;
}

function describeFunction(name: string, node: ts.FunctionLikeDeclaration, source: ts.SourceFile): FunctionInfo {
  const params = node.parameters.map(
    (p) => p.name.getText(source) + (p.questionToken || p.initializer ? '?' : ''),
  );
  const returns = node.type ? node.type.getText(source).replace(/\s+/g, ' ') : 'void';
  const first = node.parameters[0]?.type;
  const optionKeys =
    first && ts.isTypeLiteralNode(first)
      ? first.members.flatMap((m) => (ts.isPropertySignature(m) && ts.isIdentifier(m.name) ? [m.name.text] : []))
      : [];
  const paramTypes = node.parameters.map((p) => p.type?.getText(source) ?? '');
  return { name, signature: `${name}(${params.join(', ')}): ${returns}`, optionKeys, paramTypes, body: node.body ?? node };
}

/** Every exported function of the source, and every method of the exported `contribute` object. */
function functionsOfSource(): Map<string, FunctionInfo> {
  const found = new Map<string, FunctionInfo>();
  for (const source of SOURCES) {
    for (const statement of source.statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name && isExported(statement)) {
        found.set(statement.name.text, describeFunction(statement.name.text, statement, source));
      }
      if (ts.isVariableStatement(statement) && isExported(statement)) {
        for (const decl of statement.declarationList.declarations) {
          if (!ts.isIdentifier(decl.name) || !decl.initializer || !ts.isObjectLiteralExpression(decl.initializer)) continue;
          for (const member of decl.initializer.properties) {
            if (!ts.isMethodDeclaration(member) || !ts.isIdentifier(member.name)) continue;
            const name = `${decl.name.text}.${member.name.text}`;
            found.set(name, describeFunction(name, member, source));
          }
        }
      }
    }
  }
  return found;
}

const FUNCTIONS = functionsOfSource();

/** The names `body` calls: `f()` gives `f`, `this.f()` and `x.f()` give `f`. */
function calledNames(body: ts.Node): Set<string> {
  const names = new Set<string>();
  visit(body, (node) => {
    if (!ts.isCallExpression(node)) return;
    const callee = node.expression;
    if (ts.isIdentifier(callee)) names.add(callee.text);
    else if (ts.isPropertyAccessExpression(callee)) names.add(callee.name.text);
  });
  return names;
}

/** Whether the code of `name` calls `target`, itself or through a function it calls. */
function reaches(name: string, target: string, seen = new Set<string>()): boolean {
  if (seen.has(name)) return false;
  seen.add(name);
  const info = FUNCTIONS.get(name);
  if (!info) return false;
  for (const called of calledNames(info.body)) {
    if (called === target) return true;
    const next = FUNCTIONS.has(called) ? called : name.includes('.') ? `${name.split('.')[0]}.${called}` : called;
    if (reaches(next, target, seen)) return true;
  }
  return false;
}

/** Whether the code of `name` reaches `isContributeEnabled`, itself or through a function it calls. */
function readsSwitch(name: string): boolean {
  return reaches(name, 'isContributeEnabled');
}

/** The keys of an object literal as paths, nested literals included. */
function literalKeys(literal: ts.ObjectLiteralExpression, prefix: string): string[] {
  const keys: string[] = [];
  for (const property of literal.properties) {
    if (!property.name || !ts.isIdentifier(property.name)) continue;
    const key = prefix + property.name.text;
    keys.push(key);
    if (ts.isPropertyAssignment(property) && ts.isObjectLiteralExpression(property.initializer)) {
      keys.push(...literalKeys(property.initializer, `${key}.`));
    }
  }
  return keys;
}

/**
 * The keys the function `name` writes into the variable `variable`: those of
 * the object literal it is declared with, and every `variable.key = ...`.
 */
function builtKeys(name: string, variable: string, prefix: string): string[] {
  const info = FUNCTIONS.get(name);
  if (!info) throw new Error(`the source has no function ${name}; this test reads the keys it builds`);
  const keys: string[] = [];
  visit(info.body, (node) => {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === variable &&
      node.initializer &&
      ts.isObjectLiteralExpression(node.initializer)
    ) {
      keys.push(...literalKeys(node.initializer, prefix));
    }
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isPropertyAccessExpression(node.left) &&
      ts.isIdentifier(node.left.expression) &&
      node.left.expression.text === variable
    ) {
      keys.push(prefix + node.left.name.text);
    }
  });
  return keys;
}

/** The functions of the package that write keys of a contribution, with the keys each writes. */
const BUILDERS: ReadonlyMap<string, string[]> = new Map([
  ['contribute.scanResult', builtKeys('contribute.scanResult', 'event', 'events[].')],
  ['contribute.detection', builtKeys('contribute.detection', 'event', 'events[].')],
  ['buildBatch', builtKeys('buildBatch', 'batch', '')],
]);

/** Every key the types in types.ts let a batch hold, as paths from `ContributionBatch`. */
function typeKeys(): string[] {
  const source = sourceNamed('types.ts');
  const interfaces = new Map<string, ts.InterfaceDeclaration>();
  for (const statement of source.statements) {
    if (ts.isInterfaceDeclaration(statement)) interfaces.set(statement.name.text, statement);
  }
  const keys: string[] = [];
  const walk = (members: ts.NodeArray<ts.TypeElement>, prefix: string): void => {
    for (const member of members) {
      if (!ts.isPropertySignature(member) || !member.type || !ts.isIdentifier(member.name)) continue;
      const key = prefix + member.name.text;
      keys.push(key);
      const list = ts.isArrayTypeNode(member.type);
      const type = ts.isArrayTypeNode(member.type) ? member.type.elementType : member.type;
      const next = list ? `${key}[].` : `${key}.`;
      if (ts.isTypeLiteralNode(type)) walk(type.members, next);
      else if (ts.isTypeReferenceNode(type) && ts.isIdentifier(type.typeName)) {
        const named = interfaces.get(type.typeName.text);
        if (named) walk(named.members, next);
      }
    }
  };
  const batch = interfaces.get('ContributionBatch');
  if (!batch) throw new Error('types.ts has no interface ContributionBatch');
  walk(batch.members, '');
  return keys;
}

const ALL_CAPS = /^[A-Z][A-Z0-9_]+$/;

function isEnvObject(node: ts.Expression): boolean {
  return (ts.isIdentifier(node) && node.text === 'env') || (ts.isPropertyAccessExpression(node) && node.name.text === 'env');
}

/**
 * The environment variables the source reads: every `env.NAME` and
 * `process.env.NAME`, and, in a file that reads `env[...]` by a computed
 * name, every string in capitals (the lists that file keeps).
 */
function envNamesRead(): Set<string> {
  const names = new Set<string>();
  for (const source of SOURCES) {
    let computed = false;
    const capitals: string[] = [];
    visit(source, (node) => {
      if (ts.isPropertyAccessExpression(node) && isEnvObject(node.expression)) names.add(node.name.text);
      if (ts.isElementAccessExpression(node) && isEnvObject(node.expression)) computed = true;
      if (ts.isStringLiteralLike(node) && ALL_CAPS.test(node.text)) capitals.push(node.text);
    });
    if (computed) for (const name of capitals) names.add(name);
  }
  return names;
}

/** The number a top-level `const NAME = <number>` of `file` holds. */
function numberConst(file: string, name: string): number {
  const source = sourceNamed(file);
  for (const statement of source.statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const decl of statement.declarationList.declarations) {
      if (ts.isIdentifier(decl.name) && decl.name.text === name && decl.initializer && ts.isNumericLiteral(decl.initializer)) {
        return Number(decl.initializer.text.replace(/_/g, ''));
      }
    }
  }
  throw new Error(`${file} has no numeric const ${name}; this test reads it`);
}

/** Every `fetch(...)` call of the source: the path its URL ends with and the method it sets. */
function requests(): Array<{ file: string; path: string; method: string }> {
  const found: Array<{ file: string; path: string; method: string }> = [];
  for (const source of SOURCES) {
    const text = source.getFullText();
    visit(source, (node) => {
      if (!ts.isCallExpression(node) || !ts.isIdentifier(node.expression) || node.expression.text !== 'fetch') return;
      const method = /method:\s*'([A-Z]+)'/.exec(node.getText(source))?.[1] ?? 'GET';
      const url = /const url = `\$\{[^`]*\}(\/[^`]*)`/.exec(text)?.[1] ?? '';
      found.push({ file: path.basename(source.fileName), path: url, method });
    });
  }
  return found;
}

/** Every file or folder name the source joins onto a path: the files it keeps on the machine. */
function joinedNames(): Set<string> {
  const names = new Set<string>();
  for (const source of SOURCES) {
    const consts = new Map<string, string>();
    visit(source, (node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isStringLiteralLike(node.initializer)) {
        consts.set(node.name.text, node.initializer.text);
      }
    });
    visit(source, (node) => {
      if (!ts.isCallExpression(node) || !ts.isIdentifier(node.expression) || node.expression.text !== 'join') return;
      for (const arg of node.arguments) {
        if (ts.isStringLiteralLike(arg)) names.add(arg.text);
        else if (ts.isIdentifier(arg) && consts.has(arg.text)) names.add(consts.get(arg.text) as string);
      }
    });
  }
  return names;
}

/** The config key `isContributeEnabled` compares with `true`, as `section.key`. */
function switchKey(): string {
  const match = /raw\.(\w+)\?\.(\w+) === true/.exec(sourceNamed('config.ts').getFullText());
  if (!match) throw new Error('config.ts no longer reads the switch as `raw.<section>?.<key> === true`');
  return `${match[1]}.${match[2]}`;
}

/** Every name a code block takes from `packageName` by `import { ... }`, with the line of its block. */
function importedNames(markdown: string, packageName: string): Array<{ name: string; line: number }> {
  const found: Array<{ name: string; line: number }> = [];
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
      }
    }
  }
  return found;
}

/**
 * Compile every TypeScript code block of the page under strict settings, with
 * the package resolved to its source. Returns the diagnostics as
 * `README.md:<line>: <message>`.
 */
function compileBlocks(markdown: string): string[] {
  const blocks = parseMarkdown(markdown).blocks.filter((b) => b.lang === 'ts' || b.lang === 'typescript');
  const virtual = new Map<string, { code: string; line: number }>();
  blocks.forEach((block, i) => {
    // `export {}` makes each block a module, so top-level await is allowed.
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

// ---------------------------------------------------------------------------
// The checks, each a list of the statements at fault in a page

const EXPORT_NAMES = entryExports(sourceNamed('index.ts'));
const HTTP_METHODS = new Set(requests().map((r) => r.method));

function sorted(values: Iterable<string>): string[] {
  return [...new Set(values)].sort();
}

/** What is in `stated` and not in `actual`, and the other way round, each with its label. */
function difference(stated: Iterable<string>, actual: Iterable<string>, extra: string, missing: string): string[] {
  const a = new Set(stated);
  const b = new Set(actual);
  return [
    ...sorted([...a].filter((v) => !b.has(v))).map((v) => `${v}: ${extra}`),
    ...sorted([...b].filter((v) => !a.has(v))).map((v) => `${v}: ${missing}`),
  ];
}

/** Exports the page names that are not exports, and exports it does not explain. */
function exportProblems(readme: string): string[] {
  const problems: string[] = [];
  const exported = new Set(EXPORT_NAMES);
  const entries = referenceEntries(section(readme, EXPORTS_HEADING) ?? '');

  for (const entry of entries) {
    if (!exported.has(entry.name)) {
      problems.push(`"${EXPORTS_HEADING}" entry \`${entry.head}\`: src/index.ts exports no ${entry.name}`);
    }
  }
  const explained = new Set(entries.filter((e) => e.explanation.split(/\s+/).length >= 3).map((e) => e.name));
  for (const name of EXPORT_NAMES) {
    if (!explained.has(name)) {
      problems.push(`${name}: exported by src/index.ts, with no entry under "${EXPORTS_HEADING}" that says what it is`);
    }
  }

  // A function's entry opens with its signature, and names every option it takes.
  for (const info of FUNCTIONS.values()) {
    if (!exported.has(info.name.split('.')[0])) continue;
    const entry = entries.find((e) => e.head.startsWith(`${info.name}(`));
    if (!entry) {
      problems.push(`${info.name}: no entry under "${EXPORTS_HEADING}" opens with its signature \`${info.signature}\``);
      continue;
    }
    if (entry.head !== info.signature) {
      problems.push(`"${EXPORTS_HEADING}" entry \`${entry.head}\`: the source declares \`${info.signature}\``);
    }
    const named = new Set(spansOf(entry.text));
    for (const key of info.optionKeys) {
      if (!named.has(key)) problems.push(`"${EXPORTS_HEADING}" entry \`${entry.head}\`: does not name the option \`${key}\` it takes`);
    }
  }

  // Anything written as a call, or as a member of an export, is one.
  for (const span of codeSpans(readme)) {
    const call = /^([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?\(/.exec(span);
    const member = /^([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)$/.exec(span);
    const hit = call ?? member;
    if (!hit) continue;
    const [, object, property] = hit;
    if (span === switchKey()) continue;
    if (property === undefined) {
      if (!exported.has(object)) problems.push(`\`${span}\`: written as a call, and src/index.ts exports no ${object}`);
    } else if (exported.has(object) || call) {
      if (!FUNCTIONS.has(`${object}.${property}`)) {
        problems.push(`\`${span}\`: the source has no ${object}.${property}`);
      }
    }
  }

  for (const imported of importedNames(readme, PACKAGE_NAME)) {
    if (!exported.has(imported.name)) {
      problems.push(`README.md:${imported.line}: imports ${imported.name}, which src/index.ts does not export`);
    }
  }
  return problems;
}

/** Keys of the "Contribution format" table, in the order of the page. */
function formatKeys(readme: string): string[] {
  return tableRows(section(readme, FORMAT_HEADING)).map((cells) => cells[0].replace(/^`|`$/g, ''));
}

/** Fields the page lists that the code does not build, and fields the code builds that the page leaves out. */
function fieldProblems(readme: string): string[] {
  const problems: string[] = [];
  const listed = formatKeys(readme);
  const table = `the "${FORMAT_HEADING}" table`;

  for (const key of sorted(listed.filter((k, i) => listed.indexOf(k) !== i))) {
    problems.push(`${key}: listed twice in ${table}`);
  }
  problems.push(
    ...difference(
      listed,
      CONTRIBUTION_WIRE_KEYS,
      `in ${table}, not a key CONTRIBUTION_WIRE_KEYS lets out`,
      `a key CONTRIBUTION_WIRE_KEYS lets out, missing from ${table}`,
    ),
    ...difference(
      listed,
      typeKeys(),
      `in ${table}, not a key the types in src/types.ts declare`,
      `a key the types in src/types.ts declare, missing from ${table}`,
    ),
  );

  // Each function that writes keys has a row, and the row lists the keys it writes.
  const rows = new Map(
    tableRows(section(readme, BUILDERS_HEADING)).map((cells) => [
      (cells[0] ?? '').replace(/^`|`$/g, '').replace(/\(.*$/, ''),
      spansOf(cells[1] ?? ''),
    ]),
  );
  const builders = `the "${BUILDERS_HEADING}" table`;
  for (const name of rows.keys()) {
    if (!BUILDERS.has(name)) problems.push(`${name}: a row of ${builders}, and this test reads no keys for it from the source`);
  }
  for (const [name, built] of BUILDERS) {
    const stated = rows.get(name);
    if (!stated) {
      problems.push(`${name}: writes keys of a contribution and has no row in ${builders}`);
      continue;
    }
    problems.push(
      ...difference(
        stated,
        built,
        `${builders} says ${name} writes it, and its code does not`,
        `${name} writes it, and its row in ${builders} leaves it out`,
      ),
    );
    for (const key of built) {
      if (!CONTRIBUTION_WIRE_KEYS.includes(key)) problems.push(`${key}: ${name} writes it, and CONTRIBUTION_WIRE_KEYS does not let it out`);
    }
  }

  // The rows of the closed lists name the values the source allows, and no others.
  const meaning = new Map(tableRows(section(readme, FORMAT_HEADING)).map((cells) => [cells[0].replace(/^`|`$/g, ''), cells[2] ?? '']));
  const closed: Array<[string, readonly string[]]> = [
    ['events[].type', CONTRIBUTION_TYPES],
    ['events[].package.ecosystem', CONTRIBUTION_ECOSYSTEMS],
    ['events[].scanSummary.verdict', CONTRIBUTION_VERDICTS],
    ['events[].scanSummary.suppressed[].severity', CONTRIBUTION_SEVERITIES],
    ['events[].scanSummary.outOfScope[].severity', CONTRIBUTION_SEVERITIES],
  ];
  for (const [key, values] of closed) {
    problems.push(
      ...difference(
        spansOf(meaning.get(key) ?? ''),
        values,
        `the row of ${key} names it, and the source does not allow it`,
        `the source allows it for ${key}, and the row leaves it out`,
      ),
    );
  }
  const origin = new Set(spansOf(meaning.get('origin') ?? ''));
  for (const value of CONTRIBUTION_ORIGINS) {
    if (!origin.has(value)) problems.push(`${value}: the source allows it for origin, and the row leaves it out`);
  }
  return problems;
}

/** The functions of the package the code spans of `text` name, without their arguments. */
function functionsNamed(text: string): string[] {
  return spansOf(text)
    .map((span) => span.replace(/\(.*$/, ''))
    .filter((name) => FUNCTIONS.has(name));
}

/**
 * The exports a tool can hand an event or a batch it built itself, and whose
 * code then queues it or sends it. A key no builder writes gets into a
 * request through one of these.
 */
function handInCalls(): string[] {
  return [...FUNCTIONS.values()]
    .filter((info) => EXPORT_NAMES.includes(info.name))
    .filter((info) => info.paramTypes.some((type) => /\bContribution(Event|Batch)\b/.test(type)))
    .filter((info) => reaches(info.name, 'saveQueue') || reaches(info.name, 'fetch'))
    .map((info) => info.name);
}

/** What the page says about the keys no function of the package writes. */
function otherKeyProblems(readme: string): string[] {
  const opening = 'Every other key of the ';
  const paragraph = (section(readme, BUILDERS_HEADING) ?? '').split('\n').find((line) => line.startsWith(opening));
  if (!paragraph) return [`"${BUILDERS_HEADING}" has no paragraph that opens with "${opening.trim()}"`];
  return difference(
    functionsNamed(paragraph),
    handInCalls(),
    `"${opening}..." names it, and it neither queues nor sends an event or a batch a tool built`,
    `takes an event or a batch a tool built and queues or sends it, and "${opening}..." leaves it out`,
  );
}

/** What "The request" says about the queue, where it does not name the call whose code does it. */
function queueProblems(readme: string): string[] {
  const problems: string[] = [];
  const bullets = (section(readme, REQUEST_HEADING) ?? '').split('\n').filter((line) => line.startsWith('- '));
  const claims: Array<[RegExp, string]> = [
    [/\b(?:those|events) queued for that Registry\b/, 'buildBatch'],
    [/\bremove[sd]?\b.*\bfrom the queue\b/, 'removeSentEvents'],
  ];
  for (const label of ['Which events', 'Afterwards']) {
    const bullet = bullets.find((line) => line.startsWith(`- **${label}**: `));
    if (!bullet) {
      problems.push(`"${REQUEST_HEADING}" has no **${label}** item`);
      continue;
    }
    for (const sentence of bullet.replace(/^- \*\*[^*]+\*\*: /, '').split(/(?<=\.)\s+/)) {
      for (const [claim, target] of claims) {
        if (!claim.test(sentence)) continue;
        const calls = functionsNamed(sentence).filter((name) => reaches(name, 'fetch'));
        if (calls.length === 0) problems.push(`"${sentence}": does not name the call it holds for`);
        for (const call of calls) {
          if (!reaches(call, target)) problems.push(`"${sentence}": the code of ${call} does not reach ${target}`);
        }
      }
    }
    if (!functionsNamed(bullet).includes('submitBatch')) {
      problems.push(`**${label}**: does not say what holds for a direct call of submitBatch`);
    }
  }
  const apart = !['loadQueue', 'saveQueue', 'getQueuedEvents'].some((name) => reaches('submitBatch', name));
  if (/`submitBatch` itself neither reads nor changes the queue/.test(bullets.join('\n')) !== apart) {
    problems.push(`"${REQUEST_HEADING}": submitBatch ${apart ? 'neither reads nor changes' : 'reads or changes'} the queue, and the page does not say so`);
  }
  return problems;
}

/** One way a call of `contribute.flush` can go, and the words the page has for it. */
interface FlushCase {
  what: string;
  /** The tool name of the one queued event; no event is queued without it. */
  tool?: string;
  /** How the endpoint behaves: a status, no connection, or no answer. */
  endpoint: number | 'unreachable' | 'silent';
  stated: RegExp;
}

const FLUSH_CASES: FlushCase[] = [
  { what: 'the batch is accepted', tool: 'hackmyagent', endpoint: 200, stated: /the batch was accepted and its events removed/ },
  { what: 'nothing is queued', endpoint: 200, stated: /nothing was queued for that Registry and no request was made/ },
  { what: 'the Registry answers with an error', tool: 'hackmyagent', endpoint: 503, stated: /the Registry answered with an error/ },
  { what: 'the Registry cannot be reached', tool: 'hackmyagent', endpoint: 'unreachable', stated: /the request failed, as it does when the Registry cannot be reached/ },
  { what: 'the Registry does not answer', tool: 'hackmyagent', endpoint: 'silent', stated: /no answer came within \d+ seconds/ },
  { what: 'toWire drops every queued event', tool: 'my tool', endpoint: 200, stated: /`toWire` dropped every queued event and no request was made/ },
];

/** The cases the entry of `contribute.flush` does not give under the value the code resolved to. */
function flushProblems(readme: string, results: Array<{ stated: RegExp; what: string; result: boolean }>): string[] {
  const entry = referenceEntries(section(readme, EXPORTS_HEADING) ?? '').find((e) => e.head.startsWith('contribute.flush('));
  const parts = /resolves `true`(.*?)`false`(.*)$/.exec(entry?.text ?? '');
  if (!parts) return ['the entry of contribute.flush does not say when it resolves `true` and then when `false`'];
  return results
    .filter(({ stated, result }) => !stated.test(result ? parts[1] : parts[2]))
    .map(({ what, result }) => `contribute.flush resolves ${result} when ${what}, and its entry does not say so`);
}

/** Repository paths, package names and npm scripts the page names that are not there. */
function pathProblems(readme: string): string[] {
  const problems: string[] = [];
  const workspace = new Set(
    fs
      .readdirSync(path.join(REPO_ROOT, 'packages'))
      .map((dir) => path.join(REPO_ROOT, 'packages', dir, 'package.json'))
      .filter((file) => fs.existsSync(file))
      .map((file) => (JSON.parse(fs.readFileSync(file, 'utf-8')) as { name: string }).name),
  );
  const rootScripts = (JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')) as {
    scripts: Record<string, string>;
  }).scripts;
  const exists = (rel: string): boolean => fs.existsSync(path.join(PKG_DIR, rel)) || fs.existsSync(path.join(REPO_ROOT, rel));

  for (const span of codeSpans(readme)) {
    for (const pkg of span.match(/@opena2a\/[a-z0-9-]+/g) ?? []) {
      if (!workspace.has(pkg)) problems.push(`\`${span}\`: no package under packages/ is named ${pkg}`);
    }
    for (const word of span.split(/\s+/)) {
      if (/^[\w.-]+(\/[\w.-]+)+\.(ts|js|mjs|cjs|json|md|yml|yaml)$/.test(word) && !exists(word)) {
        problems.push(`\`${span}\`: no file ${word} in packages/contribute or at the root of the repository`);
      }
    }
    const script = /^npm run ([\w:.-]+)/.exec(span)?.[1];
    if (script && !(script in rootScripts)) problems.push(`\`${span}\`: the root package.json has no script ${script}`);
  }
  return problems;
}

// ---------------------------------------------------------------------------

describe('packages/contribute/README.md and the package agree', () => {
  it('reads the entry point the package.json publishes', () => {
    const tsconfig = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config as {
      compilerOptions: { outDir: string; rootDir: string };
    };
    const built = (rel: string): string =>
      path.join(PKG_DIR, tsconfig.compilerOptions.rootDir, path.relative(tsconfig.compilerOptions.outDir, rel));
    expect(built(PACKAGE_JSON.main).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(built(PACKAGE_JSON.types).replace(/\.d\.ts$/, '.ts')).toBe(ENTRY);
    expect(EXPORT_NAMES.length).toBeGreaterThan(0);
  });

  it('has the sections this test reads', () => {
    for (const heading of [EXPORTS_HEADING, FORMAT_HEADING, BUILDERS_HEADING, SWITCH_HEADING, REQUEST_HEADING]) {
      expect(section(README, heading), `README.md has no "${heading}" heading`).toBeDefined();
    }
  });

  it('explains every public export, and names as an export only what the entry point exports', () => {
    expect(exportProblems(README)).toEqual([]);
  });

  it('lists for a contribution exactly the fields the code builds', () => {
    expect(formatKeys(README).length).toBeGreaterThan(0);
    expect(fieldProblems(README)).toEqual([]);
  });

  it('says which calls read the switch, as the code does', () => {
    const rows = tableRows(section(README, SWITCH_HEADING));
    const problems: string[] = [];
    const named = new Set<string>();
    for (const [call, reads] of rows) {
      const name = call.replace(/^`|`$/g, '').replace(/\(.*$/, '');
      named.add(name);
      if (!FUNCTIONS.has(name)) {
        problems.push(`${call}: a row of the "${SWITCH_HEADING}" table, and the source has no such function`);
        continue;
      }
      if (reads !== 'yes' && reads !== 'no') {
        problems.push(`${call}: the "${SWITCH_HEADING}" table says "${reads}", not yes or no`);
        continue;
      }
      if ((reads === 'yes') !== readsSwitch(name)) {
        problems.push(
          `${call}: the "${SWITCH_HEADING}" table says ${reads}, and its code ${readsSwitch(name) ? 'reaches' : 'does not reach'} isContributeEnabled`,
        );
      }
    }
    // Every helper, and every function that queues, batches or sends, has a row.
    const required = [...FUNCTIONS.keys()].filter((name) => name.includes('.'));
    required.push('queueEvent', 'buildBatch', 'submitBatch');
    for (const name of required) {
      if (!named.has(name)) problems.push(`${name}: no row in the "${SWITCH_HEADING}" table`);
    }
    expect(problems).toEqual([]);
    // The check is not vacuous: the source has both kinds.
    expect(readsSwitch('contribute.scanResult')).toBe(true);
    expect(readsSwitch('contribute.flush')).toBe(false);
  });

  it('names the config key and the files the source reads', () => {
    const spans = new Set(codeSpans(README));
    expect(spans.has(switchKey()), `README.md does not name the config key \`${switchKey()}\``).toBe(true);
    const files = joinedNames();
    expect(files.size).toBeGreaterThan(0);
    const problems: string[] = [];
    for (const name of files) {
      if (![...spans].some((span) => span === name || span.split('/').includes(name))) {
        problems.push(`${name}: the source keeps it on the machine, and README.md does not name it`);
      }
    }
    for (const span of spans) {
      if (!span.startsWith('~/')) continue;
      for (const part of span.slice(2).split('/')) {
        if (!files.has(part)) problems.push(`\`${span}\`: the source joins no ${part} onto a path`);
      }
    }
    expect(problems).toEqual([]);
  });

  it('names exactly the environment variables the source reads', () => {
    const read = envNamesRead();
    expect(read.has('OPENA2A_HOME')).toBe(true);
    const exported = new Set(EXPORT_NAMES);
    const named = codeSpans(README)
      .map((span) => span.split('=')[0])
      .filter((name) => ALL_CAPS.test(name) && !exported.has(name) && !HTTP_METHODS.has(name));
    expect(
      difference(
        named,
        read,
        'README.md names it in capitals, and it is neither an export nor a variable the source reads',
        'the source reads this environment variable, and README.md does not name it',
      ),
    ).toEqual([]);
  });

  it('gives the address, the path and the method the source sends to, and no other', () => {
    const made = requests();
    expect(made, 'the source makes one fetch call, in client.ts').toEqual([
      { file: 'client.ts', path: made[0]?.path, method: made[0]?.method },
    ]);
    const [{ path: sendPath, method }] = made;
    expect(sendPath.startsWith('/')).toBe(true);
    const spans = codeSpans(README);
    expect(spans, `README.md does not give the default address ${DEFAULT_REGISTRY_URL}`).toContain(DEFAULT_REGISTRY_URL);
    expect(spans, `README.md does not give the path ${sendPath}`).toContain(sendPath);
    expect(spans, `README.md does not give the method ${method}`).toContain(method);

    const problems: string[] = [];
    for (const span of spans) {
      if (/^https?:\/\//.test(span) && span !== DEFAULT_REGISTRY_URL && span !== DEFAULT_REGISTRY_URL + sendPath) {
        problems.push(`\`${span}\`: not the address the source sends to (${DEFAULT_REGISTRY_URL})`);
      }
      if (/^\/api\//.test(span) && span !== sendPath) problems.push(`\`${span}\`: not the path the source sends to (${sendPath})`);
    }
    for (const block of parseMarkdown(README).blocks) {
      for (const url of block.code.match(/https?:\/\/[^\s'"`)]+/g) ?? []) {
        if (!url.startsWith(DEFAULT_REGISTRY_URL)) problems.push(`README.md:${block.line}: ${url} is not the address the source sends to`);
      }
    }
    for (const target of linkTargets(README)) {
      if (!isExternal(target)) continue;
      const host = new URL(target).host;
      if (!LINK_HOSTS.has(host)) problems.push(`${target}: a link to a host this test does not know; data goes to ${DEFAULT_REGISTRY_URL} only`);
    }
    expect(problems).toEqual([]);
  });

  it('gives the limits the source holds', () => {
    const prose = parseMarkdown(README).prose;
    const limits: Array<[string, number, RegExp[]]> = [
      [
        'the flush threshold (FLUSH_THRESHOLD in queue.ts)',
        numberConst('queue.ts', 'FLUSH_THRESHOLD'),
        [/\b(\d+) events or more\b/g, /\bonce (\d+) events are queued\b/g],
      ],
      [
        'the queue size (MAX_QUEUE_SIZE in queue.ts)',
        numberConst('queue.ts', 'MAX_QUEUE_SIZE'),
        [/\bat most (\d+) events\b/g, /\bnewest (\d+) events\b/g, /\bqueue keeps (\d+) events\b/g],
      ],
      [
        'the request timeout in seconds (TIMEOUT_MS in client.ts)',
        numberConst('client.ts', 'TIMEOUT_MS') / 1000,
        [/\bwithin (\d+) seconds\b/g, /\b(\d+) s for a contribute batch\b/g],
      ],
    ];
    const problems: string[] = [];
    for (const [what, value, patterns] of limits) {
      const stated = patterns.flatMap((pattern) => [...prose.matchAll(pattern)]);
      if (stated.length === 0) problems.push(`README.md does not give ${what}: ${value}`);
      for (const match of stated) {
        if (Number(match[1]) !== value) problems.push(`"${match[0]}": ${what} is ${value}`);
      }
    }
    expect(problems).toEqual([]);
  });

  it('says whether origin is sent, as SEND_ORIGIN has it', () => {
    const entry = referenceEntries(section(README, EXPORTS_HEADING) ?? '').find((e) => e.name === 'SEND_ORIGIN');
    expect(entry?.text).toContain(`\`${SEND_ORIGIN}\` in this version`);
    const union = referenceEntries(section(README, EXPORTS_HEADING) ?? '').find((e) => e.name === 'ContributionOrigin');
    const stated = spansOf(union?.text ?? '')
      .filter((span) => span.includes('|'))
      .flatMap((span) => span.split('|').map((member) => member.trim().replace(/^"|"$/g, '')));
    expect(stated.sort()).toEqual([...CONTRIBUTION_ORIGINS].sort());
  });

  it('gives the version it describes, and the one opena2a-cli installs', () => {
    const versions = codeSpans(README).filter((span) => /^\d+\.\d+\.\d+$/.test(span));
    const cli = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'packages', 'cli', 'package.json'), 'utf-8')) as {
      dependencies: Record<string, string>;
    };
    const pinned = cli.dependencies[PACKAGE_NAME];
    expect(pinned, `packages/cli/package.json no longer depends on ${PACKAGE_NAME}; the README says it does`).toBeDefined();
    expect(versions, `README.md does not say it describes version ${PACKAGE_JSON.version}`).toContain(PACKAGE_JSON.version);
    expect(versions, `README.md does not say opena2a-cli depends on ${PACKAGE_NAME} ${pinned}`).toContain(pinned.replace(/^[\^~]/, ''));
    expect(
      versions.filter((v) => v !== PACKAGE_JSON.version && v !== pinned.replace(/^[\^~]/, '')),
      'versions README.md names that are neither this package\'s nor the one opena2a-cli depends on',
    ).toEqual([]);
    expect(/no runtime dependencies/.test(README)).toBe(Object.keys(PACKAGE_JSON.dependencies ?? {}).length === 0);
  });

  it('imports in its code blocks only what the entry point exports, in code that compiles', () => {
    expect(importedNames(README, PACKAGE_NAME).length).toBeGreaterThan(0);
    expect(compileBlocks(README)).toEqual([]);
  }, 120_000);

  it('names only repository paths, workspace packages and npm scripts that exist', () => {
    expect(pathProblems(README)).toEqual([]);
  });

  it('has relative links that all resolve', () => {
    expect(brokenLinks(README, README_PATH)).toEqual([]);
  });
});

describe('what packages/contribute/README.md says of a request is what a run of the code does', () => {
  let home: string;
  let bodies: ContributionBatch[];

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'contribute-readme-'));
    vi.stubEnv('OPENA2A_HOME', home);
    vi.stubEnv('OPENA2A_CONTRIBUTE_DEBUG', '');
    bodies = [];
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    fs.rmSync(home, { recursive: true, force: true });
  });

  /** Put a stand-in in the place of `fetch`. No request leaves the process. */
  function standIn(endpoint: FlushCase['endpoint']): void {
    vi.stubGlobal('fetch', (_url: string, init: { body: string; signal: AbortSignal }) => {
      bodies.push(JSON.parse(init.body) as ContributionBatch);
      if (typeof endpoint === 'number') return Promise.resolve(new Response('{}', { status: endpoint }));
      if (endpoint === 'unreachable') return Promise.reject(new TypeError('fetch failed'));
      return new Promise((_resolve, reject) => {
        init.signal.addEventListener('abort', () => reject(init.signal.reason));
      });
    });
  }

  function eventOf(tool: string): ContributionEvent {
    return {
      type: 'detection',
      tool,
      toolVersion: '1.0.0',
      timestamp: '2026-01-01T00:00:00.000Z',
      detectionSummary: { agentsFound: 1, mcpServersFound: 0 },
    };
  }

  it('gives every case of contribute.flush under the value it resolves to', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const results: Array<{ stated: RegExp; what: string; result: boolean }> = [];
    for (const { what, tool, endpoint, stated } of FLUSH_CASES) {
      fs.rmSync(path.join(home, 'contribute-queue.json'), { force: true });
      bodies = [];
      standIn(endpoint);
      if (tool) queueEvent(eventOf(tool));
      const flushed = contribute.flush();
      await vi.advanceTimersByTimeAsync(numberConst('client.ts', 'TIMEOUT_MS'));
      const result = await flushed;
      results.push({ what, stated, result });
      // The entry says of these two cases that no request is made, and of `false` that the events stay.
      expect(bodies, what).toHaveLength(/no request was made/.test(stated.source) ? 0 : 1);
      expect(getQueuedEvents(), what).toHaveLength(result ? 0 : 1);
    }
    expect(flushProblems(README, results)).toEqual([]);

    // submitBatch returns false in four places: an empty batch, which flush never
    // hands it, every event dropped, an error answer, and a failed request. A
    // fifth is a case the page has to give and FLUSH_CASES has to run.
    let falses = 0;
    visit((FUNCTIONS.get('submitBatch') as FunctionInfo).body, (node) => {
      if (ts.isReturnStatement(node) && node.expression?.kind === ts.SyntaxKind.FalseKeyword) falses++;
    });
    expect(falses).toBe(4);
  });

  it('sends what a direct call of submitBatch is handed, and leaves the queue as it was', async () => {
    // Two keys no function of the package writes, in a batch that never was in the queue.
    const batch: ContributionBatch = {
      contributorToken: 'a token the tool chose',
      submittedAt: '2026-01-01T00:00:00.000Z',
      events: [{ ...eventOf('secretless'), type: 'adoption', adoptionSummary: { backendType: 'vault' } }],
    };
    const written = new Set([...BUILDERS.values()].flat());
    expect(written.has('events[].adoptionSummary.backendType')).toBe(false);

    queueEvent(eventOf('hackmyagent'));
    const queued = fs.readFileSync(path.join(home, 'contribute-queue.json'), 'utf-8');
    for (const status of [200, 503]) {
      standIn(status);
      expect(await submitBatch(batch)).toBe(status === 200);
      expect(fs.readFileSync(path.join(home, 'contribute-queue.json'), 'utf-8')).toBe(queued);
    }
    expect(bodies).toEqual([batch, batch]);
  });

  it('names every call a tool can hand its own event or batch to', () => {
    expect(handInCalls().sort()).toEqual(['queueEvent', 'submitBatch']);
    expect(otherKeyProblems(README)).toEqual([]);
  });

  it('names the call each statement about the queue holds for', () => {
    expect(queueProblems(README)).toEqual([]);
  });
});

describe('the checks above fail when they should, naming the statement', () => {
  /** The page with `from` replaced by `to`; fails when the page no longer holds `from`. */
  function changed(from: string, to: string): string {
    expect(README, `README.md no longer holds ${JSON.stringify(from)}; pick another line to change`).toContain(from);
    return README.replace(from, () => to);
  }

  it('an entry for a name the entry point does not export', () => {
    const page = changed('- `isContributeEnabled(): boolean` takes', '- `isContributionOn(): boolean` takes');
    const problems = exportProblems(page);
    expect(problems).toContain(`"${EXPORTS_HEADING}" entry \`isContributionOn(): boolean\`: src/index.ts exports no isContributionOn`);
    expect(problems.some((p) => p.startsWith('isContributeEnabled: exported by src/index.ts, with no entry'))).toBe(true);
  });

  it('an export with no entry, or an entry that says nothing', () => {
    const line = README.split('\n').find((l) => l.startsWith('- `CONTRIBUTION_VERDICTS`')) ?? '';
    expect(exportProblems(changed(line, ''))).toEqual([
      `CONTRIBUTION_VERDICTS: exported by src/index.ts, with no entry under "${EXPORTS_HEADING}" that says what it is`,
    ]);
    expect(exportProblems(changed(line, '- `CONTRIBUTION_VERDICTS`'))).toHaveLength(1);
  });

  it('a signature the source does not declare', () => {
    const page = changed('`shouldFlush(registryUrl?): boolean`', '`shouldFlush(): number`');
    expect(exportProblems(page)).toEqual([
      `"${EXPORTS_HEADING}" entry \`shouldFlush(): number\`: the source declares \`shouldFlush(registryUrl?): boolean\``,
    ]);
  });

  it('a call or a member the package does not have', () => {
    expect(exportProblems(`${README}\nCall \`sendNow()\` or \`contribute.sendNow\`.\n`)).toEqual([
      '`sendNow()`: written as a call, and src/index.ts exports no sendNow',
      '`contribute.sendNow`: the source has no contribute.sendNow',
    ]);
  });

  it('an import the entry point does not export', () => {
    const page = `${README}\n\`\`\`ts\nimport { sendNow } from '${PACKAGE_NAME}';\n\`\`\`\n`;
    expect(exportProblems(page)).toEqual([expect.stringMatching(/^README\.md:\d+: imports sendNow, which src\/index\.ts does not export$/)]);
  });

  it('a field the code does not build', () => {
    const row = README.split('\n').find((l) => l.startsWith('| `events[].toolVersion` |')) ?? '';
    const page = changed(row, `${row}\n| \`events[].hostname\` | string | Name of the machine | The tool |`);
    expect(fieldProblems(page)).toEqual([
      `events[].hostname: in the "${FORMAT_HEADING}" table, not a key CONTRIBUTION_WIRE_KEYS lets out`,
      `events[].hostname: in the "${FORMAT_HEADING}" table, not a key the types in src/types.ts declare`,
    ]);
  });

  it('a field the code builds that the list leaves out', () => {
    const row = README.split('\n').find((l) => l.startsWith('| `events[].scanSummary.exitCode` |')) ?? '';
    expect(fieldProblems(changed(`${row}\n`, ''))).toEqual([
      `events[].scanSummary.exitCode: a key CONTRIBUTION_WIRE_KEYS lets out, missing from the "${FORMAT_HEADING}" table`,
      `events[].scanSummary.exitCode: a key the types in src/types.ts declare, missing from the "${FORMAT_HEADING}" table`,
    ]);
  });

  it('a key a call is said to write and does not, and one it writes that is left out', () => {
    const page = changed(
      '`events[].detectionSummary.mcpServersFound`, `events[].detectionSummary.frameworkTypes` |',
      '`events[].detectionSummary.mcpServersFound`, `events[].package.name` |',
    );
    expect(fieldProblems(page)).toEqual([
      `events[].package.name: the "${BUILDERS_HEADING}" table says contribute.detection writes it, and its code does not`,
      `events[].detectionSummary.frameworkTypes: contribute.detection writes it, and its row in the "${BUILDERS_HEADING}" table leaves it out`,
    ]);
  });

  it('a value a closed list does not hold', () => {
    const page = changed('one of `scan_result`, `scan_ping`,', 'one of `scan_result`, `scan_trace`,');
    expect(fieldProblems(page)).toEqual([
      'scan_trace: the row of events[].type names it, and the source does not allow it',
      'scan_ping: the source allows it for events[].type, and the row leaves it out',
    ]);
  });

  it('a call a tool can hand its own batch to, left out of the sentence on every other key', () => {
    expect(otherKeyProblems(changed(', or a batch it hands to `submitBatch`', ''))).toEqual([
      'submitBatch: takes an event or a batch a tool built and queues or sends it, and "Every other key of the ..." leaves it out',
    ]);
  });

  it('a statement about the queue that names no call, or a call that does not do it', () => {
    expect(queueProblems(changed('`contribute.flush` sends the events queued for that Registry.', 'those queued for that Registry.'))).toEqual([
      '"those queued for that Registry.": does not name the call it holds for',
    ]);
    const page = changed('`contribute.flush` removes the events of its batch', '`submitBatch` removes the events of its batch');
    expect(queueProblems(page)).toEqual([expect.stringMatching(/the code of submitBatch does not reach removeSentEvents$/)]);
  });

  it('a case of contribute.flush the entry leaves out, or gives under the other value', () => {
    const [accepted, , , , , dropped] = FLUSH_CASES;
    const page = changed('; or `toWire` dropped every queued event and no request was made', '');
    expect(flushProblems(page, [{ ...accepted, result: true }, { ...dropped, result: false }])).toEqual([
      'contribute.flush resolves false when toWire drops every queued event, and its entry does not say so',
    ]);
    expect(flushProblems(README, [{ ...accepted, result: false }])).toHaveLength(1);
  });

  it('a path, a package or a script that is not there', () => {
    const page = `${README}\nSee \`src/sender.ts\`, \`@opena2a/contributions\` and \`npm run share-total\`.\n`;
    expect(pathProblems(page)).toEqual([
      '`src/sender.ts`: no file src/sender.ts in packages/contribute or at the root of the repository',
      '`@opena2a/contributions`: no package under packages/ is named @opena2a/contributions',
      '`npm run share-total`: the root package.json has no script share-total',
    ]);
  });

  it('a relative link or an anchor that does not resolve, with external links left alone', () => {
    const page = `${README}\n[a](#nowhere) [b](./no-such-file.md) [c](https://example.com) [d](#exports)\n`;
    expect(brokenLinks(page, README_PATH)).toEqual([
      '#nowhere: no heading with that anchor',
      './no-such-file.md: no such file in the repository',
    ]);
  });

  it('code that does not compile against the source', () => {
    const page = ['```ts', `import { contribute } from '${PACKAGE_NAME}';`, 'await contribute.flush(42);', '```'].join('\n');
    const errors = compileBlocks(page);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/^README\.md:3: .*number.*string/);
  }, 120_000);

  it('reads from the source what it compares the page with', () => {
    expect(EXPORT_NAMES).toContain('contribute');
    expect(EXPORT_NAMES).toContain('ContributionBatch');
    expect(FUNCTIONS.get('contribute.flush')?.signature).toBe('contribute.flush(registryUrl?, verbose?): Promise<boolean>');
    expect(FUNCTIONS.get('contribute.detection')?.optionKeys).toContain('agentsFound');
    expect(BUILDERS.get('buildBatch')).toEqual(['contributorToken', 'events', 'submittedAt', 'origin']);
    expect(BUILDERS.get('contribute.detection')).toContain('events[].detectionSummary.agentsFound');
    expect(typeKeys()).toContain('events[].scanSummary.suppressed[].checkId');
    expect(joinedNames()).toContain('contribute-queue.json');
    expect(envNamesRead()).toContain('GITHUB_ACTIONS');
  });
});
