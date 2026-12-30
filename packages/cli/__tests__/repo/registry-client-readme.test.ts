/**
 * packages/registry-client/README.md is the npm page of
 * @opena2a/registry-client. This suite fails when the page and the package's
 * source drift apart:
 *
 * 1. Exports: every public export of the entry point (src/index.ts) is named
 *    on the page, and so is every public member of an exported class and every
 *    field of an exported interface, in a place that names the interface.
 * 2. Signatures: every exported function, public method and constructor is
 *    written on the page with the parameters the source gives it, and no call
 *    is written that the package does not have.
 * 3. Options: each options table has one row for each option of the interface,
 *    with the "Required" and "Default" the source has.
 * 4. Names: a type, a camelCase name or a `Type.member` in a code span is one
 *    the package makes public.
 * 5. Requests: the endpoints, query parameters and headers on the page are the
 *    ones the client sends, and the other way round.
 * 6. Environment: an environment variable on the page is one the source holds,
 *    and the one the source reads is on the page.
 * 7. Errors, limits and messages: the codes, the numbers and the message
 *    prefixes on the page are the ones in the source.
 * 8. Examples: a code block imports only exports, and passes only options the
 *    source has.
 * 9. Links: a relative link resolves to a file in the tree, and a `#anchor` to
 *    a heading of the page.
 *
 * Every expected value is read from disk. No network and no build: the source
 * is parsed by the TypeScript compiler, never imported from dist/.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'registry-client');
const SRC_DIR = path.join(PKG_DIR, 'src');
const README_PATH = path.join(PKG_DIR, 'README.md');
const README = fs.readFileSync(README_PATH, 'utf-8');
const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  type?: string;
  engines: { node: string };
  dependencies?: Record<string, string>;
};

// ---------------------------------------------------------------------------
// Markdown

interface CodeBlock {
  /** 1-based line of the opening fence. */
  line: number;
  code: string;
}

/** The text with every fenced code block removed, and the blocks. */
function parseMarkdown(markdown: string): { prose: string; blocks: CodeBlock[] } {
  const prose: string[] = [];
  const blocks: CodeBlock[] = [];
  let open: { line: number; code: string[] } | undefined;
  markdown.split('\n').forEach((line, index) => {
    const fence = /^```/.test(line);
    if (open && fence) {
      blocks.push({ line: open.line, code: open.code.join('\n') });
      open = undefined;
    } else if (open) {
      open.code.push(line);
    } else if (fence) {
      open = { line: index + 1, code: [] };
    } else {
      prose.push(line);
    }
  });
  if (open) throw new Error(`the code block opened on line ${open.line} is not closed`);
  return { prose: prose.join('\n'), blocks };
}

function proseOf(markdown: string): string {
  return parseMarkdown(markdown).prose;
}

/** The inline code spans of a piece of prose. */
function spansOf(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

function isWordIn(span: string, name: string): boolean {
  const literal = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(^|[^\\w$])${literal}($|[^\\w$])`).test(span);
}

/** True when `name` stands as a whole word inside a code span of `text`. */
function isNamed(text: string, name: string): boolean {
  return spansOf(text).some((span) => isWordIn(span, name));
}

/**
 * The page in pieces that each say one thing: a paragraph, a list item or a
 * table row.
 */
function passages(markdown: string): string[] {
  return proseOf(markdown)
    .split(/\n\s*\n/)
    .flatMap((paragraph) => {
      const lines = paragraph.split('\n');
      return lines.every((line) => /^\s*(?:[-*] |\|)/.test(line)) ? lines : [paragraph];
    })
    .filter((passage) => passage.trim() !== '');
}

/** The prose under the heading `title` (backticks apart), down to the next heading of its level or above. */
function section(markdown: string, title: string): string {
  const lines = proseOf(markdown).split('\n');
  let level = 0;
  let body: string[] | undefined;
  for (const line of lines) {
    const heading = /^(#{1,6})\s+(.*?)\s*$/.exec(line);
    if (body) {
      if (heading && heading[1].length <= level) break;
      body.push(line);
    } else if (heading && heading[2].replace(/`/g, '') === title) {
      level = heading[1].length;
      body = [];
    }
  }
  return body?.join('\n') ?? '';
}

interface Table {
  header: string[];
  rows: string[][];
}

function tablesOf(text: string): Table[] {
  const tables: Table[] = [];
  let current: Table | undefined;
  for (const line of text.split('\n')) {
    if (!line.startsWith('|')) {
      current = undefined;
      continue;
    }
    const cells = line.replace(/^\|/, '').replace(/\|\s*$/, '').split('|').map((c) => c.trim());
    if (!current) {
      current = { header: cells, rows: [] };
      tables.push(current);
    } else if (!cells.every((c) => /^:?-+:?$/.test(c))) {
      current.rows.push(cells);
    }
  }
  return tables;
}

/** A cell that is one code span, without its backticks; otherwise the cell as it is. */
function bare(cell: string): string {
  return /^`[^`]+`$/.test(cell) ? cell.slice(1, -1) : cell;
}

/** GitHub's heading anchors: lower case, punctuation dropped, spaces to hyphens. */
function anchorsOf(markdown: string): Set<string> {
  const headings = [...proseOf(markdown).matchAll(/^#{1,6}\s+(.*?)\s*$/gm)].map((m) => m[1]);
  return new Set(
    headings.map((h) =>
      h
        .toLowerCase()
        .replace(/[^\p{L}\p{N}\s_-]/gu, '')
        .replace(/\s/g, '-'),
    ),
  );
}

/** The links that do not resolve, as `target: reason`. Links to other sites are not fetched. */
function brokenLinks(markdown: string): string[] {
  const prose = proseOf(markdown).replace(/`[^`\n]+`/g, '');
  const targets = [
    ...[...prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)].map((m) => m[1]),
    ...[...prose.matchAll(/^\s*\[[^\]]+\]:\s*<?([^\s>]+)>?/gm)].map((m) => m[1]),
    ...[...prose.matchAll(/\b(?:href|src)="([^"]+)"/g)].map((m) => m[1]),
  ];
  const broken: string[] = [];
  for (const target of targets) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) continue;
    const [filePart, anchor] = target.split('#', 2);
    const file = filePart ? path.resolve(PKG_DIR, decodeURIComponent(filePart)) : README_PATH;
    if (!file.startsWith(REPO_ROOT + path.sep) || !fs.existsSync(file)) {
      broken.push(`${target}: no such file in the repository`);
    } else if (anchor !== undefined && file.endsWith('.md')) {
      const page = file === README_PATH ? markdown : fs.readFileSync(file, 'utf-8');
      if (!anchorsOf(page).has(anchor)) broken.push(`${target}: no heading with that anchor`);
    }
  }
  return broken;
}

// ---------------------------------------------------------------------------
// The package, as its source declares it

interface Param {
  name: string;
  optional: boolean;
  /** The type as the source writes it, `RegistryClientOptions` or `PackageQuery[]`. */
  type: string;
}

interface ClassApi {
  ctor: Param[];
  methods: Map<string, Param[]>;
  /** Public properties and accessors. */
  fields: string[];
}

interface Api {
  /** Every export of the entry point, values and types. */
  exports: string[];
  classes: Map<string, ClassApi>;
  functions: Map<string, Param[]>;
  /** The fields of each exported interface. */
  interfaces: Map<string, Param[]>;
  /** The members of each exported union of string literals. */
  unions: Map<string, string[]>;
  /** Exports, and the members, fields and parameters their declarations name. */
  names: Set<string>;
}

const SOURCE_FILES = fs
  .readdirSync(SRC_DIR)
  .filter((file) => file.endsWith('.ts') && !file.endsWith('.test.ts'))
  .sort();
const SOURCES = new Map(
  SOURCE_FILES.map((file) => {
    const text = fs.readFileSync(path.join(SRC_DIR, file), 'utf-8');
    return [file, ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true)] as const;
  }),
);
const SOURCE_TEXT = [...SOURCES.values()].map((s) => s.text).join('\n');

function isPrivate(node: ts.Node): boolean {
  return (
    ts.canHaveModifiers(node) &&
    (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.PrivateKeyword)
  );
}

function paramsOf(parameters: ts.NodeArray<ts.ParameterDeclaration>): Param[] {
  return parameters.map((p) => ({
    name: p.name.getText(),
    optional: !!p.questionToken || !!p.initializer,
    type: p.type?.getText() ?? '',
  }));
}

function readApi(): Api {
  const entry = SOURCES.get('index.ts');
  if (!entry) throw new Error('src/index.ts is gone; this test reads it as the entry point');
  const api: Api = {
    exports: [],
    classes: new Map(),
    functions: new Map(),
    interfaces: new Map(),
    unions: new Map(),
    names: new Set(),
  };

  /** Records every public name a declaration holds, a function body apart. */
  const collectNames = (declaration: ts.Node): void => {
    const visit = (node: ts.Node): void => {
      if (ts.isBlock(node) || isPrivate(node)) return;
      if (
        (ts.isPropertySignature(node) ||
          ts.isPropertyDeclaration(node) ||
          ts.isMethodDeclaration(node) ||
          ts.isGetAccessorDeclaration(node) ||
          ts.isParameter(node)) &&
        ts.isIdentifier(node.name)
      ) {
        api.names.add(node.name.text);
      }
      ts.forEachChild(node, visit);
    };
    visit(declaration);
  };

  const declare = (name: string, file: string): void => {
    const source = SOURCES.get(file);
    const declaration = source?.statements.find(
      (s) =>
        (ts.isClassDeclaration(s) ||
          ts.isFunctionDeclaration(s) ||
          ts.isInterfaceDeclaration(s) ||
          ts.isTypeAliasDeclaration(s)) &&
        s.name?.text === name,
    );
    if (!declaration) throw new Error(`src/${file} does not declare ${name}, which src/index.ts exports from it`);
    collectNames(declaration);
    if (ts.isClassDeclaration(declaration)) {
      const cls: ClassApi = { ctor: [], methods: new Map(), fields: [] };
      for (const member of declaration.members) {
        if (isPrivate(member)) continue;
        if (ts.isConstructorDeclaration(member)) cls.ctor = paramsOf(member.parameters);
        if (!member.name || !ts.isIdentifier(member.name)) continue;
        if (ts.isMethodDeclaration(member)) cls.methods.set(member.name.text, paramsOf(member.parameters));
        if (ts.isPropertyDeclaration(member) || ts.isGetAccessorDeclaration(member)) cls.fields.push(member.name.text);
      }
      api.classes.set(name, cls);
    } else if (ts.isFunctionDeclaration(declaration)) {
      api.functions.set(name, paramsOf(declaration.parameters));
    } else if (ts.isInterfaceDeclaration(declaration)) {
      api.interfaces.set(
        name,
        declaration.members
          .filter((m): m is ts.PropertySignature => ts.isPropertySignature(m))
          .map((m) => ({ name: m.name.getText(), optional: !!m.questionToken, type: m.type?.getText() ?? '' })),
      );
    } else if (ts.isTypeAliasDeclaration(declaration)) {
      const members = ts.isUnionTypeNode(declaration.type) ? [...declaration.type.types] : [declaration.type];
      api.unions.set(
        name,
        members.flatMap((m) => (ts.isLiteralTypeNode(m) && ts.isStringLiteral(m.literal) ? [m.literal.text] : [])),
      );
    }
  };

  for (const statement of entry.statements) {
    if (
      !ts.isExportDeclaration(statement) ||
      !statement.exportClause ||
      !ts.isNamedExports(statement.exportClause) ||
      !statement.moduleSpecifier ||
      !ts.isStringLiteral(statement.moduleSpecifier)
    ) {
      throw new Error(
        `src/index.ts holds a statement this test cannot list: ${statement.getText().slice(0, 60)}. ` +
          'Export by name from a file of src/, or teach readApi() the new form.',
      );
    }
    const file = statement.moduleSpecifier.text.replace(/^\.\//, '').replace(/\.js$/, '.ts');
    for (const element of statement.exportClause.elements) {
      api.exports.push(element.name.text);
      api.names.add(element.name.text);
      declare((element.propertyName ?? element.name).text, file);
    }
  }
  return api;
}

function signature(params: Param[]): string {
  return `(${params.map((p) => p.name + (p.optional ? '?' : '')).join(', ')})`;
}

/** The numeric constants of the source, by name: `const MAX_BYTES = 10 * 1024 * 1024`. */
function readConstants(): Record<string, number> {
  const evaluate = (node: ts.Expression): number | undefined => {
    if (ts.isNumericLiteral(node)) return Number(node.text);
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AsteriskToken) {
      const left = evaluate(node.left);
      const right = evaluate(node.right);
      return left === undefined || right === undefined ? undefined : left * right;
    }
    return undefined;
  };
  const constants: Record<string, number> = {};
  for (const source of SOURCES.values()) {
    for (const statement of source.statements) {
      if (!ts.isVariableStatement(statement)) continue;
      for (const d of statement.declarationList.declarations) {
        if (!ts.isIdentifier(d.name) || !/^[A-Z][A-Z0-9_]+$/.test(d.name.text) || !d.initializer) continue;
        const value = evaluate(d.initializer);
        if (value !== undefined) constants[d.name.text] = value;
      }
    }
  }
  return constants;
}

/** What the source falls back to for an option: `options.cache ?? true`. */
function readDefaults(): Record<string, string> {
  const defaults: Record<string, string> = {};
  const visit = (node: ts.Node): void => {
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken &&
      ts.isPropertyAccessExpression(node.left) &&
      node.left.expression.getText() === 'options'
    ) {
      const fallback = node.right;
      if (ts.isStringLiteral(fallback)) defaults[node.left.name.text] = fallback.text;
      else if (
        ts.isIdentifier(fallback) ||
        ts.isPropertyAccessExpression(fallback) ||
        fallback.kind === ts.SyntaxKind.TrueKeyword ||
        fallback.kind === ts.SyntaxKind.FalseKeyword
      ) {
        defaults[node.left.name.text] = fallback.getText();
      }
    }
    ts.forEachChild(node, visit);
  };
  for (const source of SOURCES.values()) visit(source);
  return defaults;
}

const API = readApi();
const CONSTANTS = readConstants();
const DEFAULTS: Record<string, string> = {
  ...readDefaults(),
  // These two are checked by a function of their own, which returns the constant.
  timeoutMs: String(CONSTANTS.DEFAULT_TIMEOUT_MS),
  cacheTtlMs: String(CONSTANTS.DEFAULT_CACHE_TTL_MS),
};

/** The class a receiver on the page stands for: `client.checkTrust(...)`. */
const RECEIVERS: Record<string, string> = { client: 'RegistryClient', signer: 'FirstPartySigner' };

/** The options interface each constructor or function takes, by the heading that explains it. */
function optionsInterfaces(api: Api): Map<string, string> {
  const found = new Map<string, string>();
  const note = (name: string, params: Param[]): void => {
    if (params.length === 1 && api.interfaces.has(params[0].type)) found.set(name, params[0].type);
  };
  for (const [name, cls] of api.classes) note(name, cls.ctor);
  for (const [name, params] of api.functions) note(name, params);
  return found;
}

// ---------------------------------------------------------------------------
// The checks. Each takes the page and returns what is wrong with it.

/** Exports, public class members and interface fields the page does not name. */
function unnamed(markdown: string, api: Api): string[] {
  const prose = proseOf(markdown);
  const missing = api.exports.filter((name) => !isNamed(prose, name));
  for (const [name, cls] of api.classes) {
    for (const member of [...cls.methods.keys(), ...cls.fields]) {
      if (!isNamed(prose, member)) missing.push(`${name}.${member}`);
    }
  }
  const options = new Set(optionsInterfaces(api).values());
  const pieces = passages(markdown);
  for (const [name, fields] of api.interfaces) {
    if (options.has(name)) continue; // an options interface has a table, checked below
    const about = pieces.filter((p) => isNamed(p, name));
    // The passage that names the most fields is the one that lists them.
    const gaps = about.map((p) => fields.filter((f) => !isNamed(p, f.name)).map((f) => `${name}.${f.name}`));
    const best = gaps.sort((a, b) => a.length - b.length)[0] ?? fields.map((f) => `${name}.${f.name}`);
    missing.push(...best);
  }
  for (const [name, members] of api.unions) {
    for (const member of members) {
      if (!isNamed(prose, member)) missing.push(`${name}: "${member}"`);
    }
  }
  return missing;
}

/** The signatures the page should write and does not, and the calls it writes that the source does not have. */
function signatureFaults(markdown: string, api: Api): string[] {
  const spans = spansOf(proseOf(markdown));
  const faults: string[] = [];
  const written = (text: string): boolean => spans.some((span) => span.replace(/\s+/g, ' ').includes(text));

  for (const [name, cls] of api.classes) {
    const ctor = `new ${name}${signature(cls.ctor)}`;
    if (!written(ctor)) faults.push(`not written: ${ctor}`);
    for (const [method, params] of cls.methods) {
      if (!written(`.${method}${signature(params)}`)) faults.push(`not written: ${name}.${method}${signature(params)}`);
    }
  }
  for (const [name, params] of api.functions) {
    if (!written(`${name}${signature(params)}`)) faults.push(`not written: ${name}${signature(params)}`);
  }

  const call = /(new\s+)?(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)\(([^()]*)\)/g;
  for (const span of spans) {
    for (const [text, isNew, receiver, name, rawArgs] of span.matchAll(call)) {
      const args = rawArgs.trim();
      const isList = args === '' || /^[\w$]+\??(\s*,\s*[\w$]+\??)*$/.test(args);
      if (!isList) continue;
      let expected: Param[] | undefined;
      if (isNew) {
        expected = api.classes.get(name)?.ctor;
      } else if (receiver) {
        const cls = api.classes.get(RECEIVERS[receiver] ?? receiver);
        if (!cls) continue; // `JSON.stringify(...)`: not this package's
        expected = cls.methods.get(name);
      } else {
        expected =
          api.functions.get(name) ?? [...api.classes.values()].find((c) => c.methods.has(name))?.methods.get(name);
      }
      if (!expected) {
        if (!(name in globalThis)) faults.push(`not in the source: ${text}`);
      } else if (args !== '' && `(${args.replace(/\s*,\s*/g, ', ')})` !== signature(expected)) {
        faults.push(`${text}: the source has ${name}${signature(expected)}`);
      }
    }
  }
  return faults;
}

/** What is wrong with the options tables: a missing or extra row, a wrong "Required" or "Default". */
function optionTableFaults(markdown: string, api: Api, defaults: Record<string, string>): string[] {
  const faults: string[] = [];
  for (const [heading, interfaceName] of optionsInterfaces(api)) {
    const table = tablesOf(section(markdown, heading)).find((t) => t.header[0] === 'Option');
    if (!table) {
      faults.push(`${interfaceName}: no table of options under the heading \`${heading}\``);
      continue;
    }
    const column = (title: string): number => table.header.indexOf(title);
    const fields = api.interfaces.get(interfaceName) ?? [];
    const rows = new Map(table.rows.map((row) => [bare(row[0]), row]));
    for (const option of rows.keys()) {
      if (!fields.some((f) => f.name === option)) faults.push(`${interfaceName}: the source has no option ${option}`);
    }
    for (const field of fields) {
      const row = rows.get(field.name);
      if (!row) {
        faults.push(`${interfaceName}.${field.name}: no row`);
        continue;
      }
      const required = row[column('Required')];
      if (required !== (field.optional ? 'no' : 'yes')) {
        faults.push(`${interfaceName}.${field.name}: "Required" says ${required}`);
      }
      if (column('Default') === -1) continue;
      const stated = row[column('Default')];
      const fallback = defaults[field.name] ?? (field.type === 'boolean' ? 'false' : undefined);
      if (!field.optional) {
        if (stated !== 'none') faults.push(`${interfaceName}.${field.name}: a required option has no default`);
      } else if (fallback !== undefined && !spansOf(stated).includes(fallback)) {
        faults.push(`${interfaceName}.${field.name}: "Default" says ${stated}, the source has ${fallback}`);
      }
    }
  }
  return faults;
}

/** Names the page gives as someone else's: `Host` is a header `fetch` adds, and the page says so. */
const NOT_THE_PACKAGES = ['Host'];

/** The types, camelCase names and `Type.member` spans of the page that the package does not make public. */
function unknownNames(markdown: string, api: Api): string[] {
  const unknown = new Set<string>();
  const known = (name: string): boolean =>
    api.names.has(name) || name in globalThis || NOT_THE_PACKAGES.includes(name);
  const membersOf = (name: string): string[] | undefined => {
    const cls = api.classes.get(name);
    if (cls) return [...cls.methods.keys(), ...cls.fields];
    return api.interfaces.get(name)?.map((f) => f.name);
  };
  for (const span of spansOf(proseOf(markdown))) {
    // A span that is one name: a type (`TrustAnswer`) or a camelCase name (`timeoutMs`)
    if (/^(?:[A-Z][A-Za-z\d]*[a-z][A-Za-z\d]*|[a-z][a-z\d]*[A-Z][A-Za-z\d]*)$/.test(span) && !known(span)) {
      unknown.add(span);
    }
    // A member: `PublishResponse.signing`, `FirstPartySigner.sign()`
    for (const [, owner, member] of span.matchAll(/(?<![\w$.])([A-Z][\w$]*)\.([A-Za-z_$][\w$]*)/g)) {
      const members = membersOf(owner);
      if (members && !members.includes(member)) unknown.add(`${owner}.${member}`);
    }
    // A shape: `{ name, type?, ecosystem? }`
    const shape = /^\{\s*([\w$]+\??(?:\s*,\s*[\w$]+\??)*)\s*\}$/.exec(span);
    for (const field of shape ? shape[1].split(/\s*,\s*/) : []) {
      if (!known(field.replace('?', ''))) unknown.add(field);
    }
  }
  return [...unknown];
}

/** The requests the client makes, as `checkTrust: GET /api/v1/trust/query`. */
function sourceEndpoints(): string[] {
  const client = SOURCES.get('client.ts');
  const cls = client?.statements.find(
    (s): s is ts.ClassDeclaration => ts.isClassDeclaration(s) && s.name?.text === 'RegistryClient',
  );
  if (!cls) throw new Error('src/client.ts declares no class RegistryClient');
  const endpoints: string[] = [];
  for (const member of cls.members) {
    if (!ts.isMethodDeclaration(member) || !member.body || isPrivate(member)) continue;
    const body = member.body.getText();
    const url = /\$\{this\.baseUrl\}(\/[\w/.-]+)/.exec(body);
    const method = /\bmethod:\s*"([A-Z]+)"/.exec(body);
    if (url && method) endpoints.push(`${member.name.getText()}: ${method[1]} ${url[1]}`);
  }
  return endpoints.sort();
}

/** The requests the page says each method makes, in the same form. */
function statedEndpoints(markdown: string): string[] {
  const stated: string[] = [];
  for (const table of tablesOf(proseOf(markdown))) {
    for (const row of table.rows) {
      const request = /^([A-Z]+) <baseUrl>(\/\S+)$/.exec(bare(row[1] ?? ''));
      if (request) stated.push(`${bare(row[0])}: ${request[1]} ${request[2]}`);
    }
  }
  return stated.sort();
}

/** The headers the client sets, read from every `headers: { ... }` of the source. */
function sourceHeaders(): string[] {
  const headers = new Set<string>();
  const visit = (node: ts.Node): void => {
    if (
      ts.isPropertyAssignment(node) &&
      node.name.getText() === 'headers' &&
      ts.isObjectLiteralExpression(node.initializer)
    ) {
      for (const p of node.initializer.properties) {
        if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) headers.add(p.name.text);
      }
    }
    ts.forEachChild(node, visit);
  };
  for (const source of SOURCES.values()) visit(source);
  return [...headers].sort();
}

/** The query parameters the client always sends, as `includeDeps=true`. */
function sourceQueryParameters(): string[] {
  const literal = /new URLSearchParams\(\{([^}]*)\}\)/.exec(SOURCE_TEXT)?.[1] ?? '';
  return [...literal.matchAll(/([\w$]+):\s*"([^"]*)"/g)].map((m) => `${m[1]}=${m[2]}`).sort();
}

/** What the page says of the requests that the source does not bear out, and what it leaves out. */
function requestFaults(markdown: string): string[] {
  const faults: string[] = [];
  const stated = statedEndpoints(markdown);
  const sent = sourceEndpoints();
  for (const endpoint of stated) if (!sent.includes(endpoint)) faults.push(`not in the source: ${endpoint}`);
  for (const endpoint of sent) if (!stated.includes(endpoint)) faults.push(`not on the page: ${endpoint}`);
  const paths = sent.map((e) => e.split(' ')[2]);
  for (const [found] of markdown.matchAll(/\/api\/v\d+\/[\w/.-]*[\w]/g)) {
    if (!paths.includes(found)) faults.push(`not in the source: ${found}`);
  }
  const spans = spansOf(proseOf(markdown));
  const parameters = sourceQueryParameters();
  for (const span of spans) {
    if (/^[A-Za-z]\w*=\w+$/.test(span) && !parameters.includes(span)) faults.push(`not in the source: ${span}`);
  }
  for (const parameter of parameters) if (!spans.includes(parameter)) faults.push(`not on the page: ${parameter}`);
  const headers = sourceHeaders();
  for (const span of spans) {
    const header = /^([A-Z][A-Za-z]*(?:-[A-Z][A-Za-z]*)*): (\S+)$/.exec(span);
    if (!header) continue;
    if (!headers.includes(header[1])) faults.push(`not in the source: the header ${header[1]}`);
    else if (!new RegExp(`"?${header[1]}"?:\\s*"${header[2]}"`).test(SOURCE_TEXT)) faults.push(`not in the source: ${span}`);
  }
  for (const header of headers) {
    if (!spans.some((span) => span === header || span.startsWith(`${header}: `))) faults.push(`not on the page: the header ${header}`);
  }
  return faults;
}

const ENV_NAME = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/;

/** The environment variables the source reads when the caller names none. */
function sourceEnvironment(): string[] {
  const names = new Set<string>();
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) && ENV_NAME.test(node.text)) names.add(node.text);
    ts.forEachChild(node, visit);
  };
  for (const source of SOURCES.values()) visit(source);
  return [...names];
}

function environmentFaults(markdown: string): string[] {
  const spans = spansOf(proseOf(markdown));
  const faults = spans
    .filter((span) => ENV_NAME.test(span) && !isWordIn(SOURCE_TEXT, span))
    .map((span) => `not in the source: ${span}`);
  for (const name of sourceEnvironment()) if (!spans.includes(name)) faults.push(`not on the page: ${name}`);
  return [...new Set(faults)];
}

/** The rows of the table of error codes: the code, and the rest of the row. */
function codeRows(markdown: string): Map<string, string> {
  const table = tablesOf(section(markdown, 'Errors')).find((t) => bare(t.header[0]) === 'code');
  return new Map((table?.rows ?? []).map((row) => [bare(row[0]), row.slice(1).join(' | ')]));
}

function errorFaults(markdown: string, api: Api): string[] {
  const faults: string[] = [];
  const codes = api.unions.get('RegistryErrorCode') ?? [];
  const rows = codeRows(markdown);
  for (const code of codes) if (!rows.has(code)) faults.push(`${code}: no row`);
  for (const code of rows.keys()) if (!codes.includes(code)) faults.push(`${code}: the source has no such code`);
  // `if (status === 429) return "rate_limited"`: the row of a code says the status it stands for.
  for (const [, status, code] of SOURCE_TEXT.matchAll(/status === (\d+)\) return "(\w+)"/g)) {
    if (rows.has(code) && !new RegExp(`\\b${status}\\b`).test(rows.get(code) ?? '')) {
      faults.push(`${code}: the row does not say ${status}`);
    }
  }
  return faults;
}

/**
 * How the page states each number of the source. A number is stated in the
 * words around it, so that a changed constant is found where a reader meets it.
 */
const STATED: Array<(c: Record<string, number>) => string[]> = [
  (c) => [`at most ${c.MAX_PACKAGE_NAME_LENGTH} characters`, `longer than ${c.MAX_PACKAGE_NAME_LENGTH} characters`],
  (c) => [`the first ${c.MAX_ERROR_BODY_BYTES} bytes`, `up to ${c.MAX_ERROR_BODY_BYTES} bytes`],
  (c) => [
    `${c.MAX_QUERY_BODY_BYTES / 2 ** 20} MiB (${c.MAX_QUERY_BODY_BYTES.toLocaleString('en-US')} bytes) for \`checkTrust\` and \`publishScan\``,
    `${c.MAX_BATCH_BODY_BYTES / 2 ** 20} MiB (${c.MAX_BATCH_BODY_BYTES.toLocaleString('en-US')} bytes) for \`batchQuery\``,
  ],
  (c) => [`an integer from ${c.MIN_TRUST_LEVEL} to ${c.MAX_TRUST_LEVEL}`],
  (c) => [`a number from ${c.MIN_TRUST_SCORE} to ${c.MAX_TRUST_SCORE}`],
  (c) => [`${c.DEFAULT_TIMEOUT_MS / 1000} seconds (\`${c.DEFAULT_TIMEOUT_MS}\` ms) for each call`],
  (c) => [`for ${c.DEFAULT_CACHE_TTL_MS / 1000} seconds (\`cacheTtlMs\`)`],
  (c) => [`a number from 1 to ${c.MAX_TIMER_MS}`, `a finite number from 1 to ${c.MAX_TIMER_MS}`],
  (c) => [`at most ${c.MAX_CACHED_ANSWERS} \`checkTrust\` answers and ${c.MAX_CACHED_BATCHES} \`batchQuery\` answers`],
  (c) => [`never more than ${c.MAX_RETRY_AFTER_SECONDS} (one day)`],
  (c) => [`a nonce shorter than ${c.MIN_NONCE_LENGTH} characters`],
  (c) => [`${c.ED25519_SEED_BYTES}-byte seed`, `${c.ED25519_SECRET_KEY_BYTES}-byte secret key`],
];

/** Constants no caller meets: how far down a chain of causes the client looks for a reason. */
const NOT_STATED = ['MAX_CAUSE_DEPTH'];

function limitFaults(markdown: string, constants: Record<string, number>): string[] {
  const used = new Set<string>(NOT_STATED);
  const recording = new Proxy(constants, {
    get(target, key: string) {
      used.add(key);
      return target[key];
    },
  });
  const faults = STATED.flatMap((say) => say(recording))
    .filter((phrase) => !markdown.includes(phrase))
    .map((phrase) => `the page does not say: ${phrase}`);
  for (const name of Object.keys(constants)) {
    if (!used.has(name)) faults.push(`${name}: a number of the source this test does not look for on the page`);
  }
  return faults;
}

/** The start of every message the source throws with the given class, up to the first colon. */
function messagePrefixes(file: string, errorClass: string): string[] {
  const text = SOURCES.get(file)?.text ?? '';
  const prefixes = [...text.matchAll(new RegExp(`new ${errorClass}\\(\\s*[\`"]([^\`":]*:)`, 'g'))].map((m) => m[1]);
  return [...new Set(prefixes)].sort();
}

/** The object keys an example passes to a constructor, function or method that the source's type does not have. */
function exampleFaults(markdown: string, api: Api): string[] {
  const faults: string[] = [];
  const exported = new Set(api.exports);
  for (const block of parseMarkdown(markdown).blocks) {
    if (!/\b(?:import|client\.|new [A-Z])/.test(block.code)) continue;
    const source = ts.createSourceFile('block.ts', block.code, ts.ScriptTarget.ES2022, true);
    const where = `code block opening on line ${block.line}`;
    const checkObject = (node: ts.Expression | undefined, typeName: string): void => {
      const fields = api.interfaces.get(typeName);
      if (!node || !fields || !ts.isObjectLiteralExpression(node)) return;
      const keys = node.properties.map((p) => p.name?.getText() ?? '');
      for (const key of keys) {
        if (!fields.some((f) => f.name === key)) faults.push(`${where}: ${typeName} has no ${key}`);
      }
      for (const field of fields) {
        if (!field.optional && !keys.includes(field.name)) faults.push(`${where}: ${typeName} needs ${field.name}`);
      }
    };
    const visit = (node: ts.Node): void => {
      if (
        ts.isImportDeclaration(node) &&
        ts.isStringLiteral(node.moduleSpecifier) &&
        node.moduleSpecifier.text === PACKAGE_JSON.name
      ) {
        const bindings = node.importClause?.namedBindings;
        if (node.importClause?.name) faults.push(`${where}: the package has no default export`);
        for (const el of bindings && ts.isNamedImports(bindings) ? bindings.elements : []) {
          const name = (el.propertyName ?? el.name).text;
          if (!exported.has(name)) faults.push(`${where}: imports ${name}, which the package does not export`);
        }
      }
      if (ts.isNewExpression(node) || ts.isCallExpression(node)) {
        const callee = node.expression;
        let name = '';
        let params: Param[] | undefined;
        if (ts.isNewExpression(node) && ts.isIdentifier(callee)) {
          name = `new ${callee.text}`;
          params = api.classes.get(callee.text)?.ctor;
        } else if (ts.isIdentifier(callee)) {
          name = callee.text;
          params = api.functions.get(callee.text);
        } else if (ts.isPropertyAccessExpression(callee) && callee.expression.getText() in RECEIVERS) {
          name = callee.getText();
          params = api.classes.get(RECEIVERS[callee.expression.getText()])?.methods.get(callee.name.text);
          if (!params) faults.push(`${where}: ${name}() is not a method of ${RECEIVERS[callee.expression.getText()]}`);
        }
        const args = node.arguments ?? [];
        if (params) {
          const needed = params.filter((p) => !p.optional).length;
          if (args.length < needed || args.length > params.length) {
            faults.push(`${where}: ${name} is called with ${args.length} arguments, the source has ${signature(params)}`);
          }
          params.forEach((param, i) => {
            const arg = args[i];
            if (param.type.endsWith('[]') && arg && ts.isArrayLiteralExpression(arg)) {
              for (const element of arg.elements) checkObject(element, param.type.slice(0, -2));
            } else {
              checkObject(arg, param.type);
            }
          });
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return faults;
}

// ---------------------------------------------------------------------------

describe('packages/registry-client/README.md and the package source agree', () => {
  it('reads the entry point the package.json publishes, and finds its exports', () => {
    const published = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
      main: string;
      types: string;
    };
    expect(published.main).toBe('dist/index.js');
    expect(published.types).toBe('dist/index.d.ts');
    // A guard against the checks below passing on empty lists.
    expect(API.exports).toContain('RegistryClient');
    expect(API.exports).toContain('TrustAnswer');
    expect([...(API.classes.get('RegistryClient')?.methods.keys() ?? [])].sort()).toEqual(
      ['batchQuery', 'checkTrust', 'clearCache', 'publishScan'],
    );
    expect(API.classes.get('RegistryClient')?.fields).toEqual([]); // every field of the client is private
    expect(API.interfaces.get('ScanSubmission')?.length).toBeGreaterThan(10);
    expect(API.unions.get('RegistryErrorCode')).toContain('timeout');
    expect(CONSTANTS.MAX_BATCH_BODY_BYTES).toBe(10 * 1024 * 1024);
    expect(DEFAULTS.cache).toBe('true');
    expect(sourceEndpoints()).toHaveLength(3);
    expect(sourceHeaders()).toContain('User-Agent');
  });

  it('names every public export, every public member of an exported class and every field of an exported interface', () => {
    expect(unnamed(README, API), 'in the source and not on the page').toEqual([]);
  });

  it('writes every function, method and constructor with the parameters the source gives it', () => {
    expect(signatureFaults(README, API)).toEqual([]);
  });

  it('counts the exports the entry point has', () => {
    const words = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve'];
    const values = API.classes.size + API.functions.size;
    expect(README).toContain(`The entry point exports ${words[values]} values and no constants.`);
    const methods = API.classes.get('RegistryClient')?.methods.size ?? 0;
    expect(README).toContain(`The client has ${words[methods]} methods.`);
    // The table of exports and the table of types have one row for each, and no other.
    const reference = tablesOf(section(README, 'Reference'));
    const rowsOf = (title: string): string[] =>
      (reference.find((t) => t.header[0] === title)?.rows ?? []).map((row) => bare(row[0])).sort();
    expect(rowsOf('Export')).toEqual([...API.classes.keys(), ...API.functions.keys()].sort());
    expect(rowsOf('Type')).toEqual([...API.interfaces.keys(), ...API.unions.keys()].sort());
  });

  it('gives each option the "Required" and "Default" the source has, and no option the source lacks', () => {
    expect([...optionsInterfaces(API).values()].sort()).toEqual(
      ['FirstPartySignerOptions', 'RegistryClientOptions', 'SignerFromEnvOptions'],
    );
    expect(optionTableFaults(README, API, DEFAULTS)).toEqual([]);
  });

  it('names no type, field or member the package does not make public', () => {
    expect(unknownNames(README, API)).toEqual([]);
  });

  it('states the endpoints, query parameters and headers the client sends, and no other', () => {
    expect(requestFaults(README)).toEqual([]);
  });

  it('names the environment variable the source reads, and none the source does not hold', () => {
    expect(sourceEnvironment()).toEqual(['OPENA2A_FIRST_PARTY_KEY']);
    expect(environmentFaults(README)).toEqual([]);
    // "reads no environment variable or file to find one": only the signer reads the environment.
    expect(README).toContain('reads no environment variable or file to find one');
    const reading = SOURCE_FILES.filter((file) => /process\.env|node:fs/.test(SOURCES.get(file)?.text ?? ''));
    expect(reading).toEqual(['signer.ts']);
    expect(SOURCES.get('signer.ts')?.text).not.toContain('node:fs');
  });

  it('has one row for each error code, with the HTTP status the source gives it', () => {
    expect(errorFaults(README, API)).toEqual([]);
  });

  it('states the limits and defaults as the numbers the source has', () => {
    expect(limitFaults(README, CONSTANTS)).toEqual([]);
  });

  it('quotes the messages as the source writes them', () => {
    expect(messagePrefixes('client.ts', 'TypeError')).toEqual(['RegistryClient:']);
    expect(README).toContain('The message starts with `RegistryClient:`');
    expect(messagePrefixes('signer.ts', 'Error')).toEqual(['FirstPartySigner:', 'decodeSecretKey:']);
    expect(README).toContain('The message starts with `FirstPartySigner:` or `decodeSecretKey:`');
    expect(SOURCE_TEXT).toContain('`Registry API returned ${status}: ');
    expect(README).toContain('starts with `Registry API returned <status>`');
    const quoted = /with the message `(decodeSecretKey: [^`]+)`/.exec(README)?.[1];
    expect(quoted).toBeDefined();
    expect(SOURCE_TEXT).toContain(`"${quoted}"`);
    expect(SOURCE_TEXT).toContain('"... [truncated]"');
    expect(README).toContain('with `... [truncated]` added');
  });

  it('shows examples that import only exports and pass only options the source has', () => {
    expect(parseMarkdown(README).blocks.filter((b) => b.code.includes(PACKAGE_JSON.name)).length).toBeGreaterThan(3);
    expect(exampleFaults(README, API)).toEqual([]);
  });

  it('links only to files of the repository and headings of the page that exist', () => {
    expect(proseOf(README)).toMatch(/\]\(#[a-z-]+\)/);
    expect(brokenLinks(README)).toEqual([]);
  });

  it('states the Node.js range, the module type and the dependency of package.json', () => {
    const stated = [...README.matchAll(/Node\.js (\d+) or later \(`([^`]+)` in `package\.json`\)/g)];
    expect(stated.map((m) => m[2])).toEqual([PACKAGE_JSON.engines.node]);
    expect(PACKAGE_JSON.engines.node).toMatch(new RegExp(`^>=${stated[0][1]}\\.`));
    expect(PACKAGE_JSON.type).toBe('module');
    expect(README).toContain('ESM-only (`"type": "module"`)');
    expect(Object.keys(PACKAGE_JSON.dependencies ?? {})).toEqual(['tweetnacl']);
    expect(README).toContain('has one dependency, `tweetnacl`');
    expect(README).toContain(`npm install ${PACKAGE_JSON.name}`);
  });

  it('is right that the packages of this repository that depend on it pin an exact version', () => {
    expect(README).toContain('pin an exact version, with no caret');
    const packagesDir = path.join(REPO_ROOT, 'packages');
    const dependents: string[] = [];
    for (const dir of fs.readdirSync(packagesDir)) {
      const file = path.join(packagesDir, dir, 'package.json');
      if (!fs.existsSync(file)) continue;
      const pkg = JSON.parse(fs.readFileSync(file, 'utf-8')) as { name: string; dependencies?: Record<string, string> };
      const range = pkg.dependencies?.[PACKAGE_JSON.name];
      if (range === undefined) continue;
      dependents.push(pkg.name);
      expect(range, `${pkg.name} depends on ${PACKAGE_JSON.name} at ${range}`).toMatch(/^\d+\.\d+\.\d+$/);
    }
    expect(dependents).toContain('opena2a-cli');
    expect(README).toContain('`opena2a-cli` and `hackmyagent` both depend on it');
  });
});

describe('the checks above fail when they should', () => {
  /** The page with one passage taken out, by the words it starts with. */
  const without = (start: string): string => {
    const lines = README.split('\n');
    const kept = lines.filter((line) => !line.startsWith(start));
    expect(lines.length - kept.length, `lines of the page that start with ${start}`).toBe(1);
    return kept.join('\n');
  };
  const replaced = (from: string, to: string): string => {
    expect(README.split(from).length - 1, `places where the page says ${from}`).toBe(1);
    return README.replace(from, to);
  };

  it('reports a documented name that is taken out of the page', () => {
    expect(unnamed(without('- `signer.toJSON()`'), API)).toEqual(['FirstPartySigner.toJSON']);
    expect(unnamed(README.replace(/`ScanSource`/g, 'a source'), API)).toEqual(['ScanSource']);
    expect(unnamed(replaced('So are `source`, `nonce`, `signedAt`, `signature` and `publicKey`, the', 'So are the'), API)).toEqual(
      ['source', 'nonce', 'signedAt', 'signature', 'publicKey'].map((f) => `ScanSubmission.${f}`).sort((a, b) =>
        // in the order the interface declares them
        API.interfaces.get('ScanSubmission')!.findIndex((f) => `ScanSubmission.${f.name}` === a) -
        API.interfaces.get('ScanSubmission')!.findIndex((f) => `ScanSubmission.${f.name}` === b),
      ),
    );
    expect(unnamed(replaced('`lastScannedAt`', 'the time of the last scan'), API)).toEqual(['TrustAnswer.lastScannedAt']);
    expect(unnamed(README.replace(/\bpartner\b/g, 'ally'), API)).toEqual(['PrivilegedSource: "partner"']);
  });

  it('reports a signature that is taken out of the page or written with other parameters', () => {
    expect(signatureFaults(replaced('`new PackageNotFoundError(name)` builds one', 'A test can build one'), API)).toEqual([
      'not written: new PackageNotFoundError(name)',
    ]);
    expect(signatureFaults(replaced('client.checkTrust(name, type?)', 'client.checkTrust(name, type)'), API)).toEqual([
      'not written: RegistryClient.checkTrust(name, type?)',
      'client.checkTrust(name, type): the source has checkTrust(name, type?)',
    ]);
    expect(signatureFaults(`${README}\nCall \`client.deleteScan(id)\` or \`verifyTrust(name)\`.\n`, API)).toEqual([
      'not in the source: client.deleteScan(id)',
      'not in the source: verifyTrust(name)',
    ]);
  });

  it('reports an option the source lacks, an option without a row and a wrong default', () => {
    const row = '| `retries` | no | `3` | How often a failed request is sent again. |';
    const withRow = replaced('| `fetch` | no |', `${row}\n| \`fetch\` | no |`);
    expect(optionTableFaults(withRow, API, DEFAULTS)).toEqual(['RegistryClientOptions: the source has no option retries']);
    expect(optionTableFaults(without('| `removeFromEnv` |'), API, DEFAULTS)).toEqual(['SignerFromEnvOptions.removeFromEnv: no row']);
    expect(optionTableFaults(replaced('| `timeoutMs` | no | `10000` |', '| `timeoutMs` | no | `30000` |'), API, DEFAULTS)).toEqual([
      'RegistryClientOptions.timeoutMs: "Default" says `30000`, the source has 10000',
    ]);
    expect(optionTableFaults(replaced('| `keyEnv` | no | `OPENA2A_FIRST_PARTY_KEY` |', '| `keyEnv` | yes | `OPENA2A_KEY` |'), API, DEFAULTS)).toEqual([
      'SignerFromEnvOptions.keyEnv: "Required" says yes',
      'SignerFromEnvOptions.keyEnv: "Default" says `OPENA2A_KEY`, the source has OPENA2A_FIRST_PARTY_KEY',
    ]);
  });

  it('reports a name the code lacks', () => {
    const prose = 'See `RetryPolicy`, `maxRetries`, `TrustAnswer.riskLevel` and `{ name, registry? }`.';
    expect(unknownNames(`${README}\n${prose}\n`, API).sort()).toEqual(
      ['RetryPolicy', 'TrustAnswer.riskLevel', 'maxRetries', 'registry?'].sort(),
    );
    // A function of the source that the entry point does not export is not public.
    expect(unknownNames(`${README}\nSee \`classifyHttpStatus\`.\n`, API)).toEqual(['classifyHttpStatus']);
  });

  it('reports an endpoint, a query parameter or a header the client does not send, and one the page leaves out', () => {
    expect(requestFaults(replaced('`POST <baseUrl>/api/v1/trust/batch`', '`POST <baseUrl>/api/v2/trust/batch`'))).toEqual([
      'not in the source: batchQuery: POST /api/v2/trust/batch',
      'not on the page: batchQuery: POST /api/v1/trust/batch',
      'not in the source: /api/v2/trust/batch',
    ]);
    expect(requestFaults(replaced('`GET <baseUrl>/api/v1/trust/query`', '`POST <baseUrl>/api/v1/trust/query`'))).toEqual([
      'not in the source: checkTrust: POST /api/v1/trust/query',
      'not on the page: checkTrust: GET /api/v1/trust/query',
    ]);
    expect(requestFaults(replaced('`includeDeps=true`', '`includeDeps=false`'))).toEqual([
      'not in the source: includeDeps=false',
      'not on the page: includeDeps=true',
    ]);
    expect(requestFaults(`${README}\nIt also sends \`Authorization: Bearer\` and \`Accept: text/html\`.\n`)).toEqual([
      'not in the source: the header Authorization',
      'not in the source: Accept: text/html',
    ]);
  });

  it('reports an environment variable the source does not hold', () => {
    expect(environmentFaults(`${README}\nSet \`OPENA2A_REGISTRY_URL\` to change the host.\n`)).toEqual([
      'not in the source: OPENA2A_REGISTRY_URL',
    ]);
    expect(environmentFaults(README.replace(/`OPENA2A_FIRST_PARTY_KEY`/g, 'a variable'))).toEqual([
      'not on the page: OPENA2A_FIRST_PARTY_KEY',
    ]);
  });

  it('reports an error code without a row, a row without a code and a wrong status', () => {
    expect(errorFaults(without('| `conflict` |'), API)).toEqual(['conflict: no row']);
    const row = '| `gone` | The registry answered 410. | Do not retry. |';
    expect(errorFaults(replaced('| `conflict` |', `${row}\n| \`conflict\` |`), API)).toEqual(['gone: the source has no such code']);
    expect(errorFaults(replaced('The registry answered 429.', 'The registry answered 420.'), API)).toEqual([
      'rate_limited: the row does not say 429',
    ]);
  });

  it('reports a limit that is not the number of the source', () => {
    expect(limitFaults(README, { ...CONSTANTS, MAX_CACHED_BATCHES: 20 })).toEqual([
      'the page does not say: at most 1000 `checkTrust` answers and 20 `batchQuery` answers',
    ]);
    expect(limitFaults(README, { ...CONSTANTS, MAX_REDIRECTS: 5 })).toEqual([
      'MAX_REDIRECTS: a number of the source this test does not look for on the page',
    ]);
  });

  it('reports an example that imports or passes what the source does not have', () => {
    const fence = '```';
    const example = [
      `${fence}ts`,
      `import { RegistryClient, TrustClient } from "${PACKAGE_JSON.name}";`,
      'const client = new RegistryClient({ baseUrl: "https://registry.example", retries: 2 });',
      'await client.checkTrust("a", "mcp_server", "npm");',
      'await client.batchQuery([{ name: "a", registry: "npm" }]);',
      'await client.lookup("a");',
      fence,
    ].join('\n');
    expect(exampleFaults(`${README}\n${example}\n`, API).map((f) => f.replace(/^.*?: /, ''))).toEqual([
      'imports TrustClient, which the package does not export',
      'RegistryClientOptions has no retries',
      'RegistryClientOptions needs userAgent',
      'client.checkTrust is called with 3 arguments, the source has (name, type?)',
      'PackageQuery has no registry',
      'client.lookup() is not a method of RegistryClient',
    ]);
  });

  it('reports links that do not resolve and leaves other sites alone', () => {
    const page = [
      '# Page',
      '[a](#page) [b](#nowhere) [c](src/index.ts) [d](./gone.md) [e](../../README.md) [f](LICENSE)',
      '[g](https://example.com/gone.md) [h]',
      '',
      '[h]: ../gone',
    ].join('\n');
    expect(brokenLinks(page)).toEqual([
      '#nowhere: no heading with that anchor',
      './gone.md: no such file in the repository',
      '../gone: no such file in the repository',
    ]);
    expect(brokenLinks(replaced('(#requests-hosts-and-limits)', '(#requests-and-limits)'))).toEqual([
      '#requests-and-limits: no heading with that anchor',
    ]);
  });
});
