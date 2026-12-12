/**
 * packages/cli-ui/README.md is the npm page of @opena2a/cli-ui, the shared
 * terminal wording and rendering helpers of the OpenA2A CLIs. This suite
 * fails when the page and the package drift apart:
 *
 * 1. Exports: every public export of the entry point (src/index.ts, the
 *    source of the `main` and `types` the package.json publishes, including
 *    the names its `export * from "./grammar.js"` carries) has an entry under
 *    "Reference": a list item that opens with the name in a code span and
 *    goes on to say what it is. Every such entry, every name a code block
 *    imports, and every `name(...)` code span of the prose is an export of
 *    the module it is said to come from.
 * 2. Literal unions: where an entry spells out a union of string literals
 *    (`"a" | "b"`), it is the union the source declares for that name.
 * 3. Examples: every `ts` code block compiles under strict TypeScript against
 *    the package's source.
 * 4. Behaviour: what the page says the helpers print or return (color rules,
 *    the verdict line example, the envelope's keys, meter gating, the texts
 *    it quotes) is checked against the source, imported directly.
 * 5. Anchors: every `#anchor` link names a heading of the page.
 *
 * Every expected value is read from disk: the README, package.json and the
 * package's source. No network, and no build: the source is parsed as
 * TypeScript and imported from src/, never from dist/.
 */
import { describe, it, expect, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createRequire } from 'node:module';
import ts from 'typescript';
import chalk from 'chalk';
// Imported statically: if the source cannot be loaded the file fails to
// load, rather than every behaviour check passing against nothing.
import * as ui from '../../../cli-ui/src/index.ts';
import * as grammar from '../../../cli-ui/src/grammar.ts';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'cli-ui');
const SRC_DIR = path.join(PKG_DIR, 'src');
const ENTRY = path.join(SRC_DIR, 'index.ts');
const GRAMMAR = path.join(SRC_DIR, 'grammar.ts');
const README_PATH = path.join(PKG_DIR, 'README.md');
const REFERENCE_HEADING = 'Reference';

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  main: string;
  types: string;
  private?: boolean;
};
const PACKAGE_NAME = PACKAGE_JSON.name;
const GRAMMAR_SPECIFIER = `${PACKAGE_NAME}/dist/grammar.js`;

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

/** The prose under heading `title`, down to the next heading of the same or a higher level. */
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
  /** The whole item. */
  text: string;
  /** The words after the first code span. */
  explanation: string;
}

/** The list items of `text` that open with a code span, e.g. "- `name(arg)` — what it is". */
function referenceEntries(text: string): ReferenceEntry[] {
  const entries: ReferenceEntry[] = [];
  for (const line of text.split('\n')) {
    const head = /^[-*]\s+`([^`\n]+)`(.*)$/.exec(line);
    if (!head) continue;
    const name = /^[A-Za-z_$][\w$]*/.exec(head[1])?.[0];
    if (!name) continue;
    entries.push({ name, text: line, explanation: head[2].replace(/^[\s:—–-]+/, '').trim() });
  }
  return entries;
}

/** Every inline code span of the prose. */
function codeSpans(markdown: string): string[] {
  return [...parseMarkdown(markdown).prose.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

/** The callee of every `name(...)` code span, e.g. `renderVerdict({ verdict })` -> renderVerdict. */
function calledNames(markdown: string): string[] {
  return codeSpans(markdown)
    .map((span) => /^([A-Za-z_$][\w$]*)\(/.exec(span)?.[1])
    .filter((name): name is string => name !== undefined);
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

/**
 * The links of the page that do not resolve. An in-page `#anchor` must name
 * a heading; any other relative target must be a file inside the package
 * directory (only its existence is checked, nothing is read). External URLs
 * are not fetched.
 */
function brokenLinks(markdown: string): string[] {
  const prose = parseMarkdown(markdown).prose.replace(/`[^`\n]+`/g, '');
  const anchors = anchorsOf(markdown);
  const broken: string[] = [];
  for (const m of prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)) {
    const target = m[1];
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) continue;
    if (target.startsWith('#')) {
      if (!anchors.has(target.slice(1))) broken.push(`${target}: no heading with that anchor`);
      continue;
    }
    const resolved = path.resolve(PKG_DIR, target.split('#', 1)[0]);
    if (!resolved.startsWith(PKG_DIR + path.sep) || !fs.existsSync(resolved)) {
      broken.push(`${target}: no such file in the package`);
    }
  }
  return broken;
}

// ---------------------------------------------------------------------------
// TypeScript source

function parseSource(file: string): ts.SourceFile {
  return ts.createSourceFile(file, fs.readFileSync(file, 'utf-8'), ts.ScriptTarget.Latest, true);
}

/** A `./x.js` specifier of `fromFile` as the `.ts` file it names, which must lie in src/. */
function localModule(fromFile: string, specifier: string): string {
  const file = path.resolve(path.dirname(fromFile), specifier).replace(/\.js$/, '.ts');
  if (!specifier.startsWith('./') || !file.startsWith(SRC_DIR + path.sep) || !fs.existsSync(file)) {
    throw new Error(`${path.relative(REPO_ROOT, fromFile)}: "export *" of ${specifier} is not a module of src/`);
  }
  return file;
}

/**
 * The names a module exports, read from its declarations. `export * from`
 * a module of src/ adds that module's names, except "default" and any name
 * the module exports itself (an explicit export shadows a star export).
 */
function moduleExports(file: string): Set<string> {
  const own = new Set<string>();
  const starred: string[] = [];
  const hasExport = (node: ts.Node): boolean =>
    ts.canHaveModifiers(node) &&
    (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
  for (const statement of parseSource(file).statements) {
    if (ts.isExportDeclaration(statement)) {
      const clause = statement.exportClause;
      if (!clause) {
        const spec = statement.moduleSpecifier;
        if (!spec || !ts.isStringLiteral(spec)) continue;
        starred.push(...[...moduleExports(localModule(file, spec.text))].filter((n) => n !== 'default'));
      } else if (ts.isNamespaceExport(clause)) {
        own.add(clause.name.text);
      } else {
        for (const element of clause.elements) own.add(element.name.text);
      }
    } else if (hasExport(statement)) {
      if (ts.isVariableStatement(statement)) {
        for (const decl of statement.declarationList.declarations) {
          if (ts.isIdentifier(decl.name)) own.add(decl.name.text);
        }
      } else if (
        (ts.isFunctionDeclaration(statement) ||
          ts.isClassDeclaration(statement) ||
          ts.isEnumDeclaration(statement) ||
          ts.isInterfaceDeclaration(statement) ||
          ts.isTypeAliasDeclaration(statement)) &&
        statement.name
      ) {
        own.add(statement.name.text);
      }
    }
  }
  return new Set([...own, ...starred]);
}

/** Each type alias of src/ that is a union of string literals only, as a sorted member list. */
function literalUnions(): Map<string, string[]> {
  const unions = new Map<string, string[]>();
  for (const name of fs.readdirSync(SRC_DIR)) {
    if (!name.endsWith('.ts') || name.endsWith('.test.ts')) continue;
    for (const statement of parseSource(path.join(SRC_DIR, name)).statements) {
      if (!ts.isTypeAliasDeclaration(statement)) continue;
      const members = ts.isUnionTypeNode(statement.type) ? statement.type.types : [statement.type];
      const values = members.map((m) =>
        ts.isLiteralTypeNode(m) && ts.isStringLiteral(m.literal) ? m.literal.text : undefined,
      );
      if (values.every((v): v is string => v !== undefined)) unions.set(statement.name.text, [...values].sort());
    }
  }
  return unions;
}

/** The string-literal unions a text spells out in code spans, e.g. `"a" | "b"`. */
function unionsStated(text: string): string[][] {
  const stated: string[][] = [];
  for (const span of text.matchAll(/`([^`\n]+)`/g)) {
    const members = span[1].split('|').map((s) => s.trim());
    if (members.length < 2 || !members.every((m) => /^"[^"]*"$/.test(m))) continue;
    stated.push(members.map((m) => m.slice(1, -1)).sort());
  }
  return stated;
}

/** Every name a code block imports, with the specifier it imports it from. */
function importedNames(markdown: string): Array<{ name: string; from: string; line: number }> {
  const found: Array<{ name: string; from: string; line: number }> = [];
  for (const block of parseMarkdown(markdown).blocks) {
    const source = ts.createSourceFile('block.ts', block.code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    for (const statement of source.statements) {
      if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
      const from = statement.moduleSpecifier.text;
      const clause = statement.importClause;
      if (clause?.name) found.push({ name: 'default', from, line: block.line });
      const bindings = clause?.namedBindings;
      if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) found.push({ name: (el.propertyName ?? el.name).text, from, line: block.line });
      }
    }
  }
  return found;
}

/**
 * Compile every `ts` code block of the page under strict settings, with the
 * package and its grammar module resolved to their source. Returns the
 * diagnostics as `README.md:<line>: <message>`.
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
    paths: { [PACKAGE_NAME]: [ENTRY], [GRAMMAR_SPECIFIER]: [GRAMMAR] },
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
    const block = d.file ? virtual.get(path.resolve(d.file.fileName)) : undefined;
    if (d.file && block && d.start !== undefined) {
      return `README.md:${block.line + 1 + d.file.getLineAndCharacterOfPosition(d.start).line}: ${message}`;
    }
    return `${d.file ? path.relative(REPO_ROOT, d.file.fileName) : '(global)'}: ${message}`;
  });
}

/** The list items of the Reference section whose first code span names `name`. */
function entryOf(name: string): string {
  const entry = ENTRIES.find((e) => e.name === name);
  if (!entry) throw new Error(`README.md: no Reference entry for ${name}`);
  return entry.text;
}

// ESC built from its code point, so no raw control byte sits in this file.
const ESC = String.fromCharCode(0x1b);
const stripAnsi = (s: string): string => s.replace(new RegExp(`${ESC}\\[[0-9;]*m`, 'g'), '');

// ---------------------------------------------------------------------------

const README = fs.readFileSync(README_PATH, 'utf-8');
const EXPORT_NAMES = moduleExports(ENTRY);
const GRAMMAR_NAMES = moduleExports(GRAMMAR);
const REFERENCE = section(README, REFERENCE_HEADING) ?? '';
const ENTRIES = referenceEntries(REFERENCE);

describe('packages/cli-ui/README.md and the package agree on what it exports', () => {
  it('reads the entry point the package.json publishes', () => {
    const tsconfig = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config as {
      compilerOptions: { outDir: string; rootDir: string };
    };
    const built = (rel: string): string =>
      path.join(PKG_DIR, tsconfig.compilerOptions.rootDir, path.relative(tsconfig.compilerOptions.outDir, rel));
    expect(built(PACKAGE_JSON.main).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(built(PACKAGE_JSON.types).replace(/\.d\.ts$/, '.ts')).toBe(ENTRY);
    expect(EXPORT_NAMES.size).toBeGreaterThan(100);
  });

  it('reads the same runtime exports the source module holds', () => {
    // Every runtime name the module loader sees is one the parser found, so
    // the parsed list is not missing a name an unusual declaration form hid.
    const runtime = Object.keys(ui);
    expect(runtime.length).toBeGreaterThan(40);
    expect(runtime.filter((name) => !EXPORT_NAMES.has(name))).toEqual([]);
    expect(Object.keys(grammar).filter((name) => !GRAMMAR_NAMES.has(name))).toEqual([]);
    // The barrel's renderNextSteps is the CTA variant, not the grammar's.
    expect(ui.renderNextSteps).not.toBe(grammar.renderNextSteps);
  });

  it('says in its first lines that the package is private, when package.json marks it so', () => {
    const opening = README.split('\n').slice(0, 8).join('\n');
    if (PACKAGE_JSON.private === true) expect(opening).toMatch(/private/i);
    else expect(PACKAGE_JSON.private).toBeUndefined();
  });

  it(`has a "${REFERENCE_HEADING}" section`, () => {
    expect(section(README, REFERENCE_HEADING), `README.md has no "## ${REFERENCE_HEADING}" heading`).toBeDefined();
  });

  it(`explains every public export under "${REFERENCE_HEADING}"`, () => {
    const explained = new Set(ENTRIES.filter((e) => e.explanation.split(/\s+/).length >= 4).map((e) => e.name));
    const missing = [...EXPORT_NAMES].filter((name) => !explained.has(name));
    expect(missing, 'exports of src/index.ts with no "- `name` — what it is" entry').toEqual([]);
  });

  it(`names under "${REFERENCE_HEADING}" only what the entry point exports, once each`, () => {
    const names = ENTRIES.map((e) => e.name);
    expect(names.filter((name) => !EXPORT_NAMES.has(name)), 'entries naming something src/index.ts does not export').toEqual([]);
    expect(names.filter((name, i) => names.indexOf(name) !== i), 'exports with two entries').toEqual([]);
  });

  it('imports in its code blocks only what the module it names exports', () => {
    const imported = importedNames(README).filter((i) => i.from.startsWith(PACKAGE_NAME));
    expect(imported.length).toBeGreaterThan(0);
    const wrong = imported
      .filter((i) => {
        if (i.from === PACKAGE_NAME) return !EXPORT_NAMES.has(i.name);
        if (i.from === GRAMMAR_SPECIFIER) return !GRAMMAR_NAMES.has(i.name);
        return true;
      })
      .map((i) => `README.md:${i.line}: ${i.name} from ${i.from}`);
    expect(wrong).toEqual([]);
  });

  it('calls in its prose only functions the package exports', () => {
    const unknown = calledNames(README).filter((name) => !EXPORT_NAMES.has(name) && !GRAMMAR_NAMES.has(name));
    expect(unknown).toEqual([]);
  });

  it('spells out each literal union as the source declares it', () => {
    const unions = literalUnions();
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

  it('has links that all resolve', () => {
    expect(brokenLinks(README)).toEqual([]);
  });
});

describe('packages/cli-ui/README.md states only what the code does', () => {
  const savedNoColor = process.env.NO_COLOR;
  const savedLevel = chalk.level;
  afterEach(() => {
    if (savedNoColor === undefined) delete process.env.NO_COLOR;
    else process.env.NO_COLOR = savedNoColor;
    chalk.level = savedLevel;
  });

  /** Turn on the chalk instance the package colors with; fails if it is not this one. */
  function colorOn(): void {
    const fromPackage = createRequire(path.join(SRC_DIR, 'index.ts')).resolve('chalk');
    const fromHere = createRequire(__filename).resolve('chalk');
    expect(fromPackage, 'cli-ui and this test resolve different chalk copies').toBe(fromHere);
    chalk.level = 1;
    expect(ui.scoreMeter(50)).toContain(ESC);
  }
  const GREEN = `${ESC}[32m`;
  const YELLOW = `${ESC}[33m`;
  const RED = `${ESC}[31m`;
  const CYAN = `${ESC}[36m`;
  const GRAY = `${ESC}[90m`;
  const paint = (color: (t: string) => string): string => color('x').slice(0, 5);

  it('colors scores, trust levels and verdicts by the "Color rules"', () => {
    colorOn();
    expect([70, 69, 40, 39].map((v) => paint(ui.scoreColor(v)))).toEqual([GREEN, YELLOW, YELLOW, RED]);
    expect(ui.scoreMeter(70).startsWith(GREEN)).toBe(true);
    expect(ui.miniMeter(39).startsWith(RED)).toBe(true);
    expect([4, 3, 2, 1, 0].map((l) => paint(ui.trustLevelColor(l)))).toEqual([GREEN, GREEN, YELLOW, YELLOW, RED]);
    const verdicts = ['safe', 'warning', 'blocked', 'listed', 'pass', 'fail', 'unverified', 'something-else'];
    expect(verdicts.map((v) => paint(ui.verdictColor(v)))).toEqual([GREEN, YELLOW, RED, CYAN, GREEN, RED, YELLOW, GRAY]);
  });

  it('draws the meters as the Reference says', () => {
    expect(stripAnsi(ui.scoreMeter(87))).toBe(`${'━'.repeat(20)} 87/100`);
    expect(entryOf('scoreMeter')).toContain(`\`${'━'.repeat(20)} 87/100\``);
    expect(stripAnsi(ui.miniMeter(87))).toBe(`${'━'.repeat(8)} 87`);
    expect(stripAnsi(ui.divider('Findings'))).toMatch(/^\n {2}── Findings ─+$/);
    expect(stripAnsi(ui.divider())).toMatch(/^ {2}─+$/);
  });

  it('normalizes verdicts and names trust levels as stated', () => {
    expect(['passed', 'warnings', 'failed', 'pass', 'other'].map(ui.normalizeVerdict)).toEqual([
      'safe',
      'warning',
      'blocked',
      'pass',
      'other',
    ]);
    const names = ['Blocked', 'Warning', 'Listed', 'Scanned', 'Verified'];
    expect([0, 1, 2, 3, 4].map(ui.trustLevelLabel)).toEqual(names);
    expect(ui.trustLevelLabel(5)).toBe('Unknown (5)');
    expect(stripAnsi(ui.trustLevelLegend(2))).toBe(names.join(' > '));
    expect(entryOf('trustLevelLegend')).toContain(`\`${names.join(' > ')}\``);
  });

  it('formats scan ages as stated', () => {
    const ago = (days: number): string => new Date(Date.now() - days * 86_400_000 - 60_000).toISOString();
    expect(ui.formatScanAge()).toBeNull();
    expect([0, 1, 12, 90, 120].map((d) => ui.formatScanAge(ago(d)))).toEqual([
      'today',
      '1 day ago',
      '12 days ago',
      '90 days ago',
      '120 days ago (stale)',
    ]);
  });

  it('quotes the no-scan-result texts the source holds', () => {
    expect(entryOf('NO_SCAN_RESULT_TEXT')).toContain(`\`${ui.NO_SCAN_RESULT_TEXT}\``);
    expect(entryOf('NO_SCAN_RESULT_SHORT_TEXT')).toContain(`\`${ui.NO_SCAN_RESULT_SHORT_TEXT}\``);
  });

  it('gates the check block meter on scanStatus and shows revocation only when listed', () => {
    const base = { name: 'left-pad', trustLevel: 3, trustScore: 0.87, verdict: 'passed' };
    expect(ui.renderCheckBlock({ ...base, scanStatus: 'completed' }).meterShown).toBe(true);
    expect(ui.renderCheckBlock({ ...base, scanStatus: 'warnings' }).meterShown).toBe(true);
    const pending = ui.renderCheckBlock({ ...base, scanStatus: 'pending' });
    expect(pending.meterShown).toBe(false);
    expect(pending.lines.find((l) => l.label === 'Trust')?.value).toBe(ui.NO_SCAN_RESULT_TEXT);
    const revoked = (revocation: ui.CheckRevocation): boolean =>
      ui.renderCheckBlock({ ...base, revocation }).lines.some((l) => l.label === 'Revoked');
    expect(revoked({ state: 'listed', source: 'src', listedAt: '2026-01-02T00:00:00Z' })).toBe(true);
    expect(revoked({ state: 'not-listed', source: 'src' })).toBe(false);
    expect(revoked({ state: 'not-checked' })).toBe(false);
  });

  it('renders the not-found block and the CTA next steps as stated', () => {
    const notFound = ui.renderNotFoundBlock({
      pkg: 'lft-pad',
      ecosystem: 'npm',
      suggestions: ['left-pad'],
      skillFallback: { available: true, command: 'hackmyagent check skill:lft-pad' },
    });
    expect(notFound.header.text).toBe('Package not found: lft-pad (npm)');
    expect(notFound.lines.map((l) => l.value)).toEqual(['Did you mean?', 'left-pad', 'hackmyagent check skill:lft-pad']);
    expect(notFound.lines[2].label).toBe('Try');
    expect(ui.renderNotFoundBlock({ pkg: 'x' }).lines).toEqual([]);

    const steps = ui.renderNextSteps({
      ctas: [
        { label: 'a', command: 'a' },
        { label: 'b', command: 'b', primary: true },
        { label: 'c', command: 'c', primary: true },
      ],
    });
    expect(steps.lines.map((l) => `${l.bullet}${l.tone}`)).toEqual(['•default', '→good', '•default']);
  });

  it('prints the verdict line of the grammar example, and the check verdict words', () => {
    const example = parseMarkdown(README).blocks.find((b) => b.code.includes('renderVerdict({'));
    expect(example?.code).toContain('// ⚠ WARNING — 2 findings need review');
    expect(ui.renderVerdict({ verdict: 'warning', summary: '2 findings need review' }, { isTTY: false })).toBe(
      '⚠ WARNING — 2 findings need review',
    );
    const words = ['pass', 'fail', 'unverified'].map((verdict) => ui.renderVerdict({ verdict }, { isTTY: false }));
    expect(words).toEqual(['✔ PASS', '✖ FAIL', '? UNVERIFIED']);
    for (const word of words) expect(entryOf('renderVerdict')).toContain(`\`${word}\``);
  });

  it('keeps grammar output plain under NO_COLOR or isTTY false, and colors the score by the rules', () => {
    delete process.env.NO_COLOR;
    expect(ui.renderScore({ score: 70 }, { color: true })).toContain(GREEN);
    expect(ui.renderScore({ score: 40 }, { color: true })).toContain(YELLOW);
    expect(ui.renderScore({ score: 39 }, { color: true })).toContain(RED);
    expect(ui.renderScore({ score: 70 }, { color: true, isTTY: false })).not.toContain(ESC);
    process.env.NO_COLOR = '1';
    expect(ui.renderScore({ score: 70 }, { color: true })).not.toContain(ESC);
  });

  it('renders the score, finding and error blocks as stated', () => {
    const plain = { isTTY: false };
    expect(ui.renderScore({ score: 72, pathTo100: 'hackmyagent secure --fix' }, plain).split('\n')[0]).toBe(
      '72/100 -> 100 by hackmyagent secure --fix',
    );
    expect(ui.renderScore({ score: 140.4 }, plain).split('\n')[0]).toBe('100/100');
    const finding = ui.renderFinding(
      { severity: 'high', title: 'T', file: 'a.ts', line: 3, why: 'W.', verify: 'v', fix: 'f', url: 'https://x' },
      plain,
    );
    expect(finding.split('\n')).toEqual(['HIGH  T  a.ts:3', '  W.', '  Verify: v', '  Fix: f', '  https://x']);
    expect(ui.renderError({ what: 'w', unchanged: 'u', next: 'n' }, plain).split('\n')).toEqual([
      '✖ w',
      '  Not changed: u',
      '  Next: n',
    ]);
  });

  it("bounds the grammar's renderNextSteps to one to three commands", () => {
    expect(() => grammar.renderNextSteps([])).toThrow(RangeError);
    expect(() => grammar.renderNextSteps(['a', 'b', 'c', 'd'])).toThrow(RangeError);
    expect(grammar.renderNextSteps(['a', 'b'], { isTTY: false }).split('\n')).toEqual(['Next:', '  → a', '  • b']);
  });

  it('writes progress only to the sink, with the home directory as ~', () => {
    const written: string[] = [];
    const result = ui.renderProgress(
      { label: `reading ${os.homedir()}${path.sep}project`, current: 1, total: 2 },
      { write: (chunk: string) => written.push(chunk), isTTY: false },
    );
    expect(result).toBeUndefined();
    expect(written).toEqual([`[1/2] reading ~${path.sep}project\n`]);
  });

  it('builds the envelope with exactly its eight keys, its defaults, and its bounds', () => {
    const input = { tool: 't', version: '1', verdict: 'warning', score: 72, nextSteps: ['t fix'], exitCode: 1 };
    const built = ui.envelope(input);
    const keys = ['schemaVersion', 'tool', 'version', 'verdict', 'score', 'findings', 'nextSteps', 'exitCode'];
    expect(Object.keys(built)).toEqual(keys);
    expect(built.schemaVersion).toBe('1');
    expect(built.findings).toEqual([]);
    const stated = entryOf('Envelope');
    for (const key of keys) expect(stated).toContain(`\`${key}\``);
    expect(() => ui.envelope({ ...input, nextSteps: [] })).toThrow(RangeError);
    expect(() => ui.envelope({ ...input, nextSteps: ['a', 'b', 'c', 'd'] })).toThrow(RangeError);
    expect(() => ui.envelope({ ...input, score: 101 })).toThrow(RangeError);
    expect(() => ui.envelope({ ...input, exitCode: 256 })).toThrow(RangeError);
  });

  it('prints the version line and runs the telemetry command as stated', () => {
    expect(ui.versionLine({ tool: 'hma', version: '1.2.3' })).toBe('hma 1.2.3');
    expect(ui.versionLineParts({ tool: 'hma', version: '1.2.3' })).toEqual({ stdout: 'hma 1.2.3', stderr: null });
    const telemetry = { enabled: true, policyURL: 'https://opena2a.org/telemetry' };
    const line = stripAnsi(ui.versionLine({ tool: 'hma', version: '1.2.3', telemetry })).split('\n')[1];
    expect(line).toBe('Telemetry: on (opt-out: OPENA2A_TELEMETRY=off  •  details: opena2a.org/telemetry)');

    const calls: boolean[] = [];
    const input = {
      tool: 'hma',
      getStatus: () => ({ ...telemetry, configPath: '/c', installId: null }),
      setOptOut: (enabled: boolean) => calls.push(enabled),
    };
    ui.runTelemetryCommand('on', input);
    ui.runTelemetryCommand('off', input);
    ui.runTelemetryCommand('status', input);
    ui.runTelemetryCommand(undefined, input);
    expect(calls).toHaveLength(2);
    expect(stripAnsi(ui.runTelemetryCommand('bogus' as ui.TelemetryAction, input))).toMatch(/^Unknown action 'bogus'/);
  });

  it('applies the analyst thresholds as stated', () => {
    expect(ui.LOW_CONFIDENCE_CAP).toBe(0.8);
    expect(entryOf('LOW_CONFIDENCE_CAP')).toContain('`0.8`');
    expect(ui.capAnalystThreatLevel('critical', 0.79)).toEqual({ level: 'HIGH', capped: true });
    expect(ui.capAnalystThreatLevel('critical', 0.8)).toEqual({ level: 'CRITICAL', capped: false });
    expect(ui.formatAnalystConfidence(0.85)).toEqual({ label: '85%', numeric: true });
    expect(ui.formatAnalystConfidence(0.6)).toEqual({ label: 'low confidence', numeric: false });
    const renderable = (confidence: number, threatLevel: string): boolean =>
      ui.isRenderableAnalystFinding({ confidence, taskType: 'threatAnalysis', result: { threatLevel } });
    expect([renderable(0.49, 'HIGH'), renderable(0.5, 'HIGH'), renderable(0.9, 'LOW')]).toEqual([false, true, false]);
    const long = ui.formatAnalystDescription('## Analysis\n\n' + 'word '.repeat(100), { verbose: false });
    expect(long.truncated).toBe(true);
    expect(long.text).not.toContain('Analysis');
    expect(long.text).toHaveLength(240);
  });

  it('classifies findings and builds category summaries as stated', () => {
    expect(ui.ALL_CATEGORY_LABELS.length).toBeGreaterThan(0);
    expect(ui.classifyCategory({ checkId: 'ZZZ-1', passed: false, severity: 'low' })).toBeNull();
    const summaries = ui.buildCategorySummaries([{ checkId: 'ZZZ-1', passed: false, severity: 'high' }]);
    expect(summaries.find((s) => s.name === 'other')).toMatchObject({ clear: false, counts: { high: 1 } });
    expect(ui.buildVerdict({ critical: 0, high: 0, medium: 0, low: 0 }, { kind: 'library' }).status).toBe('safe');
  });

  it('renders the three hardcoded-secrets states as stated', () => {
    const block = (scanCovered: boolean, detected: ui.SecretLike[]): string =>
      ui.renderHardcodedSecretsBlock({ scanCovered, detected }).lines[0].text;
    expect(block(false, [])).toMatch(/^Not yet analyzed/);
    expect(block(true, [])).toMatch(/^None detected on the latest version/);
    const secret: ui.SecretLike = {
      type: 'aws',
      typeLabel: 'AWS key',
      file: 'a.ts',
      maskedValue: 'AKIA****',
      shownChars: 4,
      totalChars: 20,
      shipsInArtifact: true,
      severity: 'critical',
    };
    const detected = ui.renderHardcodedSecretsBlock({ scanCovered: true, detected: [secret] });
    expect(detected.headerTone).toBe('critical');
    expect(detected.lines[0].text).toMatch(/1 credential detected/);
  });

  it('renders the narrative and reasoning headers as stated', () => {
    const skill: ui.SkillNarrativeLike = {
      skillName: 's',
      activationPhrases: [],
      behaviorDescription: 'b',
      permissions: [],
      externalServices: [],
      persistence: 'none',
      toolCallsObserved: [],
      misuseNarrative: ' ',
    };
    expect(ui.renderSkillNarrativeBlock(skill).header).toBe('What is this skill?');
    expect(ui.renderSkillMisuseNarrative(skill)).toBeNull();
    expect(ui.renderSkillMisuseNarrative({ ...skill, misuseNarrative: 'm' })?.header).toBe('How this skill could be misused');
    const mcp = ui.renderMcpNarrativeBlock({
      mcpName: 'm',
      tools: [],
      pathScope: 'p',
      network: 'n',
      persistence: 'p',
      auth: 'a',
      sideEffects: [],
    });
    expect(mcp.header).toBe('What is this MCP?');
    const header = (tier: ui.VerdictTier): string => ui.renderVerdictReasoningBlock({ tier, statements: [] }).header;
    expect(['VERIFIED', 'LISTED', 'BLOCKED', 'LISTED_UNSCANNED', 'NOT_FOUND'].map((t) => header(t as ui.VerdictTier))).toEqual([
      'Why VERIFIED',
      'Why LISTED, not VERIFIED',
      'Why BLOCKED',
      'Why no score',
      '',
    ]);
    const statements: ui.VerdictReasoningStatementLike[] = [
      { kind: 'positive', text: 'p' },
      { kind: 'gap', text: 'g' },
      { kind: 'critical', text: 'c' },
    ];
    const lines = (tier: ui.VerdictTier, list = statements): string[] =>
      ui.renderVerdictReasoningBlock({ tier, statements: list }).lines.map((l) => l.text);
    expect(lines('LISTED')).toEqual(['[ok]  p', '-  g']);
    expect(lines('VERIFIED', [...statements, { kind: 'gap', text: 'h' }])).toEqual(['[ok]  p', '1.  g', '2.  h']);
    expect(lines('BLOCKED')).toEqual(['CRITICAL  c']);
    expect(lines('BLOCKED', statements.slice(0, 2))).toEqual(['-  g']);
    expect(lines('LISTED_UNSCANNED')).toEqual(['-  g']);
    expect(lines('NOT_FOUND')).toEqual([]);
  });

  it('holds three frozen threat-model questions per artifact type', () => {
    expect(ui.threatModelQuestionsFor('skill')).toBe(ui.SKILL_THREAT_MODEL_QUESTIONS);
    expect(ui.threatModelQuestionsFor('mcp')).toBe(ui.MCP_THREAT_MODEL_QUESTIONS);
    expect(ui.threatModelQuestionsFor('npm' as ui.ThreatModelArtifactType)).toEqual([]);
    for (const list of [ui.SKILL_THREAT_MODEL_QUESTIONS, ui.MCP_THREAT_MODEL_QUESTIONS]) {
      expect(list).toHaveLength(3);
      expect(Object.isFrozen(list)).toBe(true);
    }
  });

  it('strips terminal sequences from prose and escapes hazards in names as stated', () => {
    expect(ui.sanitizeForTerminal(`a${ESC}[2Jb\n\tc${String.fromCharCode(7)}`)).toBe('ab\n\tc');
    expect(ui.sanitizeForTerminal(null)).toBe('');
    expect(ui.sanitizeArray(undefined)).toEqual([]);
    expect(ui.escapeForDisplay('a\nb')).toBe('a\\nb');
    expect(ui.escapeForDisplay(`${String.fromCharCode(0x202e)}x`)).toBe('\\u202ex');
    expect(ui.escapeForDisplay('plain')).toBe('plain');
    expect([ui.hasDisplayHazard('a\nb'), ui.hasDisplayHazard('plain')]).toEqual([true, false]);
    expect(ui.escapePathForDisplay('dir\\file', '\\')).toBe('dir/file');
    expect(ui.quotePathForDisplay("it's\n", '/')).toBe("$'it\\'s\\n'");
    expect(ui.excerptLinesForDisplay('a\r\nb\u0007')).toEqual(['a', 'b\\x07']);
    expect(ui.escapeJsonDisplayHazards(JSON.stringify({ a: '\u202e' }, null, 2))).toBe('{\n  "a": "\\u202e"\n}');
    expect(new RegExp(ui.DISPLAY_HAZARD_SOURCE, 'u').test('\u200b')).toBe(true);
  });
});

describe('the checks above fail when they should', () => {
  const page = [
    '# pkg',
    '',
    '## Reference',
    '',
    '- `kept(a)` — does a thing for a caller.',
    '- `ghost` — names an export that is not there.',
    '- `bare`',
    '- `Mode` — `"a" | "b"`, the modes.',
    '',
    '### Sub',
    '',
    '- `nested` — a subsection is still the reference.',
    '',
    '```ts',
    '- `inBlock` — a code block is not an entry.',
    '```',
    '',
    '## Other',
    '',
    '- `elsewhere` — another section is not the reference.',
    '',
    'Call `kept(1)` and `missing(2)`. [ok](#reference) [bad](#nowhere) [file](./no-such-file.md) [site](https://example.com)',
  ].join('\n');

  it('reads entries only from the section and its subsections, with their explanations', () => {
    const entries = referenceEntries(section(page, 'Reference') ?? '');
    expect(entries.map((e) => e.name)).toEqual(['kept', 'ghost', 'bare', 'Mode', 'nested']);
    expect(entries.find((e) => e.name === 'bare')?.explanation).toBe('');
    expect(section(page, 'Absent')).toBeUndefined();
  });

  it('reports an entry for a name the source does not export, and an export with no entry', () => {
    const names = referenceEntries(section(page, 'Reference') ?? '').map((e) => e.name);
    expect(names.filter((n) => !EXPORT_NAMES.has(n))).toContain('ghost');
    const withoutOne = README.replace(/^- `scoreMeter\(.*$/m, '');
    const left = new Set(referenceEntries(section(withoutOne, REFERENCE_HEADING) ?? '').map((e) => e.name));
    expect([...EXPORT_NAMES].filter((n) => !left.has(n))).toContain('scoreMeter');
  });

  it('reads called names, unions and links from a page', () => {
    expect(calledNames(page)).toEqual(['kept', 'kept', 'missing']);
    expect(unionsStated('`Mode` — `"b" | "a"`, the modes.')).toEqual([['a', 'b']]);
    expect(unionsStated('`x` — `"a"` alone')).toEqual([]);
    expect(brokenLinks(page)).toEqual(['#nowhere: no heading with that anchor', './no-such-file.md: no such file in the package']);
    expect(slug("Importing the grammar's `renderNextSteps`")).toBe('importing-the-grammars-rendernextsteps');
  });

  it('reads every import with the module it comes from', () => {
    const md = ['```ts', `import def, { a, b as c } from "${PACKAGE_NAME}";`, `import { d } from "${GRAMMAR_SPECIFIER}";`, '```'].join('\n');
    expect(importedNames(md).map((i) => `${i.name}@${i.from}`)).toEqual([
      `default@${PACKAGE_NAME}`,
      `a@${PACKAGE_NAME}`,
      `b@${PACKAGE_NAME}`,
      `d@${GRAMMAR_SPECIFIER}`,
    ]);
  });

  it('reports code that does not compile against the source', () => {
    const md = ['```ts', `import { scoreMeter } from "${PACKAGE_NAME}";`, 'scoreMeter("87");', '```'].join('\n');
    const errors = compileBlocks(md);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/^README\.md:3: .*string.*number/);
  }, 120_000);

  it('follows the star export into grammar.ts and lets the explicit export shadow it', () => {
    expect(EXPORT_NAMES.has('renderVerdict')).toBe(true);
    expect(EXPORT_NAMES.has('GrammarFinding')).toBe(true);
    expect(EXPORT_NAMES.has('renderNextSteps')).toBe(true);
    expect(() => localModule(ENTRY, '../../cli/package.json')).toThrow(/not a module of src/);
  });
});
