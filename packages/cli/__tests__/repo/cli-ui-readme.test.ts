/**
 * packages/cli-ui/README.md is the npm page of @opena2a/cli-ui, the terminal
 * rendering helpers the OpenA2A CLIs share. This suite fails when the page and
 * the public exports of the package drift apart:
 *
 * 1. Exports, both directions: every public export of the entry point
 *    (src/index.ts, the source of the `main` and `types` the package.json
 *    publishes) has one entry under "Reference", and every entry there is an
 *    export of the entry point.
 * 2. Signatures: an entry of a function or a constant opens with its
 *    signature, an entry of an interface lists its fields, and an entry of a
 *    type alias spells out its values, each as the source declares it.
 * 3. Relations: where an entry names another export ("What `x` takes"), the
 *    declaration of one of the two names the other.
 * 4. The rest of the page: every `name(...)` code span, and every name a code
 *    block or an inline `import` statement takes from the package, is an export
 *    of the module the page says it is in.
 *
 * Every expected value is read from disk: the README, package.json and the
 * package's source. No network, and no build: the source is read as
 * TypeScript, never imported from dist/. What a function does when it is
 * called is not looked at here.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'cli-ui');
const SRC_DIR = path.join(PKG_DIR, 'src');
const REFERENCE_HEADING = '## Reference';

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  main: string;
  types: string;
};
const README = fs.readFileSync(path.join(PKG_DIR, 'README.md'), 'utf-8');

/** The source file a published path is built from: dist/x.js or dist/x.d.ts -> src/x.ts. */
function sourceOf(published: string): string {
  const { outDir, rootDir } = (
    ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile).config as {
      compilerOptions: { outDir: string; rootDir: string };
    }
  ).compilerOptions;
  return path.join(PKG_DIR, rootDir, path.relative(outDir, published)).replace(/(\.d\.ts|\.js)$/, '.ts');
}

// ---------------------------------------------------------------------------
// TypeScript source

interface PublicExport {
  name: string;
  /** What the entry's first code span says: the signature, or the bare name of a type. */
  head: string;
  /** An interface's fields, `?` after an optional one. */
  fields?: string[];
  /** A type alias's right-hand side. */
  values?: string;
  /** The declaration's text without comments and without a function's body. */
  declaration: string;
}

/** One spelling for a type: comments and line breaks dropped, double quotes. */
function normalizeType(text: string): string {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^\| /, '')
    .replace(/; }/g, ' }')
    .replace(/'/g, '"');
}

const ENTRY = sourceOf(PACKAGE_JSON.main);
const PROGRAM = ts.createProgram([ENTRY], {
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ES2022,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  strict: true,
  noEmit: true,
  skipLibCheck: true,
  types: ['node'],
  typeRoots: [path.join(REPO_ROOT, 'node_modules', '@types')],
});
const CHECKER = PROGRAM.getTypeChecker();

function describeExport(name: string, declaration: ts.Declaration): PublicExport {
  if (ts.isFunctionDeclaration(declaration)) {
    const typeText = (node: ts.TypeNode | undefined, inferred: () => ts.Type): string =>
      normalizeType(node ? node.getText() : CHECKER.typeToString(inferred()));
    const parameters = declaration.parameters.map((p) => {
      const optional = p.questionToken || p.initializer ? '?' : '';
      return `${p.name.getText()}${optional}: ${typeText(p.type, () => CHECKER.getTypeAtLocation(p))}`;
    });
    const returns = typeText(declaration.type, () =>
      CHECKER.getReturnTypeOfSignature(CHECKER.getSignatureFromDeclaration(declaration)!),
    );
    const head = `${name}(${parameters.join(', ')}): ${returns}`;
    return { name, head, declaration: head };
  }
  if (ts.isVariableDeclaration(declaration)) {
    const head = `${name}: ${normalizeType(CHECKER.typeToString(CHECKER.getTypeAtLocation(declaration)))}`;
    return { name, head, declaration: head };
  }
  if (ts.isInterfaceDeclaration(declaration)) {
    const fields = declaration.members.map((m) => `${m.name!.getText()}${m.questionToken ? '?' : ''}`);
    return { name, head: name, fields, declaration: normalizeType(declaration.getText()) };
  }
  if (ts.isTypeAliasDeclaration(declaration)) {
    const values = normalizeType(declaration.type.getText());
    return { name, head: name, values, declaration: `${name} = ${values}` };
  }
  throw new Error(`${name}: this test cannot describe a ${ts.SyntaxKind[declaration.kind]}; teach it to`);
}

/** The public exports of a source file, `export *` and re-exports resolved. */
function exportsOf(file: string): Map<string, PublicExport> {
  const source = PROGRAM.getSourceFile(file);
  const module = source && CHECKER.getSymbolAtLocation(source);
  if (!module) throw new Error(`${file} is not a module of the package`);
  return new Map(
    CHECKER.getExportsOfModule(module).map((symbol) => {
      const target = symbol.flags & ts.SymbolFlags.Alias ? CHECKER.getAliasedSymbol(symbol) : symbol;
      const declaration = target.declarations?.[0];
      if (!declaration) throw new Error(`${symbol.name}: exported, but its declaration was not found`);
      return [symbol.name, describeExport(symbol.name, declaration)];
    }),
  );
}

const EXPORTS = exportsOf(ENTRY);

// ---------------------------------------------------------------------------
// Markdown

/** The page with its fenced code blocks taken out, and the blocks' code. */
function splitMarkdown(markdown: string): { prose: string; blocks: string[] } {
  const blocks: string[] = [];
  const prose = markdown.replace(/^```[^\n]*\n([\s\S]*?)^```[ \t]*$/gm, (_, code: string) => {
    blocks.push(code);
    return '';
  });
  return { prose, blocks };
}

interface ReferenceEntry {
  name: string;
  head: string;
  /** The words after the first code span. */
  explanation: string;
}

/** The "- `signature` — explanation" items from the Reference heading to the next `## `. */
function referenceEntries(markdown: string): ReferenceEntry[] {
  const lines = splitMarkdown(markdown).prose.split('\n');
  const start = lines.indexOf(REFERENCE_HEADING);
  if (start < 0) throw new Error(`README.md has no "${REFERENCE_HEADING}" heading`);
  const length = lines.slice(start + 1).findIndex((line) => /^#{1,2} /.test(line));
  const body = lines.slice(start + 1, length < 0 ? undefined : start + 1 + length);
  return body
    .filter((line) => /^\s*[-*] /.test(line))
    .map((line) => {
      const item = /^- `(([A-Za-z_$][\w$]*)[^`]*)` — (.+)$/.exec(line);
      if (!item) throw new Error(`not a "- \`name\` — explanation" entry: ${line}`);
      return { head: item[1], name: item[2], explanation: item[3] };
    });
}

/** Every way the Reference section and the exports disagree, one line each. */
function referenceProblems(markdown: string): string[] {
  const problems: string[] = [];
  const entries = referenceEntries(markdown);
  const count = new Map<string, number>();
  for (const { name } of entries) count.set(name, (count.get(name) ?? 0) + 1);
  for (const name of EXPORTS.keys()) {
    if (!count.has(name)) problems.push(`${name}: exported, no entry`);
  }
  for (const [name, n] of count) {
    if (n > 1) problems.push(`${name}: ${n} entries`);
  }
  for (const { name, head, explanation } of entries) {
    const declared = EXPORTS.get(name);
    if (!declared) {
      problems.push(`${name}: entry, not exported`);
      continue;
    }
    if (head !== declared.head) problems.push(`${name}: README says ${head}, source says ${declared.head}`);

    const shape = /^(.*?)(?: (Fields|Values): (.+)\.)?$/.exec(explanation)!;
    const [, sentence, label, stated] = shape;
    if (sentence.split(/\s+/).length < 3) problems.push(`${name}: no explanation`);
    const [wantedLabel, wanted] = declared.fields
      ? ['Fields', declared.fields.map((f) => `\`${f}\``).join(', ')]
      : declared.values !== undefined
        ? ['Values', `\`${declared.values}\``]
        : [undefined, undefined];
    if (label !== wantedLabel || stated !== wanted) {
      problems.push(`${name}: README says ${label}: ${stated}, source says ${wantedLabel}: ${wanted}`);
    }

    for (const [, other] of sentence.matchAll(/`([A-Za-z_$][\w$]*)`/g)) {
      const mentioned = EXPORTS.get(other);
      const names = (text: string, word: string): boolean => new RegExp(`\\b${word}\\b`).test(text);
      if (mentioned) {
        if (!names(mentioned.declaration, name) && !names(declared.declaration, other)) {
          problems.push(`${name}: names ${other}, and neither declaration names the other`);
        }
      } else if (/^[A-Z]/.test(other)) {
        problems.push(`${name}: names ${other}, not exported`);
      }
    }
  }
  return problems;
}

/** Names the rest of the page calls or imports that the source does not export. */
function unknownNames(markdown: string): string[] {
  const unknown: string[] = [];
  const { prose, blocks } = splitMarkdown(markdown);
  for (const [, name] of prose.matchAll(/`([A-Za-z_$][\w$]*)\([^`]*`/g)) {
    if (!EXPORTS.has(name)) unknown.push(`${name}()`);
  }
  const inline = [...prose.matchAll(/`(import [^`]+)`/g)].map((m) => m[1]);
  for (const code of [...blocks, ...inline]) {
    for (const statement of ts.createSourceFile('block.ts', code, ts.ScriptTarget.Latest, true).statements) {
      if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
      const from = statement.moduleSpecifier.text;
      if (from !== PACKAGE_JSON.name && !from.startsWith(`${PACKAGE_JSON.name}/`)) continue;
      const file = from === PACKAGE_JSON.name ? ENTRY : sourceOf(from.slice(PACKAGE_JSON.name.length + 1));
      const known = fs.existsSync(file) ? exportsOf(file) : new Map<string, PublicExport>();
      const bindings = statement.importClause?.namedBindings;
      if (!bindings || !ts.isNamedImports(bindings)) {
        unknown.push(`${from}: not an import by name`);
        continue;
      }
      for (const element of bindings.elements) {
        const name = (element.propertyName ?? element.name).text;
        if (!known.has(name)) unknown.push(`${name} from ${from}`);
      }
    }
  }
  return unknown;
}

/** The page with `from` replaced, so a drift case cannot silently change nothing. */
function edited(from: string | RegExp, to: string): string {
  const page = README.replace(from, () => to);
  expect(page, `nothing in README.md matches ${from}`).not.toBe(README);
  return page;
}

// ---------------------------------------------------------------------------

describe('packages/cli-ui/README.md and the public exports agree', () => {
  it('reads the entry point the package.json publishes', () => {
    expect(ENTRY).toBe(path.join(SRC_DIR, 'index.ts'));
    expect(sourceOf(PACKAGE_JSON.types)).toBe(ENTRY);
    // Names from an explicit list, a type-only list and `export *`.
    for (const name of ['scoreMeter', 'CheckBlockInput', 'renderVerdict']) expect(EXPORTS.has(name), name).toBe(true);
  });

  it('has one entry per public export, with the signature, fields or values the source declares', () => {
    expect(referenceProblems(README)).toEqual([]);
  });

  it('calls and imports only names the source exports', () => {
    expect(unknownNames(README)).toEqual([]);
  });
});

describe('the comparison reports drift', () => {
  it('a public export with no entry', () => {
    expect(referenceProblems(edited(/^- `miniMeter\(value: number.*\n/m, ''))).toEqual(['miniMeter: exported, no entry']);
  });

  it('an entry for a name the source does not export', () => {
    const page = edited(/^- `divider\(label\?: string\)/m, '- `ruler(): string` — The ruler. Returns a string.\n- `divider(label?: string)');
    expect(referenceProblems(page)).toEqual(['ruler: entry, not exported']);
  });

  it('a parameter, a return type, a field and a value the source does not declare', () => {
    for (const [from, to, name] of [
      ['miniMeter(value: number, max?: number)', 'miniMeter(value: number)', 'miniMeter'],
      ['hasDisplayHazard(text: string): boolean', 'hasDisplayHazard(text: string): string', 'hasDisplayHazard'],
      ['Fields: `bin`, `args?`', 'Fields: `bin`, `args`', 'FrontDoorTarget'],
      ['Values: `0 | 1 | 2 | 3 | 4`', 'Values: `0 | 1 | 2 | 3`', 'TrustLevel'],
    ]) {
      const problems = referenceProblems(edited(from, to));
      expect(problems, from).toHaveLength(1);
      expect(problems[0]).toMatch(new RegExp(`^${name}: README says `));
    }
  });

  it('an entry that ties two exports the source does not tie', () => {
    const page = edited('What `renderCheckBlock` takes.', 'What `renderNotFoundBlock` takes.');
    expect(referenceProblems(page)).toEqual([
      'CheckBlockInput: names renderNotFoundBlock, and neither declaration names the other',
    ]);
  });

  it('a call or an import, outside the reference, of a name the source does not export', () => {
    expect(unknownNames(edited('`divider(label?)`', '`ruler(label?)`'))).toEqual(['ruler()']);
    expect(unknownNames(edited('import { renderVerdict, envelope }', 'import { renderVerdict, wrapper }'))).toEqual([
      'wrapper from @opena2a/cli-ui',
    ]);
    expect(unknownNames(edited('`import { renderNextSteps }', '`import { renderSteps }'))).toEqual([
      'renderSteps from @opena2a/cli-ui',
    ]);
    expect(unknownNames(edited(/^import { renderNextSteps }/m, 'import { renderSteps }'))).toEqual([
      'renderSteps from @opena2a/cli-ui/dist/grammar.js',
    ]);
  });
});
