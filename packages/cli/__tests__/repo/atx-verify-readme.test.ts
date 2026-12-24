/**
 * packages/atx-verify/README.md is the npm page of @opena2a/atx-verify. This
 * suite fails when the page and the package drift apart:
 *
 * 1. Name: the page's title, and every import in its code blocks, is the name
 *    in package.json.
 * 2. Exports: every public export of the entry point (src/index.ts) is named
 *    in the README, in a code span or in a code block.
 * 3. `mldsaPresent`: the results of `verify` that carry it, read from the
 *    return statements of src/atx.ts, are the ones the README lists.
 *
 * Everything is read from disk: the README, package.json and the package's
 * source. No network, and no build: the source is read as TypeScript, never
 * imported from dist/.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'atx-verify');

const README = fs.readFileSync(path.join(PKG_DIR, 'README.md'), 'utf-8');
const INDEX_SOURCE = fs.readFileSync(path.join(PKG_DIR, 'src', 'index.ts'), 'utf-8');
const ATX_SOURCE = fs.readFileSync(path.join(PKG_DIR, 'src', 'atx.ts'), 'utf-8');
const PACKAGE_NAME = (
  JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as { name: string }
).name;

function parse(source: string): ts.SourceFile {
  return ts.createSourceFile('source.ts', source, ts.ScriptTarget.Latest, true);
}

/** The names an entry point made of `export { ... } from` lists exports. */
function entryExports(source: string): string[] {
  const names: string[] = [];
  for (const statement of parse(source).statements) {
    if (!ts.isExportDeclaration(statement) || !statement.exportClause || !ts.isNamedExports(statement.exportClause)) {
      throw new Error(`this test reads only "export { ... }" lists, not: ${statement.getText()}`);
    }
    for (const element of statement.exportClause.elements) names.push(element.name.text);
  }
  return names;
}

/** The fenced code blocks of the page, and its prose without them. */
function splitMarkdown(markdown: string): { prose: string; code: string } {
  const prose: string[] = [];
  const code: string[] = [];
  let inBlock = false;
  for (const line of markdown.split('\n')) {
    if (/^\s*```/.test(line)) inBlock = !inBlock;
    else (inBlock ? code : prose).push(line);
  }
  return { prose: prose.join('\n'), code: code.join('\n') };
}

/** Every whole identifier in the page's code spans and code blocks. */
function namesInCode(markdown: string): Set<string> {
  const { prose, code } = splitMarkdown(markdown);
  const spans = [...prose.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
  return new Set([code, ...spans].flatMap((text) => text.match(/[A-Za-z_$][\w$]*/g) ?? []));
}

/**
 * The return statements of `LocalAtxVerifier.verify`, split by whether the
 * object returned has a `mldsaPresent` member. A rejection is given as its
 * reason, with `${}` for each substitution; the accepting result as `valid`.
 */
function verifyResults(source: string): { carrying: string[]; bare: string[] } {
  const carrying: string[] = [];
  const bare: string[] = [];
  const reasonOf = (node: ts.Node): string | undefined => {
    if (ts.isCallExpression(node) && node.expression.getText() === 'reject') {
      const text = (n: ts.Node): string => {
        if (ts.isStringLiteralLike(n)) return n.text;
        if (ts.isTemplateExpression(n)) return n.head.text + n.templateSpans.map((s) => '${}' + s.literal.text).join('');
        if (ts.isBinaryExpression(n)) return text(n.left) + text(n.right);
        return n.getText();
      };
      return text(node.arguments[1]);
    }
    return ts.forEachChild(node, reasonOf);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isFunctionLike(node)) return; // a callback's return is not a result
    if (ts.isReturnStatement(node) && node.expression) {
      const value = node.expression;
      const carries =
        ts.isObjectLiteralExpression(value) && value.properties.some((p) => p.name?.getText() === 'mldsaPresent');
      (carries ? carrying : bare).push(reasonOf(value) ?? 'valid');
    }
    ts.forEachChild(node, visit);
  };
  for (const statement of parse(source).statements) {
    if (!ts.isClassDeclaration(statement) || statement.name?.text !== 'LocalAtxVerifier') continue;
    for (const member of statement.members) {
      if (ts.isMethodDeclaration(member) && member.name.getText() === 'verify' && member.body) visit(member.body);
    }
  }
  return { carrying, bare };
}

describe('packages/atx-verify/README.md and the package agree', () => {
  it('is titled and imported by the name in package.json', () => {
    expect(/^# (.+)$/m.exec(README)?.[1].trim()).toBe(PACKAGE_NAME);
    const imported = [...splitMarkdown(README).code.matchAll(/from\s+["'](@opena2a\/[^"']+)["']/g)].map((m) => m[1]);
    expect(imported.length).toBeGreaterThan(0);
    expect([...new Set(imported)]).toEqual([PACKAGE_NAME]);
  });

  it('every public export of the entry point is named in the README', () => {
    const exported = entryExports(INDEX_SOURCE);
    expect(exported.length).toBeGreaterThan(0);
    const named = namesInCode(README);
    expect(exported.filter((name) => !named.has(name)), 'exports of src/index.ts the README never names').toEqual([]);
  });

  it('lists the results that carry mldsaPresent as the source returns them', () => {
    const { carrying, bare } = verifyResults(ATX_SOURCE);
    // When this list changes, the README paragraph on `mldsaPresent` changes with it.
    expect(carrying).toEqual([
      'no ML-DSA-65 trust anchors configured',
      'key-to-issuer binding: none of the ${} configured ML-DSA-65 key(s) is controlled by an authority of this credential (issuer ${})',
      'configured ML-DSA-65 key(s) for this issuer failed to parse (expected 1952-byte raw public key hex)',
      'ML-DSA-65 ${} did not verify',
      'no Ed25519 signature verified',
      'valid',
    ]);
    expect(bare).toContain('Ed25519 ${} did not verify');
    expect(bare.filter((reason) => reason === '${} has invalid base64')).toHaveLength(2);

    const paragraph = README.split(/\n\s*\n/).find((p) => p.startsWith('`mldsaPresent`'))?.replace(/\s+/g, ' ') ?? '';
    expect(paragraph).toContain('once the verifier reaches an ML-DSA-65 entry');
    expect(paragraph).toContain(
      'only these results carry it: `valid: true`; the rejection `no Ed25519 signature verified`; ' +
        'and a rejection because an ML-DSA-65 entry has no usable trust anchor or did not verify.',
    );
    expect(paragraph).toContain('Every other rejection leaves it `undefined`');
  });
});

describe('the checks above fail when they should', () => {
  it('counts a name only as a whole identifier in code', () => {
    const named = namesInCode('Plain Bare and `AtxTrustAnchors.publicKeys`.\n\n```ts\nimport { type Atx } from "x";\n```\n');
    expect(named.has('AtxTrustAnchors')).toBe(true);
    expect(named.has('Atx')).toBe(true);
    expect(named.has('AtxTrust')).toBe(false);
    expect(named.has('Bare')).toBe(false);
  });

  it('reads value, type and renamed exports, and refuses a list it cannot read', () => {
    expect(entryExports("export { a, type B, c as d } from './x.js';")).toEqual(['a', 'B', 'd']);
    expect(() => entryExports("export * from './x.js';")).toThrow('reads only');
  });

  it('tells a result that carries mldsaPresent from one that does not', () => {
    const source = `class LocalAtxVerifier { verify() {
      if (a) return reject('X', 'bare');
      if (b) return { ...reject('X', \`with \${c}\` + ' tail'), mldsaPresent };
      list.some(() => { return false; });
      return { valid: true, mldsaPresent };
    } }`;
    expect(verifyResults(source)).toEqual({ carrying: ['with ${} tail', 'valid'], bare: ['bare'] });
  });
});
