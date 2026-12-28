/**
 * README.md's Telemetry section lists the ways to send no usage events, and
 * DO_NOT_TRACK is one of them. This suite fails when the section stops naming
 * DO_NOT_TRACK or OPENA2A_TELEMETRY, and when the source the claim rests on
 * stops reading DO_NOT_TRACK: src/util/usage-gate.ts reads the variable, and
 * src/index.ts starts usage telemetry through that file.
 *
 * It reads files only. Which values turn events off, and that nothing is sent
 * then, is tested in __tests__/util/usage-gate.test.ts.
 *
 * Each rule is a function over text, so the negative cases run on planted
 * text held in memory.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const CLI_SRC = path.join(REPO_ROOT, 'packages', 'cli', 'src');
const GATE_MODULE = './util/usage-gate.js';
const GATE_FILE = path.join(CLI_SRC, 'util', 'usage-gate.ts');
const GATE_START = 'startUsageTelemetry';
const ENTRY_FILE = path.join(CLI_SRC, 'index.ts');

/**
 * The text of every level-two section with this exact title, from its heading
 * line up to the next level-two heading or the end of the text. A line inside
 * fenced code is not a heading.
 */
function sections(markdown: string, title: string): string[] {
  const found: string[][] = [];
  let current: string[] | undefined;
  let fence: string | undefined;
  for (const line of markdown.split(/\r?\n/)) {
    const marker = /^ {0,3}(`{3,}|~{3,})/.exec(line)?.[1];
    if (fence === undefined) {
      if (marker !== undefined) {
        fence = marker;
      } else {
        const heading = /^##[ \t]+(.*?)[ \t]*$/.exec(line);
        if (heading) {
          current = undefined;
          if (heading[1] === title) {
            current = [];
            found.push(current);
          }
        }
      }
    } else if (
      marker !== undefined &&
      marker[0] === fence[0] &&
      marker.length >= fence.length &&
      line.trim() === marker
    ) {
      fence = undefined;
    }
    current?.push(line);
  }
  return found.map((lines) => lines.join('\n'));
}

/**
 * True when the text holds the variable's whole name. A longer name that
 * begins or ends with it (OPENA2A_TELEMETRY_DEBUG for OPENA2A_TELEMETRY) does
 * not count.
 */
function names(text: string, variable: string): boolean {
  return new RegExp(`(?<![A-Za-z0-9_])${variable}(?![A-Za-z0-9_])`).test(text);
}

function parse(source: string): ts.SourceFile {
  return ts.createSourceFile('source.ts', source, ts.ScriptTarget.Latest, true);
}

function visit(node: ts.Node, each: (node: ts.Node) => void): void {
  each(node);
  ts.forEachChild(node, (child) => visit(child, each));
}

/** True when the node is assigned to or deleted: its value is not read. */
function isWritten(node: ts.Node): boolean {
  const parent = node.parent;
  if (ts.isDeleteExpression(parent)) return true;
  return (
    ts.isBinaryExpression(parent) &&
    parent.left === node &&
    parent.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
    parent.operatorToken.kind <= ts.SyntaxKind.LastAssignment
  );
}

/**
 * The expressions of the source that read the property named by the variable:
 * `x.NAME`, `x['NAME']`, or `x[KEY]` where KEY is a top-level `const` whose
 * value is the string 'NAME'. A comment, a string, an assignment to the
 * property and a `delete` of it are not reads.
 */
function reads(source: string, variable: string): string[] {
  const file = parse(source);
  const keys = new Set<string>();
  for (const statement of file.statements) {
    if (!ts.isVariableStatement(statement)) continue;
    if ((statement.declarationList.flags & ts.NodeFlags.Const) === 0) continue;
    for (const decl of statement.declarationList.declarations) {
      if (
        ts.isIdentifier(decl.name) &&
        decl.initializer &&
        ts.isStringLiteralLike(decl.initializer) &&
        decl.initializer.text === variable
      ) {
        keys.add(decl.name.text);
      }
    }
  }
  const found: string[] = [];
  visit(file, (node) => {
    let named = false;
    if (ts.isPropertyAccessExpression(node)) {
      named = node.name.text === variable;
    } else if (ts.isElementAccessExpression(node)) {
      const key = node.argumentExpression;
      named =
        (ts.isStringLiteralLike(key) && key.text === variable) ||
        (ts.isIdentifier(key) && keys.has(key.text));
    }
    if (named && !isWritten(node)) found.push(node.getText(file));
  });
  return found;
}

/**
 * How many times the source calls the function it imports under this name
 * from this module. 0 when the import or the call is gone.
 */
function callsOfImport(source: string, moduleName: string, exported: string): number {
  const file = parse(source);
  const locals = new Set<string>();
  for (const statement of file.statements) {
    if (!ts.isImportDeclaration(statement)) continue;
    if (!ts.isStringLiteral(statement.moduleSpecifier)) continue;
    if (statement.moduleSpecifier.text !== moduleName) continue;
    const bindings = statement.importClause?.namedBindings;
    if (!bindings || !ts.isNamedImports(bindings)) continue;
    for (const element of bindings.elements) {
      if ((element.propertyName ?? element.name).text === exported) locals.add(element.name.text);
    }
  }
  let calls = 0;
  visit(file, (node) => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && locals.has(node.expression.text)) {
      calls += 1;
    }
  });
  return calls;
}

describe("README.md's Telemetry section and DO_NOT_TRACK", () => {
  const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf-8');
  const gate = fs.readFileSync(GATE_FILE, 'utf-8');
  const entry = fs.readFileSync(ENTRY_FILE, 'utf-8');

  it('README.md has one "## Telemetry" section', () => {
    expect(sections(readme, 'Telemetry')).toHaveLength(1);
  });

  it('the section names DO_NOT_TRACK', () => {
    const [section = ''] = sections(readme, 'Telemetry');
    expect(names(section, 'DO_NOT_TRACK'), 'the Telemetry section of README.md does not name DO_NOT_TRACK').toBe(true);
  });

  it('the section names OPENA2A_TELEMETRY', () => {
    const [section = ''] = sections(readme, 'Telemetry');
    expect(names(section, 'OPENA2A_TELEMETRY'), 'the Telemetry section of README.md does not name OPENA2A_TELEMETRY').toBe(
      true,
    );
  });

  it('src/util/usage-gate.ts reads DO_NOT_TRACK', () => {
    expect(reads(gate, 'DO_NOT_TRACK'), 'src/util/usage-gate.ts no longer reads DO_NOT_TRACK').not.toEqual([]);
  });

  it('src/index.ts starts usage telemetry through src/util/usage-gate.ts', () => {
    expect(
      callsOfImport(entry, GATE_MODULE, GATE_START),
      `src/index.ts no longer calls ${GATE_START} from ${GATE_MODULE}`,
    ).toBeGreaterThan(0);
  });

  describe('a planted fault is seen', () => {
    it('the README without its lines about DO_NOT_TRACK', () => {
      const planted = readme
        .split('\n')
        .filter((line) => !line.includes('DO_NOT_TRACK'))
        .join('\n');
      expect(planted).not.toBe(readme);
      const [section = ''] = sections(planted, 'Telemetry');
      expect(names(section, 'DO_NOT_TRACK')).toBe(false);
      expect(names(section, 'OPENA2A_TELEMETRY')).toBe(true);
    });

    it('DO_NOT_TRACK named in another section only', () => {
      const planted = '## Install\n\nSet `DO_NOT_TRACK=1`.\n\n## Telemetry\n\n`OPENA2A_TELEMETRY=off`\n\n## License\n\n`DO_NOT_TRACK`\n';
      const [section = ''] = sections(planted, 'Telemetry');
      expect(section).toBe('## Telemetry\n\n`OPENA2A_TELEMETRY=off`\n');
      expect(names(section, 'DO_NOT_TRACK')).toBe(false);
    });

    it('a longer variable name is not the variable', () => {
      expect(names('`OPENA2A_TELEMETRY_DEBUG=print`', 'OPENA2A_TELEMETRY')).toBe(false);
      expect(names('`NO_DO_NOT_TRACK` and `DO_NOT_TRACK_ME`', 'DO_NOT_TRACK')).toBe(false);
      expect(names('with `OPENA2A_TELEMETRY=off`,', 'OPENA2A_TELEMETRY')).toBe(true);
      expect(names('Setting `DO_NOT_TRACK` also', 'DO_NOT_TRACK')).toBe(true);
    });

    it('a README with no Telemetry section, or a heading that only starts like it', () => {
      expect(sections('# Title\n\n## Install\n\ntext\n', 'Telemetry')).toEqual([]);
      expect(sections('## Telemetry policy\n\n`DO_NOT_TRACK`\n', 'Telemetry')).toEqual([]);
      expect(sections('### Telemetry\n\n`DO_NOT_TRACK`\n', 'Telemetry')).toEqual([]);
    });

    it('a heading inside fenced code neither starts nor ends a section', () => {
      const planted = '```md\n## Telemetry\n```\n\n## Telemetry\n\n```md\n## Other\n```\n\n### Sub\n\nlast\n';
      expect(sections(planted, 'Telemetry')).toEqual(['## Telemetry\n\n```md\n## Other\n```\n\n### Sub\n\nlast\n']);
    });

    it('a source that names DO_NOT_TRACK in a comment or a string only', () => {
      const planted = "// reads DO_NOT_TRACK\n/* env.DO_NOT_TRACK */\nconst KEY = 'DO_NOT_TRACK';\nexport const label = `${KEY} is set`;\n";
      expect(reads(planted, 'DO_NOT_TRACK')).toEqual([]);
    });

    it('a source that only writes or deletes the variable', () => {
      const planted = "const KEY = 'DO_NOT_TRACK';\nprocess.env[KEY] = '1';\nprocess.env.DO_NOT_TRACK = '1';\ndelete process.env['DO_NOT_TRACK'];\n";
      expect(reads(planted, 'DO_NOT_TRACK')).toEqual([]);
    });

    it('a source that reads another variable through its constant', () => {
      const planted = "const KEY = 'OPENA2A_TELEMETRY';\nexport const off = process.env[KEY] === 'off';\n";
      expect(reads(planted, 'DO_NOT_TRACK')).toEqual([]);
    });

    it('a read is seen in each form', () => {
      const planted = "const KEY = 'DO_NOT_TRACK';\nexport const a = process.env[KEY];\nexport const b = process.env.DO_NOT_TRACK;\nexport const c = process.env['DO_NOT_TRACK'];\n";
      expect(reads(planted, 'DO_NOT_TRACK')).toEqual([
        'process.env[KEY]',
        'process.env.DO_NOT_TRACK',
        "process.env['DO_NOT_TRACK']",
      ]);
    });

    it('usage-gate.ts with its read of the variable taken out', () => {
      const read = 'env[ENV_DO_NOT_TRACK]';
      expect(reads(gate, 'DO_NOT_TRACK')).toContain(read);
      expect(reads(gate.split(read).join('undefined'), 'DO_NOT_TRACK')).toEqual([]);
    });

    it('an entry point that imports the gate and never calls it, or calls another function of that name', () => {
      const imported = `import { ${GATE_START} } from '${GATE_MODULE}';\n`;
      expect(callsOfImport(imported, GATE_MODULE, GATE_START)).toBe(0);
      const other = `import { ${GATE_START} } from './other.js';\nvoid ${GATE_START}();\n`;
      expect(callsOfImport(other, GATE_MODULE, GATE_START)).toBe(0);
      expect(callsOfImport(`${imported}void ${GATE_START}();\n`, GATE_MODULE, GATE_START)).toBe(1);
    });

    it('index.ts with its call of the gate taken out', () => {
      const call = `${GATE_START}(`;
      const planted = entry.split(call).join('startElsewhere(');
      expect(planted).not.toBe(entry);
      expect(callsOfImport(planted, GATE_MODULE, GATE_START)).toBe(0);
    });
  });
});
