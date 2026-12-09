/**
 * Keeps README.md true to the package's entry point. The README is the npm page,
 * so a name it does not explain, or an example that imports a name the package
 * does not export, is a defect a user meets before any code runs.
 *
 * No network: the test reads README.md, package.json and two source files, and
 * imports the entry point.
 */
import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import * as entry from "./index.js";

const read = (relative: string): string =>
  readFileSync(new URL(relative, import.meta.url), "utf-8");

const README = read("../README.md");
const PACKAGE_JSON = JSON.parse(read("../package.json")) as {
  name: string;
  engines: { node: string };
};
const PACKAGE_NAME = PACKAGE_JSON.name;

const REFERENCE_HEADING = "Reference";
const ERRORS_HEADING = "Errors";

interface CodeBlock {
  /** 1-based line of the opening fence. */
  line: number;
  code: string;
}

interface ParsedReadme {
  /** The text with every fenced code block removed. */
  prose: string;
  blocks: CodeBlock[];
}

function parseReadme(markdown: string): ParsedReadme {
  const prose: string[] = [];
  const blocks: CodeBlock[] = [];
  let open: { fence: string; line: number; code: string[] } | undefined;
  markdown.split("\n").forEach((line, index) => {
    const fence = /^\s*(`{3,}|~{3,})/.exec(line)?.[1];
    if (open) {
      if (fence && fence[0] === open.fence[0] && fence.length >= open.fence.length) {
        blocks.push({ line: open.line, code: open.code.join("\n") });
        open = undefined;
      } else {
        open.code.push(line);
      }
    } else if (fence) {
      open = { fence, line: index + 1, code: [] };
    } else {
      prose.push(line);
    }
  });
  if (open) blocks.push({ line: open.line, code: open.code.join("\n") });
  return { prose: prose.join("\n"), blocks };
}

/**
 * The prose under the heading `title`, down to the next heading of the same or
 * a higher level. Undefined when the README has no such heading.
 */
function section(markdown: string, title: string): string | undefined {
  const lines = parseReadme(markdown).prose.split("\n");
  let level = 0;
  let body: string[] | undefined;
  for (const line of lines) {
    const heading = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line);
    if (body) {
      if (heading && heading[1].length <= level) break;
      body.push(line);
    } else if (heading && heading[2].trim().toLowerCase() === title.toLowerCase()) {
      level = heading[1].length;
      body = [];
    }
  }
  return body?.join("\n");
}

/** True when `name` stands as a whole word inside an inline code span of `text`. */
function namesInCode(text: string, name: string): boolean {
  const literal = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const word = new RegExp(`(^|[^\\w$])${literal}($|[^\\w$])`);
  for (const span of text.matchAll(/`([^`\n]+)`/g)) {
    if (word.test(span[1])) return true;
  }
  return false;
}

/** The names of `names` that `text` does not name in an inline code span. */
function notNamed(text: string, names: string[]): string[] {
  return names.filter((name) => !namesInCode(text, name));
}

interface ImportedName {
  name: string;
  /** 1-based line of the opening fence of the code block that imports it. */
  line: number;
}

function unwrap(node: ts.Expression): ts.Expression {
  let current = node;
  while (
    ts.isAwaitExpression(current) ||
    ts.isParenthesizedExpression(current) ||
    ts.isAsExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

function loadsPackage(node: ts.Expression, packageName: string): boolean {
  const call = unwrap(node);
  if (!ts.isCallExpression(call)) return false;
  const callee = call.expression;
  const loader =
    callee.kind === ts.SyntaxKind.ImportKeyword ||
    (ts.isIdentifier(callee) && callee.text === "require");
  const target = call.arguments[0];
  return loader && !!target && ts.isStringLiteralLike(target) && target.text === packageName;
}

/**
 * Every name a code block takes from the package: static imports, re-exports,
 * and `const { a } = await import(...)` or `require(...)`. A default import is
 * reported as `default`. `import * as ns` takes no single name and is skipped.
 */
function importedNames(markdown: string, packageName: string): ImportedName[] {
  const found: ImportedName[] = [];
  for (const block of parseReadme(markdown).blocks) {
    if (!block.code.includes(packageName)) continue;
    const add = (name: string): void => {
      found.push({ name, line: block.line });
    };
    const source = ts.createSourceFile(
      "readme-block.ts",
      block.code,
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS,
    );
    const visit = (node: ts.Node): void => {
      if (
        ts.isImportDeclaration(node) &&
        ts.isStringLiteralLike(node.moduleSpecifier) &&
        node.moduleSpecifier.text === packageName
      ) {
        const clause = node.importClause;
        if (clause?.name) add("default");
        if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            add((el.propertyName ?? el.name).text);
          }
        }
      } else if (
        ts.isExportDeclaration(node) &&
        node.moduleSpecifier &&
        ts.isStringLiteralLike(node.moduleSpecifier) &&
        node.moduleSpecifier.text === packageName &&
        node.exportClause &&
        ts.isNamedExports(node.exportClause)
      ) {
        for (const el of node.exportClause.elements) {
          add((el.propertyName ?? el.name).text);
        }
      } else if (
        ts.isVariableDeclaration(node) &&
        ts.isObjectBindingPattern(node.name) &&
        node.initializer &&
        loadsPackage(node.initializer, packageName)
      ) {
        for (const el of node.name.elements) {
          const key = el.propertyName ?? el.name;
          if (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) add(key.text);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return found;
}

/** The imported names that are not in `exported`. */
function notExported(imports: ImportedName[], exported: Set<string>): ImportedName[] {
  return imports.filter((i) => !exported.has(i.name));
}

function parseSource(relative: string): ts.SourceFile {
  return ts.createSourceFile(relative, read(relative), ts.ScriptTarget.Latest, true);
}

function isExported(node: ts.Node): boolean {
  return (
    ts.canHaveModifiers(node) &&
    (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
  );
}

/**
 * The type-only exports of the entry point. They leave no trace at run time,
 * so they are read from the source of `index.ts`.
 */
function typeExports(): string[] {
  const names: string[] = [];
  for (const statement of parseSource("./index.ts").statements) {
    if (ts.isExportDeclaration(statement)) {
      if (!statement.exportClause || !ts.isNamedExports(statement.exportClause)) {
        throw new Error(
          "index.ts uses `export *`, which this test cannot list. Export by name, or teach typeExports() to follow it.",
        );
      }
      for (const el of statement.exportClause.elements) {
        if (statement.isTypeOnly || el.isTypeOnly) names.push(el.name.text);
      }
    } else if (
      (ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)) &&
      isExported(statement)
    ) {
      names.push(statement.name.text);
    }
  }
  return names;
}

/** The members of the `RegistryErrorCode` union in errors.ts. */
function registryErrorCodes(): string[] {
  for (const statement of parseSource("./errors.ts").statements) {
    if (ts.isTypeAliasDeclaration(statement) && statement.name.text === "RegistryErrorCode") {
      const members = ts.isUnionTypeNode(statement.type) ? statement.type.types : [statement.type];
      return members.map((member) => {
        if (ts.isLiteralTypeNode(member) && ts.isStringLiteral(member.literal)) {
          return member.literal.text;
        }
        throw new Error(
          "RegistryErrorCode is no longer a union of string literals; update registryErrorCodes() in this test.",
        );
      });
    }
  }
  throw new Error(
    "errors.ts no longer declares RegistryErrorCode; update registryErrorCodes() in this test.",
  );
}

const RUNTIME_EXPORTS = Object.keys(entry).sort();
const ERROR_CLASSES = Object.entries(entry)
  .filter(([, value]) => typeof value === "function" && value.prototype instanceof Error)
  .map(([name]) => name)
  .sort();
const TYPE_EXPORTS = typeExports().sort();

describe("README.md and the entry point agree", () => {
  it("the entry point still has the exports this test reads", () => {
    // A guard against the checks below passing on empty lists.
    expect(RUNTIME_EXPORTS).toContain("RegistryClient");
    expect(ERROR_CLASSES).toContain("RegistryApiError");
    expect(TYPE_EXPORTS).toContain("TrustAnswer");
    expect(registryErrorCodes()).toContain("timeout");
  });

  it(`names every runtime export under "${REFERENCE_HEADING}"`, () => {
    const reference = section(README, REFERENCE_HEADING);
    expect(reference, `README.md has no "${REFERENCE_HEADING}" heading`).toBeDefined();
    expect(
      notNamed(reference ?? "", RUNTIME_EXPORTS),
      `Runtime exports of src/index.ts that the "${REFERENCE_HEADING}" section of README.md does not name in backticks. ` +
        "Add an entry for each that says what it takes, what it returns and when to use it.",
    ).toEqual([]);
  });

  it(`names every exported type under "${REFERENCE_HEADING}"`, () => {
    expect(
      notNamed(section(README, REFERENCE_HEADING) ?? "", TYPE_EXPORTS),
      `Types exported by src/index.ts that the "${REFERENCE_HEADING}" section of README.md does not name in backticks.`,
    ).toEqual([]);
  });

  it(`names every exported error class under "${ERRORS_HEADING}"`, () => {
    const errors = section(README, ERRORS_HEADING);
    expect(errors, `README.md has no "${ERRORS_HEADING}" heading`).toBeDefined();
    expect(
      notNamed(errors ?? "", ERROR_CLASSES),
      `Error classes exported by src/index.ts that the "${ERRORS_HEADING}" section of README.md does not name in backticks. ` +
        "Add an entry for each that says what happened and what the caller should do next.",
    ).toEqual([]);
  });

  it(`names every RegistryErrorCode under "${ERRORS_HEADING}"`, () => {
    expect(
      notNamed(section(README, ERRORS_HEADING) ?? "", registryErrorCodes()),
      `Codes of RegistryErrorCode (src/errors.ts) that the "${ERRORS_HEADING}" section of README.md does not name in backticks. ` +
        "Add a row for each that says what happened and what the caller should do next.",
    ).toEqual([]);
  });

  it("imports only exported names in its code blocks", () => {
    const imports = importedNames(README, PACKAGE_NAME);
    expect(
      imports.length,
      `No code block in README.md imports from ${PACKAGE_NAME}; the example is gone or this test no longer reads it.`,
    ).toBeGreaterThan(0);
    const exported = new Set([...RUNTIME_EXPORTS, ...TYPE_EXPORTS]);
    expect(
      notExported(imports, exported).map(
        (i) => `${i.name} (code block opening on README.md line ${i.line})`,
      ),
      `Names a README.md code block imports from ${PACKAGE_NAME} that src/index.ts does not export.`,
    ).toEqual([]);
  });

  it("states the Node.js range of package.json", () => {
    expect(
      namesInCode(parseReadme(README).prose, PACKAGE_JSON.engines.node),
      `README.md does not state the Node.js range \`${PACKAGE_JSON.engines.node}\` that package.json sets in engines.node.`,
    ).toBe(true);
  });
});

describe("the checks above fail when they should", () => {
  const fence = "```";
  const sample = [
    "# pkg",
    "",
    `${fence}ts`,
    'import { Kept, type KeptType, Gone as Renamed } from "pkg";',
    'import Whole from "pkg";',
    'import * as all from "pkg";',
    'import { Other } from "another-pkg";',
    'const { Lazy, Old: alias } = await import("pkg");',
    'export { Again } from "pkg";',
    "# not a heading: `InFence`",
    fence,
    "",
    "## Reference",
    "",
    "### `Kept`",
    "",
    "Takes `KeptOptions`. `new Other(options)` builds one.",
    "",
    "## Errors",
    "",
    "`KeptError` is thrown when the answer is late.",
    "",
    "## License",
    "",
    "`Elsewhere`",
  ].join("\n");

  it("reports an export the section does not name", () => {
    const reference = section(sample, "Reference") ?? "";
    expect(notNamed(reference, ["Kept", "Other", "Missing"])).toEqual(["Missing"]);
  });

  it("does not take a longer name for a shorter one", () => {
    // `KeptOptions` is named; `Kept` alone would not be if only that span existed.
    expect(notNamed("Takes `KeptOptions`.", ["Kept"])).toEqual(["Kept"]);
    expect(notNamed("Takes `KeptOptions`.", ["KeptOptions"])).toEqual([]);
  });

  it("does not count a name outside inline code, in another section or in a code block", () => {
    expect(notNamed("Kept is described here.", ["Kept"])).toEqual(["Kept"]);
    expect(notNamed(section(sample, "Reference") ?? "", ["KeptError"])).toEqual(["KeptError"]);
    expect(notNamed(section(sample, "Errors") ?? "", ["KeptError", "Elsewhere"])).toEqual([
      "Elsewhere",
    ]);
    expect(notNamed(section(sample, "Reference") ?? "", ["InFence"])).toEqual(["InFence"]);
  });

  it("reports a missing section as undefined", () => {
    expect(section(sample, "Limits")).toBeUndefined();
  });

  it("reads every import form of a code block", () => {
    expect(importedNames(sample, "pkg").map((i) => i.name)).toEqual([
      "Kept",
      "KeptType",
      "Gone",
      "default",
      "Lazy",
      "Old",
      "Again",
    ]);
    expect(importedNames(sample, "pkg").every((i) => i.line === 3)).toBe(true);
  });

  it("reports an imported name the package does not export", () => {
    const exported = new Set(["Kept", "KeptType", "Lazy", "Again"]);
    expect(notExported(importedNames(sample, "pkg"), exported).map((i) => i.name)).toEqual([
      "Gone",
      "default",
      "Old",
    ]);
  });
});
