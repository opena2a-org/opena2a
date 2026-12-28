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

interface CodeRow {
  code: string;
  whatHappened: string;
  whatToDo: string;
}

/**
 * The rows of the error-code table: every table row of `text`, heading rows
 * apart, whose first cell is one name in backticks and that has two more cells.
 */
function codeTableRows(text: string): CodeRow[] {
  const rows: CodeRow[] = [];
  const lines = text.split("\n");
  lines.forEach((line, index) => {
    // The row above the |---| line is the table's heading, not a code.
    if (/^\|\s*:?-{3,}/.test(lines[index + 1] ?? "")) return;
    const row = /^\|\s*`([a-z_]+)`\s*\|(.*)\|(.*)\|\s*$/.exec(line);
    if (row) rows.push({ code: row[1], whatHappened: row[2].trim(), whatToDo: row[3].trim() });
  });
  return rows;
}

/** What is wrong with the rows as a table of `codes`: one line for each fault, none when it is right. */
function codeTableFaults(rows: CodeRow[], codes: string[]): string[] {
  const faults: string[] = [];
  for (const code of codes) {
    const matching = rows.filter((r) => r.code === code);
    if (matching.length === 0) faults.push(`${code}: no row`);
    if (matching.length > 1) faults.push(`${code}: ${matching.length} rows`);
  }
  for (const row of rows) {
    if (!codes.includes(row.code)) faults.push(`${row.code}: a row for a code the client does not have`);
    if (row.whatHappened === "") faults.push(`${row.code}: does not say when it occurs`);
    if (row.whatToDo === "") faults.push(`${row.code}: does not say what to do`);
  }
  return faults;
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

  it(`has one table row under "${ERRORS_HEADING}" for every RegistryErrorCode, saying when it occurs and what to do`, () => {
    const rows = codeTableRows(section(README, ERRORS_HEADING) ?? "");
    expect(
      codeTableFaults(rows, registryErrorCodes()),
      `The table of codes under "${ERRORS_HEADING}" in README.md and RegistryErrorCode (src/errors.ts) do not agree. ` +
        "The table has one row for each code: the code in backticks, what happened, what to do next.",
    ).toEqual([]);
  });

  it("the client can produce every code of the table that is an HTTP status", async () => {
    // The statuses the table names, and the code the client gives each.
    const statuses: Record<number, string> = {
      400: "bad_request",
      401: "unauthorized",
      403: "forbidden",
      404: "not_found",
      408: "request_timeout",
      409: "conflict",
      413: "payload_too_large",
      418: "client_error",
      422: "unprocessable",
      429: "rate_limited",
      500: "server_error",
      304: "invalid_response",
    };
    const table = section(README, ERRORS_HEADING) ?? "";
    for (const [status, code] of Object.entries(statuses)) {
      const client = new entry.RegistryClient({
        baseUrl: "https://registry.example",
        userAgent: "readme-test/0.0.0",
        fetch: (async () => ({ ok: false, status: Number(status), text: async () => "" })) as unknown as typeof fetch,
      });
      const err = await client.batchQuery([{ name: "p" }]).catch((e: unknown) => e);
      expect(err, `status ${status}`).toBeInstanceOf(entry.RegistryApiError);
      expect((err as entry.RegistryApiError).code, `status ${status}`).toBe(code);
      expect(namesInCode(table, code), `README.md does not name \`${code}\``).toBe(true);
    }
  });

  it("quotes the message of a refused connection as the client writes it", async () => {
    const refused = new TypeError("fetch failed", {
      cause: Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:8080"), { code: "ECONNREFUSED" }),
    });
    const client = new entry.RegistryClient({
      baseUrl: "http://localhost:8080",
      userAgent: "readme-test/0.0.0",
      fetch: (async () => {
        throw refused;
      }) as unknown as typeof fetch,
    });
    const err = (await client.checkTrust("p").catch((e: unknown) => e)) as Error;
    expect(err).toBeInstanceOf(entry.RegistryApiError);
    expect(
      README.includes(`\`${err.message}\``),
      `README.md does not quote the client's message for a refused connection, which is now: ${err.message}`,
    ).toBe(true);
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

  it("reports a code without a row, a row without a code, and an empty cell", () => {
    const table = [
      "| `code` | What happened | What to do next |",
      "|---|---|---|",
      "| `late` | The answer was late. | Retry. |",
      "| `gone` | | Check the address. |",
      "| `extra` | Something. | |",
      "`missing` is named here, but not in a row.",
    ].join("\n");
    const rows = codeTableRows(table);
    expect(rows.map((r) => r.code)).toEqual(["late", "gone", "extra"]);
    expect(codeTableFaults(rows, ["late", "gone", "missing"])).toEqual([
      "missing: no row",
      "gone: does not say when it occurs",
      "extra: a row for a code the client does not have",
      "extra: does not say what to do",
    ]);
    expect(codeTableFaults(rows.slice(0, 1), ["late"])).toEqual([]);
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
