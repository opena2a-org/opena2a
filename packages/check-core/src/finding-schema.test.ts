import { describe, it, expect } from "vitest";
import * as fs from "node:fs";
import { fileURLToPath } from "node:url";
import {
  findingV1Schema,
  findingFromRegistry,
  findingFromRuleEngine,
  findingFromScanner,
  type FindingProducer,
  type FindingV1,
} from "./finding-schema.js";
import { buildCheckOutput } from "./output.js";
import { checkJsonSchema } from "./check-json-schema.js";
import type { RuleFinding } from "./rule-engine.js";

const SCHEMA_FILE = fileURLToPath(new URL("../schemas/finding-v1.schema.json", import.meta.url));
const PACKAGE_JSON = fileURLToPath(new URL("../package.json", import.meta.url));

// ---------------------------------------------------------------------------
// A reader of the JSON Schema keywords the finding schema uses, so a value is
// judged by the schema itself and the package needs no validator dependency.
// It throws on a keyword it does not know: a constraint added to the schema
// cannot go unread here.

type Schema = Record<string, unknown>;

const ANNOTATIONS = new Set(["$schema", "$id", "title", "description"]);
const CONSTRAINTS = new Set([
  "type",
  "required",
  "additionalProperties",
  "properties",
  "enum",
  "minLength",
  "pattern",
  "items",
  "minimum",
]);

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasType(value: unknown, type: unknown): boolean {
  switch (type) {
    case "object":
      return isObject(value);
    case "array":
      return Array.isArray(value);
    case "string":
      return typeof value === "string";
    case "boolean":
      return typeof value === "boolean";
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    default:
      throw new Error(`type ${JSON.stringify(type)} is not read by this test`);
  }
}

/** Every way `value` breaks `schema`, as `<path>: <what>`. Empty when it is valid. */
function violations(schema: Schema, value: unknown, at = "finding"): string[] {
  const found: string[] = [];
  for (const keyword of Object.keys(schema)) {
    if (!ANNOTATIONS.has(keyword) && !CONSTRAINTS.has(keyword)) {
      throw new Error(`keyword ${JSON.stringify(keyword)} is not read by this test`);
    }
  }
  if ("type" in schema && !hasType(value, schema.type)) {
    return [`${at}: not of type ${String(schema.type)}`];
  }
  if ("enum" in schema && !(schema.enum as unknown[]).includes(value)) {
    found.push(`${at}: not one of ${(schema.enum as unknown[]).join(", ")}`);
  }
  if (typeof value === "string") {
    if (typeof schema.minLength === "number" && value.length < schema.minLength) {
      found.push(`${at}: shorter than ${schema.minLength}`);
    }
    if (typeof schema.pattern === "string" && !new RegExp(schema.pattern, "u").test(value)) {
      found.push(`${at}: does not match ${schema.pattern}`);
    }
  }
  if (typeof value === "number" && typeof schema.minimum === "number" && value < schema.minimum) {
    found.push(`${at}: less than ${schema.minimum}`);
  }
  if (Array.isArray(value) && isObject(schema.items)) {
    value.forEach((item, i) => found.push(...violations(schema.items as Schema, item, `${at}.${i}`)));
  }
  if (isObject(value)) {
    const properties = (schema.properties ?? {}) as Record<string, Schema>;
    for (const key of (schema.required ?? []) as string[]) {
      if (!(key in value)) found.push(`${at}: no ${key}`);
    }
    for (const [key, item] of Object.entries(value)) {
      if (key in properties) found.push(...violations(properties[key], item, `${at}.${key}`));
      else if (schema.additionalProperties === false) found.push(`${at}: unknown key ${key}`);
    }
  }
  return found;
}

const check = (value: unknown): string[] => violations(findingV1Schema as unknown as Schema, value);

// ---------------------------------------------------------------------------

const PRODUCER: FindingProducer = { tool: "hackmyagent", toolVersion: "0.33.0" };

const MINIMAL = { tool: "hackmyagent", toolVersion: "0.33.0", checkId: "CRED-001", severity: "high" };

/** A finding as the scanner emits it, with the fields a mapping leaves alone. */
const SCANNER_FINDING = {
  checkId: "CRED-001",
  name: "Hardcoded API key",
  description: "A credential is written in a tracked file.",
  category: "credentials",
  severity: "critical",
  passed: false,
  message: "An API key is written in config/settings.json.",
  fixable: true,
  file: "config/settings.json",
  line: 14,
  fix: "Move the key to an environment variable.",
  guidance: "A key in a tracked file is readable by everyone with the repository.",
  attackClass: "CRED-EXFIL",
  redaction: "verified",
};

/** A finding as the rule engine reads it. */
const RULE_FINDING: RuleFinding = {
  ruleId: "NEMO-009",
  severity: "high",
  description: "The sandbox policy allows an outbound connection to any host.",
  locator: "policies/sandbox.yaml:7",
};

/** A finding as the Registry client submits it. */
const REGISTRY_FINDING = {
  checkId: "MCP-004",
  name: "Tool description carries instructions",
  severity: "medium",
  passed: false,
  message: "A tool description tells the reader to ignore earlier instructions.",
  category: "mcp",
  attackClass: "injection",
};

describe("the finding schema, version 1", () => {
  it("is a draft 2020-12 schema published under opena2a.org/schemas", () => {
    expect(findingV1Schema.$schema).toBe("https://json-schema.org/draft/2020-12/schema");
    expect(findingV1Schema.$id).toBe("https://opena2a.org/schemas/finding-v1.schema.json");
  });

  it("requires tool, toolVersion, checkId and severity, and names every other key", () => {
    expect([...findingV1Schema.required]).toEqual(["tool", "toolVersion", "checkId", "severity"]);
    expect(Object.keys(findingV1Schema.properties)).toEqual([
      "tool",
      "toolVersion",
      "checkId",
      "severity",
      "passed",
      "name",
      "category",
      "family",
      "canonicalClass",
      "techniqueIds",
      "file",
      "line",
      "message",
    ]);
  });

  it("lists the ten classes", () => {
    expect([...findingV1Schema.properties.canonicalClass.enum]).toEqual([
      "exfiltration",
      "injection",
      "privilege_escalation",
      "persistence",
      "credential_abuse",
      "lateral_movement",
      "social_engineering",
      "policy_violation",
      "benign",
      "steganography",
    ]);
  });

  it("accepts a finding with the four required values only", () => {
    expect(check(MINIMAL)).toEqual([]);
  });

  it("accepts a finding with every key set", () => {
    const full: FindingV1 = {
      tool: "hackmyagent",
      toolVersion: "0.33.0",
      checkId: "CRED-001",
      severity: "info",
      passed: true,
      name: "Hardcoded API key",
      category: "credentials",
      family: "CRED",
      canonicalClass: "credential_abuse",
      techniqueIds: ["T-3006", "T-3006.001"],
      file: "config/settings.json",
      line: 1,
      message: "No key is written in a tracked file.",
    };
    expect(check(full)).toEqual([]);
  });

  it("rejects a finding with no checkId", () => {
    const rest: Record<string, unknown> = { ...MINIMAL };
    delete rest.checkId;
    expect(check(rest)).toEqual(["finding: no checkId"]);
  });

  it.each(["tool", "toolVersion", "severity"] as const)("rejects a finding with no %s", (key) => {
    const rest: Record<string, unknown> = { ...MINIMAL };
    delete rest[key];
    expect(check(rest)).toEqual([`finding: no ${key}`]);
  });

  it('rejects techniqueIds: ["T-12"]', () => {
    expect(check({ ...MINIMAL, techniqueIds: ["T-12"] })).toEqual([
      "finding.techniqueIds.0: does not match ^T-[0-9]{4}(\\.[0-9]{3})?$",
    ]);
  });

  it.each([["T-3002"], ["T-3002.001"]])("accepts the technique id %s", (id) => {
    expect(check({ ...MINIMAL, techniqueIds: [id] })).toEqual([]);
  });

  it.each([["T-30021"], ["T-3002.01"], ["T-3002."], ["t-3002"], ["3002"], ["T-3002 "]])(
    "rejects the technique id %j",
    (id) => {
      expect(check({ ...MINIMAL, techniqueIds: [id] })).toHaveLength(1);
    },
  );

  it.each([
    ["an empty checkId", { checkId: "" }],
    ["an empty tool", { tool: "" }],
    ["a severity outside the five", { severity: "blocker" }],
    ["a class outside the ten", { canonicalClass: "CRED-EXFIL" }],
    ["a passed that is not a boolean", { passed: "false" }],
    ["line 0", { line: 0 }],
    ["a fractional line", { line: 1.5 }],
    ["techniqueIds that is not a list", { techniqueIds: "T-3002" }],
    ["a key the schema does not name", { fixable: true }],
  ])("rejects %s", (_what, change) => {
    expect(check({ ...MINIMAL, ...change })).toHaveLength(1);
  });

  it("rejects a value that is not an object", () => {
    expect(check("CRED-001")).toEqual(["finding: not of type object"]);
    expect(check([MINIMAL])).toEqual(["finding: not of type object"]);
  });
});

describe("the schema file in the package", () => {
  it("equals the exported schema object, key for key and in the same order", () => {
    const text = fs.readFileSync(SCHEMA_FILE, "utf-8");
    expect(JSON.parse(text)).toEqual(findingV1Schema);
    expect(text).toBe(`${JSON.stringify(findingV1Schema, null, 2)}\n`);
  });

  it("is in a folder the package publishes", () => {
    const manifest = JSON.parse(fs.readFileSync(PACKAGE_JSON, "utf-8")) as { files: string[] };
    expect(manifest.files).toContain("schemas");
  });
});

describe("mapping a scanner finding", () => {
  it("gives a finding the schema accepts", () => {
    const mapped = findingFromScanner(SCANNER_FINDING, PRODUCER);
    expect(check(mapped)).toEqual([]);
    expect(mapped).toEqual({
      tool: "hackmyagent",
      toolVersion: "0.33.0",
      checkId: "CRED-001",
      severity: "critical",
      passed: false,
      name: "Hardcoded API key",
      category: "credentials",
      family: "CRED",
      file: "config/settings.json",
      line: 14,
      message: "An API key is written in config/settings.json.",
    });
  });

  it("lays the keys out in the order the schema lists them", () => {
    const mapped = findingFromScanner({ ...SCANNER_FINDING, attackClass: "exfiltration" }, PRODUCER);
    const order = Object.keys(findingV1Schema.properties);
    expect(Object.keys(mapped ?? {})).toEqual(order.filter((key) => key !== "techniqueIds"));
  });

  it("takes the class only when it is one of the ten as written", () => {
    expect(findingFromScanner(SCANNER_FINDING, PRODUCER)).not.toHaveProperty("canonicalClass");
    expect(findingFromScanner({ ...SCANNER_FINDING, attackClass: "Injection" }, PRODUCER)).not.toHaveProperty(
      "canonicalClass",
    );
    expect(findingFromScanner({ ...SCANNER_FINDING, attackClass: "injection" }, PRODUCER)?.canonicalClass).toBe(
      "injection",
    );
  });

  it("gives no finding for a record of a check that measured nothing", () => {
    const notApplicable = {
      checkId: "DOCKER-001",
      name: "Container runs as root",
      category: "container",
      notApplicable: { subject: "Dockerfile", reason: "There is no Dockerfile in this tree." },
      message: "No Dockerfile found.",
      fixable: false,
    };
    expect(findingFromScanner(notApplicable, PRODUCER)).toBeUndefined();
  });

  it("leaves out a line that is not a whole number from 1 and a file that is empty", () => {
    const mapped = findingFromScanner({ ...SCANNER_FINDING, file: "", line: 0 }, PRODUCER);
    expect(mapped).not.toHaveProperty("file");
    expect(mapped).not.toHaveProperty("line");
    expect(check(mapped)).toEqual([]);
  });

  it("reads a family only from an id that closes with a number", () => {
    expect(findingFromScanner({ ...SCANNER_FINDING, checkId: "SEM-LLM-003" }, PRODUCER)?.family).toBe("SEM-LLM");
    expect(findingFromScanner({ ...SCANNER_FINDING, checkId: "CRED-EXFIL" }, PRODUCER)).not.toHaveProperty("family");
    expect(findingFromScanner({ ...SCANNER_FINDING, checkId: "-001" }, PRODUCER)).not.toHaveProperty("family");
  });

  it("gives no finding without a check id, a tool or a tool version", () => {
    expect(findingFromScanner({ ...SCANNER_FINDING, checkId: "" }, PRODUCER)).toBeUndefined();
    expect(findingFromScanner(SCANNER_FINDING, { tool: "", toolVersion: "0.33.0" })).toBeUndefined();
    expect(findingFromScanner(SCANNER_FINDING, { tool: "hackmyagent", toolVersion: "" })).toBeUndefined();
  });

  it("does not change the finding it reads", () => {
    const before = JSON.stringify(SCANNER_FINDING);
    findingFromScanner(SCANNER_FINDING, PRODUCER);
    expect(JSON.stringify(SCANNER_FINDING)).toBe(before);
  });
});

describe("mapping a rule engine finding", () => {
  const producer: FindingProducer = { tool: "ai-trust", toolVersion: "0.2.23" };

  it("gives a finding the schema accepts", () => {
    const mapped = findingFromRuleEngine(RULE_FINDING, producer);
    expect(check(mapped)).toEqual([]);
    expect(mapped).toEqual({
      tool: "ai-trust",
      toolVersion: "0.2.23",
      checkId: "NEMO-009",
      severity: "high",
      family: "NEMO",
      file: "policies/sandbox.yaml",
      line: 7,
      message: "The sandbox policy allows an outbound connection to any host.",
    });
  });

  it("keeps a locator with no line as the file, and an empty one as nothing", () => {
    expect(findingFromRuleEngine({ ...RULE_FINDING, locator: "SKILL.md" }, producer)).toMatchObject({
      file: "SKILL.md",
    });
    expect(findingFromRuleEngine({ ...RULE_FINDING, locator: "C:\\repo\\SKILL.md" }, producer)).toMatchObject({
      file: "C:\\repo\\SKILL.md",
    });
    for (const locator of ["", undefined]) {
      const mapped = findingFromRuleEngine({ ...RULE_FINDING, locator }, producer);
      expect(mapped).not.toHaveProperty("file");
      expect(mapped).not.toHaveProperty("line");
      expect(check(mapped)).toEqual([]);
    }
  });

  it("maps a finding with a rule id and a severity only", () => {
    const mapped = findingFromRuleEngine({ ruleId: "CRED-EXFIL", severity: "info" }, producer);
    expect(mapped).toEqual({ tool: "ai-trust", toolVersion: "0.2.23", checkId: "CRED-EXFIL", severity: "info" });
    expect(check(mapped)).toEqual([]);
  });
});

describe("mapping a Registry client finding", () => {
  const producer: FindingProducer = { tool: "opena2a-cli", toolVersion: "0.9.0" };

  it("gives a finding the schema accepts", () => {
    const mapped = findingFromRegistry(REGISTRY_FINDING, producer);
    expect(check(mapped)).toEqual([]);
    expect(mapped).toEqual({
      tool: "opena2a-cli",
      toolVersion: "0.9.0",
      checkId: "MCP-004",
      severity: "medium",
      passed: false,
      name: "Tool description carries instructions",
      category: "mcp",
      family: "MCP",
      canonicalClass: "injection",
      message: "A tool description tells the reader to ignore earlier instructions.",
    });
  });

  it("takes one of the five severities in any letter case", () => {
    expect(findingFromRegistry({ ...REGISTRY_FINDING, severity: "HIGH" }, producer)?.severity).toBe("high");
    expect(findingFromRegistry({ ...REGISTRY_FINDING, severity: " Critical " }, producer)?.severity).toBe("critical");
  });

  it("gives no finding for a severity outside the five", () => {
    expect(findingFromRegistry({ ...REGISTRY_FINDING, severity: "blocker" }, producer)).toBeUndefined();
    expect(findingFromRegistry({ ...REGISTRY_FINDING, severity: "" }, producer)).toBeUndefined();
  });
});

describe("what the finding schema leaves as it was", () => {
  it("leaves checkJsonSchema and the findings of buildCheckOutput untouched", () => {
    expect(checkJsonSchema.$schema).toBe("http://json-schema.org/draft-07/schema#");
    expect([...checkJsonSchema.required]).toEqual(["name", "source"]);
    expect(Object.keys(checkJsonSchema.properties.findings)).toEqual(["description"]);

    const findings = [SCANNER_FINDING];
    const output = buildCheckOutput({
      name: "express",
      type: "npm-package",
      scan: { score: 80, maxScore: 100, findings },
    });
    expect(output.findings).toBe(findings);
  });
});

describe("the schema reader of this test", () => {
  it("throws on a keyword it does not read", () => {
    expect(() => violations({ type: "string", maxLength: 3 }, "abcd")).toThrow(/maxLength/);
    expect(() => violations({ type: "number" }, 1)).toThrow(/number/);
  });
});
