/**
 * One finding shape that every OpenA2A tool can map its own findings to.
 *
 * Each tool has its own finding shape: the scanner's (`hackmyagent`), the
 * rule engine's (`RuleFinding`, in this package), the Registry client's
 * (`ScanFinding`), and others. `CheckOutput.findings` is typed `unknown[]`
 * for that reason. This module is the shape they share once mapped:
 * `FindingV1`, the JSON Schema that describes it (`findingV1Schema`, also
 * shipped as `schemas/finding-v1.schema.json`), and one pure mapping
 * function per source shape.
 *
 * ## A check id is read together with its tool
 *
 * Check ids are not unique across tools. Some ids of the runtime patterns
 * are also ids of scanner checks, with a different meaning in each. A bare
 * `checkId` is therefore ambiguous, and `tool` is required beside it: the
 * pair (`tool`, `checkId`) names a check, `checkId` alone does not.
 *
 * ## What a mapping does and does not do
 *
 * A mapping copies what the source finding carries and adds nothing it
 * cannot read from it. No source shape carries the tool's name or version,
 * so the caller passes them. When the source has no check id, or no
 * severity among the five of `FindingSeverity`, the mapping returns
 * `undefined` and the caller decides what to do with that finding: no
 * severity is made up for it.
 *
 * Nothing here reads a file, prints, or makes a network request, and no
 * tool's output changes by this module existing: `buildCheckOutput` and
 * `checkJsonSchema` are as they were.
 */
import type { RuleFinding } from "./rule-engine.js";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

const CANONICAL_CLASSES = [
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
] as const;

/** The pattern each entry of `techniqueIds` matches, e.g. `T-3002` or `T-3002.001`. */
const TECHNIQUE_ID_PATTERN = "^T-[0-9]{4}(\\.[0-9]{3})?$";

/** How much a finding weighs, from `"critical"` down to `"info"`. */
export type FindingSeverity = (typeof SEVERITIES)[number];

/**
 * The ten classes a finding can be filed under: the nine kinds of unwanted
 * behaviour and `"benign"`.
 */
export type FindingCanonicalClass = (typeof CANONICAL_CLASSES)[number];

/**
 * A finding in the shared shape, version 1. `findingV1Schema` describes the
 * same shape for a consumer that validates JSON.
 */
export interface FindingV1 {
  /** The tool that made the finding, e.g. `hackmyagent`. Read `checkId` together with it. */
  tool: string;
  /** The version of that tool, e.g. `1.2.3`. */
  toolVersion: string;
  /** The id of the check within `tool`. Not unique across tools. */
  checkId: string;
  severity: FindingSeverity;
  /**
   * `true`: the check measured its subject and found it clean. `false`: it
   * found a defect. Absent: the source does not say.
   */
  passed?: boolean;
  /** The check's short name. */
  name?: string;
  /** The tool's own grouping of the check, e.g. `credentials`. */
  category?: string;
  /** The id family: the part of `checkId` before its closing number, e.g. `CRED` for `CRED-001`. */
  family?: string;
  canonicalClass?: FindingCanonicalClass;
  /** Technique ids, each `T-` and four digits, with `.` and three digits for a sub-technique. */
  techniqueIds?: string[];
  /** The file the finding is in, as the tool reported it. */
  file?: string;
  /** The line in `file`, counted from 1. */
  line?: number;
  /** What the check found, in one or a few sentences. */
  message?: string;
}

/**
 * JSON Schema (draft 2020-12) of `FindingV1`. The same object is shipped as
 * `schemas/finding-v1.schema.json` in the package; a test keeps the two
 * equal.
 */
export const findingV1Schema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://opena2a.org/schemas/finding-v1.schema.json",
  title: "Finding (version 1)",
  description:
    "One finding of an OpenA2A tool, in the shape the tools share. A check id is not unique across tools: read `checkId` together with `tool`.",
  type: "object",
  required: ["tool", "toolVersion", "checkId", "severity"],
  additionalProperties: false,
  properties: {
    tool: {
      description: "The tool that made the finding, e.g. `hackmyagent`.",
      type: "string",
      minLength: 1,
    },
    toolVersion: {
      description: "The version of that tool, e.g. `1.2.3`.",
      type: "string",
      minLength: 1,
    },
    checkId: {
      description:
        "The id of the check within `tool`. Two tools can use the same id for different checks, so the pair (`tool`, `checkId`) names a check and `checkId` alone does not.",
      type: "string",
      minLength: 1,
    },
    severity: {
      description: "How much the finding weighs.",
      enum: SEVERITIES,
    },
    passed: {
      description:
        "`true`: the check measured its subject and found it clean. `false`: it found a defect. Absent: the source does not say.",
      type: "boolean",
    },
    name: {
      description: "The check's short name.",
      type: "string",
    },
    category: {
      description: "The tool's own grouping of the check.",
      type: "string",
    },
    family: {
      description:
        "The id family: the part of `checkId` before its closing number, e.g. `CRED` for `CRED-001`.",
      type: "string",
      minLength: 1,
    },
    canonicalClass: {
      description:
        "The class the finding is filed under: one of nine kinds of unwanted behaviour, or `benign`.",
      enum: CANONICAL_CLASSES,
    },
    techniqueIds: {
      description:
        "Technique ids: `T-` and four digits, with `.` and three digits for a sub-technique, e.g. `T-3002` or `T-3002.001`.",
      type: "array",
      items: {
        type: "string",
        pattern: TECHNIQUE_ID_PATTERN,
      },
    },
    file: {
      description: "The file the finding is in, as the tool reported it.",
      type: "string",
      minLength: 1,
    },
    line: {
      description: "The line in `file`, counted from 1.",
      type: "integer",
      minimum: 1,
    },
    message: {
      description: "What the check found, in one or a few sentences.",
      type: "string",
    },
  },
} as const;

/** The tool a finding comes from. No source shape carries this, so a mapping takes it from the caller. */
export interface FindingProducer {
  /** The tool's name, e.g. `hackmyagent`. */
  tool: string;
  /** The tool's version, e.g. `1.2.3`. */
  toolVersion: string;
}

/**
 * What `findingFromScanner` reads of a scanner finding (`hackmyagent`'s
 * `SecurityFinding`). The scanner's finding has more fields; they are left
 * where they are.
 */
export interface ScannerFindingInput {
  checkId: string;
  name?: string;
  category?: string;
  /** Absent on a record of a check that measured nothing. */
  severity?: string;
  passed?: boolean;
  message?: string;
  file?: string;
  line?: number;
  attackClass?: string;
}

/**
 * What `findingFromRegistry` reads of a Registry client finding
 * (`ScanFinding` of `@opena2a/registry-client`).
 */
export interface RegistryFindingInput {
  checkId: string;
  name?: string;
  severity: string;
  passed?: boolean;
  message?: string;
  category?: string;
  attackClass?: string;
}

function severityOf(value: unknown): FindingSeverity | undefined {
  if (typeof value !== "string") return undefined;
  const wanted = value.trim().toLowerCase();
  return SEVERITIES.find((severity) => severity === wanted);
}

function canonicalClassOf(value: unknown): FindingCanonicalClass | undefined {
  return CANONICAL_CLASSES.find((canonicalClass) => canonicalClass === value);
}

/** `CRED` for `CRED-001`, `SEM-LLM` for `SEM-LLM-003`; undefined for an id with no closing number. */
function familyOf(checkId: string): string | undefined {
  const cut = checkId.lastIndexOf("-");
  if (cut < 1) return undefined;
  return /^[0-9]+$/.test(checkId.slice(cut + 1)) ? checkId.slice(0, cut) : undefined;
}

function nonEmpty(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

/** What a mapping read from its source, before it is laid out as a `FindingV1`. */
interface FindingParts {
  checkId: unknown;
  severity: unknown;
  passed?: unknown;
  name?: unknown;
  category?: unknown;
  attackClass?: unknown;
  file?: unknown;
  line?: unknown;
  message?: unknown;
}

/**
 * Lay the parts out as a `FindingV1`, keys in the order the schema lists
 * them. A part that is absent, or not of the type the schema asks for, gets
 * no key. Undefined when one of the four required values is missing.
 */
function assemble(producer: FindingProducer, parts: FindingParts): FindingV1 | undefined {
  const severity = severityOf(parts.severity);
  if (!nonEmpty(producer.tool) || !nonEmpty(producer.toolVersion)) return undefined;
  if (!nonEmpty(parts.checkId) || severity === undefined) return undefined;

  const finding: FindingV1 = {
    tool: producer.tool,
    toolVersion: producer.toolVersion,
    checkId: parts.checkId,
    severity,
  };
  if (typeof parts.passed === "boolean") finding.passed = parts.passed;
  if (typeof parts.name === "string") finding.name = parts.name;
  if (typeof parts.category === "string") finding.category = parts.category;
  const family = familyOf(parts.checkId);
  if (family !== undefined) finding.family = family;
  const canonicalClass = canonicalClassOf(parts.attackClass);
  if (canonicalClass !== undefined) finding.canonicalClass = canonicalClass;
  if (nonEmpty(parts.file)) finding.file = parts.file;
  if (typeof parts.line === "number" && Number.isInteger(parts.line) && parts.line >= 1) {
    finding.line = parts.line;
  }
  if (typeof parts.message === "string") finding.message = parts.message;
  return finding;
}

/**
 * Map a scanner finding to a `FindingV1`.
 *
 * `canonicalClass` is set only when the finding's `attackClass` is, as
 * written, one of the ten classes; the scanner's other class names are a
 * different vocabulary and are not translated. A record of a check that
 * measured nothing carries no severity, and maps to `undefined`.
 */
export function findingFromScanner(
  finding: ScannerFindingInput,
  producer: FindingProducer,
): FindingV1 | undefined {
  return assemble(producer, {
    checkId: finding.checkId,
    severity: finding.severity,
    passed: finding.passed,
    name: finding.name,
    category: finding.category,
    attackClass: finding.attackClass,
    file: finding.file,
    line: finding.line,
    message: finding.message,
  });
}

/**
 * Map a rule engine finding (`RuleFinding`) to a `FindingV1`.
 *
 * `ruleId` becomes `checkId` and `description` becomes `message`. A
 * `locator` that ends in `:<number>` is split into `file` and `line`; any
 * other non-empty locator is the `file`. The rule engine's finding does not
 * say whether a check passed, so `passed` stays absent.
 */
export function findingFromRuleEngine(
  finding: RuleFinding,
  producer: FindingProducer,
): FindingV1 | undefined {
  const locator = typeof finding.locator === "string" ? finding.locator : "";
  const cut = locator.lastIndexOf(":");
  const tail = cut > 0 ? locator.slice(cut + 1) : "";
  const anchored = /^[0-9]+$/.test(tail) && Number(tail) >= 1;
  return assemble(producer, {
    checkId: finding.ruleId,
    severity: finding.severity,
    file: anchored ? locator.slice(0, cut) : locator,
    line: anchored ? Number(tail) : undefined,
    message: finding.description,
  });
}

/**
 * Map a Registry client finding (`ScanFinding`) to a `FindingV1`.
 *
 * The Registry client types `severity` as any string: one of the five
 * severities is taken in any letter case, and anything else maps to
 * `undefined`. `canonicalClass` is set only when `attackClass` is, as
 * written, one of the ten classes.
 */
export function findingFromRegistry(
  finding: RegistryFindingInput,
  producer: FindingProducer,
): FindingV1 | undefined {
  return assemble(producer, {
    checkId: finding.checkId,
    severity: finding.severity,
    passed: finding.passed,
    name: finding.name,
    category: finding.category,
    attackClass: finding.attackClass,
    message: finding.message,
  });
}
