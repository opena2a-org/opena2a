# @opena2a/check-core

Data-shape and orchestration primitives for the `check` command across
OpenA2A CLIs. `hackmyagent` and `ai-trust` depend on it; the `opena2a` CLI
does not (its `check` runs `hackmyagent`).

One implementation of:
- input classification (npm / pypi / github / local / url, and unknown)
- download-error translation
- registry-status → meter-gate mapping
- canonical `CheckOutput` + `NotFoundOutput` JSON shape
- registry-first, scan-on-miss orchestrator (pluggable adapters)
- `PackageNarrative` wire types for the skill + mcp rich-context view
- secret-rotation lookup (drives the rotate-this-key guidance)
- deterministic rule engine for verdict reasoning + action gradient
- one finding shape, `FindingV1`, with its JSON Schema and mappings to it
  from three existing finding shapes

Rendering stays in [`@opena2a/cli-ui`](https://www.npmjs.com/package/@opena2a/cli-ui). This package is data only:
it prints nothing, reads no files, makes no network request of its own and
sets no exit code. The caller injects the registry and scan adapters and
decides what to print and which exit code to use.

## Why

`hackmyagent check --json` and `ai-trust check --json` emit the same
result. Before `hackmyagent` 0.18.3 their outputs disagreed on five
load-bearing fields (trustLevel, verdict, packageType, scanStatus, name).
This package is the single shared implementation both import, so the wire
shape cannot drift between them.

## Usage

```ts
import { checkPackage } from "@opena2a/check-core";
import { RegistryClient } from "@opena2a/registry-client";

const client = new RegistryClient({
  baseUrl: "https://api.oa2a.org",
  userAgent: "my-cli/1.2.3",
});

const res = await checkPackage({
  target: "@modelcontextprotocol/server-filesystem",
  mode: "scan-on-miss",
  registry: async (name, type) => {
    const { dependencies, ...trust } = await client.checkTrust(name, type);
    return trust;
  },
  scan: async () => ({ score: 100, maxScore: 100, findings: [] }),
});

console.log(JSON.stringify(res.output, null, 2));
if (res.kind === "not-found") process.exitCode = 1; // the caller's choice
```

The registry adapter leaves out `dependencies`: the registry client's
`dependencies.riskSummary` is a fixed-key object, which strict TypeScript
does not accept for the `Record<string, unknown>` that `TrustData`
declares there. `buildCheckOutput` does not emit `dependencies`, so nothing
is lost.

`checkPackage` runs these steps in order and returns at the first that
gives an answer:

1. It classifies `target` with `parseCheckInput` and asks the `registry`
   adapter about the normalized name (passing `type` through). A result
   with `found: true` returns `{ kind: "found" }` with `source: "registry"`.
   A registry adapter that throws counts as a miss.
2. With `mode: "registry-only"` a miss returns `{ kind: "not-found" }`,
   carrying the registry error's message as `error` when the adapter threw.
3. With `mode: "scan-on-miss"` and a `scan` adapter, it runs the scan. A
   scan result returns `{ kind: "found" }` with `source: "local-scan"`. A
   scan that throws returns `{ kind: "not-found" }` with the message as
   `error`, plus the `errorHint` and `suggestions` of
   `translateDownloadError` when it recognizes the message.
4. With `mode: "scan-on-miss"`, no `scan` adapter and a `skillFallback`
   adapter, a non-null skill result returns `{ kind: "found" }` with
   `type: "skill"` and `source: "skill"`. The skill fallback is not tried
   when a `scan` adapter is set.
5. Anything else returns `{ kind: "not-found" }`.

## Reference

### Functions

- `checkPackage(input: CheckInput): Promise<CheckPackageResult>` — the
  registry-first, scan-on-miss orchestrator above. hackmyagent keeps its own
  scan-first flow and calls `buildCheckOutput` directly; ai-trust uses this.
- `parseCheckInput(raw: string): ParsedCheckInput` — classifies a raw
  `check <target>` argument. Checked in this order: `http://` or `https://`
  → `url`; `./`, `../` or `/` → `local`; a `pip:` prefix → `pypi` (the prefix
  is stripped from `normalizedName`); `user/repo` without an `@` scope →
  `github` with `isGitShorthand: true`; an npm-shaped name → `npm` (with
  `isScoped` for `@scope/name`); anything else → `unknown`. It never throws
  and rejects nothing.
- `ecosystemToTargetType(eco: PackageEcosystem)` — maps an ecosystem to the
  `CheckOutput.type` value: `npm` → `"npm-package"`, `github` →
  `"github-repo"`, `pypi` → `"pypi-package"`, and `undefined` for `local`,
  `url` and `unknown`.
- `translateDownloadError(name: string, message: string): TranslatedError | undefined`
  — turns a downloader error into a not-found hint. A git-style name
  (`user/repo`, no `@`) whose message mentions `code 128` gets a hint and the
  scoped name as its suggestion; a message saying `not found on npm` or
  `not found on pypi` gets `{}` (render the default not-found block); any
  other message gets `undefined`.
- `mapScanStatusForMeter(status?: string): "completed" | "warnings" | undefined`
  — maps the registry's `scanStatus` onto the Security meter gate of
  `renderCheckBlock`: `completed`, `complete` and `passed` → `"completed"`;
  `warnings` and `warning` → `"warnings"`; anything else (absent, empty,
  `pending`, `not_applicable`, `failed`, `error`, unknown) → `undefined`,
  which suppresses the meter. Case and surrounding spaces are ignored.
- `buildCheckOutput(input: BuildCheckOutputInput): CheckOutput` — builds
  the canonical found result from a local scan, registry trust data, or
  both, in the fixed key order described under [Contract](#contract).
  `source` is `"local-scan"` when `scan` is given, else `"registry"`;
  registry fields are copied only when `registry.found` is true.
- `buildNotFoundOutput(input: BuildNotFoundInput): NotFoundOutput` — builds
  the canonical not-found result (`found: false`). Empty `suggestions` and
  `nextSteps` arrays are left out.
- `lookupSecretRotation(type: string): SecretRotationGuide` — the rotation
  guidance for a credential type, or the `unknown` row when the type is not
  in the table.
- `enrichSecretRotation(secret: HardcodedSecret): HardcodedSecret` — returns
  a copy of the secret with `rotationUrl`, `rotationCommand` and an empty
  `typeLabel` filled from the table. Values already set are kept.
- `runRuleEngine(input: RuleEngineInput): RuleEngineOutput` — the pure,
  deterministic rule engine: from the trust verdict, scan status, publisher
  signals, findings and detected secrets it produces the "why this tier"
  statements and the ordered next steps of the rich-context view. Same
  input, same output; no I/O.
- `findingFromScanner(finding: ScannerFindingInput, producer: FindingProducer): FindingV1 | undefined`
  — maps a scanner finding (`hackmyagent`'s `SecurityFinding`) to the
  shared shape. See [the finding schema](#finding-schema-version-1).
- `findingFromRuleEngine(finding: RuleFinding, producer: FindingProducer): FindingV1 | undefined`
  — maps a rule engine finding: `ruleId` becomes `checkId`, `description`
  becomes `message`, and a `locator` that ends in `:<number>` is split into
  `file` and `line`.
- `findingFromRegistry(finding: RegistryFindingInput, producer: FindingProducer): FindingV1 | undefined`
  — maps a Registry client finding (`ScanFinding`), taking one of the five
  severities in any letter case.

### Constants

- `CHECK_FIELD_GUIDE` — one `CheckFieldDoc` per key `buildCheckOutput` can
  emit, in emission order, saying where the field comes from and whether to
  gate CI on it. See [the score fields](#check---json-score-fields--which-one-do-i-gate-ci-on).
- `checkJsonSchema` — a draft-07 JSON Schema of the found result, built
  from `CHECK_FIELD_GUIDE`, for consumers that validate payloads.
- `SECRET_ROTATION_TABLE` — the static credential-type → `SecretRotationGuide`
  table behind `lookupSecretRotation`, with an `unknown` fallback row.
- `findingV1Schema` — the draft 2020-12 JSON Schema of `FindingV1`. The
  package ships the same object as `schemas/finding-v1.schema.json`.

### Types

Inputs and results of the `check` flow:

- `CheckInput` — the argument of `checkPackage`: `target`, `mode`
  (`"registry-only"` or `"scan-on-miss"`), an optional `type` forwarded to
  the registry, the `registry` adapter, and the optional `scan` and
  `skillFallback` adapters.
- `CheckPackageResult` — `{ kind: "found"; output: CheckOutput }` or
  `{ kind: "not-found"; output: NotFoundOutput }`.
- `CheckOutput` — the found result emitted by `check --json`.
- `NotFoundOutput` — the not-found result: `name`, `found: false`, and
  optional `error`, `errorHint`, `suggestions`, `nextSteps`, `ecosystem`.
- `BuildCheckOutputInput` — the argument of `buildCheckOutput`: `name`,
  `type`, optional `scan`, `registry` and `narrative`.
- `BuildNotFoundInput` — the argument of `buildNotFoundOutput`.
- `ParsedCheckInput` — what `parseCheckInput` returns: `raw`, `ecosystem`,
  `normalizedName`, `isGitShorthand`, `isScoped`.
- `PackageEcosystem` — `"npm" | "pypi" | "github" | "local" | "url" | "unknown"`.
- `PackageTarget` — the `CheckOutput.type` values:
  `"npm-package" | "github-repo" | "pypi-package" | "skill"`.
- `TranslatedError` — what `translateDownloadError` returns: optional
  `errorHint` and `suggestions`.
- `TrustData` — the registry answer the orchestrator reads, a structural
  subset of the registry client's trust answer (`found`, `name`,
  `trustScore`, `trustLevel`, `verdict`, and optional registry fields).
- `ScanResult` — a local-scan result: `score`, `maxScore`, `findings`, and
  optional `projectType`, `version`, `analystFindings`,
  `analystEscalations`, `coverageSweep`.
- `SkillResult` — what a skill fallback returns: at least a `name`.
- `RegistryAdapter` — `(target: string, type?: string) => Promise<TrustData>`.
- `ScanAdapter` — `(target: string) => Promise<ScanResult>`.
- `SkillAdapter` — `(target: string) => Promise<SkillResult | null>`.
- `CheckFieldDoc` — one entry of `CHECK_FIELD_GUIDE`: `source`,
  `description`, and optional `scale` and `gating`.
- `CheckFieldSource` — `"meta" | "local-scan" | "registry"`.

The rich-context narrative (skill + mcp view), as the registry stores it
and `renderCheckRichBlock` in `@opena2a/cli-ui` renders it:

- `PackageNarrative` — the whole narrative: `schemaVersion: 1`,
  `generatedAt`, `generatedFrom`, `summary`, `hardcodedSecrets`,
  `verdictReasoning`, `nextSteps`, and exactly one of `skill` or `mcp`.
- `ArtifactType` — the artifact types a narrative covers: `"skill" | "mcp"`.
- `SkillNarrative` — the skill part: activation phrases, behaviour,
  declared-vs-observed permissions, external services, persistence,
  observed tool calls, misuse narrative and threat-model questions.
- `McpNarrative` — the MCP server part: tools, path scope, network,
  persistence, auth, side effects and threat-model questions.
- `McpTool` — one tool of an MCP server: `name`, `signature`,
  `description`, `destructive`.
- `PermissionStatus` — one declared-vs-observed permission: `name`,
  `declared`, `used`, `status` and an optional `note`.
- `PermissionDeltaStatus` — `"used" | "unused" | "undeclared"`.
- `ToolCallCount` — a `tool` name and how many calls were observed (`count`).
- `HardcodedSecretsBlock` — the `detected` secrets and whether the scan
  covered the package (`scanCovered`).
- `HardcodedSecret` — one masked credential found in the package, with its
  file, severity, whether it ships in the artifact, and rotation guidance.
- `SecretSeverity` — `"critical" | "high" | "medium" | "low"`.
- `VerdictReasoningStatement` — one "why" line: `kind` (`"positive"`,
  `"gap"` or `"critical"`) and `text`.
- `NextStep` — one action: `weight` (`"primary"` or `"secondary"`),
  `label`, and an optional `command` or `url`.

Secret rotation and the rule engine:

- `SecretRotationGuide` — one row of `SECRET_ROTATION_TABLE`: `typeLabel`,
  and an optional `rotationUrl` and `rotationCommand`.
- `RuleEngineInput` — the argument of `runRuleEngine`: package name and
  versions, `artifactType`, `verdict`, `scanStatus`, `publisher`,
  `attestations`, community-scan counts, findings, detected secrets,
  whether the scan covered the package, the skill or mcp narrative, and
  the spelling suggestions to offer when the package was not found.
- `RuleEngineOutput` — what `runRuleEngine` returns: `verdictReasoning`,
  `nextSteps`, `enrichedSecrets` and `hardcodedSecretsBlock`.
- `TrustVerdict` — the rule engine's tier words:
  `"VERIFIED" | "LISTED" | "LISTED_UNSCANNED" | "BLOCKED" | "NOT_FOUND"`.
- `ScanStatus` — the rule engine's scan states:
  `"completed" | "pending" | "never" | "failed"`. These are not the
  registry's `scanStatus` values of the `check --json` output.
- `RuleArtifactType` — `"skill" | "mcp" | "npm" | "pypi" | "a2a"`.
- `RuleFinding` — one finding the rule engine reads: `ruleId`, `severity`
  (`"critical"`, `"high"`, `"medium"`, `"low"` or `"info"`), and an
  optional `description` and `locator`.
- `PublisherSignals` — `verified`, `hasNpmProvenance`,
  `hasMaintainerHistory`.
- `AttestationSummary` — the attestation the package carries, if any
  (`predicateType`).

The shared finding shape:

- `FindingV1` — one finding in the shape the tools share: `tool`,
  `toolVersion`, `checkId` and `severity`, and optionally `passed`, `name`,
  `category`, `family`, `canonicalClass`, `techniqueIds`, `file`, `line`
  and `message`.
- `FindingSeverity` — `"critical" | "high" | "medium" | "low" | "info"`.
- `FindingCanonicalClass` — the ten classes a finding can be filed under:
  `"exfiltration"`, `"injection"`, `"privilege_escalation"`,
  `"persistence"`, `"credential_abuse"`, `"lateral_movement"`,
  `"social_engineering"`, `"policy_violation"`, `"benign"` and
  `"steganography"`.
- `FindingProducer` — the `tool` and `toolVersion` a mapping writes into
  the finding. No source shape carries them, so the caller passes them.
- `ScannerFindingInput` — the fields `findingFromScanner` reads of a
  scanner finding: `checkId`, and optionally `name`, `category`,
  `severity`, `passed`, `message`, `file`, `line` and `attackClass`.
- `RegistryFindingInput` — the fields `findingFromRegistry` reads of a
  Registry client finding: `checkId`, `severity`, and optionally `name`,
  `passed`, `message`, `category` and `attackClass`.

### Helpers for CLIs that keep their own flow

```ts
import {
  buildCheckOutput,
  translateDownloadError,
  type TrustData,
} from "@opena2a/check-core";

declare const trustAnswer: TrustData;

const output = buildCheckOutput({
  name: "express",
  type: "npm-package",
  scan: { score: 100, maxScore: 100, findings: [] },
  registry: trustAnswer,
});

const hint = translateDownloadError("anthropic/code-review", "code 128");
// {
//   errorHint: 'Looks like a git-style name. npm packages use "@scope/name" — did you mean "@anthropic/code-review"?',
//   suggestions: ["@anthropic/code-review"],
// }
```

## Contract

The emission order of `buildCheckOutput` is load-bearing: the
`opena2a-parity` harness compares JSON byte-for-byte across CLIs. Do not
reorder fields without bumping to a new minor — consumers rely on stable
shape. The order is `name`, `type`, `source`, then the scan fields
(`projectType`, `score`, `maxScore`, `findings`, `version`), the registry
fields (`trustLevel`, `trustScore`, `verdict`, `scanStatus`, `packageType`,
`lastScannedAt`, `communityScans`, `cveCount`), `analystFindings`,
`analystEscalations`, `coverageSweep`, and last `narrative`.

### `check --json` score fields — which one do I gate CI on?

A found result can carry up to three score-shaped numbers on different
scales from two sources. They are **orthogonal, not contradictory**.
`CHECK_FIELD_GUIDE` and `checkJsonSchema` are the exported, machine-readable
documentation of this (one entry per field, with `source`, `scale`, and
`gating`); `src/check-json-schema.test.ts` keeps them consistent with the
emitter.

| Field(s) | Source | Scale | What it answers |
|----------|--------|-------|-----------------|
| `score` / `maxScore` / `findings` | local-scan | 0..100 | "Did my local static checks pass on this artifact?" |
| `trustLevel` | registry | 0..4 ordinal | "Does the registry trust this package?" (gate here) |
| `trustScore` | registry | 0..1 | continuous *input* to `trustLevel` — not a standalone gate |
| `verdict` | registry | string | the word label of `trustLevel` ("blocked".."verified") |
| `scanStatus` | registry | enum or null | the registry's *server-side* scan: `"passed"`, `"warnings"`, `"failed"`, `"not_applicable"`, or `null` (no Registry result) |

- `score: 100` means "the local scan found nothing" — **not** a registry
  trust verdict. A package the registry has no scan result for can still
  read `score: 100`, with `scanStatus: null`. That is not a contradiction:
  the local scan ran; the registry has no result.
- `trustLevel` (0..4: Blocked, Warning, Listed, Scanned, Verified) is
  derived by the registry from `trustScore` **plus hard gates** (critical
  findings, behavioral violations, SLSA level, signature, observation
  window). So a package can have a high `trustScore` and still a low
  `trustLevel`. **Gate on `trustLevel`, not a raw `trustScore` cutoff** —
  the cutoff would miss those hard gates. `verdict` is the same signal as
  `trustLevel`, in words.
- Never compare a 0..100 `score` against a 0..1 `trustScore`.

```ts
import { CHECK_FIELD_GUIDE, checkJsonSchema } from "@opena2a/check-core";
CHECK_FIELD_GUIDE.score.gating;      // 'Gate on this for "did my local static checks pass". ...'
CHECK_FIELD_GUIDE.trustLevel.source; // "registry"
checkJsonSchema.required;            // ["name", "source"]
```

### `--nanomind` fields (advisory, never gate)

When a CLI runs `check`/`secure` with `--nanomind`, the NanoMind analyst
coverage sweep can layer extra keys onto the found result. They are
**advisory only** — never part of `score`, `findings`, or the exit code.

| Field | Source | What it carries |
|-------|--------|-----------------|
| `analystFindings` | local-scan | NanoMind analyst annotations layered on the local scan. |
| `analystEscalations` | local-scan | Abstention-gated escalations from the sweep. Each names a file the structural scan did **not** flag but the analyst routed to attack/abstain, for human review. Present only when `--nanomind` ran and the sweep escalated something. |
| `coverageSweep` | local-scan | Sweep accounting (`candidates`, `swept`, `skipped`, `nullVerdicts`, `policy`) so a capped or daemon-degraded sweep is never silently partial. Present only when `--nanomind` ran. |
| `narrative` | meta | Optional rich-context narrative (skill + mcp v1). Always emitted last so byte-equality holds when absent. |

Do **not** gate CI on `analystEscalations` — it is a human-review channel,
not a verdict. The authoritative per-field guidance is exported in
`CHECK_FIELD_GUIDE`.

**1.0.0 (deferred breaking change):** the flat object
namespaces the two layers — `{ localScan: { score, maxScore, findings },
registry: { trustScore, trustLevel, verdict, scanStatus } }`. Whether to keep
both `verdict` and `trustLevel` is a separate 1.0.0 decision. Until then the
wire shape is frozen for the parity contract and `CHECK_FIELD_GUIDE` is the
contract.

### Finding schema, version 1

Each tool has its own finding shape, and `CheckOutput.findings` is typed
`unknown[]`. `FindingV1` is the one shape they share once mapped, and
`findingV1Schema` is its JSON Schema (draft 2020-12, `$id`
`https://opena2a.org/schemas/finding-v1.schema.json`). The same schema is
in the package as the file `schemas/finding-v1.schema.json`, for a consumer
that does not run JavaScript.

| Key | Required | Value |
| --- | --- | --- |
| `tool` | yes | The tool that made the finding, e.g. `hackmyagent`. |
| `toolVersion` | yes | The version of that tool. |
| `checkId` | yes | The id of the check within `tool`. |
| `severity` | yes | `critical`, `high`, `medium`, `low` or `info`. |
| `passed` | no | `true`: measured and clean. `false`: a defect. Absent: the source does not say. |
| `name` | no | The check's short name. |
| `category` | no | The tool's own grouping of the check. |
| `family` | no | The part of `checkId` before its closing number: `CRED` for `CRED-001`. |
| `canonicalClass` | no | One of the ten classes of `FindingCanonicalClass`. |
| `techniqueIds` | no | A list of ids, each matching `^T-[0-9]{4}(\.[0-9]{3})?$`: `T-3002`, `T-3002.001`. |
| `file` | no | The file the finding is in, as the tool reported it. |
| `line` | no | The line in `file`, counted from 1. |
| `message` | no | What the check found. |

The schema names every key: a finding with any other key does not validate.

**Read `checkId` together with `tool`.** Check ids are not unique across
tools: some ids of the runtime patterns are also ids of scanner checks, with
a different meaning in each. The pair (`tool`, `checkId`) names a check;
`checkId` alone does not.

A mapping copies what the source finding carries and adds nothing it cannot
read from it:

```ts
import {
  findingFromRegistry,
  findingFromRuleEngine,
  findingFromScanner,
  type FindingV1,
  type RuleFinding,
} from "@opena2a/check-core";
import type { ScanFinding } from "@opena2a/registry-client";

const fromScanner = findingFromScanner(
  {
    checkId: "CRED-001",
    name: "Hardcoded API key",
    category: "credentials",
    severity: "critical",
    passed: false,
    message: "An API key is written in config/settings.json.",
    file: "config/settings.json",
    line: 14,
  },
  { tool: "hackmyagent", toolVersion: "0.33.0" },
);
// {
//   tool: "hackmyagent", toolVersion: "0.33.0", checkId: "CRED-001",
//   severity: "critical", passed: false, name: "Hardcoded API key",
//   category: "credentials", family: "CRED",
//   file: "config/settings.json", line: 14,
//   message: "An API key is written in config/settings.json.",
// }

const ruleFinding: RuleFinding = {
  ruleId: "NEMO-009",
  severity: "high",
  locator: "policies/sandbox.yaml:7",
};
const fromRuleEngine = findingFromRuleEngine(ruleFinding, { tool: "ai-trust", toolVersion: "0.2.23" });
// { ..., checkId: "NEMO-009", severity: "high", family: "NEMO",
//   file: "policies/sandbox.yaml", line: 7 }

declare const submitted: ScanFinding;
const fromRegistry = findingFromRegistry(submitted, { tool: "hackmyagent", toolVersion: "0.33.0" });

const findings: FindingV1[] = [fromScanner, fromRuleEngine, fromRegistry].filter(
  (finding) => finding !== undefined,
);
```

A mapping returns `undefined`, and makes up no value, when the source has no
check id or no severity among the five. A scanner record of a check that
measured nothing carries no severity, so it maps to `undefined`.
`canonicalClass` is set only when the source's `attackClass` is, as written,
one of the ten classes; the scanner's other class names are a different
vocabulary and are not translated. No mapping sets `techniqueIds`: none of
the three source shapes carries them.

Nothing in the `check` flow uses the schema yet: `buildCheckOutput`,
`checkJsonSchema` and every tool's output are as they were.

## License

Apache-2.0 — see [LICENSE](LICENSE).
