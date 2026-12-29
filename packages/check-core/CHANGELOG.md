# Changelog

All notable changes to `@opena2a/check-core`.

## 0.4.0 — 2026-12-28

### Added
- `FindingV1` and `findingV1Schema`: one finding shape for the tools to
  share, and its JSON Schema (draft 2020-12, `$id`
  `https://opena2a.org/schemas/finding-v1.schema.json`). Required: `tool`,
  `toolVersion`, `checkId`, `severity`. Optional: `passed`, `name`,
  `category`, `family`, `canonicalClass` (one of ten classes),
  `techniqueIds` (each `T-` and four digits, with `.` and three digits for
  a sub-technique), `file`, `line`, `message`. `tool` is required because a
  check id is not unique across tools.
- `schemas/finding-v1.schema.json`: the same schema as a file in the
  package.
- `findingFromScanner`, `findingFromRuleEngine`, `findingFromRegistry`:
  pure mappings to `FindingV1` from the scanner's finding, the rule
  engine's `RuleFinding` and the Registry client's `ScanFinding`. Each
  returns `undefined` when the source has no check id or no severity among
  `critical`, `high`, `medium`, `low` and `info`.
- No tool's output changes: `buildCheckOutput`, its key order and
  `checkJsonSchema` are as they were.

### Changed
- The `check --json` field guide, its JSON Schema and the axis note
  describe `scanStatus` with one line per value the Registry serves
  (`"passed"`, `"warnings"`, `"failed"`, `"not_applicable"`) and one for
  `null`, meaning no Registry result, and no longer present `pending` or
  `completed` as served values. The README and the `CheckOutput` doc
  comment give `scanStatus: null` next to `score: 100` as the example,
  where they gave `"pending"`.

## 0.3.0 — 2026-06-10

Carries the --nanomind advisory escalation channel through `check --json`
(Phase A P1 analyst-wiring follow-up). Producers running `check
<npm|pypi|github> --nanomind --json` previously computed
`analystEscalations`/`coverageSweep` and then dropped them at
`buildCheckOutput`.

### Added
- `ScanResult.analystEscalations?` / `ScanResult.coverageSweep?` —
  optional advisory fields from the abstention-gated analyst coverage
  sweep. Escalate-only channel: never part of score, findings, or exit
  code.
- `CheckOutput.analystEscalations?` / `CheckOutput.coverageSweep?` —
  emitted after `analystFindings` (escalations only when non-empty;
  sweep accounting whenever the sweep ran), before `narrative`.
- `CHECK_FIELD_GUIDE` + JSON Schema entries for both fields, with
  explicit do-not-gate-CI guidance on `analystEscalations`.

### Parity
- Byte-equality contract unaffected: parity fixtures never pass
  `--nanomind`, so the new keys are absent there.

## 0.2.0 — 2026-04-27

Adds the rich-context narrative wire types, the static secret-rotation
lookup table, and the deterministic rule engine for verdict reasoning +
action gradient. Drives the `check` skill+mcp v1 view rendered by
`renderCheckRichBlock` in `@opena2a/cli-ui` 0.4.0.

### Added
- `PackageNarrative` + `SkillNarrative` + `McpNarrative` + supporting
  types (`HardcodedSecret`, `HardcodedSecretsBlock`, `McpTool`,
  `PermissionStatus`, `ToolCallCount`, `VerdictReasoningStatement`,
  `NextStep`, `ArtifactType`, `SecretSeverity`,
  `PermissionDeltaStatus`). Mirrors the `package_narratives` row stored
  by the OpenA2A Registry.
- `SECRET_ROTATION_TABLE` + `lookupSecretRotation(type)` +
  `enrichSecretRotation(secret)` — credential-type → rotation
  URL/command lookup. Covers the baseline types (anthropic, openai, aws,
  github, generic_bearer, private_key, database_url) plus three
  high-frequency types from HMA's existing corpus (slack_bot_token,
  gcp_service_account_key, stripe_secret_key) and the unknown fallback.
- `runRuleEngine(input)` — pure, deterministic
  `(RuleEngineInput) -> { verdictReasoning, nextSteps,
  enrichedSecrets, hardcodedSecretsBlock }`. Verdict reasoning rules
  emit positive / gap / critical statements per tier. Action-gradient
  rules branch on verdict × scanStatus × artifactType. No NanoMind, no I/O — same input always produces the
  same output.
- `CheckOutput.narrative?: PackageNarrative` — optional rich-context
  payload, emitted as the LAST key by `buildCheckOutput` so existing
  byte-equality parity holds when narrative is absent.

### Unblocks
- Deterministic verdict reasoning, action gradient and hardcoded-secrets
  block output.
- cli-ui 0.4.0 rendering: consumes `runRuleEngine` output
  via `PackageNarrative.verdictReasoning` + `nextSteps`.
- HMA semantic-compiler emission: uses the wire types to
  build the `PackageNarrative` payload that `secure --publish` sends to
  the registry.

### Deferred to v2
- Rich-context rendering for npm/PyPI/A2A artifacts (graceful-degrade
  footer in v1).
- Per-package threat-model questions (static templates in cli-ui 0.4.0
  for v1).

## 0.1.0 — 2026-04-24

Initial release. Extracted from `hackmyagent/src/check-render.ts` and
`ai-trust/src/output/formatter.ts` to provide one implementation of the
`check` flow's data layer across OpenA2A CLIs.

### Added
- `parseCheckInput(raw)` — ecosystem classifier (npm / pypi / github / local / url).
- `translateDownloadError(name, message)` — `code 128` + not-found hint builder.
- `mapScanStatusForMeter(status)` — maps registry scanStatus to the cli-ui meter gate.
- `buildCheckOutput(input)` — canonical `CheckOutput` JSON shape. Emission order matches hackmyagent@0.18.3 for byte-equality parity.
- `buildNotFoundOutput(input)` — canonical `NotFoundOutput` JSON shape.
- `checkPackage(input)` — registry-first, scan-on-miss orchestrator with pluggable `registry` / `scan` / `skillFallback` adapters.
- Types: `CheckInput`, `CheckOutput`, `NotFoundOutput`, `ScanResult`, `SkillResult`, `TrustData`, `ParsedCheckInput`, `ScanAdapter`, `SkillAdapter`, `RegistryAdapter`, `TranslatedError`.

### Unblocks
- The not-found shape, git exit code leak and skill fallback fixes in the three CLIs.
- The third milestone of the CLI consolidation.
