# @opena2a/cli-ui

Shared terminal UI primitives for OpenA2A CLIs (`ai-trust`, `hackmyagent`, `opena2a`).

One place to update score meters, dividers, trust level legends, and verdict colors so the three CLIs stay visually consistent.

## What's in the box

- `scoreMeter(value, max?)` — full-width colored bar: `━━━━━━━━━━━━━━━━━━━━ 87/100`
- `miniMeter(value, max?)` — compact 8-cell bar for table cells
- `divider(label?)` — section divider, optionally labeled
- `verdictColor(verdict)` / `normalizeVerdict(verdict)` — collapse registry verdict variants and get a chalk color
- `trustLevelLabel(0-4)` / `trustLevelColor(0-4)` / `trustLevelLegend(current)` — render the 5-level trust ladder
- `formatScanAge(timestamp)` — "3 days ago" or "120 days ago (stale)"
- `renderObservationsBlock(input)` — Surfaces / Checks / Categories / Verdict block for scan output (0.2.0)
- `renderCheckBlock(input)` — canonical `check <pkg>` block: header, verdict, trust level, meter (gated on scanStatus), optional publisher / permissions / revocation (listed by a named source only) / community scans / last-scan rows (0.3.0)
- `renderNotFoundBlock(input)` — "package not found" block with did-you-mean suggestions, optional error hint, optional skill-fallback CTA (0.3.0)
- `renderNextSteps(input)` — Next-Steps CTAs with primary/default bullet styling (0.3.0)

## Usage

```ts
import { scoreMeter, divider, trustLevelLegend, verdictColor } from "@opena2a/cli-ui";

console.log(`  Trust     ${scoreMeter(87)}`);
console.log(divider("Findings"));
console.log(`  ${trustLevelLegend(3)}`);
```

## Terminal grammar (0.6.0)

Seven grammar exports render the shared front-door language every OpenA2A CLI speaks (verdict line first, path-up score, bounded next steps):

- `renderVerdict({ verdict, summary })` — the verdict line, always printed first: one line, no leading blank. Takes the registry verdicts and a check's own `pass` / `fail` / `unverified` verdict (`✔ PASS`, `✖ FAIL`, `? UNVERIFIED`).
- `renderScore({ score, pathTo100 })` — `72/100 -> 100 by <cmd>` plus a meter; only ever the path up, never a delta (`-5`) or a letter grade (`B+`).
- `renderFinding(finding)` — severity, title, `file:line`, one sentence of why, a `Verify:` command, a `Fix:` command, at most one URL.
- `renderNextSteps(commands)` — one to three runnable commands (throws `RangeError` outside that range), first one primary. This is the grammar's command-list variant — see the import note below.
- `renderProgress(input, sink)` — writes only to the caller-supplied stderr sink and scrubs the home directory to `~` before anything is emitted.
- `renderError({ what, unchanged, next })` — what happened, what was not changed, and the one command to run next.
- `envelope(input)` — builds the one `--json` object every front door prints: exactly `schemaVersion`, `tool`, `version`, `verdict`, `score`, `findings[]`, `nextSteps[]` (1-3 commands), `exitCode`, camelCase, no other top-level key.

All of these except `renderNextSteps` are imported from the package barrel:

```ts
import { renderVerdict, envelope } from "@opena2a/cli-ui";

console.log(renderVerdict({ verdict: "warning", summary: "2 findings need review" }));
// ⚠ WARNING — 2 findings need review

const json = envelope({
  tool: "hackmyagent",
  version: "1.4.2",
  verdict: "warning",
  score: 72,
  nextSteps: ["hackmyagent secure --fix"],
  exitCode: 1,
});
console.log(JSON.stringify(json));
```

### Importing the grammar's `renderNextSteps`

The barrel keeps the existing 0.3.0 `renderNextSteps` (CTA objects) binding, so `import { renderNextSteps } from "@opena2a/cli-ui"` stays the CTA variant. The grammar's command-list variant is imported from the built module directly:

```ts
import { renderNextSteps } from "@opena2a/cli-ui/dist/grammar.js";

console.log(renderNextSteps(["hackmyagent secure --fix", "hackmyagent report"]));
```

### Conformance

`frontDoorConformance(target)` spawns a built CLI front door with a fresh temporary `HOME`, `NO_COLOR=1` and stdin closed, and reports pass/fail with the observed value for the five front-door properties: verdict line first; `--json` envelope parity with the human view; process exit code equals `envelope.exitCode`; zero ANSI bytes under `NO_COLOR` + non-TTY; every cited `nextSteps` / `Verify:` / `Fix:` command parses against the binary's own `--help`. Consumers adopt it as a `cli-grammar-conformance.test.ts` run against their built front door:

```ts
import { frontDoorConformance } from "@opena2a/cli-ui";
import { expect, test } from "vitest";

test("front door speaks the CLI grammar", async () => {
  const result = await frontDoorConformance({
    bin: "./dist/cli.js",
    args: ["check", "left-pad"],
  });
  const failed = result.properties.filter((p) => !p.pass);
  expect(failed, JSON.stringify(failed, null, 2)).toEqual([]);
});
```

## Color rules

- Score / meter: green ≥ 70, yellow ≥ 40, red below.
- Trust level: green (3, 4), yellow (1, 2), red (0).
- Verdict: safe → green, warning → yellow, blocked → red, listed → cyan.
- Check verdict: pass → green (as safe), fail → red (as blocked), unverified → yellow `?`. The printed word carries the meaning with color off.

## Reference

Every name `@opena2a/cli-ui` exports, grouped by topic, with what a function takes and returns as its signature declares it. A `?` marks an optional parameter or field. The `renderNextSteps` listed here is the one the package barrel exports; the grammar's command-list variant is described under [Importing the grammar's `renderNextSteps`](#importing-the-grammars-rendernextsteps).

### Meters and divider

- `scoreMeter(value: number, max?: number): string` — The full-width score meter. Takes a score and an optional maximum, both numbers, and returns a string.
- `miniMeter(value: number, max?: number): string` — The compact meter. Takes a score and an optional maximum, both numbers, and returns a string.
- `divider(label?: string): string` — The section divider. Takes an optional label and returns a string.

### Verdict words and colors

- `normalizeVerdict(verdict: string): string` — The verdict word normalizer. Takes a verdict string and returns a string.
- `verdictColor(verdict: string): (text: string) => string` — The color lookup for a verdict. Takes a verdict string and returns a function from string to string.
- `Verdict` — The type of a registry verdict word. Values: `"safe" | "warning" | "blocked" | "listed"`.
- `CheckVerdict` — The type of a check's own verdict word. Values: `"pass" | "fail" | "unverified"`.

### Trust levels and scores

- `trustLevelLabel(level: number): string` — The name lookup for a trust level. Takes a level as a number and returns a string.
- `trustLevelColor(level: number): ChalkInstance` — The color lookup for a trust level. Takes a level as a number and returns a chalk color.
- `trustLevelLegend(currentLevel: number): string` — The trust ladder. Takes the current level as a number and returns a string.
- `scoreColor(value: number): (text: string) => string` — The color lookup for a score. Takes a score as a number and returns a function from string to string.
- `TrustLevel` — The type of a trust level. Values: `0 | 1 | 2 | 3 | 4`.

### Scan age and scan-result texts

- `formatScanAge(lastScannedAt?: string): string | null` — The age text of a scan. Takes an optional timestamp string and returns a string or `null`.
- `NO_SCAN_RESULT_TEXT: "not scanned, no score"` — The text for a version with no scan result, a string constant.
- `NO_SCAN_RESULT_SHORT_TEXT: "not scanned"` — The short text for a version with no scan result, a string constant.

### Observations block

- `renderObservationsBlock(input: ObservationsInput): RenderedObservations` — The observations block renderer. Takes one `ObservationsInput` and returns one `RenderedObservations`.
- `buildCategorySummaries(findings: CategorizableFinding[]): CategorySummary[]` — The category summary builder. Takes an array of `CategorizableFinding` and returns an array of `CategorySummary`.
- `buildVerdict(severity: { critical: number; high: number; medium: number; low: number }, surface: SurfaceSummary, findings?: VerdictFinding[], compositeScore?: number): { status: VerdictStatus; message: string }` — The scan verdict builder. Takes the four severity counts, a `SurfaceSummary`, an optional array of `VerdictFinding` and an optional composite score, and returns a status with its message.
- `classifyCategory(finding: CategorizableFinding): string | null` — The category lookup for one finding. Takes a `CategorizableFinding` and returns a category label or `null`.
- `ALL_CATEGORY_LABELS: string[]` — The category labels, an array of strings.
- `ObservationsInput` — What `renderObservationsBlock` takes. Fields: `surfaces`, `checks`, `categories`, `verdict`, `artifacts?`, `verbose?`, `width?`.
- `RenderedObservations` — What `renderObservationsBlock` returns. Fields: `lines`, `artifactLines`, `verdict`.
- `SurfaceSummary` — The `surfaces` of an `ObservationsInput`, and the second argument of `buildVerdict`. Fields: `kind`, `filesScanned?`, `artifactsCompiled?`, `detected?`, `remote?`.
- `ChecksSummary` — The `checks` of an `ObservationsInput`. Fields: `staticCount`, `semanticCount`, `skipped?`.
- `CategorySummary` — One of the `categories` of an `ObservationsInput`, and what `buildCategorySummaries` returns an array of. Fields: `name`, `counts`, `clear`.
- `ArtifactLine` — One of the `artifacts` of an `ObservationsInput`. Fields: `path`, `type`, `intent`, `capabilityLabels`, `constraintCount`, `weakConstraintCount`.
- `CategorizableFinding` — A finding as `classifyCategory` and `buildCategorySummaries` take it. Fields: `checkId?`, `name?`, `category?`, `passed`, `severity`.
- `VerdictFinding` — A finding as `buildVerdict` takes it. Fields: `severity`, `name?`, `checkId?`, `file?`, `line?`, `remediation?`.
- `VerdictStatus` — The type of the `status` that `buildVerdict` returns. Values: `"safe" | "needs-fix" | "unsafe" | "unknown"`.
- `RenderedLine` — A line of text with its tone. Fields: `text`, `tone`.

### Analyst findings

- `isRenderableAnalystFinding(af: AnalystFindingLike): boolean` — The renderability test for an analyst finding. Takes an `AnalystFindingLike` and returns a boolean.
- `formatAnalystDescription(raw: string, opts?: { verbose: boolean; maxLen?: number }): FormattedDescription` — The description formatter. Takes the raw text and optional options (`verbose`, and an optional `maxLen`) and returns a `FormattedDescription`.
- `capAnalystThreatLevel(rawLevel: string | undefined, confidence: number): { level: string; capped: boolean }` — The threat level cap. Takes a level (a string or `undefined`) and a confidence number, and returns the level with a `capped` boolean.
- `formatAnalystConfidence(confidence: number): { label: string; numeric: boolean }` — The confidence formatter. Takes a confidence number and returns a label with a `numeric` boolean.
- `LOW_CONFIDENCE_CAP: 0.8` — The low-confidence cap, a number constant.
- `AnalystFindingLike` — A finding as `isRenderableAnalystFinding` takes it. Fields: `confidence`, `taskType`, `result`.
- `FormattedDescription` — What `formatAnalystDescription` returns. Fields: `text`, `truncated`.

### Check block

- `renderCheckBlock(input: CheckBlockInput): RenderedCheck` — The check block renderer. Takes one `CheckBlockInput` and returns one `RenderedCheck`.
- `CheckBlockInput` — What `renderCheckBlock` takes. Fields: `name`, `packageType?`, `version?`, `trustLevel`, `trustScore`, `verdict`, `scanStatus?`, `communityScans?`, `yourScanAt?`, `lastScannedAt?`, `publisher?`, `permissions?`, `revocation?`.
- `RenderedCheck` — What `renderCheckBlock` returns. Fields: `header`, `verdict`, `lines`, `meterShown`.
- `CheckBlockLine` — One of the `lines` of a `RenderedCheck`. Fields: `label`, `value`, `tone`.
- `CheckTone` — The type of the `tone` of a `CheckBlockLine`. Values: `"default" | "good" | "warning" | "critical" | "dim"`.
- `CheckRevocation` — The type of the `revocation` of a `CheckBlockInput`. Values: `{ state: "listed"; source: string; listedAt: string } | { state: "not-listed"; source: string } | { state: "not-checked"; reason?: string }`.

### Not-found block

- `renderNotFoundBlock(input: NotFoundBlockInput): RenderedNotFound` — The not-found block renderer. Takes one `NotFoundBlockInput` and returns one `RenderedNotFound`.
- `NotFoundBlockInput` — What `renderNotFoundBlock` takes. Fields: `pkg`, `ecosystem?`, `suggestions?`, `skillFallback?`, `errorHint?`.
- `RenderedNotFound` — What `renderNotFoundBlock` returns. Fields: `header`, `lines`.
- `NotFoundBlockLine` — One of the `lines` of a `RenderedNotFound`. Fields: `label?`, `value`, `tone`.
- `NotFoundTone` — The type of the `tone` of a `NotFoundBlockLine`. Values: `"default" | "warning" | "critical" | "dim" | "good"`.

### Next-steps block

- `renderNextSteps(input: NextStepsInput): RenderedNextSteps` — The next-steps block renderer. Takes one `NextStepsInput` and returns one `RenderedNextSteps`.
- `NextStepsInput` — What `renderNextSteps` takes. Fields: `ctas`.
- `RenderedNextSteps` — What `renderNextSteps` returns. Fields: `lines`.
- `NextStepsCta` — One of the `ctas` of a `NextStepsInput`. Fields: `label`, `command`, `primary?`.
- `NextStepsLine` — One of the `lines` of a `RenderedNextSteps`. Fields: `bullet`, `label`, `command`, `tone`.
- `NextStepsTone` — The type of the `tone` of a `NextStepsLine`. Values: `"default" | "good" | "dim"`.

### Version line and telemetry command

- `versionLine(input: VersionLineInput): string` — The version output as one text. Takes one `VersionLineInput` and returns a string.
- `versionLineParts(input: VersionLineInput): { stdout: string; stderr: string | null }` — The version output in two parts. Takes one `VersionLineInput` and returns an object with a `stdout` string and a `stderr` string or `null`.
- `runTelemetryCommand(action: TelemetryAction, input: TelemetryCommandInput): string` — The runner of the `telemetry` subcommand. Takes a `TelemetryAction` and one `TelemetryCommandInput`, and returns a string.
- `VersionLineInput` — What `versionLine` and `versionLineParts` take. Fields: `tool`, `version`, `telemetry?`.
- `TelemetryStatusLike` — The type of the `telemetry` of a `VersionLineInput`. Fields: `enabled`, `policyURL`, `suppressedBy?`.
- `TelemetryAction` — The first argument of `runTelemetryCommand`. Values: `"on" | "off" | "status" | "--help" | "-h" | undefined`.
- `TelemetryCommandInput` — The second argument of `runTelemetryCommand`. Fields: `tool`, `getStatus`, `setOptOut`, `getContributorToken?`.

### Sharing consent text

- `contributionConsentLines(options?: ContributionConsentOptions): string[]` — The text that asks whether scan results may be shared with the OpenA2A Registry, as lines of at most 76 characters; it is built here, and opena2a-cli prints it from its next change. Takes one optional `ContributionConsentOptions` and returns an array of strings; throws when a key it is given has no phrase.
- `contributionConsentText(options?: ContributionConsentOptions): string` — The same text as one string. Takes one optional `ContributionConsentOptions` and returns a string.
- `describeContributionChoice(choice: boolean | undefined): string` — The saved sharing choice in words. Takes `true`, `false` or `undefined` for no saved choice, and returns a string.
- `contributionChoiceLine(input: ContributionChoiceLineInput): string` — The help footer line for the saved sharing choice; it is built here, and opena2a-cli prints it from its next change. Takes one `ContributionChoiceLineInput` and returns a string.
- `CONTRIBUTION_KEY_PHRASES: readonly KeyPhrase[]` — One phrase for every key of the contribution format, an array of `KeyPhrase` pairs.
- `PUBLISHED_SCAN_KEY_PHRASES: readonly KeyPhrase[]` — One phrase for every key of a published scan, an array of `KeyPhrase` pairs.
- `PUBLISHING_COMMANDS: readonly string[]` — The opena2a-cli commands that publish a scan, as the text names them, an array of strings.
- `DIRECTORY_SCAN_COMMANDS: readonly string[]` — The opena2a-cli commands that scan a directory, as the text names them, an array of strings. They publish no scan; the scanner they start adds one event to a batch.
- `CONTRIBUTION_TOOLS: readonly string[]` — The tools the one saved choice covers, an array of strings.
- `KeyPhrase` — One key of a format and the phrase the text uses for it. Values: `readonly [key: string, phrase: string]`.
- `ContributionConsentOptions` — What `contributionConsentLines` and `contributionConsentText` take. Fields: `wireKeys?`, `command?`.
- `ContributionChoiceLineInput` — What `contributionChoiceLine` takes. Fields: `choice`, `command?`, `oneScan?`.

### Rich check block

- `renderCheckRichBlock(input: CheckRichBlockInput): RenderedRichBlock` — The check block renderer for a skill or an MCP server. Takes one `CheckRichBlockInput` and returns one `RenderedRichBlock`.
- `CheckRichBlockInput` — What `renderCheckRichBlock` takes. Fields: `name`, `artifactType`, `header`, `hardcodedSecrets`, `latestVersion?`, `skill?`, `mcp?`, `findings`, `verdictReasoning`, `nextSteps`, `alternatives?`, `reportTool?`.
- `RenderedRichBlock` — What `renderCheckRichBlock` returns. Fields: `header`, `sections`.
- `RichArtifactType` — The type of the `artifactType` of a `CheckRichBlockInput`. Values: `"skill" | "mcp"`.
- `RichBlockHeaderSignals` — The `header` of a `CheckRichBlockInput`. Fields: `trustVerdict`, `trustScore?`, `lastScanAge?`, `latestVersionLabel?`, `publisher?`, `license?`, `maintainerCount?`, `downloads?`, `communityScans?`, `findingsCount?`.
- `RichObservationFinding` — One of the `findings` of a `CheckRichBlockInput`. Fields: `severity`, `ruleId`, `locator`, `description`, `fix?`.
- `RichAlternativeSuggestion` — One of the `alternatives` of a `CheckRichBlockInput`. Fields: `name`, `tier`, `score?`.
- `RichBlockMetaLine` — One of the `metaLines` in the header of a `RenderedRichBlock`. Fields: `text`, `tone`.
- `RichBlockSection` — One of the `sections` of a `RenderedRichBlock`. Fields: `divider`, `dividerTone`, `lines`.
- `RichBlockSectionLine` — One of the `lines` of a `RichBlockSection`. Fields: `text`, `tone`, `indent`.
- `RichBlockTone` — The type of the `tone` of a `RichBlockMetaLine` and of a `RichBlockSectionLine`. Values: `"default" | "good" | "warning" | "critical" | "dim"`.

### Hardcoded-secrets block

- `renderHardcodedSecretsBlock(input: SecretsBlockInput): RenderedSecretsBlock` — The hardcoded-secrets block renderer. Takes one `SecretsBlockInput` and returns one `RenderedSecretsBlock`.
- `SecretsBlockInput` — What `renderHardcodedSecretsBlock` takes. Fields: `detected`, `scanCovered`, `latestVersion?`, `packageName?`, `reportTool?`.
- `RenderedSecretsBlock` — What `renderHardcodedSecretsBlock` returns. Fields: `headerTone`, `lines`.
- `SecretLike` — One of the `detected` secrets of a `SecretsBlockInput`. Fields: `type`, `typeLabel`, `file`, `line?`, `maskedValue`, `shownChars`, `totalChars`, `shipsInArtifact`, `severity`, `rotationUrl?`, `rotationCommand?`.
- `SecretsBlockLine` — One of the `lines` of a `RenderedSecretsBlock`. Fields: `indent`, `text`, `tone`.
- `SecretsTone` — The type of the `tone` of a `SecretsBlockLine`. Values: `"default" | "good" | "warning" | "critical" | "dim"`.

### Skill narrative block

- `renderSkillNarrativeBlock(narrative: SkillNarrativeLike): RenderedSkillNarrative` — The skill description renderer. Takes one `SkillNarrativeLike` and returns one `RenderedSkillNarrative`.
- `renderSkillMisuseNarrative(narrative: SkillNarrativeLike): RenderedMisuseNarrative | null` — The skill misuse paragraph renderer. Takes one `SkillNarrativeLike` and returns one `RenderedMisuseNarrative` or `null`.
- `SkillNarrativeLike` — What `renderSkillNarrativeBlock` and `renderSkillMisuseNarrative` take. Fields: `skillName`, `activationPhrases`, `behaviorDescription`, `permissions`, `externalServices`, `persistence`, `toolCallsObserved`, `misuseNarrative`.
- `RenderedSkillNarrative` — What `renderSkillNarrativeBlock` returns. Fields: `header`, `labelWidth`, `lines`.
- `RenderedMisuseNarrative` — What `renderSkillMisuseNarrative` returns when it does not return `null`. Fields: `header`, `paragraph`.
- `PermissionStatusLike` — One of the `permissions` of a `SkillNarrativeLike`. Fields: `name`, `declared`, `used`, `status`, `note?`.
- `ToolCallCountLike` — One of the `toolCallsObserved` of a `SkillNarrativeLike`. Fields: `tool`, `count`.
- `SkillNarrativeLine` — One of the `lines` of a `RenderedSkillNarrative`. Fields: `indent`, `label`, `value`, `tone`.
- `SkillNarrativeTone` — The type of the `tone` of a `SkillNarrativeLine`. Values: `"default" | "good" | "warning" | "critical" | "dim"`.

### MCP narrative block

- `renderMcpNarrativeBlock(narrative: McpNarrativeLike): RenderedMcpNarrative` — The MCP server description renderer. Takes one `McpNarrativeLike` and returns one `RenderedMcpNarrative`.
- `McpNarrativeLike` — What `renderMcpNarrativeBlock` takes. Fields: `mcpName`, `tools`, `pathScope`, `network`, `persistence`, `auth`, `sideEffects`.
- `RenderedMcpNarrative` — What `renderMcpNarrativeBlock` returns. Fields: `header`, `labelWidth`, `lines`.
- `McpToolLike` — One of the `tools` of an `McpNarrativeLike`. Fields: `name`, `signature`, `description`, `destructive`.
- `McpNarrativeLine` — One of the `lines` of a `RenderedMcpNarrative`. Fields: `indent`, `label`, `value`, `tone`.
- `McpNarrativeTone` — The type of the `tone` of an `McpNarrativeLine`. Values: `"default" | "good" | "warning" | "critical" | "dim"`.

### Verdict-reasoning block

- `renderVerdictReasoningBlock(input: VerdictReasoningInput): RenderedVerdictReasoning` — The verdict-reasoning block renderer. Takes one `VerdictReasoningInput` and returns one `RenderedVerdictReasoning`.
- `VerdictReasoningInput` — What `renderVerdictReasoningBlock` takes. Fields: `tier`, `statements`.
- `RenderedVerdictReasoning` — What `renderVerdictReasoningBlock` returns. Fields: `header`, `lines`.
- `VerdictReasoningStatementLike` — One of the `statements` of a `VerdictReasoningInput`. Fields: `kind`, `text`.
- `VerdictReasoningLine` — One of the `lines` of a `RenderedVerdictReasoning`. Fields: `text`, `tone`.
- `VerdictTier` — The type of the `tier` of a `VerdictReasoningInput`. Values: `"VERIFIED" | "LISTED" | "LISTED_UNSCANNED" | "BLOCKED" | "NOT_FOUND"`.
- `VerdictTone` — The type of the `tone` of a `VerdictReasoningLine`. Values: `"default" | "good" | "warning" | "critical" | "dim"`.

### Action-gradient block

- `renderActionGradientBlock(input: ActionGradientInput): RenderedActionGradient` — The action-gradient block renderer. Takes one `ActionGradientInput` and returns one `RenderedActionGradient`.
- `ActionGradientInput` — What `renderActionGradientBlock` takes. Fields: `tier`, `steps`.
- `RenderedActionGradient` — What `renderActionGradientBlock` returns. Fields: `lines`.
- `NextStepLike` — One of the `steps` of an `ActionGradientInput`. Fields: `weight`, `label`, `command?`, `url?`.
- `ActionGradientLine` — One of the `lines` of a `RenderedActionGradient`. Fields: `text`, `tone`.
- `ActionGradientTier` — The type of the `tier` of an `ActionGradientInput`. Values: `"VERIFIED" | "LISTED" | "LISTED_UNSCANNED" | "BLOCKED" | "NOT_FOUND"`.
- `ActionGradientTone` — The type of the `tone` of an `ActionGradientLine`. Values: `"default" | "good" | "warning" | "critical" | "dim"`.

### Threat-model questions

- `threatModelQuestionsFor(artifactType: ThreatModelArtifactType): readonly string[]` — The question lookup for an artifact type. Takes a `ThreatModelArtifactType` and returns a read-only array of strings.
- `SKILL_THREAT_MODEL_QUESTIONS: readonly string[]` — The questions for a skill, a read-only array of strings.
- `MCP_THREAT_MODEL_QUESTIONS: readonly string[]` — The questions for an MCP server, a read-only array of strings.
- `ThreatModelArtifactType` — The argument of `threatModelQuestionsFor`. Values: `"skill" | "mcp"`.

### Untrusted text

- `sanitizeForTerminal(s: string | undefined | null): string` — The sanitizer for one text. Takes a string, `undefined` or `null` and returns a string.
- `sanitizeArray(arr: readonly string[] | undefined): string[]` — The sanitizer for a list of texts. Takes a read-only array of strings or `undefined` and returns an array of strings.
- `escapeForDisplay(text: string): string` — The escaper for composed text. Takes a string and returns a string.
- `escapePathForDisplay(p: string, sep?: string): string` — The escaper for a bare name or path. Takes the path and an optional separator, both strings, and returns a string.
- `quotePathForDisplay(p: string, sep?: string): string` — The quoting escaper for a name or path. Takes the path and an optional separator, both strings, and returns a string.
- `escapeJsonDisplayHazards(json: string): string` — The escaper for a serialized JSON document. Takes the JSON as a string and returns a string.
- `excerptLinesForDisplay(text: string): string[]` — The escaper for an excerpt of a file. Takes a string and returns an array of strings.
- `hasDisplayHazard(text: string): boolean` — The display-hazard test for a text. Takes a string and returns a boolean.
- `DISPLAY_HAZARD_SOURCE: string` — The display-hazard class as a regular-expression source, a string constant.

### Grammar

- `renderVerdict(input: VerdictLineInput, opts?: GrammarRenderOptions): string` — The verdict line renderer. Takes one `VerdictLineInput` and optional `GrammarRenderOptions`, and returns a string.
- `renderScore(input: ScoreLineInput, opts?: GrammarRenderOptions): string` — The score line renderer. Takes one `ScoreLineInput` and optional `GrammarRenderOptions`, and returns a string.
- `renderFinding(finding: GrammarFinding, opts?: GrammarRenderOptions): string` — The finding block renderer. Takes one `GrammarFinding` and optional `GrammarRenderOptions`, and returns a string.
- `renderProgress(input: ProgressInput, sink: ProgressSink, opts?: GrammarRenderOptions): void` — The progress line renderer. Takes one `ProgressInput`, one `ProgressSink` and optional `GrammarRenderOptions`, and returns nothing.
- `renderError(input: GrammarErrorInput, opts?: GrammarRenderOptions): string` — The error block renderer. Takes one `GrammarErrorInput` and optional `GrammarRenderOptions`, and returns a string.
- `envelope(input: EnvelopeInput): Envelope` — The `--json` object builder. Takes one `EnvelopeInput` and returns one `Envelope`.
- `GrammarRenderOptions` — The optional last argument of `renderVerdict`, `renderScore`, `renderFinding`, `renderProgress` and `renderError`. Fields: `color?`, `isTTY?`.
- `VerdictLineInput` — The first argument of `renderVerdict`. Fields: `verdict`, `summary?`.
- `ScoreLineInput` — The first argument of `renderScore`. Fields: `score`, `pathTo100?`.
- `GrammarFinding` — The first argument of `renderFinding`, and one of the `findings` of an `Envelope`. Fields: `severity`, `title`, `file`, `line`, `why`, `verify`, `fix`, `url?`.
- `GrammarSeverity` — The type of the `severity` of a `GrammarFinding`. Values: `"critical" | "high" | "medium" | "low" | "info"`.
- `ProgressInput` — The first argument of `renderProgress`. Fields: `label`, `current?`, `total?`.
- `ProgressSink` — The second argument of `renderProgress`. Fields: `write`, `isTTY?`.
- `GrammarErrorInput` — The first argument of `renderError`. Fields: `what`, `unchanged`, `next`.
- `EnvelopeInput` — What `envelope` takes. Fields: `schemaVersion?`, `tool`, `version`, `verdict`, `score`, `findings?`, `nextSteps`, `exitCode`.
- `Envelope` — What `envelope` returns. Fields: `schemaVersion`, `tool`, `version`, `verdict`, `score`, `findings`, `nextSteps`, `exitCode`.

### Front-door conformance

- `frontDoorConformance(target: FrontDoorTarget): Promise<FrontDoorConformanceResult>` — The front-door conformance runner. Takes one `FrontDoorTarget` and returns a promise of one `FrontDoorConformanceResult`.
- `FrontDoorTarget` — What `frontDoorConformance` takes. Fields: `bin`, `args?`, `cwd?`, `env?`, `jsonArgs?`, `timeoutMs?`.
- `FrontDoorConformanceResult` — What the promise of `frontDoorConformance` resolves to. Fields: `pass`, `properties`.
- `ConformancePropertyResult` — One of the `properties` of a `FrontDoorConformanceResult`. Fields: `property`, `pass`, `observed`.
- `ConformanceProperty` — The type of the `property` of a `ConformancePropertyResult`. Values: `"verdict-first-line" | "json-envelope-parity" | "exit-code-parity" | "no-ansi-when-disabled" | "commands-parse-against-help"`.
