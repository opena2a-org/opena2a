# @opena2a/cli-ui

Shared terminal UI primitives for OpenA2A CLIs (`ai-trust`, `hackmyagent`, `opena2a`).

One place to update score meters, dividers, trust level legends, verdict colors and the check, scan and narrative blocks, so the CLIs print the same words in the same layout. The package depends on `chalk` only.

Most block renderers return structured lines with a tone (`"good"`, `"warning"`, `"critical"`, ...) and no color; the CLI applies its own palette. The meters, the divider, the trust-level legend, the version line, the telemetry command and the grammar renderers color their own output.

## Usage

```ts
import { scoreMeter, divider, trustLevelLegend, verdictColor } from "@opena2a/cli-ui";

console.log(`  Trust     ${scoreMeter(87)}`);
console.log(divider("Findings"));
console.log(`  ${trustLevelLegend(3)}`);
console.log(verdictColor("passed")("safe"));
```

## Terminal grammar (0.6.0)

Seven grammar exports render the shared front-door language every OpenA2A CLI speaks (verdict line first, path-up score, bounded next steps): `renderVerdict`, `renderScore`, `renderFinding`, `renderNextSteps`, `renderProgress`, `renderError` and `envelope`. Each is described under [Reference](#reference). All of them except the grammar's `renderNextSteps` are imported from the package barrel:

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

The grammar renderers color their output only when color is allowed: a non-empty `NO_COLOR`, or `isTTY: false`, always gives plain text with no ANSI bytes, whatever `color` says.

### Importing the grammar's `renderNextSteps`

The barrel keeps the 0.3.0 `renderNextSteps` (CTA objects) binding, so `import { renderNextSteps } from "@opena2a/cli-ui"` is the CTA variant. The grammar's command-list variant takes an array of one to three command strings, throws a `RangeError` outside that range, and returns a `Next:` block whose first command is marked `→` and the rest `•`. It is imported from the built module directly:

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
- Verdict: safe → green, warning → yellow, blocked → red, listed → cyan, anything else → gray.
- Check verdict: pass → green (as safe), fail → red (as blocked), unverified → yellow `?`. The printed word carries the meaning with color off.

## Reference

Every public export of the package entry point (`src/index.ts`, built to `dist/index.js`), grouped by the module that holds it.

### Meters, divider, verdicts and trust levels

- `scoreMeter(value, max?)` — takes a score and an optional maximum (default 100) and returns a 20-cell colored bar followed by the score, e.g. `━━━━━━━━━━━━━━━━━━━━ 87/100`.
- `miniMeter(value, max?)` — takes a score and an optional maximum (default 100) and returns a compact 8-cell colored bar followed by the score, for table cells.
- `divider(label?)` — returns a section divider string: with a label, a blank line then `── <label> ───…`; without one, a plain horizontal rule.
- `Verdict` — the registry verdict family, `"safe" | "warning" | "blocked" | "listed"`.
- `CheckVerdict` — a check's own verdict, `"pass" | "fail" | "unverified"`, kept apart from the registry family so the printed word stays the one the check reported.
- `normalizeVerdict(verdict)` — takes a verdict string and returns its normal form: `passed` becomes `safe`, `warnings` becomes `warning`, `failed` becomes `blocked`, and anything else is returned unchanged.
- `verdictColor(verdict)` — takes a verdict string or one of its variants and returns the chalk color function for it, following the color rules above.
- `TrustLevel` — the trust level as a number type, `0 | 1 | 2 | 3 | 4`.
- `trustLevelLabel(level)` — takes a level 0-4 and returns its name (`Blocked`, `Warning`, `Listed`, `Scanned`, `Verified`), or `Unknown (<level>)` outside that range.
- `trustLevelColor(level)` — takes a level and returns its chalk color: green for 3 and above, yellow for 1-2, red below.
- `trustLevelLegend(current)` — takes the current level and returns the ladder `Blocked > Warning > Listed > Scanned > Verified` with that level bold in its color and the others dim.
- `scoreColor(value)` — takes a 0-100 score and returns its chalk color: green at 70 and above, yellow at 40 and above, red below.
- `formatScanAge(lastScannedAt?)` — takes an ISO timestamp and returns `today`, `1 day ago`, `<n> days ago`, or `<n> days ago (stale)` past 90 days; returns `null` when no timestamp is given.
- `NO_SCAN_RESULT_TEXT` — the words a version with no scan result prints where a line has room: `not scanned, no score`.
- `NO_SCAN_RESULT_SHORT_TEXT` — the short form of the same words for a table cell or the rich block's score line: `not scanned`.

### Observations block

- `CategorizableFinding` — the finding shape the category helpers read: optional `checkId`, `name` and `category`, plus `passed` and `severity`.
- `VerdictStatus` — the scan verdict status, `"safe" | "needs-fix" | "unsafe" | "unknown"`.
- `SurfaceSummary` — what was scanned: the `kind` of project, optional file and artifact counts, detected artifact names, and `remote` for a downloaded third-party package.
- `ArtifactLine` — one compiled agent artifact for the Artifacts lines: path, type, intent, capability labels and constraint counts.
- `ChecksSummary` — how many static and semantic checks ran, and which categories were skipped and why.
- `CategorySummary` — one category's name, its critical/high/medium/low counts, and `clear` when nothing fired in it.
- `ObservationsInput` — the input of `renderObservationsBlock`: surfaces, checks, categories, verdict, optional artifacts, `verbose` and `width`.
- `RenderedLine` — a line of text with a tone for the CLI to color.
- `ALL_CATEGORY_LABELS` — the ordered list of every top-level category label the classifier can return.
- `classifyCategory(finding)` — takes a finding and returns the category label its check-ID prefix, or a keyword in its name or category, matches, or `null` when none does.
- `buildCategorySummaries(findings)` — takes a list of findings and returns one `CategorySummary` per category, counting failed findings by severity and putting unmatched ones under `other`.
- `VerdictFinding` — the finding shape `buildVerdict` reads to name the lead finding: severity, and optional name, check ID, file and line.
- `buildVerdict(severity, surface, findings?, compositeScore?)` — takes severity counts, the surface, optional findings and an optional composite score, and returns a `{ status, message }` verdict that names the worst finding and says what to do next.
- `RenderedObservations` — the output of `renderObservationsBlock`: labelled lines with tones, the Artifacts lines, and the verdict.
- `renderObservationsBlock(input)` — takes an `ObservationsInput` and returns the Surfaces / Checks / Categories / Verdict lines of a scan's observations block (0.2.0).

### Analyst findings

- `AnalystFindingLike` — the analyst finding shape these helpers read: a confidence, a task type and a result with an optional threat level.
- `isRenderableAnalystFinding(finding)` — returns `true` when a finding has confidence of at least 0.5 and, for a `threatAnalysis` task, a threat level above LOW / INFO / NONE.
- `LOW_CONFIDENCE_CAP` — the confidence threshold, `0.8`, below which a CRITICAL threat level is shown as HIGH and a confidence is shown as a word.
- `capAnalystThreatLevel(level, confidence)` — returns `{ level, capped }` with the level upper-cased, and CRITICAL lowered to HIGH (with `capped: true`) when confidence is below `LOW_CONFIDENCE_CAP`.
- `formatAnalystConfidence(confidence)` — returns `{ label, numeric }`: a percentage at or above `LOW_CONFIDENCE_CAP`, and the label `low confidence` below it.
- `FormattedDescription` — the output of `formatAnalystDescription`: the cleaned `text` and whether it was `truncated`.
- `formatAnalystDescription(raw, opts?)` — takes a markdown description and `{ verbose, maxLen? }`, drops heading lines and bold markers, folds it onto one line, and cuts it to `maxLen` (default 240) unless verbose.

### Check block

- `CheckTone` — the tone of a check-block line, `"default" | "good" | "warning" | "critical" | "dim"`.
- `CheckRevocation` — the revocation input: `listed` by a source on a date, `not-listed` by a source, or `not-checked`.
- `CheckBlockInput` — the input of `renderCheckBlock`: name, trust level, trust score (0-1), verdict, and the optional type, version, scan status, community scans, last scan time, publisher, permissions and revocation.
- `CheckBlockLine` — one labelled check-block row: label, value and tone.
- `RenderedCheck` — the output of `renderCheckBlock`: the header name and meta, the verdict line, the rows, and `meterShown`.
- `renderCheckBlock(input)` — takes a `CheckBlockInput` and returns the canonical `check <pkg>` block: a Trust meter only when `scanStatus` is `completed` or `warnings` (otherwise the `NO_SCAN_RESULT_TEXT` row), the trust level, and rows for publisher, permissions, revocation (only when the state is `listed`), community scans and last scan only when given (0.3.0).

### Not-found block and next steps

- `NotFoundTone` — the tone of a not-found line, `"default" | "warning" | "critical" | "dim" | "good"`.
- `NotFoundBlockInput` — the input of `renderNotFoundBlock`: the package name, and an optional ecosystem, suggestions, skill fallback and error hint.
- `NotFoundBlockLine` — one not-found row: an optional label, a value and a tone.
- `RenderedNotFound` — the output of `renderNotFoundBlock`: the header and the body lines.
- `renderNotFoundBlock(input)` — takes a `NotFoundBlockInput` and returns a `Package not found: <pkg>` header with lines for the error hint, a `Did you mean?` list and a `Try` skill-fallback command, each only when given (0.3.0).
- `NextStepsTone` — the tone of a next-steps line, `"default" | "good" | "dim"`.
- `NextStepsCta` — one call to action: a label, a command and an optional `primary` flag.
- `NextStepsInput` — the input of the CTA `renderNextSteps`: a list of `ctas`.
- `NextStepsLine` — one rendered CTA: bullet, label, command and tone.
- `RenderedNextSteps` — the output of the CTA `renderNextSteps`: its lines.
- `renderNextSteps(input)` — the barrel's CTA variant: takes `{ ctas }` and returns one line per CTA, with the first CTA flagged primary bulleted `→` in the `good` tone and every other bulleted `•` (0.3.0).

### Version line and telemetry command

- `TelemetryStatusLike` — the telemetry status shape the version line reads: `enabled`, `policyURL` and an optional `suppressedBy` reason.
- `VersionLineInput` — the input of `versionLine` and `versionLineParts`: tool, version and an optional telemetry status.
- `versionLine(input)` — returns `<tool> <version>`, followed by a `Telemetry: on|off (opt-out: OPENA2A_TELEMETRY=off  •  details: <policy>)` line when a telemetry status is given.
- `versionLineParts(input)` — returns the same two lines split as `{ stdout, stderr }`, with `stderr` `null` when no telemetry status is given, so a CLI can print them to separate streams.
- `TelemetryAction` — the action of a telemetry subcommand: `on`, `off`, `status`, `--help`, `-h`, or `undefined` (which means status).
- `TelemetryCommandInput` — the input of `runTelemetryCommand`: tool name, `getStatus`, `setOptOut`, and an optional `getContributorToken`.
- `runTelemetryCommand(action, input)` — runs a `<tool> telemetry [on|off|status]` subcommand, calling `setOptOut` for `on` and `off`, and returns the status or help text to print, or an error line for an unknown action.

### Rich check block (skill and MCP)

- `RichBlockTone` — the tone of a rich-block line, `"default" | "good" | "warning" | "critical" | "dim"`.
- `RichArtifactType` — the artifact the rich block describes, `"skill" | "mcp"`.
- `RichObservationFinding` — one finding under "What we observed": severity, rule ID, `file:line` locator, description and optional fix.
- `RichAlternativeSuggestion` — an alternative package suggested on the BLOCKED tier: name, tier and optional score.
- `RichBlockHeaderSignals` — the signals for the header meta lines: trust verdict tier, and optional score, scan age, latest version, publisher, license, maintainers, downloads, community scans and findings count.
- `CheckRichBlockInput` — the input of `renderCheckRichBlock`: name, artifact type, header signals, the hardcoded-secrets payload, the skill or MCP narrative, findings, verdict reasoning, next steps and optional alternatives.
- `RichBlockMetaLine` — one header meta line: text and tone.
- `RichBlockSectionLine` — one section line: text, tone and an indent of 0, 1 or 2.
- `RichBlockSection` — one section: its divider label, the divider's tone, and its lines.
- `RenderedRichBlock` — the output of `renderCheckRichBlock`: the header name and meta lines, and the ordered sections.
- `renderCheckRichBlock(input)` — takes a `CheckRichBlockInput` and returns the full skill or MCP check view as ordered sections (hardcoded secrets, the narrative, what we observed, why, next steps and threat-model questions, among others), with no I/O.

### Hardcoded secrets block

- `SecretLike` — one detected secret: type, label, file and line, masked value, shown and total character counts, whether it ships in the artifact, severity, and optional rotation URL and command.
- `SecretsTone` — the tone of a secrets line, `"default" | "good" | "warning" | "critical" | "dim"`.
- `SecretsBlockInput` — the input of `renderHardcodedSecretsBlock`: the detected secrets, whether the scan covered secrets, and an optional latest version, package name and report tool.
- `SecretsBlockLine` — one secrets line: indent, text and tone.
- `RenderedSecretsBlock` — the output of `renderHardcodedSecretsBlock`: the header tone, set by the worst severity found, and the lines.
- `renderHardcodedSecretsBlock(input)` — returns one of three states: `Not yet analyzed…` when the scan did not cover secrets, `None detected on the latest version…` when nothing was found, or a count line followed by one entry per secret.

### Skill and MCP narratives

- `PermissionStatusLike` — one permission of a skill: name, whether it was declared and used, its status and an optional note.
- `ToolCallCountLike` — a tool name and how many calls to it were observed.
- `SkillNarrativeLike` — the skill narrative payload: name, activation phrases, behavior description, permissions, external services, persistence, observed tool calls and the misuse narrative.
- `SkillNarrativeTone` — the tone of a skill narrative line, `"default" | "good" | "warning" | "critical" | "dim"`.
- `SkillNarrativeLine` — one skill narrative row: indent, padded label, value and tone.
- `RenderedSkillNarrative` — the output of `renderSkillNarrativeBlock`: the header, the label width, and the lines.
- `renderSkillNarrativeBlock(narrative)` — takes a `SkillNarrativeLike` and returns the "What is this skill?" block with column-aligned labels, every caller string passed through `sanitizeForTerminal`.
- `RenderedMisuseNarrative` — the output of `renderSkillMisuseNarrative`: a header and a paragraph.
- `renderSkillMisuseNarrative(narrative)` — returns the "How this skill could be misused" header and paragraph, or `null` when the misuse narrative is empty.
- `McpToolLike` — one MCP tool: name, signature, description and whether it is destructive.
- `McpNarrativeLike` — the MCP narrative payload: name, tools, path scope, network, persistence, auth and side effects.
- `McpNarrativeTone` — the tone of an MCP narrative line, `"default" | "good" | "warning" | "critical" | "dim"`.
- `McpNarrativeLine` — one MCP narrative row: indent, padded label, value and tone.
- `RenderedMcpNarrative` — the output of `renderMcpNarrativeBlock`: the header, the label width, and the lines.
- `renderMcpNarrativeBlock(narrative)` — takes a `McpNarrativeLike` and returns the "What is this MCP?" block: an opener, the tool list (destructive tools in the warning tone) and the scope rows, with every caller string sanitized.

### Verdict reasoning and action gradient

- `VerdictReasoningStatementLike` — one rule-engine statement: its kind (positive, gap or critical) and text.
- `VerdictTier` — the verdict tier, `"VERIFIED" | "LISTED" | "LISTED_UNSCANNED" | "BLOCKED" | "NOT_FOUND"`.
- `VerdictTone` — the tone of a reasoning line, `"default" | "good" | "warning" | "critical" | "dim"`.
- `VerdictReasoningInput` — the input of `renderVerdictReasoningBlock`: a tier and its statements.
- `VerdictReasoningLine` — one reasoning line: text and tone.
- `RenderedVerdictReasoning` — the output of `renderVerdictReasoningBlock`: the header and the lines.
- `renderVerdictReasoningBlock(input)` — returns a header such as `Why VERIFIED`, `Why LISTED, not VERIFIED`, `Why BLOCKED` or `Why no score` (empty, with no lines, for NOT_FOUND); VERIFIED and LISTED list each positive as `[ok]` then each gap as `-` (numbered when there are two or more), BLOCKED lists each critical as `CRITICAL` (or the gaps when it has none), and LISTED_UNSCANNED lists the gaps only.
- `NextStepLike` — one rule-engine next step: a `primary` or `secondary` weight, a label, and an optional command or URL.
- `ActionGradientTone` — the tone of an action line, `"default" | "good" | "warning" | "critical" | "dim"`.
- `ActionGradientTier` — the tier the steps belong to, `"VERIFIED" | "LISTED" | "LISTED_UNSCANNED" | "BLOCKED" | "NOT_FOUND"`.
- `ActionGradientInput` — the input of `renderActionGradientBlock`: a tier and its steps.
- `ActionGradientLine` — one aligned step line: text and tone.
- `RenderedActionGradient` — the output of `renderActionGradientBlock`: its lines.
- `renderActionGradientBlock(input)` — takes a tier and steps and returns one line per step with the labels column-aligned, the first primary step in the tier's headline tone.

### Threat-model questions

- `SKILL_THREAT_MODEL_QUESTIONS` — the frozen list of three questions printed for a skill.
- `MCP_THREAT_MODEL_QUESTIONS` — the frozen list of three questions printed for an MCP server.
- `ThreatModelArtifactType` — the artifact types with questions, `"skill" | "mcp"`.
- `threatModelQuestionsFor(type)` — takes `skill` or `mcp` and returns that artifact's question list, or an empty list for any other type.

### Terminal safety

- `sanitizeForTerminal(text)` — takes a string (or `undefined` / `null`, which give `""`) and returns it with ANSI escape sequences and control bytes removed, keeping `\n` and `\t`; for registry prose.
- `sanitizeArray(list)` — takes a string array (or `undefined`, which gives `[]`) and returns each entry passed through `sanitizeForTerminal`.
- `DISPLAY_HAZARD_SOURCE` — the regular-expression source of the characters the display helpers escape: control, format (bidirectional and zero-width), line and paragraph separators, filler and variation selectors.
- `escapeForDisplay(text)` — takes composed text and returns it with every hazard character written visibly as `\n`, `\t`, `\r`, `\0`, `\e`, `\xHH`, `\uHHHH` or `\u{…}`, so one line stays one line; text with none is returned unchanged.
- `hasDisplayHazard(text)` — returns `true` when `escapeForDisplay` would change the text.
- `escapeJsonDisplayHazards(json)` — takes serialized JSON and returns it with the same hazard characters written as `\uXXXX` escapes, leaving the document's own newlines alone.
- `escapePathForDisplay(path, sep?)` — takes a raw file name, prints a Windows separator as `/`, doubles a backslash only where it would read as an escape, and escapes hazard characters.
- `quotePathForDisplay(path, sep?)` — takes a name that has a display hazard and returns it as a `$'…'` quoted form with backslashes and quotes escaped, to describe the name rather than to paste.
- `excerptLinesForDisplay(text)` — splits an excerpt into its lines and returns each line passed through `escapeForDisplay`.

### Terminal grammar

- `GrammarSeverity` — a finding's severity in the grammar, `"critical" | "high" | "medium" | "low" | "info"`.
- `GrammarRenderOptions` — the options every grammar renderer takes: `color` to force color on or off and `isTTY` for the destination stream.
- `VerdictLineInput` — the input of `renderVerdict`: a verdict string and an optional summary.
- `ScoreLineInput` — the input of `renderScore`: a 0-100 score and an optional `pathTo100` command.
- `GrammarFinding` — one grammar finding: severity, title, file, line, why, `verify` and `fix` commands, and at most one URL.
- `ProgressSink` — where progress is written: an object with `write` and an optional `isTTY`.
- `ProgressInput` — the input of `renderProgress`: a label and an optional current and total.
- `GrammarErrorInput` — the input of `renderError`: what happened, what was not changed, and the next command.
- `Envelope` — the `--json` object every front door prints: `schemaVersion`, `tool`, `version`, `verdict`, `score`, `findings`, `nextSteps` and `exitCode`.
- `EnvelopeInput` — the input of `envelope`: the same fields, with `schemaVersion` defaulting to `"1"` and `findings` to an empty list.
- `renderVerdict(input, opts?)` — returns the verdict line, always printed first: one line, a symbol and the upper-cased normal verdict, then `— <summary>` when given; a check's own verdict prints `✔ PASS`, `✖ FAIL` or `? UNVERIFIED`.
- `renderScore(input, opts?)` — returns `<score>/100`, or `<score>/100 -> 100 by <pathTo100>`, on its first line with the score clamped to 0-100 and rounded, and a meter on the second; never a delta or a letter grade.
- `renderFinding(finding, opts?)` — returns a finding block: severity, title and `file:line` on the first line, then the why, a `Verify:` command, a `Fix:` command and the URL when given.
- `renderProgress(input, sink, opts?)` — writes one progress line, with a `[current/total]` counter when both are given, to the caller's sink only, with the home directory replaced by `~`; it returns nothing.
- `renderError(input, opts?)` — returns the error block: `✖ <what>`, `Not changed: <unchanged>` and `Next: <next>`.
- `envelope(input)` — returns the envelope with exactly its eight keys in order, and throws when `nextSteps` is not one to three non-empty commands, `score` is not an integer 0-100, or `exitCode` is not an integer 0-255.

### Conformance

- `FrontDoorTarget` — the front door under test: the `bin` path, and optional `args`, `cwd`, `env`, `jsonArgs` (default `--json`) and `timeoutMs` (default 30000).
- `ConformanceProperty` — the five properties checked, `"verdict-first-line" | "json-envelope-parity" | "exit-code-parity" | "no-ansi-when-disabled" | "commands-parse-against-help"`.
- `ConformancePropertyResult` — one property's result: the property, `pass`, and what was observed.
- `FrontDoorConformanceResult` — the overall result: `pass` and the per-property results.
- `frontDoorConformance(target)` — takes a `FrontDoorTarget`, runs the front door as described under [Conformance](#conformance), and resolves to a `FrontDoorConformanceResult`.
