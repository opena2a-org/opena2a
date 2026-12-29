# Changelog — @opena2a/cli-ui

## Unreleased

### Added
- `renderCheckBlock` takes `yourScanAt`: the time of the reader's own most
  recent share of the looked-up package, as the caller read it from the
  history file on the reader's machine. When the Scans row is shown and the
  time lies within the 90 days the count covers, the row reads
  `N shared scans (unverified), includes your scan of <date>`. Without the
  field, or with a time that is older, in the future or not a time, the row
  is as it was. The renderer reads no file and sends nothing.
- `contributionConsentLines` and `contributionConsentText` return the text
  that asks whether scan results may be shared with the OpenA2A Registry:
  each field that is sent, built from one phrase per key
  (`CONTRIBUTION_KEY_PHRASES` for the contribution format,
  `PUBLISHED_SCAN_KEY_PHRASES` for a published scan), the command that
  publishes a scan (`PUBLISHING_COMMANDS`), the commands that scan a
  directory and add one event to a batch (`DIRECTORY_SCAN_COMMANDS`), what
  is not sent, the token, the tools the choice covers
  (`CONTRIBUTION_TOOLS`), what comes back and how to turn sharing on and
  off. They throw when a key they are given
  has no phrase. `contributionChoiceLine` and `describeContributionChoice`
  give the help footer line for the saved choice. Both texts are built
  here, and opena2a-cli prints them from its next change.
- `escapePathForDisplay`, `escapeForDisplay`, `hasDisplayHazard`,
  `escapeJsonDisplayHazards`, `quotePathForDisplay` and
  `excerptLinesForDisplay` render a name taken from a scanned tree on one
  line with every control, format, bidi, zero-width and blank-rendering
  character made visible (`\e`, `\n`, `\u202e`, `\u{e0041}`) instead of
  printed raw or dropped. The alphabet is the one hackmyagent prints, plus
  the blank-rendering U+034F, U+17B4, U+17B5, U+180B to U+180F and U+2800
  that secretless-ai escapes; `DISPLAY_HAZARD_SOURCE` exports it so a CLI
  keeping its own copy can test for drift. `sanitizeForTerminal` is
  unchanged and stays the sanitizer for registry prose.
- A check's own verdict family, `pass` / `fail` / `unverified` (type
  `CheckVerdict`). `renderVerdict` prints `✔ PASS` in green and `✖ FAIL`
  in red, the symbol and color of `safe` and `blocked`, and `? UNVERIFIED`
  in yellow; `verdictColor` maps the three words the same way. Before this
  the three words fell through to the grey `•` of an unknown verdict. The
  printed word is unchanged, so the line reads the same under `NO_COLOR`.
- `runTelemetryCommand` accepts an optional `getContributorToken`. When a CLI
  passes it (typically `peekContributorToken` from `@opena2a/contribute`, which
  reads the token without creating its salt), the status block prints
  `contributor_token:` between `install_id:` and `config:`, and the `status`
  help line names it. A getter that returns null prints
  `none (created on first contribution)`; one that throws prints
  `unavailable` instead of failing the command. A CLI that passes no getter
  prints exactly what it printed before.
- `TelemetryStatusLike.suppressedBy` accepts `"test-runner"` and
  `"ephemeral-home"`, the two automatic suppressions `@opena2a/telemetry` adds,
  and `runTelemetryCommand` explains them: `state: off (test runner detected)`
  or `state: off (temporary home directory detected)`, a line saying the user
  did not turn telemetry off, and the `OPENA2A_TELEMETRY=on <tool> <cmd>`
  override, the same remedy as under CI.

### Fixed
- `buildVerdict` closes a medium/low verdict with the lead finding's own
  remediation when the finding carries one. `VerdictFinding` takes an
  optional `remediation`, one sentence naming the action that fixes the
  finding. The verdict closed with ``Run `secure --fix` to auto-remediate
  where possible.`` whatever led it, which is the wrong action for a finding
  no scanner fix repairs, such as a matched advisory that only an upgrade
  fixes (opena2a#555). A lead finding without one, a blank one, and a verdict
  for a remote package read as before.
- `runTelemetryCommand` accepts a status whose `installId` is `null`, which
  `@opena2a/telemetry` reports while telemetry is off, and prints
  `install_id:  none (not kept while telemetry is off)` instead of the value.
- The Observations block's Categories line names every severity a category
  holds, worst first: `credentials (1 critical, 1 high)`. It named only the
  top one, so a category's lower findings were unaccounted for and the line
  summed to fewer findings than the Findings section under it
  (hackmyagent#393).

### Changed
- For a version with no Registry scan result, `renderCheckBlock`'s Trust
  line prints `not scanned, no score` and `renderCheckRichBlock`'s score
  line prints `not scanned`, from the new exports `NO_SCAN_RESULT_TEXT` and
  `NO_SCAN_RESULT_SHORT_TEXT`, in place of an instruction that named no
  command and `Never scanned`.
- The `telemetry` help line reads "Inspect or toggle the persisted
  usage-telemetry opt-out for <tool>." It called the telemetry anonymous,
  and each event carries an install ID that identifies the machine.
- `renderCheckBlock`'s `revocation` input takes a `state` of `listed`,
  `not-listed` or `not-checked`. `not-listed` and `not-checked` draw no row
  in default text, and a `listed` row requires a source and a date. Before
  this, `listed: false` drew a green "not on blocklist" row, which read as a
  revocation source having been checked.

## 0.6.0

### Added
- Terminal grammar primitives (`src/grammar.ts`) — seven exports, pinned by golden
  snapshots in `src/grammar.test.ts`:
  - `renderVerdict({ verdict, summary })` — the verdict line, always first:
    one line, no leading blank.
  - `renderScore({ score, pathTo100 })` — `72/100 -> 100 by <cmd>` plus a
    meter. The first line is always plain text matching
    `^\d{1,3}/100( -> 100 by .+)?$`; the grammar never renders a score
    delta (`-5`) or a letter grade (`B+`) — only the path up.
  - `renderFinding(finding)` — severity, title, `file:line`, one sentence
    of why, a `Verify:` command, a `Fix:` command, at most one URL.
  - `renderNextSteps(commands)` — one to three runnable commands (throws
    `RangeError` outside that range), first one primary.
  - `renderProgress(input, sink)` — writes only to the caller-supplied
    stderr sink and scrubs the home directory (`os.homedir()` / `$HOME`)
    to `~` before anything is emitted.
  - `renderError({ what, unchanged, next })` — what happened, what was not
    changed, and the one command to run next.
  - `envelope(input)` — builds the one `--json` object every front door
    prints: exactly `schemaVersion`, `tool`, `version`, `verdict`, `score`,
    `findings[]`, `nextSteps[]` (1-3 commands), `exitCode`, camelCase, no
    other top-level key.
- `frontDoorConformance(target)` (`src/conformance.ts`) — spawns a built
  CLI binary with a fresh temporary `HOME`, `NO_COLOR=1` and stdin closed,
  and reports pass/fail with the observed value for the five front-door
  properties: verdict line first; `--json` envelope parity with the human
  view (verdict, score, findings, nextSteps); process exit code equals
  `envelope.exitCode`; zero `\x1b` bytes under `NO_COLOR` + non-TTY; every
  cited `nextSteps` / `Verify:` / `Fix:` command parses against the
  binary's own `--help`. CLIs adopt it as `cli-grammar-conformance.test.ts`
  against their built front door; self-tested here against two committed
  fixture binaries (`test-fixtures/`, plain Node scripts), one conforming
  and one violating every property.

### Behaviour
- Color discipline for all grammar primitives: a non-empty `NO_COLOR` or a
  non-TTY sink always wins over any `color: true` option — output is then
  byte-identical to the plain form (zero `\x1b`).
- The barrel keeps the existing `renderNextSteps` (CTA objects, 0.3.0)
  binding; the grammar's command-list `renderNextSteps` is reachable from
  `dist/grammar.js` (imported as `@opena2a/cli-ui/dist/grammar.js`).
  Everything else about the export surface is additive — no export was
  removed or renamed, and `chalk` remains the only runtime dependency.

### Fixed
- `runTelemetryCommand` no longer prints a toggle hint that cannot work. When
  `@opena2a/telemetry` reports the new optional
  `TelemetryStatusLike.suppressedBy` (`"ci"` / `"do-not-track"` /
  `"env-opt-out"`), the status block names the cause (e.g.
  `state: off (CI environment detected)`) and offers a remedy that actually
  works for that cause. Previously it suggested `<tool> telemetry on`, which
  persists `enabled: true`, changes nothing observable, and leaves the next
  `status` still reporting off.

  Each reason gets its own remedy, because a shared one is wrong for two of
  the three: `OPENA2A_TELEMETRY=on` overrides CI detection but deliberately
  does **not** override `DO_NOT_TRACK`, and nothing re-enables telemetry while
  `OPENA2A_TELEMETRY=off` is set. Only the CI copy says "you did not turn it
  off" — for the other two the user did. A persisted `telemetry off` carries
  no reason code and keeps the ordinary toggle hint, which works there.
- `<tool> telemetry on` under automatic suppression no longer prints
  "Telemetry enabled for <tool>." directly above a `state: off` line. It now
  reports that the preference was saved but telemetry stays off here.
- `TelemetryStatusLike.suppressedBy` is optional, so this stays structurally
  compatible with older `@opena2a/telemetry` versions that never set it.
- The off-state toggle hint no longer offers `OPENA2A_TELEMETRY=on`. The two
  directions are not symmetric: `OPENA2A_TELEMETRY=off` disables from any
  state, but `OPENA2A_TELEMETRY=on` cannot re-enable a persisted opt-out
  (precedence rule 2 — the config file wins), and this hint only ever prints
  for an off-state that came from that file. Following it produced an
  identical, unexplained "off". `<tool> telemetry on` alone is the remedy that
  works there, and the on-state hint keeps `OPENA2A_TELEMETRY=off` unchanged.
  The 0.5.1 papercut guard (#170, hint *direction*) is preserved; only the
  incidental env-var assertion changed.

## 0.5.2

### Added
- `versionLineParts({ tool, version, telemetry })` — stream-split variant of `versionLine`. Returns `{ stdout, stderr }`: the bare `tool x.y.z` on `stdout` and the "Telemetry: on/off (opt-out: …)" disclosure on `stderr` (or `null`). Lets a consumer keep `tool --version` stdout script-clean (single line, no telemetry) while the privacy disclosure still prints to the terminal via stderr — it stays a disclosure surface, just off the parseable stream. Consumers wire it with a manual `program.on("option:version", …)` handler instead of Commander's `.version()` so the two streams stay separate. `versionLine` is unchanged (still returns the 2-line string) for back-compat.
- `SurfaceSummary.remote?: boolean` — marks a scanned artifact as a downloaded third-party package (e.g. `check pip:requests`) rather than the user's own tree.

### Behaviour
- `buildVerdict` is now remote-aware. When `surface.remote === true`, the closing guidance never tells the user to fix code they don't own: the medium/low verdict drops `Run \`secure --fix\`` for "review them before depending on it"; critical → "Do not depend on this package as-is."; high → "Review before depending on it, or choose a vetted version." Local scans are unchanged.

## 0.5.0

### Added
- `renderCheckRichBlock(input)` — orchestrator for the v1 rich-context `check` view (skills + MCPs). Composes header, hardcoded-secrets, "What is this skill?" / "What is this MCP?", "What we observed", "Why VERIFIED/LISTED/BLOCKED", "How this skill could be misused" (skill only), threat-model questions, and the action gradient. Returns structured `{ header, sections[] }` so CLI consumers apply their own chalk palette. Section layout is fixed byte-for-byte on must_match fields.
- `renderHardcodedSecretsBlock(input)` — always-renders, 3-state secrets section: detected (severity-grouped + rotation URLs + report command), clean ("None detected on the latest version (vX.Y.Z)"), unscanned ("Not yet analyzed").
- `renderSkillNarrativeBlock(narrative)` + `renderSkillMisuseNarrative(narrative)` — skill-name / activation phrases / behaviour / declared-vs-observed permission delta / external services / persistence / tool-call counts; misuse paragraph emitted only when NanoMind v3 cached output is non-empty.
- `renderMcpNarrativeBlock(narrative)` — opener line + tool list (column-aligned signatures) + path scope / network / persistence / auth / side effects rows.
- `renderVerdictReasoningBlock(input)` — header derived from tier ("Why VERIFIED" / "Why VERIFIED despite findings" / "Why LISTED, not VERIFIED" / "Why BLOCKED" / "Why no score"); consumes `VerdictReasoningStatement[]` from `@opena2a/check-core`'s rule engine and applies `[ok]` / `1.` / `CRITICAL` markers.
- `renderActionGradientBlock(input)` — column-aligned `Next` rows; first `primary` step gets the tier-driven headline tone (good / warning / critical / default).
- Static threat-model question tables (`SKILL_THREAT_MODEL_QUESTIONS`, `MCP_THREAT_MODEL_QUESTIONS`), frozen so callers can't mutate.

### Behaviour
- `renderCheckRichBlock` consumes the registry's `PackageNarrative` payload structurally — cli-ui has no runtime dependency on `@opena2a/check-core` (chalk-only deps preserved).
- Section ordering is invariant across calls with the same `tier`: `Hardcoded secrets, What is this <type>?, What we observed, Why <tier>, [Recovery path, alternatives — BLOCKED only], [How this skill could be misused — skill only], Threat-model questions, Next`. The orchestrator suppresses "What we observed" on `LISTED_UNSCANNED` (no scan to surface) and on `NOT_FOUND` (different render path).
- `LISTED_UNSCANNED` renders `Score: [—]` + `Never scanned` instead of a fabricated number.
- `BLOCKED` renders an immutable `Recovery path: None.` line and an alternatives list (top 3) when suggestions are present.
- No emojis, no marketing language, no superlatives; section names are a fixed contract.

### Security
- New `sanitizeForTerminal(s)` + `sanitizeArray(arr)` helpers (also exported) strip ANSI escape sequences (CSI / OSC / lone Esc), the BEL byte, NULs, DEL, and other C0 control bytes from caller-supplied strings before they enter rendered output. Preserves `\n` and `\t`. Applied at every emit site that consumes a registry-sourced narrative field — `summary`, `behaviorDescription`, `misuseNarrative`, `pathScope`, `network`, `persistence`, `auth`, `secret.maskedValue` / `file` / `rotationUrl`, `mcp.tools[].signature` / `description`, finding `description` / `fix` / `locator`, `nextStep.command` / `url`, alternatives, header publisher / license / scan-age / version label, and the package name itself. Mitigates ANSI-injection / OSC-8 hyperlink-spoof / clear-screen attacks via a malicious `secure --publish` payload.
- `What we observed` findings now render in severity-descending order (CRITICAL first, LOW last; stable within bucket). Previously caller-supplied array order could bury a CRITICAL below a long list of LOWs.
- `BLOCKED` tier verdict-reasoning falls back to `gap` entries when the upstream rule engine emits zero `critical` statements (data-quality bug); falls back to a `Block reasoning unavailable — data error in upstream record.` placeholder when both are empty. Prevents an empty `Why BLOCKED` section.

## 0.4.0

### Added
- `versionLine({ tool, version, telemetry })` — multi-line `--version` output for OpenA2A CLIs. Appends a "Telemetry: on/off (opt-out: ...)" line when a status object is supplied. Structurally typed against `@opena2a/telemetry`'s `status()` so cli-ui takes no hard dep on the telemetry package.
- `runTelemetryCommand(action, input)` — handler for `<tool> telemetry [on|off|status]` subcommands. Returns the string to print; consumers wire it into commander/yargs/etc. in three lines. Default action is `status`; unknown actions return a friendly error.

### Behaviour
- Telemetry-aware helpers are opt-in: tools that haven't integrated `@opena2a/telemetry` yet can call `versionLine({ tool, version })` with no second arg and get just the head line.
- Both helpers print the canonical `opena2a.org/telemetry` policy URL so the per-run banner is unnecessary (matches the spec's disclosure-surfaces amendment).

## 0.3.0

### Added
- `renderCheckBlock(input)` — canonical `check <pkg>` output block. Emits header (name + meta), verdict line, Trust meter (gated on `scanStatus`), trust-level legend, and optional Publisher / Permissions / Revocation / Community scans / Last scan rows. Missing optional fields are hidden, never faked.
- `renderNotFoundBlock(input)` — unified package-not-found output: ecosystem-aware header, optional error hint (for translated git-style misses), Did-you-mean suggestions list, optional skill-fallback CTA. One not-found shape across HMA / opena2a-cli / ai-trust.
- `renderNextSteps(input)` — Next-Steps CTAs with primary-vs-default bullet styling and tone signals. Each CLI passes its own commands; labels stay consistent across CLIs.

### Behaviour
- Trust meter is suppressed when `scanStatus !== 'completed' | 'warnings'` ("a number implies measurement").
- Registry-canonical `trustScore` on the 0-1 scale is accepted and scaled to 0-100 for the meter; callers passing 0-100 work unchanged.
- No new runtime dependencies; primitives return structured `{ label, value, tone }` data so CLIs apply their own chalk palette.

## 0.2.0

### Added
- `renderObservationsBlock` + `buildCategorySummaries` + `buildVerdict` — Surfaces / Checks / Categories / Verdict block for scan output, consumed by HMA / opena2a-cli / ai-trust.
- `analyst-render` helpers for description / threat-level / confidence normalization.

## 0.1.0

### Added
- Initial release: `scoreMeter`, `miniMeter`, `divider`, `normalizeVerdict`, `verdictColor`, `trustLevelLabel`, `trustLevelColor`, `trustLevelLegend`, `scoreColor`, `formatScanAge`.
