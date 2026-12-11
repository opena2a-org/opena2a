# @opena2a/contribute

[![npm version](https://img.shields.io/npm/v/@opena2a/contribute.svg)](https://www.npmjs.com/package/@opena2a/contribute)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Shared community trust data contribution client for [OpenA2A](https://github.com/opena2a-org/opena2a) tools.

## Install

```bash
npm install @opena2a/contribute
```

## What It Does

When a user opts in, an OpenA2A tool can contribute summaries of its scans to the OpenA2A Registry. This package is the client that queues those summaries on the user's machine and submits them in batches. In this repository, opena2a-cli calls it from `packages/cli/src/util/report-submission.ts`.

- **Opt-in only**: every call is a no-op until the user has opted in (see [When data is sent](#when-data-is-sent)).
- **Summaries only**: a contribution holds the fields listed under [What a contribution holds](#what-a-contribution-holds): a package's name, version and ecosystem, counts, a score and a verdict. There is no field for source code, file contents or secrets, and this package never reads the scanned project's files.
- **Batched**: events are queued in a local file and submitted together.
- **One format**: every tool that uses this client sends the same shape.

The package has no dependencies.

## When data is sent

Nothing is queued or sent unless `~/.opena2a/config.json` holds `"contribute": { "enabled": true }`. The parent tool writes that file when the user agrees to contribute (for opena2a-cli, `opena2a config contribute on`). `isContributeEnabled()` reads the file on every call; when the file is missing, cannot be parsed, or `contribute.enabled` is anything but `true`, it returns `false` and `contribute.scanResult` and `contribute.detection` return at once without writing anything. The package reads no environment variable and no command-line flag: the config file is the only switch.

`contribute.flush` and the low-level exports (`queueEvent`, `buildBatch`, `submitBatch`, ...) do not check consent themselves; a tool that calls them directly is responsible for checking `isContributeEnabled()` first.

Once enabled:

1. `contribute.scanResult` or `contribute.detection` appends one event to the queue file `~/.opena2a/contribute-queue.json` (mode 0600), recorded with the Registry it is meant for. The queue is shared by every tool on the machine and keeps at most the newest 100 events.
2. When 10 events or more are queued for that Registry, the same call flushes them. Fewer than that stay queued until a later call reaches the threshold or the tool calls `contribute.flush()`.
3. A flush sends one HTTP `POST` with a JSON body (a `ContributionBatch`) to `<registry>/api/v1/contribute`. The Registry is the `registryUrl` the tool passed, with trailing slashes removed, or `https://api.oa2a.org` when it passed none, so the default address is `https://api.oa2a.org/api/v1/contribute`. Only events queued for that Registry are sent; the Registry each event was queued for is removed before it leaves the machine.
4. When the Registry accepts the batch, its events are removed from the queue. When it refuses the batch, or gives no response within 10 seconds, or cannot be reached, the events stay queued for the next flush. A refused or failed request never throws.

Events left in the queue by an older version that recorded no Registry are dropped, never sent.

## What a contribution holds

These are the fields of the JSON body a flush sends, as declared in `src/types.ts`. Fields marked optional are left out when the tool has no value for them.

### The batch: `ContributionBatch`

- `contributorToken` — the contributor token (see `getContributorToken`): a SHA-256 hex digest, never the host name or user name it is made from.
- `events` — the queued `ContributionEvent`s for this Registry.
- `submittedAt` — ISO 8601 time the batch was built.

### Each event: `ContributionEvent`

- `type` — one of `"scan_result" | "scan_ping" | "detection" | "behavior" | "interaction" | "adoption"`.
- `tool` — name of the tool that produced the event, as the tool passed it.
- `toolVersion` — version of that tool, as the tool passed it.
- `timestamp` — ISO 8601 time the event was recorded.
- `package` — optional: the package that was scanned.
- `scanSummary` — optional: the outcome of a scan, with no raw findings.
- `detectionSummary` — optional: what a detection run found.
- `behaviorSummary` — optional: a runtime behavior summary.
- `adoptionSummary` — optional: adoption stats.

### `ContributionEvent.package`

- `name` — the package name.
- `version` — optional: the package version.
- `ecosystem` — optional: the package ecosystem, e.g. `npm`.

### `ContributionEvent.scanSummary`

- `totalChecks` — optional: the number of checks run, from a measured coverage record; omitted rather than estimated.
- `passed` — checks that passed.
- `critical` — critical findings.
- `high` — high findings.
- `medium` — medium findings.
- `low` — low findings.
- `score` — the scan's score.
- `verdict` — the scan's verdict, as the tool passed it.
- `durationMs` — how long the scan took, in milliseconds.
- `exitCode` — optional: the exit code the run returned.
- `rawScore` — optional: the score before clamping.
- `scoreClamped` — optional: whether the clamp changed the score.
- `suppressed` — optional: one `SuppressionRow` per check the scan suppressed.
- `outOfScope` — optional: one `SuppressionRow` per check the scan scoped out.

### `SuppressionRow`

- `checkId` — the check's id.
- `name` — the check's name.
- `category` — the check's category.
- `severity` — the check's severity.
- `count` — how many times it was suppressed or scoped out.
- `suppressedBy` — what suppressed or scoped it out.

A row holds no file path and no matched content.

### `ContributionEvent.detectionSummary`

- `agentsFound` — AI agents found.
- `mcpServersFound` — MCP servers found.
- `frameworkTypes` — optional: names of the agent frameworks found.

### `ContributionEvent.behaviorSummary`

- `interactions` — interactions observed.
- `successRate` — share of them that succeeded.
- `anomalies` — anomalies observed.
- `protocols` — optional: protocols seen.

### `ContributionEvent.adoptionSummary`

- `backendType` — optional: the backend in use.

### What each call fills

`contribute.scanResult` and `contribute.detection` build an event from their arguments and fill exactly these fields; every other field of the event is left out. A tool that needs the other fields (`exitCode`, `suppressed`, a `behaviorSummary`, ...) builds the event itself and passes it to `queueEvent`.

- `contribute.scanResult` — `type` (always `scan_result`), `tool`, `toolVersion`, `timestamp`, `package.name`, `package.version`, `package.ecosystem`, `scanSummary.totalChecks`, `scanSummary.passed`, `scanSummary.critical`, `scanSummary.high`, `scanSummary.medium`, `scanSummary.low`, `scanSummary.score`, `scanSummary.verdict`, `scanSummary.durationMs`.
- `contribute.detection` — `type` (always `detection`), `tool`, `toolVersion`, `timestamp`, `detectionSummary.agentsFound`, `detectionSummary.mcpServersFound`, `detectionSummary.frameworkTypes`.

## Usage

```ts
import { contribute } from '@opena2a/contribute';

// Record a scan result (no-op unless the user has opted in)
await contribute.scanResult({
  tool: 'hackmyagent',
  toolVersion: '0.15.7',
  packageName: 'my-mcp-server',
  packageVersion: '1.0.0',
  ecosystem: 'npm',
  totalChecks: 42, // optional: report a measured count or omit it
  passed: 38,
  critical: 0,
  high: 1,
  medium: 2,
  low: 1,
  score: 85,
  verdict: 'WARN',
  durationMs: 1200,
});

// Record a detection event
await contribute.detection({
  tool: 'opena2a-cli',
  toolVersion: '0.8.21',
  agentsFound: 3,
  mcpServersFound: 5,
  frameworkTypes: ['claude', 'openai'],
});

// Submit what is queued for the default Registry now
const sent: boolean = await contribute.flush();
```

## Reference

Every export of the entry point, `src/index.ts`.

- `contribute` — the object tools call. It has three methods:
  - `contribute.scanResult(params)` takes `tool`, `toolVersion`, `packageName`, `passed`, `critical`, `high`, `medium`, `low`, `score`, `verdict` and `durationMs`, and optionally `packageVersion`, `ecosystem`, `totalChecks`, `registryUrl` and `verbose`. It queues a `scan_result` event for `registryUrl` (the default Registry when omitted) and flushes when the threshold is reached. Returns `Promise<void>`; does nothing unless contribution is enabled.
  - `contribute.detection(params)` takes `tool`, `toolVersion`, `agentsFound` and `mcpServersFound`, and optionally `frameworkTypes`, `registryUrl` and `verbose`. It queues a `detection` event the same way. Returns `Promise<void>`; does nothing unless contribution is enabled.
  - `contribute.flush(registryUrl?, verbose?)` submits the events queued for `registryUrl` (the default Registry when omitted); events queued for another Registry are neither sent nor removed. Returns `Promise<boolean>`: `true` when the batch was accepted and its events removed, or nothing was queued for that Registry and no request was made; `false` when the Registry refused the batch or could not be reached, and the events stay queued. `verbose` prints the reason to stderr. It does not check consent.
- `isContributeEnabled()` — takes nothing and returns `boolean`: `true` only when `~/.opena2a/config.json` holds `contribute.enabled: true`.
- `queueEvent(event, registryUrl?)` — low-level: takes a `ContributionEvent` and appends it to the local queue, recorded for `registryUrl` (the default Registry when omitted). Returns `void`. Does not check consent and does not flush.
- `getQueuedEvents(registryUrl?)` — low-level: returns the queued events as `ContributionEvent[]`; only those for `registryUrl` when given, every queued event otherwise.
- `clearQueue(registryUrl?)` — low-level: empties the local queue, or removes only the events for `registryUrl` when given. Returns `void`.
- `shouldFlush(registryUrl?)` — returns `boolean`: whether the events queued for `registryUrl` (the default Registry when omitted) have reached the flush threshold of 10.
- `buildBatch(registryUrl?)` — returns a `ContributionBatch` of the events queued for `registryUrl` (the default Registry when omitted), with the contributor token and the time; `null` when none are queued for it. Creates the contributor salt if there is none yet.
- `submitBatch(batch, registryUrl?, verbose?)` — takes a `ContributionBatch` (or `null`) and posts it to the Registry. Returns `Promise<boolean>`: `true` only when the Registry accepted it; a `null` or empty batch makes no request and resolves `false`. It does not remove anything from the queue.
- `getContributorToken()` — returns the contributor token as a `string`: a SHA-256 hex digest of the host name, the user name and a random salt kept in `~/.opena2a/contributor-salt` (mode 0600). Creates the salt on first use.
- `peekContributorToken()` — returns the token `getContributorToken` would return, or `null` when there is no salt yet. Never creates the salt or its directory.
- `ContributionEvent` — type of one event; its fields are listed under [What a contribution holds](#what-a-contribution-holds).
- `ContributionBatch` — type of the body a flush posts: `contributorToken`, `events` and `submittedAt`.
- `SuppressionRow` — type of one row of `scanSummary.suppressed` or `scanSummary.outOfScope`: check id-level metadata, no path and no matched content.

## Part of OpenA2A

This package is used by [opena2a-cli](../cli/README.md), [HackMyAgent](https://github.com/opena2a-org/hackmyagent) and other OpenA2A tools. For the CLI, see the [main repository](https://github.com/opena2a-org/opena2a).

## License

Apache-2.0
