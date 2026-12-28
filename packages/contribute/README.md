# @opena2a/contribute

[![npm version](https://img.shields.io/npm/v/@opena2a/contribute.svg)](https://www.npmjs.com/package/@opena2a/contribute)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Shared community trust data contribution client for [OpenA2A](https://github.com/opena2a-org/opena2a) tools. A tool hands it the summary of a scan; it keeps the summary in a queue on the machine and sends the queue to an OpenA2A Registry in batches, once the user has switched contribution on.

This page describes the source in this folder. The package has no runtime dependencies.

Its `package.json` gives version `0.3.0`, and the source has changed since that number was set: the queue kept per Registry, `toWire` and the table of keys, `OPENA2A_HOME` and `origin` all came later, under the same number. [docs/release-readiness.md](../../docs/release-readiness.md) records that npm already serves a `0.3.0` and that the tarball packed from this tree is not the same as it. So a `0.3.0` installed from npm is not known to behave as this page says; the changes reach npm with the next version.

## Install

```bash
npm install @opena2a/contribute
```

## What it does

- **Off until switched on**: `contribute.scanResult` and `contribute.detection` queue nothing and send nothing until `contribute.enabled` is `true` in the user's `config.json`. [When a contribution is sent](#when-a-contribution-is-sent) gives the whole rule, and names the calls that do not read the switch.
- **Counts and outcomes**: a batch holds the keys in the [contribution format](#contribution-format) table and no others. The format has no key for file content, finding text or matched bytes.
- **One identifier per machine and user**: every batch `buildBatch` builds, and so every batch `contribute.flush` sends, carries a contributor token, the same value each time, so batches from one machine and user can be linked to each other.
- **Batched**: events are queued in a file on the machine, and `contribute.flush` sends those queued for one Registry together, by one `POST`.
- **One format**: `submitBatch` copies the keys of the table at the moment of sending and leaves the rest behind.

## When a contribution is sent

### The switch

Contribution is on when `contribute.enabled` is exactly `true` in `~/.opena2a/config.json`. It is off when the file is missing or cannot be read as JSON, and for every other value. `isContributeEnabled()` reads the file on each call. This package reads the file and never writes it.

The folder is `~/.opena2a` unless the environment variable `OPENA2A_HOME` is set and not blank; then it is the folder that variable names, and the three files this package uses are there: `config.json`, which it reads, and `contribute-queue.json` and `contributor-salt`, which it reads and writes, and creates with mode 0600.

No environment variable switches contribution on or off. The package reads `OPENA2A_HOME` (where the files are), `OPENA2A_CONTRIBUTE_DEBUG` (print the request body, below) and the variables listed under [Origin](#origin) (a label, not sent in this version).

### Which call reads the switch

| Call | Reads the switch | What it does |
|------|------------------|--------------|
| `contribute.scanResult(params)` | yes | Switch off: returns at once, queues nothing, sends nothing. Switch on: queues one `scan_result` event, then calls `contribute.flush` when 10 events or more are queued for that Registry |
| `contribute.detection(params)` | yes | The same, for one `detection` event |
| `contribute.flush(registryUrl?, verbose?)` | no | Sends the events queued for the Registry, if there are any |
| `queueEvent(event, registryUrl?)` | no | Writes the event to the queue file. Makes no request |
| `buildBatch(registryUrl?)` | no | Reads the queue. Creates `contributor-salt` when events are queued and the file is missing. Makes no request |
| `submitBatch(batch, registryUrl?, verbose?)` | no | Makes the request, unless there is nothing to send |

The switch guards the two helpers and nothing below them. A tool that calls `queueEvent`, `contribute.flush` or `submitBatch` itself has to call `isContributeEnabled()` first. Switching contribution off does not empty the queue: events queued while it was on stay in `contribute-queue.json`, the two helpers stop adding to it and stop flushing it, and a later call of `contribute.flush` by a tool would still send them. `clearQueue()` empties it.

### The request

A request is made in one place, `submitBatch`, which `contribute.flush` calls. Nothing is sent when the package is imported, on a timer or when the process ends.

- **Where**: `POST` to `/api/v1/contribute` at the Registry address the caller passes as `registryUrl`, with trailing slashes removed. When the caller passes none, the address is `https://api.oa2a.org`. The package contacts no other address.
- **What**: the body is `toWire(batch)` as JSON, the keys of the [contribution format](#contribution-format). The one header the package sets is `Content-Type: application/json`; it adds no credential.
- **Which events**: `contribute.flush` sends the events queued for that Registry. Each queued event is recorded with the address it was queued for, and a flush for one Registry neither sends nor removes the events of another. That record is kept in the queue file and is not part of the request. A tool that calls `submitBatch` itself sends the events of the batch it hands over, whether or not they were ever queued.
- **Afterwards**: when the Registry answers with success, `contribute.flush` removes the events of its batch from the queue, those `toWire` left out of the body among them. When it answers with an error, cannot be reached, or does not answer within 10 seconds, they stay queued for the next flush. `submitBatch` itself neither reads nor changes the queue, whatever the answer.

The queue file holds at most 100 events. When one more is queued, the oldest is removed without being sent.

To see what is sent, set `OPENA2A_CONTRIBUTE_DEBUG=print`: the exact request body is written to stderr, on one line starting with `[opena2a:contribute]`, before the request is made.

## Usage

```typescript
import { contribute } from '@opena2a/contribute';

// Record a scan result (returns without queuing while contribution is off)
await contribute.scanResult({
  tool: 'hackmyagent',
  toolVersion: '0.15.7',
  packageName: 'my-mcp-server',
  packageVersion: '1.0.0',
  ecosystem: 'npm',
  totalChecks: 42, // optional since 0.2.0: report a measured count or omit it

  passed: 38,
  critical: 0,
  high: 1,
  medium: 2,
  low: 1,
  score: 85,
  verdict: 'warn',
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

// Send what is queued for the default Registry now
const accepted: boolean = await contribute.flush();
```

## Exports

Everything the entry point `src/index.ts` exports. `registryUrl` is the address of a Registry; where it is optional and omitted, the default Registry `https://api.oa2a.org` is meant unless the entry says otherwise.

### Helpers

- `contribute` is an object with the three functions below. It is the way in for a tool that reports scans or detections.
- `contribute.scanResult(params): Promise<void>` takes one object: `tool`, `toolVersion`, `packageName`, `passed`, `critical`, `high`, `medium`, `low`, `score`, `verdict` and `durationMs`, and optionally `packageVersion`, `ecosystem`, `totalChecks`, `registryUrl` and `verbose`. While contribution is off it resolves at once. While it is on, it queues one `scan_result` event for `registryUrl` and, when 10 events or more are then queued for that Registry, awaits `contribute.flush(registryUrl, verbose)`. It resolves to nothing either way, whether or not a flush was accepted. It rejects when the queue file cannot be written.
- `contribute.detection(params): Promise<void>` takes one object: `tool`, `toolVersion`, `agentsFound` and `mcpServersFound`, and optionally `frameworkTypes`, `registryUrl` and `verbose`. It behaves as `contribute.scanResult` does, for one `detection` event.
- `contribute.flush(registryUrl?, verbose?): Promise<boolean>` takes the Registry to send to and whether to print the outcome to stderr. It submits the events queued for `registryUrl` to that Registry; events queued for another Registry are neither sent nor removed. It resolves `true` when the batch was accepted and its events removed, or when nothing was queued for that Registry and no request was made. It resolves `false`, and the events stay queued, in four cases: the Registry answered with an error; the request failed, as it does when the Registry cannot be reached; no answer came within 10 seconds; or `toWire` dropped every queued event and no request was made. It does not read the switch.
- `isContributeEnabled(): boolean` takes nothing and returns whether contribution is on: `true` only when `contribute.enabled` is `true` in `config.json`, `false` when the file is missing, unreadable or holds anything else.

### Queue

- `queueEvent(event, registryUrl?): void` takes a `ContributionEvent` and adds it to the queue file, recorded for `registryUrl`. It returns nothing, makes no request and does not read the switch. The queue is shared by every tool on the machine. It keeps the newest 100 events. An event that an older version queued with no recorded Registry is dropped the next time the queue is written, never sent.
- `getQueuedEvents(registryUrl?): ContributionEvent[]` returns the queued events: only those for `registryUrl` when it is given, every queued event when it is omitted.
- `clearQueue(registryUrl?): void` removes the events queued for `registryUrl` when it is given, and the whole queue when it is omitted. It returns nothing.
- `shouldFlush(registryUrl?): boolean` returns whether 10 events or more are queued for `registryUrl`.
- `buildBatch(registryUrl?): ContributionBatch | null` returns a batch of the events queued for `registryUrl`, with the contributor token and the time, or `null` when none are queued for it. It leaves the queue as it is. It adds `origin` only while `SEND_ORIGIN` is `true`.

### Sending

- `submitBatch(batch, registryUrl?, verbose?): Promise<boolean>` takes a `ContributionBatch`, the Registry to send it to and whether to print the outcome to stderr. It sends `toWire(batch)` and resolves `true` only when the Registry accepted it. A `null` or empty batch, or one whose every event `toWire` drops, makes no request and resolves `false`. It never rejects on a failed request, and it does not touch the queue.
- `toWire(batch): WireResult` takes a `ContributionBatch` and returns the request body for it: `{ batch, dropped }`, where `batch` holds only the keys of the [contribution format](#contribution-format) and `dropped` lists the events left out. It makes no request.
- `CONTRIBUTION_WIRE_KEYS` is the frozen list of every key a batch can hold, each written as its path (`events[].package.name`).
- `CONTRIBUTION_TYPES` is the frozen list of the values `events[].type` may hold.
- `CONTRIBUTION_VERDICTS` is the frozen list of the values `events[].scanSummary.verdict` may hold.
- `CONTRIBUTION_ECOSYSTEMS` is the frozen list of the values `events[].package.ecosystem` may hold.
- `CONTRIBUTION_SEVERITIES` is the frozen list of the values a suppression row's `severity` may hold.

### Origin and contributor token

- `detectOrigin(env?): ContributionOrigin` takes a set of environment variables (this process's when omitted) and returns where a batch built in it ran: `user`, `ci`, `test` or `own`. See [Origin](#origin).
- `SEND_ORIGIN` is the switch for the `origin` key, a boolean that is `false` in this version: `buildBatch()` adds no `origin` and `toWire` leaves the key out of the request body.
- `CONTRIBUTION_ORIGINS` is the frozen list of the four values `origin` may hold.
- `getContributorToken(): string` takes nothing and returns the contributor token, 64 hexadecimal characters. It creates `contributor-salt`, and the folder when needed, if the file is missing.
- `peekContributorToken(): string | null` takes nothing and returns the same token without creating anything: `null` when there is no `contributor-salt` yet.

### Types

- `ContributionEvent` is the type of one event: `type`, `tool`, `toolVersion`, `timestamp`, and optionally `package`, `scanSummary`, `detectionSummary`, `behaviorSummary` and `adoptionSummary`.
- `ContributionBatch` is the type of one batch: `contributorToken`, `events`, `submittedAt`, and optionally `origin`.
- `ContributionOrigin` is the type of `origin`: `"user" | "ci" | "test" | "own"`.
- `SuppressionRow` is the type of one row of `suppressed` or `outOfScope`: `checkId`, `name`, `category`, `severity`, `count` and `suppressedBy`.
- `DroppedEvent` is the type of one entry of `dropped`: `index`, the place of the event in the batch handed to `toWire`, and `reason`, the key that ruled it out and what was wrong with it, never the value.
- `WireResult` is the type `toWire` returns: `batch`, the body to send, and `dropped`, a list of `DroppedEvent`.

## Contribution format

A batch is one JSON object sent with `POST` to `/api/v1/contribute` on the Registry. The table lists every key it can hold; `[]` marks a list. A key that is not in the table is not sent: `submitBatch` builds the request body with `toWire(batch)`, which copies only these keys. The same list is exported as `CONTRIBUTION_WIRE_KEYS`, and a test fails when it and this table differ. One key in the table, `origin`, is not sent in this version; its row says why. A key whose value is left out or undefined is not in the JSON.

The columns "Meaning" and "Who fills it" describe a batch `buildBatch` builds. In a batch a tool builds itself and hands to `submitBatch`, every value is the one the tool put there, `contributorToken` and `submittedAt` among them.

The string keys hold what the calling tool puts in them. This package checks the characters of `tool`, `package.name` and `checkId` and the values of the four closed lists, as set out under the table; it copies every other string as it was given, without shortening or hashing it.

| Key | Type | Meaning | Who fills it |
|-----|------|---------|--------------|
| `contributorToken` | string | SHA-256 of the hostname, the user name and a random salt kept in `~/.opena2a/contributor-salt` (in the folder `OPENA2A_HOME` names when that is set); the same value for every batch from this machine and user | `buildBatch()` |
| `events` | list of objects | The queued events for one Registry | `buildBatch()` |
| `submittedAt` | string | ISO 8601 time the batch was built | `buildBatch()` |
| `origin` | string | Where the batch was built: one of `user`, `ci`, `test`, `own`, and nothing else (see [Origin](#origin)). Not sent yet: `SEND_ORIGIN` is `false`, because the Registry is not yet known to accept this key; while it is `false`, `buildBatch()` does not add `origin` and `toWire` leaves it out of the request body | `buildBatch()`, once `SEND_ORIGIN` is `true` |
| `events[].type` | string | Kind of event: one of `scan_result`, `scan_ping`, `detection`, `behavior`, `interaction`, `adoption` | The `contribute` helper, or the tool when it builds the event |
| `events[].tool` | string | Name of the tool that made the event, e.g. `hackmyagent`. Letters, digits and `.` `_` `-` `@` `/` only | The tool |
| `events[].toolVersion` | string | Version of that tool | The tool |
| `events[].timestamp` | string | ISO 8601 time the event was made | The `contribute` helper, or the tool when it builds the event |
| `events[].package` | object | What was scanned | The tool |
| `events[].package.name` | string | Name of what was scanned, as the tool gives it: a tool that passes the name of a folder or the path of a file sends that text. Letters, digits and `.` `_` `-` `@` `/` only | The tool |
| `events[].package.version` | string | Version of what was scanned, when the tool found one | The tool |
| `events[].package.ecosystem` | string | One of `npm`, `pypi`, `github`, `mcp_server`, `a2a_agent`, `skill`, `ai_tool`, `llm`, `library`, `governance`, `trust`. The Registry is not part of this repository; the source records that it keeps an event for `npm`, `pypi` or `github` | The tool |
| `events[].scanSummary` | object | Counts and outcome of one scan; no finding text | The tool |
| `events[].scanSummary.totalChecks` | number | Number of checks the scan ran, from a measured record; left out when the tool has none | The tool |
| `events[].scanSummary.passed` | number | Number of checks that passed | The tool |
| `events[].scanSummary.critical` | number | Number of failed checks of critical severity | The tool |
| `events[].scanSummary.high` | number | Number of failed checks of high severity | The tool |
| `events[].scanSummary.medium` | number | Number of failed checks of medium severity | The tool |
| `events[].scanSummary.low` | number | Number of failed checks of low severity | The tool |
| `events[].scanSummary.score` | number | Score the scan reported | The tool |
| `events[].scanSummary.verdict` | string | Outcome the scan reported: one of `pass`, `warn`, `warnings`, `warning`, `fail`, `safe`, `blocked` | The tool |
| `events[].scanSummary.durationMs` | number | How long the scan took, in milliseconds | The tool |
| `events[].scanSummary.exitCode` | number | Exit code the run returned | The tool |
| `events[].scanSummary.rawScore` | number | Score before it was clamped | The tool |
| `events[].scanSummary.scoreClamped` | boolean | Whether the clamp changed the score | The tool |
| `events[].scanSummary.suppressed` | list of objects | Checks the scan suppressed, one row per check | The tool |
| `events[].scanSummary.suppressed[].checkId` | string | Id of the check, e.g. `CONFIG-004`. Letters, digits and `.` `_` `-` `@` `/` only | The tool |
| `events[].scanSummary.suppressed[].name` | string | Name of the check | The tool |
| `events[].scanSummary.suppressed[].category` | string | Category of the check | The tool |
| `events[].scanSummary.suppressed[].severity` | string | Severity of the check: one of `critical`, `high`, `medium`, `low`, `info` | The tool |
| `events[].scanSummary.suppressed[].count` | number | How many times the check matched | The tool |
| `events[].scanSummary.suppressed[].suppressedBy` | string | What set the check aside, e.g. `.hmaignore` | The tool |
| `events[].scanSummary.outOfScope` | list of objects | Checks the scan left out of scope, one row per check | The tool |
| `events[].scanSummary.outOfScope[].checkId` | string | Id of the check, e.g. `CONFIG-004`. Letters, digits and `.` `_` `-` `@` `/` only | The tool |
| `events[].scanSummary.outOfScope[].name` | string | Name of the check | The tool |
| `events[].scanSummary.outOfScope[].category` | string | Category of the check | The tool |
| `events[].scanSummary.outOfScope[].severity` | string | Severity of the check: one of `critical`, `high`, `medium`, `low`, `info` | The tool |
| `events[].scanSummary.outOfScope[].count` | number | How many times the check matched | The tool |
| `events[].scanSummary.outOfScope[].suppressedBy` | string | What set the check aside, e.g. `.hmaignore` | The tool |
| `events[].detectionSummary` | object | Counts from one detection run | The tool |
| `events[].detectionSummary.agentsFound` | number | Number of agents found | The tool |
| `events[].detectionSummary.mcpServersFound` | number | Number of MCP servers found | The tool |
| `events[].detectionSummary.frameworkTypes` | list of strings | Names of the frameworks found | The tool |
| `events[].behaviorSummary` | object | Counts from runtime monitoring | The tool |
| `events[].behaviorSummary.interactions` | number | Number of interactions seen | The tool |
| `events[].behaviorSummary.successRate` | number | Share of interactions that succeeded | The tool |
| `events[].behaviorSummary.anomalies` | number | Number of anomalies seen | The tool |
| `events[].behaviorSummary.protocols` | list of strings | Names of the protocols seen | The tool |
| `events[].adoptionSummary` | object | Adoption facts | The tool |
| `events[].adoptionSummary.backendType` | string | Kind of secret backend in use | The tool |

`toWire` leaves a whole event out of the batch, and returns it in `dropped` with the reason, when:

- `type`, `scanSummary.verdict`, `package.ecosystem` or a row's `severity` holds a value other than those listed above (exported as `CONTRIBUTION_TYPES`, `CONTRIBUTION_VERDICTS`, `CONTRIBUTION_ECOSYSTEMS`, `CONTRIBUTION_SEVERITIES`);
- `tool`, `package.name` or a row's `checkId` has a character outside letters, digits, `.`, `_`, `-`, `@`, `/`, or is not a string;
- the event is not an object.

`type` and `tool` are read on every event. `package.name` is read when the event has a `package`, `scanSummary.verdict` when it has a `scanSummary`, and `severity` and `checkId` on every row of `suppressed` and `outOfScope`; one that is missing rules the event out as a wrong value does. `package.ecosystem` is read only when it is there.

A value of another type than the table gives for its key is not copied; `null` is copied as `null`. When every event of a batch is left out, no request is made and the queue is left as it is.

### Origin

`origin` says where a batch was built. `detectOrigin()` picks the value from which environment variables are set; the first line that applies gives it:

- `own`: `OPENA2A_OWN_MACHINE` is `1`. The variable is meant for the OpenA2A project's own machines and pipelines. This package only reads it. No workflow of this repository sets it. It is read first because a pipeline that holds it has CI variables set as well.
- `ci`: `CI` or `CONTINUOUS_INTEGRATION` is set, or one of `GITHUB_ACTIONS`, `GITLAB_CI`, `CIRCLECI`, `TRAVIS`, `JENKINS_URL`, `BUILDKITE`, `DRONE`, `TEAMCITY_VERSION`, `TF_BUILD`, `CODEBUILD_BUILD_ID`, `APPVEYOR`, `BITBUCKET_BUILD_NUMBER`, `HEROKU_TEST_RUN_ID`, `SEMAPHORE`, `WOODPECKER_CI`, `NETLIFY`, `VERCEL`, `CF_PAGES`.
- `test`: `VITEST`, `JEST_WORKER_ID` or `NODE_TEST_CONTEXT` is set.
- `user`: none of these is set.

A variable that is empty or holds `0`, `false` or `no` counts as not set. These are the lists `@opena2a/telemetry` reads, and a test fails when the two differ.

The key holds one of the four words. The content of a variable is not copied into it: no host name, job id or repository name.

`origin` is a label. It is not read to decide whether a batch is built or sent: the same events go out for every value, and a value other than the four words is left out of the body while the rest of the batch is sent. It is not a sign of trust either, since any process can set these variables, and it should not raise the weight a receiver gives a batch.

`origin` is not sent in this version. `SEND_ORIGIN` is `false` until the Registry is known to accept the key; setting it to `true` in `src/origin.ts` is the one change that makes `buildBatch()` add `origin` and `toWire` copy it.

## Which call builds which key

Three functions of this package put keys into a contribution. The table lists the keys each one writes.

| Call | Keys it writes |
|------|----------------|
| `contribute.scanResult(params)` | `events[].type`, `events[].tool`, `events[].toolVersion`, `events[].timestamp`, `events[].package`, `events[].package.name`, `events[].package.version`, `events[].package.ecosystem`, `events[].scanSummary`, `events[].scanSummary.totalChecks`, `events[].scanSummary.passed`, `events[].scanSummary.critical`, `events[].scanSummary.high`, `events[].scanSummary.medium`, `events[].scanSummary.low`, `events[].scanSummary.score`, `events[].scanSummary.verdict`, `events[].scanSummary.durationMs` |
| `contribute.detection(params)` | `events[].type`, `events[].tool`, `events[].toolVersion`, `events[].timestamp`, `events[].detectionSummary`, `events[].detectionSummary.agentsFound`, `events[].detectionSummary.mcpServersFound`, `events[].detectionSummary.frameworkTypes` |
| `buildBatch(registryUrl?)` | `contributorToken`, `events`, `submittedAt`, `origin` |

The two helpers set `type` themselves and set `timestamp` to the time of the call; every other value is the one the tool passed, unchanged. `buildBatch` sets `submittedAt` to the time it is called and writes `origin` only while `SEND_ORIGIN` is `true`, which it is not in this version.

Every other key of the [contribution format](#contribution-format) reaches a batch only when a tool builds the data itself: an event it hands to `queueEvent`, or a batch it hands to `submitBatch`. A batch a tool builds can hold any key of the format, those in the table above among them.

## What a run sends

`npm run share-count`, at the root of the repository, counts what this client and the usage events SDK (`@opena2a/telemetry`) queue, send and drop, per kind of event. It starts a stand-in for the receiving endpoint on loopback, points both clients at it, and runs one sequence twice: with sharing switched on, and with it switched off. No real endpoint is called: a request to any address but the stand-in's is refused before it is made and fails the run. The table below is the output of that command, and a test fails when the two differ; `node scripts/share-count.mjs --write` writes it here.

<!-- share-count:start -->
| Sharing | Client | Kind | Events queued | Requests made | Requests accepted | Events sent | Events accepted | Dropped: queue full | Dropped: refused | Dropped: timed out | Dropped: left out | Dropped: debounced | Dropped: in-flight cap |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| on | contribute | `scan_result` | 111 | 99 | 3 | 110 | 104 | 3 | 2 | 1 | 1 | - | - |
| on | contribute | `scan_ping` | 111 | 5 | 3 | 107 | 104 | 3 | 2 | 1 | 1 | - | - |
| on | contribute | `detection` | 111 | 99 | 3 | 110 | 104 | 3 | 2 | 1 | 1 | - | - |
| on | contribute | `behavior` | 111 | 5 | 3 | 107 | 104 | 3 | 2 | 1 | 1 | - | - |
| on | contribute | `interaction` | 111 | 5 | 3 | 107 | 104 | 3 | 2 | 1 | 1 | - | - |
| on | contribute | `adoption` | 111 | 5 | 3 | 107 | 104 | 3 | 2 | 1 | 1 | - | - |
| on | usage events | `install` | 0 | 0 | 0 | 0 | 0 | - | 0 | 0 | - | 0 | 0 |
| on | usage events | `start` | 9 | 7 | 2 | 7 | 2 | - | 1 | 4 | - | 1 | 1 |
| on | usage events | `command` | 9 | 7 | 2 | 7 | 2 | - | 1 | 4 | - | 1 | 1 |
| on | usage events | `error` | 9 | 7 | 2 | 7 | 2 | - | 1 | 4 | - | 1 | 1 |
| off | contribute | `scan_result` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | - |
| off | contribute | `scan_ping` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | - |
| off | contribute | `detection` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | - |
| off | contribute | `behavior` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | - |
| off | contribute | `interaction` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | - |
| off | contribute | `adoption` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | - |
| off | usage events | `install` | 0 | 0 | 0 | 0 | 0 | - | 0 | 0 | - | 0 | 0 |
| off | usage events | `start` | 0 | 0 | 0 | 0 | 0 | - | 0 | 0 | - | 0 | 0 |
| off | usage events | `command` | 0 | 0 | 0 | 0 | 0 | - | 0 | 0 | - | 0 | 0 |
| off | usage events | `error` | 0 | 0 | 0 | 0 | 0 | - | 0 | 0 | - | 0 | 0 |
<!-- share-count:end -->

How to read it:

- **Events queued**: events that entered the local queue. The usage events SDK has no queue, so there it is the calls made while the SDK reports telemetry on.
- **Requests made**: requests that left the process. **Requests accepted**: those the stand-in answered with success.
- **Events sent**: queued events that were in at least one request. **Events accepted**: those in a request the stand-in accepted.
- **Dropped** columns: where every other queued event ended. `-` marks a reason the client does not have.
  - *queue full*: the queue keeps 100 events, and a newer event pushed this one out. Counted only for the oldest event when one more than 100 is queued, and only when every other queued event is still there.
  - *refused*: the endpoint answered with an error. A contribute event stays queued for the next flush, and is counted only when it did; a usage event is not sent again.
  - *timed out*: no answer within the client's limit (10 s for a contribute batch, 2 s for a usage event). A contribute event is counted only when it stayed queued.
  - *left out*: `toWire` ruled the event out of the batch (here, a tool name with a space in it). Counted only for an event `toWire` names in its `dropped` list, not for one that is merely missing from a request.
  - *debounced*: a usage event made within 200 ms of the last one sent.
  - *in-flight cap*: a usage event made while 4 requests were waiting for an answer.

The sequence, per kind. Contribute: 3 events and an accepted flush; 2 events and a refused flush; 103 events while the endpoint refuses, then an accepted flush; 1 event with a tool name outside the format beside 1 good one; 1 event and a flush that is never answered. Usage events: 1 accepted; 2 back to back; 1 refused; 5 that are never answered.

With sharing on, every queued event is in exactly one of **Events accepted** or a **Dropped** column, and the command fails when one is not. No event gets a reason for being missing: the queue is read after every call into the client, and an event that has left it without an accepted request, a `toWire` report or the size limit to account for it fails the run, whatever its earlier requests ended as. With sharing off, every count is zero, and the command fails when one request is seen.

What the numbers show about the client as it is:

- `scan_result` and `detection` have a helper that flushes once 10 events are queued, so while the endpoint refuses, each further event makes one more request (99 against 5 for the other kinds).
- `scan_ping`, `behavior`, `interaction` and `adoption` have no helper. A tool queues them with `queueEvent`, which does not read the switch: the tool checks `isContributeEnabled()` first, and so does the command.
- No call of the usage events SDK makes an `install` event, so its row is zero with sharing on as well.

## Part of OpenA2A

The package is published to npm as `@opena2a/contribute`, for OpenA2A tools to share one queue and one format. For the CLI, see the [main repository](https://github.com/opena2a-org/opena2a).

In this repository `opena2a-cli` calls `contribute.scanResult`, from [`packages/cli/src/util/report-submission.ts`](../cli/src/util/report-submission.ts). `opena2a-cli` depends on the published `@opena2a/contribute` `0.1.0`, not on the source in this folder. That release is older than `toWire` and the table of keys, the queue kept per Registry, `OPENA2A_HOME` and `origin`: its `submitBatch` sends the batch as it was given. What this page says holds for a tool built against the source in this folder.

## License

[Apache-2.0](LICENSE)
