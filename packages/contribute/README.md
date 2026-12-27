# @opena2a/contribute

[![npm version](https://img.shields.io/npm/v/@opena2a/contribute.svg)](https://www.npmjs.com/package/@opena2a/contribute)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Shared community trust data contribution client for [OpenA2A](https://github.com/opena2a-org/opena2a) tools.

## Install

```bash
npm install @opena2a/contribute
```

## What It Does

When users opt in, OpenA2A tools (HackMyAgent, opena2a-cli, Browser Guard) can contribute scan summaries to the [OpenA2A Registry](https://registry.opena2a.org). This package provides the shared client that all tools use to queue and submit that data.

- **Opt-in only** -- no data is sent unless the user explicitly enables contribution
- **Summaries only** -- aggregate scan summaries are submitted, never source code or secrets
- **Batched** -- events are queued locally and flushed in batches to reduce network calls
- **One format** -- a batch is sent with the keys in the [contribution format](#contribution-format) table and no others; `submitBatch` copies those keys at the moment of sending and leaves the rest behind

## Usage

```typescript
import { contribute } from '@opena2a/contribute';

// Record a scan result (no-op if contribution is disabled)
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

// Manually flush queued events
await contribute.flush();
```

## API

| Export | Description |
|--------|------------|
| `contribute.scanResult(params)` | Queue a scan result event |
| `contribute.detection(params)` | Queue a detection event |
| `contribute.flush(registryUrl?, verbose?)` | Submit the events queued for `registryUrl` (the default Registry when omitted) to that Registry; events queued for another Registry are neither sent nor removed. Resolves `true` when the batch was accepted and its events removed, or nothing was queued for that Registry and no request was made; `false` when the Registry refused the batch or could not be reached, and the events stay queued. `verbose` prints the reason to stderr |
| `isContributeEnabled()` | Check if contribution is enabled (`contribute.enabled: true` in `~/.opena2a/config.json`, written by the parent tool's consent prompt; every call is a no-op until then) |
| `queueEvent(event, registryUrl?)` | Low-level: add an event to the local queue, recorded for `registryUrl` (the default Registry when omitted). The queue is shared by every tool on the machine; events queued by an older version with no recorded Registry are dropped, never sent |
| `getQueuedEvents(registryUrl?)` | Low-level: read queued events; only those for `registryUrl` when given |
| `clearQueue(registryUrl?)` | Low-level: clear the local queue; only the events for `registryUrl` when given |
| `shouldFlush(registryUrl?)` | Check if the events queued for `registryUrl` have reached the flush threshold |
| `buildBatch(registryUrl?)` | Build a submission batch from the events queued for `registryUrl`; returns `null` when none are queued for it. Adds `origin` only while `SEND_ORIGIN` is `true` |
| `submitBatch(batch, registryUrl?, verbose?)` | Submit a batch to the Registry API; the body is `toWire(batch)`. Resolves `true` only when the Registry accepted it; a `null` or empty batch, or one whose every event `toWire` drops, makes no request and resolves `false` |
| `toWire(batch)` | The request body for a batch: `{ batch, dropped }`, where `batch` holds only the keys of the [contribution format](#contribution-format) and `dropped` lists the events left out, by index and reason |
| `CONTRIBUTION_WIRE_KEYS` | Frozen list of every key a batch can hold, by path (`events[].package.name`) |
| `detectOrigin(env?)` | Where a batch built in `env` (this process's environment when omitted) ran: `user`, `ci`, `test` or `own`. See [Origin](#origin) |
| `SEND_ORIGIN` | The switch for the `origin` key, `false` in this version: `buildBatch()` adds no `origin` and `toWire` leaves the key out of the request body |
| `CONTRIBUTION_ORIGINS` | Frozen list of the four values `origin` may hold |
| `getContributorToken()` | Get or create the contributor token |
| `peekContributorToken()` | Get the contributor token without creating it; null if there is none yet |

## Contribution format

A batch is one JSON object sent with `POST` to `/api/v1/contribute` on the Registry. The table lists every key it can hold; `[]` marks a list. A key that is not in the table is not sent: `submitBatch` builds the request body with `toWire(batch)`, which copies only these keys. The same list is exported as `CONTRIBUTION_WIRE_KEYS`, and a test fails when it and this table differ. One key in the table, `origin`, is not sent in this version; its row says why.

| Key | Type | Meaning | Who fills it |
|-----|------|---------|--------------|
| `contributorToken` | string | SHA-256 of the hostname, the user name and a random salt kept in `~/.opena2a/contributor-salt`; the same value for every batch from this machine and user | `buildBatch()` |
| `events` | list of objects | The queued events for one Registry | `buildBatch()` |
| `submittedAt` | string | ISO 8601 time the batch was built | `buildBatch()` |
| `origin` | string | Where the batch was built: one of `user`, `ci`, `test`, `own`, and nothing else (see [Origin](#origin)). Not sent yet: `SEND_ORIGIN` is `false`, because the Registry is not yet known to accept this key; while it is `false`, `buildBatch()` does not add `origin` and `toWire` leaves it out of the request body | `buildBatch()`, once `SEND_ORIGIN` is `true` |
| `events[].type` | string | Kind of event: one of `scan_result`, `scan_ping`, `detection`, `behavior`, `interaction`, `adoption` | The `contribute` helper, or the tool when it builds the event |
| `events[].tool` | string | Name of the tool that made the event, e.g. `hackmyagent`. Letters, digits and `.` `_` `-` `@` `/` only | The tool |
| `events[].toolVersion` | string | Version of that tool | The tool |
| `events[].timestamp` | string | ISO 8601 time the event was made | The `contribute` helper, or the tool when it builds the event |
| `events[].package` | object | What was scanned | The tool |
| `events[].package.name` | string | Name of what was scanned, as the tool names it: today a published package name, the name of the scanned folder, the scanned file as given, `_ping`, or `agent-trust`. Letters, digits and `.` `_` `-` `@` `/` only | The tool |
| `events[].package.version` | string | Version of what was scanned, when the tool found one | The tool |
| `events[].package.ecosystem` | string | One of `npm`, `pypi`, `github`, `mcp_server`, `a2a_agent`, `skill`, `ai_tool`, `llm`, `library`, `governance`, `trust`. The Registry keeps an event for `npm`, `pypi` or `github` | The tool |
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

`toWire` leaves a whole event out of the batch, and returns it in `dropped` with the key at fault, when:

- `type`, `scanSummary.verdict`, `package.ecosystem` or a row's `severity` holds a value other than those listed above (exported as `CONTRIBUTION_TYPES`, `CONTRIBUTION_VERDICTS`, `CONTRIBUTION_ECOSYSTEMS`, `CONTRIBUTION_SEVERITIES`);
- `tool`, `package.name` or a row's `checkId` has a character outside letters, digits, `.`, `_`, `-`, `@`, `/`.

A value of another type than the table gives for its key is not copied. When every event of a batch is left out, no request is made.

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

To see what is sent, set `OPENA2A_CONTRIBUTE_DEBUG=print`: the exact request body is written to stderr, on one line starting with `[opena2a:contribute]`, before the request is made.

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

This is an internal package used by [opena2a-cli](https://github.com/opena2a-org/opena2a), [HackMyAgent](https://github.com/opena2a-org/hackmyagent), and other OpenA2A tools. For the CLI, see the [main repository](https://github.com/opena2a-org/opena2a).

## License

Apache-2.0
