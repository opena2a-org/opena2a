# @opena2a/telemetry

Tier-1 usage telemetry SDK for OpenA2A CLIs and tools.

Fires usage events (tool name, version, command name, success, duration, an optional outcome reason, platform, node major, install ID) to the OpenA2A Registry at `api.oa2a.org` (see [Where events are sent](#where-events-are-sent)). Each event carries an install ID that identifies the machine, so the data is personal data; the ID is derived from the OS machine ID, and https://opena2a.org/privacy explains how the ID is made. The keys of the payload are listed under [What's collected](#whats-collected). **No content collection** — no file paths, no scanned content, no prompts, no responses, no env vars, no IP storage. Schema and rationale: [`opena2a.org/telemetry`](https://opena2a.org/telemetry) (canonical disclosure).

## Install

```bash
npm install @opena2a/telemetry
```

## Usage

```ts
import * as tele from "@opena2a/telemetry";

await tele.init({ tool: "dvaa", version: "0.8.1" });
tele.start();
await tele.track("scan", { success: true, durationMs: 312 });
tele.error("scan", "HMA_TIMEOUT");
```

`start()`, `track()` and `error()` send nothing until `init()` has run, and nothing while events are off (see [Switches](#switches)). Network failures, rate-limiting (429) and timeouts are swallowed: no function here throws or rejects because a request failed. **No first-run banner is emitted** (deliberate; see [disclosure surfaces](#disclosure-surfaces)).

## Exports

The entry point exports the names below and no others.

- `init(opts)`: reads the switches, decides whether events are on for this process, and keeps the tool name and version that later events carry. It sends nothing.
- `start()`: sends a `start` event. It returns at once, without waiting for the request.
- `track(name, fields?)`: sends a `command` event with the command name and the optional `success`, `durationMs` and `reason` (see [the `reason` field](#the-reason-field)). Its promise resolves when the request has settled.
- `error(name, code)`: sends an `error` event, whose `name` is the command name and the failure code joined by a colon. It returns at once.
- `status()`: returns a `Status`, for a tool to build its `--version` line and its `telemetry` subcommand from (see the `@opena2a/cli-ui` helpers). It works before `init()`.
- `setOptOut(enabled)`: writes the choice to the config file and returns the `Status` then in force. The argument is the state to save, so `setOptOut(false)` turns events off and `setOptOut(true)` turns them on.
- `flush()`: waits until the requests in flight have settled. Call it before `process.exit()`; when the process ends on its own, the package waits by itself.
- `successFromExitCode(exitCode, semanticSuccessCodes?)`: turns an exit code into the `success` boolean for `track()`. See [crash-rate semantics](#crash-rate-semantics-for-success).
- `POLICY_URL`: the address of the policy page, `https://opena2a.org/telemetry`.
- `USAGE_REASONS`: the array of the values `reason` may hold.
- `InitOptions` (type): what `init()` takes, `{ tool, version }`.
- `TrackFields` (type): the second argument of `track()`, `{ success?, durationMs?, reason? }`.
- `Status` (type): what `status()` and `setOptOut()` return, `{ enabled, configPath, policyURL, installId, suppressedBy? }`. `installId` is `null` while events are off.
- `SuppressionReason` (type): the values of `suppressedBy`, listed under [Turning events off](#turning-events-off).
- `UsageEvent` (type): one event as it is sent, with the keys listed under [What's collected](#whats-collected).
- `UsageReason` (type): one of the values in `USAGE_REASONS`.

## Where events are sent

Each event is one HTTPS POST to the OpenA2A Registry, at `https://api.oa2a.org/api/v1/telemetry/v1/event`, with the event as its JSON body. The package does not read the answer, and gives the request up after 2 seconds.

`OPENA2A_TELEMETRY_URL` replaces that address: while it is set, every event goes to the URL it holds and none goes to `api.oa2a.org`. It is not an off switch.

Not every call sends. An event that follows another within 200 ms in the same process is dropped, and so is one made while four requests are still in flight.

## Crash-rate semantics for `success`

The `success` field in invocation telemetry follows **crash-rate semantics**: `success: false` means the command itself failed to execute (config error, network failure, exception, integrity violation) — NOT "the user got a result they didn't want."

Some CLIs use exit codes ≥ 2 for semantic outcomes the command achieved correctly. Example: `ai-trust check <not-found-pkg>` exits 2 to signal "I checked, the package isn't in the registry." That's the command doing its job, not a crash. Pass those codes as the optional second argument so the dashboard signal reflects actual crash rate:

```ts
// POSIX default — exit 2 is a failure
success: tele.successFromExitCode(process.exitCode),

// ai-trust — exit 2 is a not-found outcome, not a crash
success: tele.successFromExitCode(process.exitCode, [2]),

// Multiple semantic codes are supported
success: tele.successFromExitCode(process.exitCode, [2, 3]),
```

Validation always wins. Out-of-range values (< 0 or > 255), non-finite numbers, and unparseable strings continue to return `false` even when listed in `semanticSuccessCodes`. A programming-bug-tier value (e.g. `[256]`) is treated as a programming bug, not a semantic override.

## The `reason` field

`reason` says why a command ended the way it did. It is one of six static values, exported as `USAGE_REASONS`: `findings`, `no-verdict`, `error`, `unmeasured`, `incomplete`, `refused`.

**Pending.** `reason` is not in a published release of this package yet. It ships once the Registry stores the field; until then no published version sends it.

```ts
await tele.track("secure", {
  success: tele.successFromExitCode(process.exitCode),
  reason: "refused",
});
```

The calling tool picks the value; it is never derived from arguments, so no user input reaches the wire. `track()` checks the value at runtime and drops anything outside the list, so a JavaScript caller or a type cast cannot send a free-form string. Omit `reason` and the payload carries no `reason` key.

## Disclosure surfaces

Per the spec, this SDK does not emit a per-run CLI banner. Disclosure is discoverable via four other surfaces:

1. **Policy page** — [`opena2a.org/telemetry`](https://opena2a.org/telemetry).
2. **README section** — every consuming tool's README has a `## Telemetry` section.
3. **`<tool> --version` line** — appended by `@opena2a/cli-ui`'s `versionLine()` helper.
4. **`<tool> telemetry [on|off|status]`** — built with `@opena2a/cli-ui`'s `runTelemetryCommand()` helper.

## Switches

Events are on unless a switch below turns them off. This package reads every switch in this section itself, so each one works the same way in every tool built on it, `opena2a` included. [The `opena2a` CLI](#switches-of-the-opena2a-cli) adds a subcommand of its own.

### Turning events off

A variable in this table counts as set when it holds any value but an empty one, `0`, `false` or `no`, in any letter case and with the spaces around it ignored.

| Switch | Events are off when | `suppressedBy` |
|--------|---------------------|----------------|
| `OPENA2A_TELEMETRY` | its value is `off`, `0`, `false` or `no` (any letter case, spaces around it ignored). Nothing turns events back on | `"env-opt-out"` |
| the config file | it holds `"enabled": false`. `setOptOut(false)` writes exactly that; so does an edit by hand | none |
| `DO_NOT_TRACK` | it is set. Nothing turns events back on | `"do-not-track"` |
| `CI`, `CONTINUOUS_INTEGRATION` | either is set | `"ci"` |
| `GITHUB_ACTIONS`, `GITLAB_CI`, `CIRCLECI`, `TRAVIS`, `JENKINS_URL`, `BUILDKITE`, `DRONE`, `TEAMCITY_VERSION`, `TF_BUILD`, `CODEBUILD_BUILD_ID`, `APPVEYOR`, `BITBUCKET_BUILD_NUMBER`, `HEROKU_TEST_RUN_ID`, `SEMAPHORE`, `WOODPECKER_CI`, `NETLIFY`, `VERCEL`, `CF_PAGES` | any of these CI vendor markers is set | `"ci"` |
| `VITEST`, `JEST_WORKER_ID`, `NODE_TEST_CONTEXT` | any of these test runner markers is set | `"test-runner"` |
| a temporary home | the config directory or the home directory is inside the system temporary directory | `"ephemeral-home"` |

The config file is `~/.config/opena2a/telemetry.json`, or `$XDG_CONFIG_HOME/opena2a/telemetry.json` when `XDG_CONFIG_HOME` is set.

The last column is what `status()` reports in `suppressedBy`. When more than one row applies, `"env-opt-out"` is reported before any other; `"enabled": false` in the config file then hides the rest, with no `suppressedBy`; the others follow in the order of the table.

### Turning events back on

`OPENA2A_TELEMETRY` set to `on`, `1`, `true` or `yes` turns events back on where `"ci"`, `"test-runner"` or `"ephemeral-home"` would hold them off, and nowhere else: it does not undo `"enabled": false` in the config file, and it does not undo `DO_NOT_TRACK`. `setOptOut(true)` undoes `"enabled": false` and nothing else. See [automatic suppression](#automatic-suppression) for the reasons.

### Printing events

`OPENA2A_TELEMETRY_DEBUG=print` writes each event to stderr just before it is sent (see [Audit](#audit)). It prints what is sent and nothing more: while events are off, nothing is printed.

### Switches of the `opena2a` CLI

`opena2a` starts this package, so every switch above works on it unchanged. Two things are the CLI's own and not part of this package:

- `opena2a telemetry off`, `opena2a telemetry on` and `opena2a telemetry status`. The first two call `setOptOut()`, so they write the config file above; the third prints `status()`. Another tool has such a subcommand only when it adds one.
- A second reading of `DO_NOT_TRACK`, by the same rule. When the variable is set, the CLI starts this package with `OPENA2A_TELEMETRY=off`, so events stay off even with a version of this package that does not read `DO_NOT_TRACK`.

`opena2a` has no command-line flag that turns events off.

## No install ID while events are off

While events are off, for any reason in the table under
[Turning events off](#turning-events-off), no install ID exists.
None is derived (no machine-id read, no `ioreg` or `reg query` probe, no
hostname hash), `status().installId` is `null`, and an ID stored by an earlier
run is deleted from `telemetry.json` on the next run. An explicit
`"enabled": false` in that file is kept.

## Automatic suppression

Telemetry is **off by default** in these cases, with no configuration:

- **CI / build environments** — detected via `CI`, `CONTINUOUS_INTEGRATION`, or a
  vendor marker (the full list is under [Turning events off](#turning-events-off)).
  `CI=false` / `CI=0` is honored as "not CI".
- **`DO_NOT_TRACK`** — the [cross-vendor convention](https://consoledonottrack.com/).
  Any value other than an empty one, `0`, `false` or `no` opts out.
- **Test runners**: `VITEST`, `JEST_WORKER_ID` or `NODE_TEST_CONTEXT` is set. Vitest,
  Jest and `node --test` set these in the processes that run tests, and a CLI a test
  spawns inherits them. `NODE_ENV=test` is not used: applications set it for their own
  reasons.
- **Temporary homes**: the config directory (`$XDG_CONFIG_HOME/opena2a` or
  `~/.config/opena2a`) or the home directory is inside the system temporary directory
  (`os.tmpdir()`, which follows TMPDIR, TMP or TEMP), as with
  `HOME=$(mktemp -d)`. The config file there is discarded after the run, so every run
  would look like a first run on a new machine. Symlinks are resolved before the
  paths are compared. A throwaway home elsewhere, such as a container filesystem, is
  not detected.

Why: `install_id` is derived from the OS machine-id, falling back to a hash of the
hostname when that probe fails. CI runners are provisioned fresh for each job, so
the machine-id (or the hostname fallback) differs on every run — **a CI run
typically minted a new `install_id` and was counted as a distinct install and
active user**. Left unsuppressed, adoption metrics grow with build frequency rather
than with real usage. Bots are not users.

Two honest caveats. Self-hosted or reused runners have a *stable* machine-id, so
they collapse onto one persistent identity rather than inflating — a different
distortion, not this one. And `CI` is a proxy for ephemerality, not a synonym: a
throwaway `docker run`, a devcontainer rebuild, or a sandboxed `npx` hits the same
fallback path while setting none of these variables. This suppression covers the
CI-labeled population, which is the bulk of it, not the whole class.

The reasons are **not peers**:

- `DO_NOT_TRACK` is a deliberate user intent, in the same tier as `telemetry off`.
  **Nothing overrides it** — see below.
- CI-ness, a test runner and a temporary home are facts about where the process
  runs, not choices, so an explicit opt-in may override them.

Suppression is computed per-invocation and is **never written to the config file**:
the file records what the user chose, not where the process happened to run.

To exercise the real ingest path from your own CI or end-to-end tests, set an
explicit `OPENA2A_TELEMETRY=on` (also `1`, `true`, `yes`). That overrides **CI,
test-runner and temporary-home detection only**. It can not re-enable a deliberate
`telemetry off`, and it can not override
`DO_NOT_TRACK` — otherwise any Makefile, Dockerfile `ENV`, or org-wide CI config
exporting it would silently defeat a privacy signal the user set once in their
shell profile and never revisited.

`status()` reports which suppression is in force via the optional
`suppressedBy` field (`"ci"`, `"do-not-track"`, `"test-runner"` or
`"ephemeral-home"`; `"env-opt-out"` for `OPENA2A_TELEMETRY=off`), so a CLI can
explain the state rather than implying the user turned telemetry off. When more
than one applies, the first in this order is reported: `do-not-track`, `ci`,
`test-runner`, `ephemeral-home`. In CI:

```
  state:       off (CI environment detected)
  ...
  Telemetry is suppressed automatically in CI — you did not turn it off.
  override: OPENA2A_TELEMETRY=on opena2a <cmd>
```

Under `DO_NOT_TRACK` the remedy differs, because the opt-in does not override it:

```
  state:       off (DO_NOT_TRACK is set)
  ...
  DO_NOT_TRACK is set in this environment, so telemetry stays off.
  to re-enable: unset DO_NOT_TRACK
```

The field is absent when nothing suppressed, and is never set when the user
opted out themselves. Note that `setOptOut(true)` under suppression returns
`enabled: false` — it reports the effective state, not the flag it wrote,
because a config flip does not survive automatic suppression.

## Audit

Runtime audit of every payload:

```bash
OPENA2A_TELEMETRY_DEBUG=print dvaa scan ./agent
```

Each event that is sent is echoed to stderr in JSON just before the request, as one line. The value `print` is read in any letter case; no other value prints. A command event:

```
[opena2a:telemetry] {"tool":"dvaa","version":"0.8.1","install_id":"<install ID>","event":"command","platform":"darwin","node_major":24,"name":"scan","success":true,"duration_ms":312}
```

## What's collected

Only these keys, spelled as `OPENA2A_TELEMETRY_DEBUG=print` prints them:

| Key           | Sent on | Example                     | Purpose                          |
|---------------|---------|-----------------------------|----------------------------------|
| `tool`        | `start`, `command`, `error` | `"dvaa"`                    | Which tool fired the event       |
| `version`     | `start`, `command`, `error` | `"0.8.1"`                   | Version distribution             |
| `install_id`  | `start`, `command`, `error` | a UUID-shaped string derived from the OS machine ID (see [the install ID](#the-install-id)) | Unique-installs aggregate (DAU)  |
| `event`       | `start`, `command`, `error` | `"start"`, `"command"` or `"error"`: the function that sent it | Event class |
| `platform`    | `start`, `command`, `error` | `"darwin"`                  | Platform distribution            |
| `node_major`  | `start`, `command`, `error` | `24`                        | Node-version-support planning    |
| `name`        | `command`, `error` | `"scan"` (command events), `"scan:HMA_TIMEOUT"` (error events: the command name and the failure code). The command name is sent only when it matches `^[a-z][a-z0-9-]{0,31}$`, else `unknown` is sent in its place. The failure code is sent only when it matches `^[A-Za-z][A-Za-z0-9_]{0,31}$`, else `UNKNOWN` is sent in its place. The joined value is cut at 64 characters | Command-use heatmap |
| `success`     | `command` (when passed), `error` | `true`; always `false` on error events | Success rate per command |
| `duration_ms` | `command` (when passed) | `312` | Latency aggregate per command |
| `reason`      | `command` (when passed) | `"refused"` | Outcome mix per command (one of six static values). **Pending:** not in a published release yet; see [the `reason` field](#the-reason-field) |

The second column names the events that carry the key: a `start` event holds the six keys of the first six rows and no other, a `command` event adds `name` and whichever of `success`, `duration_ms` and `reason` the tool passed to `track()`, and an `error` event adds `name` and `success`. The `UsageEvent` type also allows `"install"` as the value of `event`; no function of this package sends it.

The keys on the wire are snake_case. `durationMs` in `track()` and `installId` in `status()` and in `~/.config/opena2a/telemetry.json` are the SDK's names for `duration_ms` and `install_id`; no event carries a key spelled that way. A key whose value was not given, such as `success` or `duration_ms` on a `track(name)` call with no fields, is left out of the JSON.

The two rules for `name` check the form of the value, not where it came from: a calling tool that passes a single lower-case word a user typed as the command name sends that word. A tool should pass only the names of its own commands.

The payload has no country key. The Registry derives a `countryCode` server-side from the `CF-IPCountry` header of the request, for country distribution, and stores no IP.

### The install ID

`install_id` is derived from the OS machine ID. It is a SHA-256 of that ID, written as a UUID, so the same machine gets the same ID again after `telemetry.json` is deleted. The machine ID is read from:

- **Linux**: `/etc/machine-id`, or `/var/lib/dbus/machine-id`.
- **macOS**: `IOPlatformUUID`, from `ioreg`.
- **Windows**: `MachineGuid`, from `reg query`.

Where no machine ID can be read, the SHA-256 is taken of the hostname, the platform and the Node major instead. The ID is random only when the hostname cannot be used either: it cannot be read, is empty or is `localhost`.

The machine ID and the hostname themselves are not sent, only the hash. The hash still identifies the machine: anyone who knows or guesses its inputs can compute it again. The first run with telemetry on stores the ID as `installId` in `telemetry.json`, and later runs read it from there.

**Never collected:** file paths, scanned content, attack payloads, prompts, responses, env vars, argv beyond command name, user identifiers, raw IP.

## License

Apache-2.0
