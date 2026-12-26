# @opena2a/telemetry

Tier-1 usage telemetry SDK for OpenA2A CLIs and tools.

Fires usage events (tool name, version, command name, success, duration, an optional outcome reason, platform, node major, install ID) to the OpenA2A Registry. Each event carries an install ID that identifies the machine, so the data is personal data; the ID is derived from the OS machine ID, and https://opena2a.org/privacy explains how the ID is made. The keys of the payload are listed under [What's collected](#whats-collected). **No content collection** — no file paths, no scanned content, no prompts, no responses, no env vars, no IP storage. Schema and rationale: [`opena2a.org/telemetry`](https://opena2a.org/telemetry) (canonical disclosure).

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

- `init()` loads opt-out config from `~/.config/opena2a/telemetry.json` and `OPENA2A_TELEMETRY` env var, and suppresses telemetry entirely in CI, under `DO_NOT_TRACK`, under a test runner or in a temporary home directory (see [automatic suppression](#automatic-suppression)). **No first-run banner is emitted** (deliberate; see disclosure surfaces below).
- `start()` fires a `start` event.
- `track(name, fields?)` fires a `command` event with the command name and optional `success` / `durationMs` / `reason` (see [the `reason` field](#the-reason-field)).
- `error(name, code)` fires an `error` event with the failure code.
- `status()` returns `{ enabled, configPath, policyURL, installId }` for tools to build their own `--version` line and `telemetry` subcommand (see `@opena2a/cli-ui` helpers). `installId` is `null` while telemetry is off.
- `successFromExitCode(exitCode, semanticSuccessCodes?)` translates `process.exitCode` to the `success` boolean. Default behavior follows POSIX security-tool convention (exit 0 and 1 = success; ≥ 2 = failure). The optional second argument lets dispatchers declare exit codes ≥ 2 that represent semantic outcomes (not crashes). See [crash-rate semantics](#crash-rate-semantics-for-success) below.

All methods are fire-and-forget. Network failures, rate-limiting (429), and timeouts are swallowed. Telemetry never blocks the calling tool.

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
4. **`<tool> telemetry [on|off|status]`** — added by `@opena2a/cli-ui`'s `registerTelemetryCommand()` helper.

## Opt-out

Three ways to disable, in precedence order:

1. **Per-invocation** — `OPENA2A_TELEMETRY=off` (also `0`, `false`, `no`; case-insensitive, surrounding whitespace ignored).
2. **Persistent** — `<tool> telemetry off` (writes exactly `{"enabled": false}` to `~/.config/opena2a/telemetry.json`).
3. **Direct edit** — `~/.config/opena2a/telemetry.json` → `{"enabled": false}`.

While telemetry is off, for any of these reasons or the
[automatic suppression](#automatic-suppression) below, no install ID exists.
None is derived (no machine-id read, no `ioreg` or `reg query` probe, no
hostname hash), `status().installId` is `null`, and an ID stored by an earlier
run is deleted from `telemetry.json` on the next run. An explicit
`"enabled": false` in that file is kept.

## Automatic suppression

Telemetry is **off by default** in these cases, with no configuration:

- **CI / build environments** — detected via `CI`, `CONTINUOUS_INTEGRATION`, or a
  vendor marker (`GITHUB_ACTIONS`, `GITLAB_CI`, `CIRCLECI`, `BUILDKITE`, `JENKINS_URL`,
  `TF_BUILD`, `VERCEL`, `NETLIFY`, and others). `CI=false` / `CI=0` is honored as
  "not CI".
- **`DO_NOT_TRACK`** — the [cross-vendor convention](https://consoledonottrack.com/).
  Any value other than `0` / `false` / `no` opts out.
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

Each event is echoed to stderr in JSON before sending, as one line. A command event:

```
[opena2a:telemetry] {"tool":"dvaa","version":"0.8.1","install_id":"<install ID>","event":"command","platform":"darwin","node_major":24,"name":"scan","success":true,"duration_ms":312}
```

## What's collected

Only these keys, spelled as `OPENA2A_TELEMETRY_DEBUG=print` prints them:

| Key           | Example                     | Purpose                          |
|---------------|-----------------------------|----------------------------------|
| `tool`        | `"dvaa"`                    | Which tool fired the event       |
| `version`     | `"0.8.1"`                   | Version distribution             |
| `install_id`  | a UUID-shaped string derived from the OS machine ID (see [the install ID](#the-install-id)) | Unique-installs aggregate (DAU)  |
| `event`       | `"install" \| "start" \| "command" \| "error"` | Event class |
| `platform`    | `"darwin"`                  | Platform distribution            |
| `node_major`  | `24`                        | Node-version-support planning    |
| `name`        | `"scan"` (command events), `"scan:HMA_TIMEOUT"` (error events: the command name and the failure code). The command name is sent only when it matches `^[a-z][a-z0-9-]{0,31}$`, else `unknown` is sent in its place. The failure code is sent only when it matches `^[A-Za-z][A-Za-z0-9_]{0,31}$`, else `UNKNOWN` is sent in its place. The joined value is cut at 64 characters | Command-use heatmap |
| `success`     | `true` (command events, when the tool passes it); always `false` on error events | Success rate per command |
| `duration_ms` | `312` (command events, when the tool passes it) | Latency aggregate per command |
| `reason`      | `"refused"` (command events, optional) | Outcome mix per command (one of six static values). **Pending:** not in a published release yet; see [the `reason` field](#the-reason-field) |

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
