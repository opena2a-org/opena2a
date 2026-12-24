# @opena2a/shared

[![npm version](https://img.shields.io/npm/v/@opena2a/shared.svg)](https://www.npmjs.com/package/@opena2a/shared)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Shared types, config schema, and utilities for the [OpenA2A](https://github.com/opena2a-org/opena2a) platform. In this repository `opena2a-cli` is the package that depends on it.

## Install

```bash
npm install @opena2a/shared
```

## What's Inside

- **Project config** -- `loadProjectConfig()` reads and validates a project's config file with the Zod schema `projectConfigSchema`.
- **User config** -- `loadUserConfig()`, `saveUserConfig()` and the getters and setters built on them keep per-user preferences in `config.json` in the user home (`~/.opena2a`, or `OPENA2A_HOME` when that is set and not blank).
- **Project store** -- `getProjectStoreDir()` resolves the per-user directory for state about a project that must stay out of the project's tree.
- **Scan history** -- `loadScanHistory()` and `appendScanEntry()` keep a list of past scans in `~/.opena2a/history.json`.
- **Shared types** -- `AdapterType`, `AdapterOptions`, `AdapterResult` and `Finding`.

Everything is exported from the one entry point, `@opena2a/shared`; the package declares no sub-path. Nothing in it opens a network connection: it imports `node:fs`, `node:path`, `node:os`, `node:crypto`, `zod` and `js-yaml`, and nothing else. The only files it writes are `config.json` in the user home and `~/.opena2a/history.json`, with the directory that holds each.

## Usage

Each example is followed by what it prints. The outputs are those of a run that starts with no config file and no history file.

### Project config

```ts
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadProjectConfig, projectConfigSchema } from '@opena2a/shared';

const dir = mkdtempSync(join(tmpdir(), 'opena2a-example-'));

// No config file in the directory yet.
console.log(loadProjectConfig(dir));

// A section that is present gets its defaults; one that is absent stays absent.
writeFileSync(join(dir, '.opena2a.yaml'), 'version: 1\nproject:\n  name: demo\nscan: {}\n');
console.log(JSON.stringify(loadProjectConfig(dir)));

// The schema can be used on its own.
console.log(JSON.stringify(projectConfigSchema.parse({ version: 1, protect: {}, registry: {} })));
console.log(projectConfigSchema.safeParse({ version: 2 }).success);
```

```text
null
{"version":1,"project":{"name":"demo","type":"unknown"},"scan":{"include":["./"],"exclude":["node_modules",".git","dist","build"]}}
{"version":1,"protect":{"backend":"local","autoFix":false},"registry":{"url":"","contribute":false}}
false
```

### User config

This example points `OPENA2A_HOME` at a scratch directory first, so it leaves the real `~/.opena2a/config.json` alone.

```ts
import { existsSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  dismissContributePrompt,
  getRememberedChoice,
  getScanCount,
  getUserConfigDir,
  getUserConfigPath,
  incrementScanCount,
  isContributeEnabled,
  loadUserConfig,
  setContributeEnabled,
  setRememberedChoice,
  shouldPromptContribute,
} from '@opena2a/shared';

const home = mkdtempSync(join(tmpdir(), 'opena2a-home-'));
process.env.OPENA2A_HOME = home;
console.log(getUserConfigDir() === home, getUserConfigPath() === join(home, 'config.json'));

// No file yet: the defaults, and loading does not create the file.
console.log(JSON.stringify(loadUserConfig()));
console.log(existsSync(getUserConfigPath()));

// The prompt is due from the third scan; a dismissal holds it back for 30 days, and turning contribution on ends it.
console.log(getScanCount(), shouldPromptContribute());
incrementScanCount();
incrementScanCount();
console.log(incrementScanCount(), shouldPromptContribute());
dismissContributePrompt();
console.log(shouldPromptContribute());

setContributeEnabled(true);
console.log(isContributeEnabled(), typeof loadUserConfig().contribute.consentedAt);

console.log(getRememberedChoice('example-action'));
setRememberedChoice('example-action', true);
console.log(getRememberedChoice('example-action'));
```

```text
true true
{"version":1,"contribute":{"enabled":false,"consentedAt":null,"consentVersion":"1.0"},"registry":{"url":""},"llm":{"enabled":false,"consentedAt":null,"consentVersion":"1.0"},"preferences":{"rememberedChoices":{}},"telemetry":{"scanCount":0,"contributePromptDismissedAt":null}}
false
0 false
3 true
false
true string
undefined
true
```

### Scan history

Scan history does not follow `OPENA2A_HOME`: this example appends an entry to the real `~/.opena2a/history.json`.

```ts
import { appendScanEntry, getLastScan, getRecentScans } from '@opena2a/shared';

appendScanEntry({
  timestamp: '2026-01-01T00:00:00.000Z',
  command: 'scan',
  target: 'my-project',
  findings: { critical: 0, high: 1, medium: 2, low: 3 },
  duration: 1200,
  contributed: false,
});

console.log(getLastScan()?.target);
console.log(getRecentScans(1).length);
```

```text
my-project
1
```

## Reference

Every export of the package is listed here. No function below checks the types of what it reads from `config.json` or `history.json`, so a value of the wrong type in the file can come back from a function whose signature promises another.

### Project config

- `loadProjectConfig(startDir?)` -- looks in `startDir` (the current working directory when it is left out) and in no parent directory, for `.opena2a.yaml`, `.opena2a.yml`, `.opena2a.json` and `opena2a.config.json`, in that order. It returns the first one that can be read, parses and passes `projectConfigSchema`, as the schema returns it: defaults filled in, unknown keys dropped. A file that is missing, unreadable, malformed or invalid is skipped without a message and the next name is tried, so a valid `.opena2a.json` is used when `.opena2a.yaml` is invalid. It returns `null` when none of the four qualifies, and does not throw for any of those reasons. The two YAML names are parsed with the js-yaml core schema: a date-like value stays a string, and a tag that would build anything but a string, number, boolean, null, list or mapping fails the parse, which skips the file. The two JSON names are parsed as JSON.
- `projectConfigSchema` -- the Zod schema of a project config. `version` is required and must be the number 1. The sections `project`, `scan`, `protect` and `registry` are optional, and an absent section stays absent. Inside a section that is present: `project` has `name` (optional string) and `type` (one of `"mcp-server"`, `"agent"`, `"api"`, `"library"`, `"unknown"`; default `"unknown"`); `scan` has `include` (strings; default `["./"]`), `exclude` (strings; default `["node_modules", ".git", "dist", "build"]`) and `checks` (optional strings); `protect` has `backend` (one of `"local"`, `"keychain"`, `"1password"`; default `"local"`) and `autoFix` (boolean; default `false`); `registry` has `url` (string; default the empty string) and `contribute` (boolean; default `false`). Its `parse` throws a Zod error for a value that does not fit.
- `ProjectConfig` -- the type of a value that `projectConfigSchema` returns.

### User home and project store

- `getUserConfigDir()` -- the user home. When `OPENA2A_HOME` is set to something other than blanks, it is that value, trimmed and made absolute against the current working directory; otherwise it is `.opena2a` in the home directory of the operating system user (`~/.opena2a`). It creates nothing.
- `getUserConfigPath()` -- `config.json` inside `getUserConfigDir()`. It creates nothing.
- `getProjectStoreKey(projectPath)` -- the first 16 hex characters of the SHA-256 of the project's canonical path. The path is made absolute, then symbolic links are resolved, so a link to a directory has the key of the directory; a path that cannot be resolved on disk is keyed on its absolute form. A project whose canonical path is `/srv/example-project` has the key `2550ea6e13e5f88a`.
- `getProjectStoreDir(projectPath)` -- `projects/<key>` inside `getUserConfigDir()`, where the key is `getProjectStoreKey(projectPath)`. It resolves the path and does not create it.

### User config

- `loadUserConfig()` -- reads the file at `getUserConfigPath()`. It does not throw for a file that is missing, unreadable or malformed and, with the one exception at the end of this entry, writes nothing.
  - **Defaults.** When the file cannot be read, is not JSON, is the JSON `null`, or has a `registry.url` that is neither a string nor falsy (`{"registry": {"url": 5}}`), the result is the defaults: `version` 1; `contribute` and `llm` each with `enabled` `false`, `consentedAt` `null` and `consentVersion` `"1.0"`; `registry.url` the empty string; `preferences.rememberedChoices` empty; `telemetry.scanCount` 0 and `telemetry.contributePromptDismissedAt` `null`. In this case the five sections of the returned object are the module's own default objects, not copies, so changing one in place changes the defaults for the rest of the process. The setters below do that when they start from such a file: after `setContributeEnabled(true)` with no config file, a `loadUserConfig()` later in the same process that again finds no usable file returns `contribute.enabled` as `true`.
  - **Merge.** Any other file is merged over the defaults, and every section of the result is a new object. A top-level key outside the five sections comes back as the file has it; that includes `version`, which is not checked, and keys this package does not know. Each of `contribute`, `registry`, `llm`, `preferences` and `telemetry` is the section's defaults with the file's keys for that section laid over them. So a key the file leaves out has its default, and a key the file gives has the file's value, of whatever type. Two keys differ: `preferences.rememberedChoices` is itself merged in the same way, one level down, and `registry.url` can be replaced by the migration below. A section the file gives as a boolean, a number or `null` (`{"llm": true}`, `{"telemetry": 5}`) comes back as the section's defaults; one it gives as a string or a list comes back as the defaults plus one key per index of that value. A file whose JSON is a boolean or a number gives a result equal to the defaults; one whose JSON is a string or a list gives the defaults plus one top-level key per index.
  - **Registry migration.** When the merged `registry.url`, trimmed, without trailing slashes and in lower case, is `https://registry.opena2a.org`, `http://registry.opena2a.org`, `https://api.opena2a.org` or `http://api.opena2a.org`, or starts with one of them followed by a slash, the whole value is replaced with `https://api.oa2a.org`. The merged config is then written back with `saveUserConfig()` and the line `opena2a: migrated stale registry URL to https://api.oa2a.org` is written to standard error. A failure of either write is ignored and the returned object has the new URL all the same; when it is the file that could not be written, the next load finds the old URL and migrates again.
- `saveUserConfig(config)` -- writes `config` as given, with no check and no merge, to `getUserConfigPath()` as JSON indented by two spaces and ended by a newline. It creates the directory when that does not exist (with its missing parents, asking for mode `0o700`) and asks for mode `0o600` when it creates the file; a directory or file that is already there keeps its mode. It throws the file system's error when the directory or the file cannot be written.
- `isContributeEnabled()` -- returns `loadUserConfig().contribute.enabled`, with no check of its type.
- `setContributeEnabled(enabled)` -- loads the config, sets `contribute.enabled` to `enabled` and `contribute.consentedAt` to the current time as an ISO 8601 string when `enabled` is truthy and to `null` when it is not, then saves.
- `isLlmEnabled()` -- returns `loadUserConfig().llm.enabled`, with no check of its type.
- `setLlmEnabled(enabled)` -- the same as `setContributeEnabled(enabled)`, on `llm.enabled` and `llm.consentedAt`.
- `getRememberedChoice(actionId)` -- the value stored under `actionId` in `preferences.rememberedChoices`, and `undefined` when there is none. It is a plain property read, so an `actionId` that names a property every object inherits (`toString`, `constructor`) returns that inherited value, not `undefined`.
- `setRememberedChoice(actionId, value)` -- loads the config, sets `preferences.rememberedChoices[actionId]` to `value`, then saves. An `actionId` of `__proto__` stores nothing.
- `incrementScanCount()` -- loads the config, sets `telemetry.scanCount` to its value plus 1 (a missing or `null` count is taken as 0), saves, and returns the new value. The addition is the `+` operator on what the file holds, so a count stored as a string gets a `1` appended.
- `getScanCount()` -- `telemetry.scanCount` of `loadUserConfig()`, or 0 when that is missing or `null`.
- `shouldPromptContribute()` -- `true` when all three of these hold, `false` otherwise: `contribute.enabled` is falsy; `telemetry.scanCount` (0 when missing or `null`) is not below 3; and `telemetry.contributePromptDismissedAt` is falsy, is not a date JavaScript can parse, or is a time 30 days (of 24 hours) or more in the past. A dismissal time in the future gives `false`.
- `dismissContributePrompt()` -- loads the config, sets `telemetry.contributePromptDismissedAt` to the current time as an ISO 8601 string, then saves.
- `UserConfig` -- the type of the user config: `version`, `contribute`, `registry`, `llm`, `preferences`, `telemetry`. The `contribute` section has the fields of `LlmConfig`, and `registry` has a `url` string.
- `LlmConfig` -- the `llm` section: `enabled`, `consentedAt`, `consentVersion`.
- `PreferencesConfig` -- the `preferences` section: `rememberedChoices`, a map from an action id to a boolean.
- `TelemetryConfig` -- the `telemetry` section: `scanCount`, `contributePromptDismissedAt`. Both stay in the local file; the name does not mean anything is sent.

Every function above that saves (`setContributeEnabled()`, `setLlmEnabled()`, `setRememberedChoice()`, `incrementScanCount()`, `dismissContributePrompt()`) goes through `loadUserConfig()` and `saveUserConfig()`: it rewrites the whole file from what the load returned, so a file the load could not use is replaced by the defaults with the one change, and it throws when the write fails.

### Scan history

The history file is `history.json` in `.opena2a` in the home directory of the operating system user. `OPENA2A_HOME` does not move it.

- `loadScanHistory()` -- the parsed content of the history file, unchecked. When the file cannot be read or is not JSON it returns a new history with `version` 1 and no `entries`. It writes nothing.
- `appendScanEntry(entry)` -- loads the history, adds `entry` at the end as given (nothing is filled in), keeps only the last 100 entries, and writes the file as JSON indented by two spaces and ended by a newline. It creates `~/.opena2a` when that does not exist (asking for mode `0o700`) and asks for mode `0o600` when it creates the file; a directory or file that is already there keeps its mode. It throws the file system's error when the write fails.
- `getLastScan()` -- the last of the `entries` of `loadScanHistory()`, or `null` when there are none.
- `getRecentScans(count?)` -- `entries.slice(-count)` of `loadScanHistory()`, with `count` 10 when it is left out. For a whole `count` of 1 or more that is the last `count` entries, oldest first, or all of them when there are fewer. A `count` of 0 returns every entry, not none.
- `ScanEntry` -- one scan: `timestamp`, `command`, `target`, `findings` (the numbers `critical`, `high`, `medium`, `low`), `duration`, `contributed`.
- `ScanHistory` -- the content of the history file: `version`, `entries`.

`appendScanEntry()`, `getLastScan()` and `getRecentScans()` take `entries` to be a list. When the history file holds the JSON `null` or a JSON object with no `entries` key (`{}`), each of the three throws a `TypeError`.

### Adapter types

These four are type declarations only; no function of this package takes or returns them.

- `AdapterType` -- how a tool is run: `"import" | "spawn" | "docker" | "python"`.
- `AdapterOptions` -- options handed to an adapter: `verbose?`, `quiet?`, `ci?`, `format?`, `contribute?`, `args?`.
- `AdapterResult` -- what an adapter gives back: `exitCode`, `stdout?`, `stderr?`, `findings?`.
- `Finding` -- one finding: `id`, `severity`, `title`, `description`, `file?`, `line?`, `remediation?`, `explanation?`, `businessImpact?`. Its `severity` is one of `"critical"`, `"high"`, `"medium"`, `"low"`, `"info"`.

## Part of OpenA2A

This package is a building block of [opena2a-cli](https://github.com/opena2a-org/opena2a). For the CLI, see the [main repository](https://github.com/opena2a-org/opena2a).

## License

Apache-2.0
