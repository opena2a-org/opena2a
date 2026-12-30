# @opena2a/shared

[![npm version](https://img.shields.io/npm/v/@opena2a/shared.svg)](https://www.npmjs.com/package/@opena2a/shared)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Shared types, config schema, and utilities for the [OpenA2A](https://github.com/opena2a-org/opena2a) platform. In this repository `opena2a-cli` is the package that depends on it.

## Install

```bash
npm install @opena2a/shared
```

## What's Inside

- **Project config** -- `loadProjectConfig()` reads a project's config file and validates it with the Zod schema `projectConfigSchema`.
- **User config** -- `loadUserConfig()`, `saveUserConfig()` and the getters and setters built on them keep per-user preferences in `config.json` in the user home, which `getUserConfigDir()` returns.
- **Project store** -- `getProjectStoreDir()` resolves the per-user directory for state about a project that must stay out of the project's tree.
- **Scan history** -- `loadScanHistory()`, `appendScanEntry()` and the functions beside them keep past scans, accepted shares and lookup totals in `.opena2a/history.json` in the home directory of the operating system user.
- **Shared types** -- `AdapterType`, `AdapterOptions`, `AdapterResult` and `Finding`.

The package has one entry point, `@opena2a/shared`, and its `package.json` declares no sub-path. Every name that entry point exports is listed under [Reference](#reference).

## Usage

Each example is followed by what it prints.

### Project config

```ts
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadProjectConfig, projectConfigSchema } from '@opena2a/shared';

// A section that is given gets its defaults; one that is left out stays out.
const full = projectConfigSchema.parse({ version: 1, project: {}, scan: {}, protect: {}, registry: {} });
console.log(JSON.stringify(full));
console.log(JSON.stringify(projectConfigSchema.parse({ version: 1 })));
console.log(projectConfigSchema.safeParse({ version: 2 }).success);

// A directory that holds no config file.
const empty = mkdtempSync(join(tmpdir(), 'opena2a-example-'));
console.log(loadProjectConfig(empty));
```

```text
{"version":1,"project":{"type":"unknown"},"scan":{"include":["./"],"exclude":["node_modules",".git","dist","build"]},"protect":{"backend":"local","autoFix":false},"registry":{"url":"","contribute":false}}
{"version":1}
false
null
```

### User config

The output below is that of a new process in which `OPENA2A_HOME` names an empty directory. The example writes `config.json` into that directory.

```ts
import {
  getRememberedChoice,
  getScanCount,
  incrementScanCount,
  isContributeEnabled,
  loadUserConfig,
  setContributeEnabled,
  setRememberedChoice,
} from '@opena2a/shared';

console.log(JSON.stringify(loadUserConfig()));

setContributeEnabled(true);
console.log(isContributeEnabled());

console.log(incrementScanCount(), getScanCount());

console.log(getRememberedChoice('example-action'));
setRememberedChoice('example-action', true);
console.log(getRememberedChoice('example-action'));
```

```text
{"version":1,"contribute":{"enabled":false,"consentedAt":null,"consentVersion":"1.0"},"registry":{"url":""},"llm":{"enabled":false,"consentedAt":null,"consentVersion":"1.0"},"preferences":{"rememberedChoices":{}},"telemetry":{"scanCount":0,"contributePromptDismissedAt":null}}
true
1 1
undefined
true
```

### Scan history

The output below is that of a run that starts with no history file. The example writes `.opena2a/history.json` in the home directory of the operating system user; `OPENA2A_HOME` does not move that file.

```ts
import {
  appendScanEntry,
  getLastScan,
  getLastSharedScan,
  getRecentScans,
  getSharingSummary,
  recordLookups,
  recordSharedScan,
} from '@opena2a/shared';

appendScanEntry({
  timestamp: '2026-01-01T00:00:00.000Z',
  command: 'scan',
  target: 'my-project',
  findings: { critical: 0, high: 1, medium: 2, low: 3 },
  duration: 1200,
  contributed: false,
});
console.log(getLastScan()?.target, getRecentScans().length);

recordSharedScan({
  timestamp: '2026-01-02T00:00:00.000Z',
  packageName: 'example-server',
  packageVersion: '1.2.3',
  tool: 'HackMyAgent',
  endpoint: 'https://registry.example/publish',
});
recordLookups(4, 1);
console.log(getLastSharedScan('example-server')?.packageVersion);
console.log(JSON.stringify(getSharingSummary()));
```

```text
my-project 1
1.2.3
{"sharedCount":1,"lastSharedAt":"2026-01-02T00:00:00.000Z","lookupsAnswered":4,"lookupsWithSharedScans":1}
```

## Reference

Every export of the entry point has one entry here. A function is written with what it takes and what it returns, as the source declares it; a type that is an interface is written with its fields, and a field that may be left out ends in `?`.

### Project config

- `projectConfigSchema` -- the Zod schema of a project config. `version` is required and must be the number `1`. The sections `project`, `scan`, `protect` and `registry` may each be left out.
- `ProjectConfig` -- the type of a value that `projectConfigSchema` parses to.
- `loadProjectConfig(startDir?: string): ProjectConfig | null` -- takes a directory, the current working directory when it is left out. It looks in that directory, and in no parent of it, for `.opena2a.yaml`, `.opena2a.yml`, `.opena2a.json` and `opena2a.config.json`, in that order, and returns the first that can be read, parses and passes `projectConfigSchema`, as the schema returns it. It returns `null` when none of the four does.
- `readProjectConfig(startDir?: string): ProjectConfigRead` -- takes a directory, the current working directory when it is left out, and reads its project file for a command that applies it. The project file is the first of the four names of `loadProjectConfig()` that exists in that directory. Unlike `loadProjectConfig()`, a file that is there and cannot be used is reported, and no later name is tried.
- `ProjectConfigRead` -- what `readProjectConfig()` returns, told apart by `status`: `none` when the directory has no project file; `loaded`, with the name of the `file` and its `config` as `projectConfigSchema` returns it; `invalid`, with the name of the `file`, the `member` the schema refused (such as `scan.exclude`, empty when the file cannot be read or does not parse) and a `message` that says why.

### User home and project store

- `getUserConfigDir(): string` -- takes nothing and returns the user home. When the environment variable `OPENA2A_HOME` is set and is not blank, that is its value, trimmed and made an absolute path; otherwise it is `.opena2a` in the home directory of the operating system user.
- `getUserConfigPath(): string` -- takes nothing and returns the path of `config.json` inside `getUserConfigDir()`.
- `getProjectStoreKey(projectPath: string): string` -- takes the path of a project and returns the first 16 hex characters of the SHA-256 of its canonical path: the path made absolute and, when the file system can resolve it, with its symbolic links resolved. A project whose canonical path is `/srv/example-project` has the key `2550ea6e13e5f88a`.
- `getProjectStoreDir(projectPath: string): string` -- takes the path of a project and returns `projects/<key>` inside `getUserConfigDir()`, where the key is `getProjectStoreKey(projectPath)`. It resolves the path and does not create it.

### User config

- `loadUserConfig(): UserConfig` -- takes nothing, reads the file at `getUserConfigPath()` and returns a `UserConfig`.
- `saveUserConfig(config: UserConfig): void` -- takes a config and writes it as JSON to `getUserConfigPath()`, after creating the directory of that file when it is missing. It returns nothing.
- `isContributeEnabled(): boolean` -- takes nothing and returns `contribute.enabled` of `loadUserConfig()`.
- `setContributeEnabled(enabled: boolean): void` -- takes the new value. It loads the config, sets `contribute.enabled` to it, sets `contribute.consentedAt` to the current time as an ISO 8601 string for `true` and to `null` for `false`, and saves with `saveUserConfig()`. It returns nothing.
- `isLlmEnabled(): boolean` -- takes nothing and returns `llm.enabled` of `loadUserConfig()`.
- `setLlmEnabled(enabled: boolean): void` -- takes the new value. It loads the config, sets `llm.enabled` to it, sets `llm.consentedAt` to the current time as an ISO 8601 string for `true` and to `null` for `false`, and saves with `saveUserConfig()`. It returns nothing.
- `getRememberedChoice(actionId: string): boolean | undefined` -- takes the id of an action and returns `preferences.rememberedChoices[actionId]` of `loadUserConfig()`.
- `setRememberedChoice(actionId: string, value: boolean): void` -- takes the id of an action and a choice. It loads the config, assigns the choice to `preferences.rememberedChoices[actionId]` and saves with `saveUserConfig()`. It returns nothing.
- `incrementScanCount(): number` -- takes nothing. It loads the config, sets `telemetry.scanCount` to `(telemetry.scanCount ?? 0) + 1`, saves with `saveUserConfig()` and returns the new value.
- `getScanCount(): number` -- takes nothing and returns `telemetry.scanCount ?? 0` of `loadUserConfig()`.
- `shouldPromptContribute(): boolean` -- takes nothing and returns whether the prompt that offers to turn contribution on is due. The answer is worked out from `contribute.enabled`, `telemetry.scanCount` and `telemetry.contributePromptDismissedAt` of `loadUserConfig()`.
- `dismissContributePrompt(): void` -- takes nothing. It loads the config, sets `telemetry.contributePromptDismissedAt` to the current time as an ISO 8601 string and saves with `saveUserConfig()`. It returns nothing.
- `UserConfig` -- the user config. Fields: `version`, `contribute`, `registry`, `llm`, `preferences`, `telemetry`.
- `LlmConfig` -- the `llm` section of a `UserConfig`. Fields: `enabled`, `consentedAt`, `consentVersion`.
- `PreferencesConfig` -- the `preferences` section of a `UserConfig`. Fields: `rememberedChoices`.
- `TelemetryConfig` -- the `telemetry` section of a `UserConfig`. Fields: `scanCount`, `contributePromptDismissedAt`.

### Scan history

The history file is `.opena2a/history.json` in the home directory of the operating system user. `OPENA2A_HOME` does not move it.

- `loadScanHistory(): ScanHistory` -- takes nothing, reads the history file and returns a `ScanHistory` whose `entries` is a list.
- `appendScanEntry(entry: ScanEntry): void` -- takes one scan. It loads the history, adds the scan at the end of `entries`, keeps the last 100 of them and writes the history file. It returns nothing.
- `getLastScan(): ScanEntry | null` -- takes nothing and returns the last of the `entries` of `loadScanHistory()`, or `null` when there are none.
- `getRecentScans(count?: number): ScanEntry[]` -- takes a number, 10 when it is left out, and returns `entries.slice(-count)` of `loadScanHistory()`.
- `recordSharedScan(share: SharedScan): void` -- takes one share the Registry accepted. It adds the share's `timestamp`, `packageName`, `tool` and `endpoint`, and its `packageVersion` when that is not empty, at the end of `shared` in the history file, keeps the last 100 shares, counts the share in `sharedCount` and writes the file. It returns nothing.
- `recordLookups(answered: number, withSharedScans: number): void` -- takes how many lookups the Registry answered and how many of those answers counted at least one shared scan, and adds them to `lookups.answered` and `lookups.withSharedScans` in the history file. An argument that is not a finite number above 0 counts as 0, a fraction is rounded down, and `withSharedScans` counts for no more than `answered`. When `answered` counts as 0 it writes nothing. It returns nothing.
- `getLastSharedScan(packageName: string): SharedScan | null` -- takes a package name and returns the last share in `shared` of the history file that has that `packageName`, or `null` when there is none. Only an item of `shared` whose `timestamp` and `packageName` are both strings counts as a share.
- `getSharingSummary(): SharingSummary` -- takes nothing and returns the counts of shares and lookups read from the history file.
- `ScanHistory` -- the content of the history file. Fields: `version`, `entries`, `shared?`, `sharedCount?`, `lookups?`.
- `ScanEntry` -- one scan. Fields: `timestamp`, `command`, `target`, `findings`, `duration`, `contributed`.
- `SharedScan` -- one share the Registry accepted. Fields: `timestamp`, `packageName`, `packageVersion?`, `tool`, `endpoint`.
- `LookupCounts` -- the lookup totals of the history file. Fields: `answered`, `withSharedScans`.
- `SharingSummary` -- what `getSharingSummary()` returns. Fields: `sharedCount`, `lastSharedAt`, `lookupsAnswered`, `lookupsWithSharedScans`.

### Adapter types

These four are type declarations only. No function of this package takes or returns them.

- `AdapterType` -- how a tool is run: `"import" | "spawn" | "docker" | "python"`.
- `AdapterOptions` -- the options handed to an adapter. Fields: `verbose?`, `quiet?`, `ci?`, `format?`, `contribute?`, `args?`.
- `AdapterResult` -- what an adapter gives back. Fields: `exitCode`, `stdout?`, `stderr?`, `findings?`.
- `Finding` -- one finding. Fields: `id`, `severity`, `title`, `description`, `file?`, `line?`, `remediation?`, `explanation?`, `businessImpact?`.

## Outside the entry point

The `package.json` has no `exports` map, so Node.js also resolves the built files by path (`@opena2a/shared/dist/user-config.js`). Between them those files export every name above, and some names that the entry point does not export. Those are listed here so that no export is left unnamed.

- `findProjectRoot(startDir?: string): string` -- in `dist/config.js`. Takes a directory, the current working directory when it is left out, and returns the directory it takes for the project root: that directory, a parent of it, or the current working directory.
- `ContributeConfig` -- in `dist/user-config.js`. The type of the `contribute` section of a `UserConfig`. Fields: `enabled`, `consentedAt`, `consentVersion`.
- `STALE_REGISTRY_HOSTS` -- in `dist/user-config.js`. A list of four strings: `https://registry.opena2a.org`, `http://registry.opena2a.org`, `https://api.opena2a.org`, `http://api.opena2a.org`.
- `CANONICAL_REGISTRY_URL` -- in `dist/user-config.js`. The string `https://api.oa2a.org`.
- `isStaleRegistryUrl(url: string | undefined | null): boolean` -- in `dist/user-config.js`. Takes a URL and returns `true` when the URL, trimmed, without its trailing slashes and in lower case, is one of `STALE_REGISTRY_HOSTS` or starts with one of them followed by `/`. It returns `false` for any other string and for `undefined`, `null` and the empty string.

## Part of OpenA2A

This package is a building block of [opena2a-cli](https://github.com/opena2a-org/opena2a). For the CLI, see the [main repository](https://github.com/opena2a-org/opena2a).

## License

Apache-2.0
