# @opena2a/shared

[![npm version](https://img.shields.io/npm/v/@opena2a/shared.svg)](https://www.npmjs.com/package/@opena2a/shared)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Shared types, config schema, and utilities for the [OpenA2A](https://github.com/opena2a-org/opena2a) platform.

## Install

```bash
npm install @opena2a/shared
```

## What's Inside

This package provides the common foundation used by `opena2a-cli` and other OpenA2A tools:

- **Project config** -- `loadProjectConfig()` reads and validates the first of `.opena2a.yaml`, `.opena2a.yml`, `.opena2a.json` or `opena2a.config.json` found in a directory, using Zod schemas
- **User config** -- `loadUserConfig()` / `saveUserConfig()` manage per-user preferences stored in `~/.opena2a/` (or `$OPENA2A_HOME` when set)
- **Project store** -- `getProjectStoreDir(project)` resolves `<user home>/projects/<key>`, the per-user directory for project state that must stay out of the project tree
- **Scan history** -- `loadScanHistory()` / `appendScanEntry()` track past scan results locally
- **Shared types** -- `AdapterType`, `AdapterResult`, `Finding`, and other interfaces used across adapters

## Usage

```typescript
import {
  loadProjectConfig,
  loadUserConfig,
  saveUserConfig,
  isContributeEnabled,
  loadScanHistory,
  appendScanEntry,
} from '@opena2a/shared';

// Load project config from current directory
const config = loadProjectConfig('./');

// Check user preferences
const userConfig = loadUserConfig();
console.log('Contribute enabled:', isContributeEnabled());

// Track scan history
appendScanEntry({
  tool: 'hackmyagent',
  target: 'my-project',
  score: 85,
  timestamp: new Date().toISOString(),
});
```

## API

| Export | Description |
|--------|------------|
| `loadProjectConfig(dir)` | Load and validate project config from a directory; `null` when no file is found or none validates |
| `projectConfigSchema` | Zod schema for project configuration |
| `loadUserConfig()` | Load user preferences from `~/.opena2a/` |
| `getUserConfigDir()` | The user home: `$OPENA2A_HOME` when set, otherwise `~/.opena2a` |
| `getProjectStoreKey(project)` | First 16 hex characters of the SHA-256 of the project's canonical path (`getProjectStoreKey('/srv/example-project')` is `2550ea6e13e5f88a`) |
| `getProjectStoreDir(project)` | `<user home>/projects/<key>`; resolves the path, does not create it |
| `saveUserConfig(config)` | Persist user preferences |
| `isContributeEnabled()` | Check if scan summary contribution is enabled |
| `setContributeEnabled(bool)` | Toggle data contribution |
| `loadScanHistory()` | Load local scan history |
| `appendScanEntry(entry)` | Add a scan result to history |
| `getLastScan()` | Get the most recent scan entry |
| `recordSharedScan(share)` | Add one accepted share to the history file: time, package name, package version, tool, endpoint |
| `recordLookups(answered, withSharedScans)` | Add to the two lookup totals in the history file |
| `getLastSharedScan(packageName)` | The most recent listed share of a package, or `null` |
| `getSharingSummary()` | Shares and lookups counted in the history file |
| `getRecentScans()` | Get recent scan entries |

## Part of OpenA2A

This is an internal package used by [opena2a-cli](https://github.com/opena2a-org/opena2a) and other OpenA2A tools. For the CLI, see the [main repository](https://github.com/opena2a-org/opena2a).

## License

Apache-2.0
