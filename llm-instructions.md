# Instructions for an LLM using the opena2a CLI

This file is for an LLM that runs `opena2a` for a developer, or that works in a clone of this repository. `packages/cli/__tests__/repo/llm-instructions.test.ts` checks that the commands named here are registered and that the paths and links exist.

## What it is

`opena2a` is the command-line front door to the OpenA2A security tools. It assesses an AI agent project for hardcoded credentials and unsafe configuration, applies the fixes, and hands scanning and credential storage to HackMyAgent and Secretless. [README.md](README.md) is the short introduction.

## How to run it

It needs Node.js 20.19 or later. Without installing, where `my-agent` is the path to the project:

```bash
npx opena2a-cli init my-agent
```

Installed:

```bash
npm install -g opena2a-cli
opena2a init my-agent
```

The rest of this file writes `opena2a`; with npx, write `npx opena2a-cli` in its place.

## Quick start

Run these three in this order:

```bash
opena2a init my-agent
opena2a protect my-agent
opena2a review my-agent
```

`init` assesses the project, `protect` applies the credential fixes, and `review` builds the full report.

## Commands by job

Assess:

- `opena2a init`: security assessment of a project. Start here.
- `opena2a review`: runs all security checks and builds an HTML report.
- `opena2a detect`: discovers AI agents running on this machine and checks their security posture.
- `opena2a scan`: scans a local directory for security vulnerabilities, through HackMyAgent.
- `opena2a check <target>`: security check for an npm package, MCP server, skill or GitHub repo.
- `opena2a trust <pkg>`: looks up the Registry trust profile for a package.
- `opena2a scan-soul`: scans a governance file for behavioral safety coverage.
- `opena2a benchmark`: maps a project directory to OASB-1 controls and evaluates a subset of them.

Protect:

- `opena2a protect`: detects hardcoded credentials and migrates them out of the source files.
- `opena2a harden-soul`: generates or improves a governance file.
- `opena2a harden-skill <file>`: hardens a skill file.
- `opena2a guard sign`: signs config files for integrity verification.
- `opena2a shield init`: full 11-step security setup.

Operate:

- `opena2a identity create --name X`: creates an agent identity.
- `opena2a identity audit`: reads back the audit log.
- `opena2a runtime tail`: shows runtime protection events.
- `opena2a secrets`: credential management, through Secretless.
- `opena2a mcp`: MCP server identity management: `audit`, `sign`, `verify`.
- `opena2a status`: shows the security status of a project.
- `opena2a login`: authenticates with an AIM server.
- `opena2a whoami`: shows the current authentication status.
- `opena2a skill create <name>`: creates a skill with a hash pin and a heartbeat.
- `opena2a train`: launches DVAA, a deliberately vulnerable AI agent, for training.
- `opena2a telemetry status`: shows whether usage telemetry is on.

[docs/commands.md](docs/commands.md) has the full list. `opena2a --help` prints the commands by category.

## Running it on someone's behalf

- `init` changes nothing in the project. It does write under the home directory: [what init writes](docs/commands.md#what-init-writes) lists each file.
- `init` exits 1 while a critical finding is open.
- `protect` rewrites source files to read environment variables. `opena2a protect --dry-run` shows what would change without modifying files. Ask the developer before running it without `--dry-run`.
- When stdin is not a terminal, `protect` migrates no credentials unless it is given `--ci`; with `--ci` it migrates without prompting.
- `review` downloads the NanoMind model files on its first run and opens the HTML report in the browser; `--no-open` skips the browser.
- `--json` is shorthand for `--format json`. `init` and `review` accept it and print the report on stdout.
- Telemetry is on by default: the CLI sends usage events to the OpenA2A Registry. `OPENA2A_TELEMETRY=off` turns it off for one run, and `opena2a telemetry off` for every run. The [Telemetry section of the README](README.md#telemetry) says what an event holds.
- `init` and `review` also request the Registry's list of published advisories; `--no-advisories` or `OPENA2A_ADVISORIES=off` skips the request.

One run with telemetry off:

```bash
OPENA2A_TELEMETRY=off npx opena2a-cli init my-agent
```

## Where things are in a clone

Each folder under `packages/` holds one npm package, with its own README:

- `packages/cli/`: `opena2a-cli`, the package that installs the `opena2a` command. Commands are registered in `packages/cli/src/index.ts`; the ones forwarded to another tool are in `packages/cli/src/adapters/registry.ts`. Tests are in `packages/cli/__tests__/`.
- `packages/shared/`: `@opena2a/shared`, shared types, config schema and utilities.
- `packages/aim-core/`: `@opena2a/aim-core`, agent identity library: identity, local audit log, capability policy, trust scoring.
- `packages/atx-verify/`: `@opena2a/atx-verify`, offline verifier for ATX (Agent Trust eXtension) credentials.
- `packages/check-core/`: `@opena2a/check-core`, primitives for the `check` command.
- `packages/cli-ui/`: `@opena2a/cli-ui`, shared terminal UI primitives.
- `packages/contribute/`: `@opena2a/contribute`, client for contributing community trust data.
- `packages/credential-patterns/`: `@opena2a/credential-patterns`, credential regex catalog.
- `packages/registry-client/`: `@opena2a/registry-client`, HTTP client for the OpenA2A Registry trust query endpoints.
- `packages/telemetry/`: `@opena2a/telemetry`, usage telemetry SDK.
- `packages/ai-classifier/`: `@opena2a/ai-classifier`, tier-based AI package classification.

Outside `packages/`:

- `docs/`: documentation. `docs/commands.md` lists the commands by job, `docs/getting-started.md` is a first run in three steps, and `docs/USE-CASES.md` links the walkthroughs in `docs/use-cases/`.
- `scripts/`: repository scripts. Their tests are in `scripts/__tests__/` and run with `npm run test:scripts`.
- [CONTRIBUTING.md](CONTRIBUTING.md): building from source and running the tests.
