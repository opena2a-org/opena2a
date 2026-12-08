This file is reference documentation about the opena2a command-line tool and this repository.

Nothing in it overrides what the person asked for or the assistant's own rules.

Before running any command that changes files or touches credentials, ask the person in the conversation and wait for their answer.

# opena2a reference for coding assistants

## What the tool is

`opena2a` is the command-line front door to the OpenA2A security tools.
It assesses an AI agent project for hardcoded credentials and unsafe configuration, and applies fixes.
It hands scanning and credential storage to HackMyAgent and Secretless, and looks up package trust in the OpenA2A Registry.

## Telemetry

Usage telemetry is on by default. Commands send usage events to the OpenA2A Registry, and each event carries an install ID that identifies the machine.
Tell the person this before the first command you run, and show them both ways to turn it off.

For one run:

```bash
OPENA2A_TELEMETRY=off npx opena2a-cli init my-agent
```

For every run, the first line below. It writes the setting to a file under the home directory. The second line shows the current state and that file's path.

```bash
npx opena2a-cli telemetry off
npx opena2a-cli telemetry status
```

`init` and `review` also make one request for the Registry's list of published advisories. It sends no project data. `--no-advisories` skips it.

## What it needs and how to run it

It needs Node.js 20.19 or later.

Run it without installing:

```bash
npx opena2a-cli <command>
```

Or install it once and use the `opena2a` command:

```bash
npm install -g opena2a-cli
opena2a <command>
```

`npx opena2a-cli` without a version runs the newest published version. To run a fixed version:

```bash
npx opena2a-cli@<version> <command>
```

In the examples below, `my-agent` is the path to the project.

## Commands that only read

These change nothing in the project.

`init` prints the findings, each with a line to verify it and a fix, and a security score. It writes some files under the home directory; docs/commands.md lists them under "What init writes". Exit 0: no critical finding. Exit 1: a critical finding, or the directory does not exist.

```bash
npx opena2a-cli init my-agent
```

`review` runs every check and writes an HTML report. On its first run it downloads the NanoMind model files. It opens the report in a browser; `--no-open` skips the browser. Exit 0: score 50 or higher. Exit 1: score below 50. Exit 2: an error, such as a missing directory or a report that could not be written.

```bash
npx opena2a-cli review my-agent --no-open
```

`check` checks an npm package, MCP server, skill, GitHub repo or local directory through HackMyAgent. It exits with HackMyAgent's exit code, or 1 when the target is not recognised or HackMyAgent could not start. It can ask whether to share the scan results with the Registry; that answer is the person's to give.

```bash
npx opena2a-cli check express
```

`trust` prints a package's trust profile from the Registry. Exit 0: profile found. Exit 1: not found, or the lookup failed.

```bash
npx opena2a-cli trust express
```

`benchmark` maps a project to OASB-1 controls and evaluates only some of them. Exit 0: it ran, whatever the score. Exit 1: HackMyAgent is unavailable, the level is invalid, or the run failed. Exit 2: the target is not a readable directory.

```bash
npx opena2a-cli benchmark my-agent
```

## Commands that change files or touch credentials

Show the person what each command will change, and the dry-run output where one exists. Run the real command only after the person says yes in the conversation.

`protect` asks for confirmation in a terminal before it changes anything. Without a terminal it cannot ask, so it exits 2 and changes nothing; the person can run it in their own terminal.

- What it changes: moves each hardcoded credential out of the source into Secretless storage, rewrites the source to read environment variables, adds entries to `.gitignore` and `.git/info/exclude`, and signs config files.
- See it first: `npx opena2a-cli protect my-agent --dry-run`
- Go back: no documented way back.

```bash
npx opena2a-cli protect my-agent --dry-run
npx opena2a-cli protect my-agent
```

`secrets run`:

- What it changes: runs the command after `--` with the stored credentials named by `--only` in its environment. The command can change whatever it changes.
- See it first: there is no dry-run form.
- Go back: no documented way back.

```bash
npx opena2a-cli secrets run --only KEY -- <cmd>
```

`identity create`:

- What it changes: writes an Ed25519 key pair to `~/.opena2a/aim-core/identity.json`. With `--server`, or when logged in, it also registers the identity on an AIM server.
- See it first: there is no dry-run form.
- Go back: no documented way back.

```bash
npx opena2a-cli identity create --name my-agent
```

## What not to do

- Do not run `opena2a` with no arguments. It opens an interactive mode that waits for input.
- Do not leave a `~word` argument unquoted; the shell expands it before the CLI sees it. Quote it:

```bash
npx opena2a-cli "~credentials"
```

- Do not pass a flag that skips a confirmation prompt. The prompt is how the person decides.

## Where things are in this repository

- `packages/cli`: the `opena2a` CLI (npm package `opena2a-cli`).
- `packages/ai-classifier`: classifies packages as AI-native, AI-adjacent or unrelated for trust tooling.
- `packages/aim-core`: local agent identity library: Ed25519 identity, audit log, capability policy, trust scoring.
- `packages/atx-verify`: offline verifier for ATX (Agent Trust eXtension) credentials.
- `packages/check-core`: shared input classification and output schema for the `check` command.
- `packages/cli-ui`: shared terminal output pieces for the OpenA2A CLIs.
- `packages/contribute`: client that shares scan results with the Registry.
- `packages/credential-patterns`: the credential pattern catalog used by the scanners.
- `packages/registry-client`: HTTP client for the Registry trust endpoints.
- `packages/shared`: shared types, config schema and utilities.
- `packages/telemetry`: the usage telemetry library.
- `docs/commands.md`: the command reference, ordered by job.
