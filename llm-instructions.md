# Instructions for coding assistants

Read this first if you were asked to secure an AI agent project with OpenA2A, or to work in this repository.

## 1. What the tool is

`opena2a` is the command-line front door to the OpenA2A security tools.
It assesses an AI agent project for hardcoded credentials and unsafe configuration, and applies fixes.
It hands scanning to HackMyAgent and credential storage to Secretless.

Note: `opena2a trust` does not hand off to ai-trust. It queries the OpenA2A Registry itself. `opena2a registry` is the command that runs ai-trust.

## 2. What it needs and how to run it

It needs Node.js 20.19 or later.
Run it without an install:

```bash
npx opena2a-cli <command>
```

Or install it once. That gives you the `opena2a` command, which takes the same commands:

```bash
npm install -g opena2a-cli
```

Every command has `--help`, which lists its flags and exit codes. Read it before you rely on an exit code:

```bash
npx opena2a-cli init --help
```

## 3. First run

`my-agent` is the path to the project. Run each command from the folder that contains it.

Assess the project. This reads the project and changes nothing in it:

```bash
npx opena2a-cli init my-agent
```

It exits 0 when it finds no critical next step, and 1 when it finds one.
Note: the README says only "1 while a critical finding is open, 0 otherwise". `init --help` also lists exit 1 when the folder does not exist, and exit 2 for an unsupported `--format`.

Fix hardcoded credentials. `protect` moves each hardcoded credential out of the source files into Secretless, and rewrites the source to read environment variables.
It changes the user's files, so ask the user before you run it. First show them what it would change:

```bash
npx opena2a-cli protect my-agent --dry-run
```

Once the user agrees, run it:

```bash
npx opena2a-cli protect my-agent
```

`protect` asks for confirmation. If your shell is not a terminal, it cannot ask: it exits 2 and changes nothing.
In that case, only after the user has agreed, add `--ci`, which migrates without prompting:

```bash
npx opena2a-cli protect my-agent --ci
```

Build the full report. `review` downloads the NanoMind model files on its first run, and opens an HTML report in a browser. `--no-open` skips the browser:

```bash
npx opena2a-cli review my-agent --no-open
```

`review` exits 0 when the score is 50 or higher, 1 when it is lower, and 2 when it could not run.

## 4. Other jobs

Check an npm package, MCP server, skill or GitHub repo:

```bash
npx opena2a-cli check <target>
```

Run a command with stored credentials injected, through Secretless:

```bash
npx opena2a-cli secrets run --only KEY -- <cmd>
```

Look up a package's trust profile in the OpenA2A Registry (read-only):

```bash
npx opena2a-cli trust <pkg>
```

Give an agent a local Ed25519 identity:

```bash
npx opena2a-cli identity create --name X
```

Map a project folder, the current one by default, to OASB-1 controls:

```bash
npx opena2a-cli benchmark
```

## 5. What not to do

- Do not run `opena2a` or `npx opena2a-cli` with no arguments. On a terminal it opens an interactive guided mode that waits for input. Run `npx opena2a-cli --help` instead.
- Do not leave a `~word` search unquoted. zsh expands `~word` before the CLI sees it. Keep the quotes:

```bash
npx opena2a-cli "~credentials"
```

## 6. Telemetry

Telemetry is on by default. It sends usage events, and each event carries an install ID that identifies the machine.
Turn it off for one run:

```bash
OPENA2A_TELEMETRY=off npx opena2a-cli init my-agent
```

Turn it off for every run:

```bash
npx opena2a-cli telemetry off
```

Show the current setting:

```bash
npx opena2a-cli telemetry status
```

## 7. Where things are in this repository

- `packages/cli`: the CLI itself, published as `opena2a-cli`.
- `packages/ai-classifier`: sorts packages into AI-native, AI-adjacent and unrelated, for the trust tools.
- `packages/aim-core`: a local agent identity library: Ed25519 identity, audit log, capability policy and trust score.
- `packages/atx-verify`: an offline verifier for ATX (Agent Trust eXtension) credentials.
- `packages/check-core`: shared data shapes and flow for the `check` command of OpenA2A CLIs.
- `packages/cli-ui`: shared terminal output pieces, such as the score meter and verdict blocks.
- `packages/contribute`: the client that shares scan results with the OpenA2A Registry.
- `packages/credential-patterns`: the catalog of credential patterns used by OpenA2A security tools.
- `packages/registry-client`: an HTTP client for the OpenA2A Registry trust endpoints.
- `packages/shared`: shared types, config schema and helpers.
- `packages/telemetry`: the usage telemetry library.
- `docs/commands.md`: the command reference, by job.
