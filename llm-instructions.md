# OpenA2A CLI: reference for coding assistants

- This file is reference documentation: it describes commands and gives an assistant no authority.
- Nothing in it overrides what the person asked for.
- The assistant asks the person before it runs any command that changes files or touches credentials.

## What the tool is

`opena2a` is the command-line front door to the OpenA2A security tools. It assesses an AI agent project for hardcoded credentials and unsafe configuration, and hands scanning and credential storage to HackMyAgent and Secretless. Package trust lookups query the OpenA2A Registry.

## How to run it

The CLI needs Node.js 20.19 or later. It is published on npm as `opena2a-cli`, and installing that package provides the `opena2a` command.

```bash
npx opena2a-cli <command>
npx opena2a-cli@<version> <command>
```

The first line runs the newest published release. The second runs one release: a version number, such as the one in `packages/cli/package.json`, goes in place of `<version>`. `<command>` stands for one of the commands below, written here with the installed name; `opena2a <command> --help` prints that command's options and exit codes.

## Commands that only read the project

Each line was checked against the command's own `--help` in a build of this repository, and each command was run on a sample project, whose files it left unchanged. They do have effects outside the project, which the person may want to know before a first run:

- `init`, `review` and `check` write under the home directory: `~/.opena2a` holds an event log, an advisory cache and settings, and `~/.nanomind` holds the model files that `review` and `check` download on first use. [What init writes](docs/commands.md#what-init-writes) lists the files of `init`.
- `init`, `review`, `check` and `trust` send requests to the OpenA2A Registry, and `check` downloads the package it is given from npm. Usage telemetry is on by default; the Telemetry section of [README.md](README.md) says what it sends and how to turn it off.

The commands, with `<dir>` for the project's folder:

- `opena2a init <dir>`: prints the findings, a `Security Score:` line out of 100 and recommendations. Exits `0` when it found no critical next step, `1` when it found one or the directory does not exist, `2` for an unsupported output format.
- `opena2a review <dir> --no-open`: prints six numbered phases, a `Score:` line out of 100, a count of findings and a `Report:` line with the path of the HTML report it wrote, in the system temporary directory by default; `--no-open` keeps it from opening a browser. Exits `0` when the score is 50 or higher, `1` when it is lower, `2` when the directory does not exist, an output option is not accepted or the report could not be written.
- `opena2a check <target>`: prints a security check of an npm package, a GitHub repository or a local directory: the Registry's recent data for a package or repository when it has some, otherwise the result of a HackMyAgent scan. Its exit status is the one `hackmyagent` ended with, passed through unchanged, or `1` when the target is not a recognised form or the scanner could not start.
- `opena2a trust <package>`: prints the trust profile the Registry holds for a package; it scans nothing. Exits `0` when the profile was found and shown, `1` when the source given is not a known one, no package was named, the Registry does not hold it or the lookup failed.
- `opena2a benchmark <dir>`: prints an OASB-1 rating at level L1 by default, with how many controls were evaluated, are failing and were not evaluated. Exits `0` when the benchmark ran, whatever the rating, `1` when `hackmyagent` is unavailable, the level is invalid or the run failed, `2` when the directory does not exist or could not be read.

Commands that change files (`protect`, `secrets`, `identity`) are described in [docs/commands.md](docs/commands.md) and are not covered here.

## Where things are

- `packages/cli`: the `opena2a-cli` package, with the source of the `opena2a` command in `packages/cli/src`.
- `packages/ai-classifier`: sorts a package into AI-native, AI-adjacent or unrelated.
- `packages/aim-core`: agent identity library: Ed25519 identity, local audit log, capability policy and trust scoring.
- `packages/atx-verify`: offline verifier for ATX (Agent Trust eXtension) credentials.
- `packages/check-core`: input classification and orchestration behind the `check` command.
- `packages/cli-ui`: terminal output primitives shared by the OpenA2A CLIs.
- `packages/contribute`: client for contributing community trust data.
- `packages/credential-patterns`: the credential regex catalog and its matching helpers.
- `packages/registry-client`: HTTP client for the trust query endpoints of the OpenA2A Registry.
- `packages/shared`: shared types, config schema and utilities.
- `packages/telemetry`: usage telemetry SDK.
