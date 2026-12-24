# Getting started

A first run of the OpenA2A CLI, in three steps: check Node.js, assess a project, choose what to do next.

## 1. Check the prerequisite

The CLI needs Node.js 20.19 or later. Print the version you have:

```bash
node --version
```

**Confirm:** the version printed is `v20.19.0` or higher.

## 2. Assess a project

Run `init` from the folder that holds your project, with the project's folder name in place of `my-agent`. The second line prints the exit code:

```bash
npx opena2a-cli init my-agent
echo $?
```

The excerpt below comes from a sample project with one made-up API key in `src/agent.js`. It was captured on 2026-12-24 from opena2a-cli v0.10.13, built from this repository, with `OPENA2A_TELEMETRY=off` ([full output](captures/getting-started-init.txt)):

```
  CRITICAL  Anthropic API Key
            Anthropic API key hardcoded in source. Anyone who reads
            this file can use your Anthropic account and access Claude
            models.
            src/agent.js:1
            Verify: sed -n '1p' 'my-agent/src/agent.js'
            Fix:    opena2a protect 'my-agent'

  Security Score: 73 / 100  (project posture: credentials, config, environment)
```

The run left the sample project's files unchanged. Your findings and score depend on your project.

**Confirm:** the output has a line that starts with `Security Score:`. The sample run, with its `CRITICAL` finding, ended with exit code `1`.

## 3. Choose what to do next

These two lines use the installed command, which `npm install -g opena2a-cli` provides. `protect` rewrites source files, so commit your work before you run it.

```bash
opena2a protect my-agent
opena2a review my-agent --no-open
```

- `opena2a protect my-agent` moves hardcoded credentials out of the source; see [Protect](commands.md#protect) in the command reference.
- `opena2a review my-agent --no-open` runs the full assessment without opening a browser; see [Assess](commands.md#assess) in the command reference, and [Use cases](USE-CASES.md) for longer walkthroughs.

**Confirm:** before you run `protect`, check that the finding from step 2 names it: the sample's `Fix:` line reads `opena2a protect 'my-agent'`.
