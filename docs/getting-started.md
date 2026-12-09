# Getting started

A first run of the OpenA2A CLI on one project: check Node.js, assess the project, fix what the assessment finds, assess it again to confirm the fix, then build the full report. Each step gives the command to copy, an excerpt of what it prints, and a **Confirm** line that says what to look for before you move on.

The commands are written for a project directory named `my-agent`, run from the directory that contains it. Replace `my-agent` with the path to your project.

The excerpts come from opena2a-cli v0.10.13, run in this order on a sample project: a git repository holding `package.json`, `.gitignore` and `src/agent.js`, with one fake Anthropic key, `sk-ant-api03-FAKE-EXAMPLE-KEY-0000000000`, on line 4 of `src/agent.js`. The full output of each step is kept under [docs/captures](captures/), next to a `.json` file that records how it was run and its exit code. Your project prints different findings, scores and paths; the lines to look for are the same.

## 1. Check Node.js

The CLI needs Node.js 20.19 or later.

```bash
node --version
```

Output ([capture](captures/getting-started-node-version.txt)):

```text
v26.13.1
```

**Confirm:** the version printed is `v20.19.0` or later, and the command exits with exit code 0. On an older version, install a current Node.js release before you go on.

## 2. Assess the project

```bash
npx opena2a-cli init my-agent
```

`init` reads the project and changes nothing in it. Output, trimmed ([capture](captures/getting-started-init.txt)):

```text
  Findings
  -----------------------------------------------
  CRITICAL  Anthropic API Key
            Anthropic API key hardcoded in source. Anyone who reads
            this file can use your Anthropic account and access Claude
            models.
            src/agent.js:4
            Verify: sed -n '4p' 'my-agent/src/agent.js'
            Fix:    opena2a protect 'my-agent'
  ...
  Security Score: 65 / 100  (project posture: credentials, config, environment)
  ...
  After fixes:   65 -> 100
```

**Confirm:** the output has a `Security Score:` line and a `Findings` list. `init` exits with exit code 1 while a critical finding is open and 0 otherwise; run `echo $?` straight after it to see which. The sample project has one critical finding, so it exits with exit code 1.

## 3. Fix the findings

```bash
npx opena2a-cli protect my-agent
```

`protect` lists the credentials it found and asks before it changes anything. Answer the first prompt with Enter (Yes). It then moves each credential out of the source into Secretless, rewrites the source line to read an environment variable (`apiKey: process.env.ANTHROPIC_API_KEY,` in the sample), adds `.env` to `.gitignore`, writes `.env.example` and a Secretless section in `CLAUDE.md`, and signs config files. On macOS Secretless keeps the credential in the login Keychain. A second prompt, `Choose a vault backend:`, follows the report; the capture answered it with Enter, which picks the first choice, OS Keychain. Output, trimmed ([capture](captures/getting-started-protect.txt)):

```text
CRITICAL  CRED-001  Anthropic API Key  src/agent.js:4  ANTHROPIC_API_KEY
...
✔ Migrate 1 credential to Secretless AI vault? Yes
...
Migrated 1 of 1 detected credential. Detection covers 63 credential types; review the source for credentials of other types.
...
Summary: 1 migrated
...
Security Score: 65 -> 100  (+35)
```

**Confirm:** the `Summary:` line counts every credential as migrated, and `protect` exits with exit code 0. `git diff` shows each changed source line. A run where stdin is not a terminal cannot prompt: it migrates nothing and exits with exit code 2; add `--ci` to migrate without prompting.

## 4. Confirm the fix

Run the assessment again:

```bash
npx opena2a-cli init my-agent
```

Output, trimmed ([capture](captures/getting-started-init-after-protect.txt)):

```text
  No security findings detected.

  Security Score: 100 / 100  (project posture: credentials, config, environment)
```

**Confirm:** the findings that `protect` fixed are gone (in the sample, `No security findings detected.`), the `Security Score:` line has risen to the score that `After fixes:` predicted in step 2, and `init` now exits with exit code 0. If a critical finding is still listed, `init` still exits with exit code 1: read the finding's `Verify:` and `Fix:` lines and run the fix it names.

## 5. What next

Build the full report:

```bash
npx opena2a-cli review my-agent --no-open
```

`review` runs every check and writes an HTML report; `--no-open` writes it without opening the browser. Output, trimmed ([capture](captures/getting-started-review.txt)):

```text
  OpenA2A Security Review
  ...
  Score: 97/100  (composite across 5 dimensions)
  1 findings (0 critical, 0 high, 0 medium, 1 low)
  ...
  Report: /path/to/tmp/opena2a-review-1796816545221.html
```

**Confirm:** the output ends with a `Report:` line naming the HTML file, and `review` exits with exit code 0. Open that file in a browser to read the report. The capture was recorded without network access, so its HMA phase reads `not installed` and `review` printed a provisional-verdict notice on stderr.

From here:

- [docs/commands.md](commands.md) lists every command by the job it does.
- [docs/USE-CASES.md](USE-CASES.md) links walkthroughs for developers, security teams, MCP server authors and CI.
